import { spawn } from "node:child_process";
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { constants } from "node:fs";
import { mkdir, open, readFile, rm } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import {
	CustodyError,
	hasOnlyKeys,
	isId,
	isRecord,
	optionalStat,
	unavailable,
	writePrivateJsonAtomic,
} from "./store.ts";

export { CustodyError };

export interface SecretCustody {
	get(id: string): Promise<string | undefined>;
	put(id: string, value: string): Promise<void>;
	delete(id: string): Promise<void>;
}

export function memoryCustody(): SecretCustody {
	const values = new Map<string, string>();
	return {
		async get(id) {
			return values.get(id);
		},
		async put(id, value) {
			values.set(id, value);
		},
		async delete(id) {
			values.delete(id);
		},
	};
}

export const KEYCHAIN_SERVICE = "org.obo.connections.v1";

// `security -i` reads at most 4096 bytes per input line and runs the remainder as further commands.
// The whole add command, newline included, must therefore stay below that; the secret bound follows from it.
const maxCommandBytes = 4095;
const addCommand = (id: string, stored: string) =>
	`add-generic-password -s ${KEYCHAIN_SERVICE} -a ${id} -U -w ${stored}\n`;
const maxStoredBytes = maxCommandBytes - Buffer.byteLength(addCommand("00000000-0000-0000-0000-000000000000", ""));
// A credential is stored as this marker and unpadded base64url: only `A-Za-z0-9-_` and the marker reach the
// `security` tokenizer. `v` is not a hex digit, so a marked item is never mistaken for a legacy hex item.
const marker = "v2.";
export const maxSecretBytes = Math.floor(((maxStoredBytes - marker.length) * 3) / 4);
const maxOutputBytes = maxStoredBytes + 64;
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export type SecurityRunner = (args: string[], stdin?: Buffer) => Promise<{ code: number | null; output: Buffer }>;

const security: SecurityRunner = (args, stdin) => {
	if (process.platform !== "darwin") throw unavailable();
	return new Promise((resolve, reject) => {
		const child = spawn("/usr/bin/security", args, {
			stdio: ["pipe", "pipe", "ignore"],
			signal: AbortSignal.timeout(3000),
		});
		const chunks: Buffer[] = [];
		let size = 0;
		child.stdout.on("data", (chunk: Buffer) => {
			size += chunk.length;
			if (size > maxOutputBytes) {
				chunk.fill(0);
				child.kill("SIGKILL");
			} else {
				chunks.push(chunk);
			}
		});
		child.stdin.on("error", () => {});
		child.stdin.end(stdin, () => stdin?.fill(0));
		child.on("error", () => reject(unavailable()));
		child.on("close", (code) => {
			const output = size <= maxOutputBytes ? Buffer.concat(chunks, size) : undefined;
			for (const chunk of chunks) chunk.fill(0);
			if (!output) reject(unavailable());
			else resolve({ code, output });
		});
	});
};

export function keychainCustody(run: SecurityRunner = security): SecretCustody {
	function item(id: string) {
		if (!isId(id) && id !== "google-client" && id !== "github-client") throw unavailable();
		return ["-s", KEYCHAIN_SERVICE, "-a", id];
	}

	async function get(id: string): Promise<string | undefined> {
		const { code, output } = await run(["find-generic-password", ...item(id), "-w"]);
		try {
			if (code === 44 && output.length === 0) return undefined;
			if (code !== 0 || output.at(-1) !== 10) throw unavailable();
			const value = output.subarray(0, -1).toString("utf8");
			if (id.endsWith("-client")) return value;
			if (!value.startsWith(marker)) {
				// Items written before the marker are bare lowercase hex.
				if (!/^(?:[a-f0-9]{2})+$/u.test(value)) throw unavailable();
				const bytes = Buffer.from(value, "hex");
				try {
					return bytes.toString("utf8");
				} finally {
					bytes.fill(0);
				}
			}
			const encoded = value.slice(marker.length);
			const bytes = Buffer.from(encoded, "base64url");
			try {
				if (
					!/^[A-Za-z0-9_-]+$/u.test(encoded) ||
					bytes.length > maxSecretBytes ||
					bytes.toString("base64url") !== encoded
				) {
					throw unavailable();
				}
				try {
					return utf8.decode(bytes);
				} catch {
					throw unavailable();
				}
			} finally {
				bytes.fill(0);
			}
		} finally {
			output.fill(0);
		}
	}

	return {
		get,
		async put(id, value) {
			if (!isId(id) || !value || Buffer.byteLength(value) > maxSecretBytes) throw unavailable();
			const bytes = Buffer.from(value);
			const command = Buffer.from(addCommand(id, marker + bytes.toString("base64url")));
			try {
				if (command.length > maxCommandBytes) throw unavailable();
				const { code, output } = await run(["-i"], command);
				output.fill(0);
				if (code !== 0 || (await get(id)) !== value) throw unavailable();
			} finally {
				bytes.fill(0);
				command.fill(0);
			}
		},
		async delete(id) {
			if (!isId(id)) throw unavailable();
			const { code, output } = await run(["delete-generic-password", ...item(id)]);
			output.fill(0);
			if ((code !== 0 && code !== 44) || (await get(id)) !== undefined) throw unavailable();
		},
	};
}

// --- Linux AES-256-GCM Encrypted File Custody ---

export type LinuxCustodyOptions = {
	/** Directory where encrypted `.enc` files are stored (defaults to `<home>/.obo-connections/vault`). */
	vaultDir?: string;
	/** Explicit master key (32-byte Buffer, 64-char hex, base64/base64url 32-byte string, or >=16-byte secret). */
	masterKey?: Buffer | string;
	/** Environment variables to inspect for `OBO_VAULT_MASTER_KEY` and `CREDENTIALS_DIRECTORY`. */
	env?: NodeJS.ProcessEnv;
};

const ENVELOPE_VERSION = 1;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const MAX_ENVELOPE_BYTES = 16 * 1024;

function deriveMasterKey(material: Buffer | string): Buffer {
	if (Buffer.isBuffer(material)) {
		if (material.length === 32) return Buffer.from(material);
		if (material.length < 16) throw new CustodyError("Vault master key must be at least 16 bytes.");
		return Buffer.from(hkdfSync("sha256", material, KEYCHAIN_SERVICE, "aes-256-gcm", 32));
	}
	const trimmed = material.trim();
	if (/^[a-fA-F0-9]{64}$/u.test(trimmed)) {
		return Buffer.from(trimmed, "hex");
	}
	if (/^[A-Za-z0-9+/=_-]{43,44}$/u.test(trimmed)) {
		const decoded = Buffer.from(trimmed, trimmed.includes("-") || trimmed.includes("_") ? "base64url" : "base64");
		if (decoded.length === 32) return decoded;
		decoded.fill(0);
	}
	const raw = Buffer.from(trimmed, "utf8");
	try {
		if (raw.length < 16) throw new CustodyError("Vault master key must be at least 16 bytes.");
		return Buffer.from(hkdfSync("sha256", raw, KEYCHAIN_SERVICE, "aes-256-gcm", 32));
	} finally {
		raw.fill(0);
	}
}

async function resolveMasterKey(options: LinuxCustodyOptions): Promise<Buffer> {
	if (options.masterKey !== undefined) {
		return deriveMasterKey(options.masterKey);
	}
	const env = options.env ?? process.env;
	const fromEnv = env.OBO_VAULT_MASTER_KEY;
	if (typeof fromEnv === "string" && fromEnv.trim().length > 0) {
		return deriveMasterKey(fromEnv);
	}
	const credentialsDir = env.CREDENTIALS_DIRECTORY;
	if (typeof credentialsDir === "string" && credentialsDir.trim().length > 0) {
		const keyPath = join(credentialsDir, "obo-vault-key");
		try {
			const fileBytes = await readFile(keyPath);
			try {
				const trimmed = fileBytes.toString("utf8").trim();
				return deriveMasterKey(trimmed.length > 0 ? trimmed : fileBytes);
			} finally {
				fileBytes.fill(0);
			}
		} catch (error) {
			throw new CustodyError("Unable to read obo-vault-key from CREDENTIALS_DIRECTORY.", { cause: error });
		}
	}
	throw new CustodyError("Missing OBO_VAULT_MASTER_KEY or CREDENTIALS_DIRECTORY/obo-vault-key for encrypted custody.");
}

function assertValidCustodyId(id: string, allowClient: boolean): void {
	if (isId(id)) return;
	if (allowClient && (id === "google-client" || id === "github-client")) return;
	throw unavailable();
}

export function linuxEncryptedFileCustody(options: LinuxCustodyOptions = {}): SecretCustody {
	const vaultDir = options.vaultDir ?? join(homedir(), ".obo-connections", "vault");

	async function ensureVaultDir(): Promise<void> {
		await mkdir(vaultDir, { recursive: true, mode: 0o700 });
		const stat = await optionalStat(vaultDir);
		if (!stat?.isDirectory()) throw new CustodyError("Encrypted vault directory is unavailable.");
	}

	function secretPath(id: string): string {
		return join(vaultDir, `${id}.enc`);
	}

	return {
		async get(id) {
			assertValidCustodyId(id, true);
			const path = secretPath(id);
			const stat = await optionalStat(path);
			if (!stat) return undefined;
			if (!stat.isFile() || stat.size > MAX_ENVELOPE_BYTES)
				throw new CustodyError("Invalid encrypted custody file.");
			const key = await resolveMasterKey(options);
			let handle: Awaited<ReturnType<typeof open>> | undefined;
			try {
				handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
				const rawBytes = await handle.readFile();
				let parsed: unknown;
				try {
					parsed = JSON.parse(utf8.decode(rawBytes));
				} finally {
					rawBytes.fill(0);
				}
				if (
					!isRecord(parsed) ||
					!hasOnlyKeys(parsed, ["v", "iv", "tag", "ciphertext"]) ||
					parsed.v !== ENVELOPE_VERSION ||
					typeof parsed.iv !== "string" ||
					typeof parsed.tag !== "string" ||
					typeof parsed.ciphertext !== "string"
				) {
					throw new CustodyError("Corrupted encrypted custody envelope.");
				}
				const iv = Buffer.from(parsed.iv, "base64url");
				const tag = Buffer.from(parsed.tag, "base64url");
				const ciphertext = Buffer.from(parsed.ciphertext, "base64url");
				if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
					throw new CustodyError("Corrupted encrypted custody parameters.");
				}
				const decipher = createDecipheriv("aes-256-gcm", key, iv);
				decipher.setAAD(Buffer.from(`${KEYCHAIN_SERVICE}:${id}`, "utf8"));
				decipher.setAuthTag(tag);
				const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
				try {
					if (plaintext.length > maxSecretBytes) throw new CustodyError("Decrypted secret exceeds bound.");
					return utf8.decode(plaintext);
				} finally {
					plaintext.fill(0);
				}
			} catch (error) {
				if (error instanceof CustodyError) throw error;
				throw new CustodyError("Failed to decrypt credential from custody.", { cause: error });
			} finally {
				key.fill(0);
				await handle?.close();
			}
		},

		async put(id, value) {
			assertValidCustodyId(id, false);
			if (!value || Buffer.byteLength(value) > maxSecretBytes) throw unavailable();
			await ensureVaultDir();
			const key = await resolveMasterKey(options);
			const plaintext = Buffer.from(value, "utf8");
			try {
				const iv = randomBytes(IV_BYTES);
				const cipher = createCipheriv("aes-256-gcm", key, iv);
				cipher.setAAD(Buffer.from(`${KEYCHAIN_SERVICE}:${id}`, "utf8"));
				const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
				const tag = cipher.getAuthTag();
				const envelope = JSON.stringify({
					v: ENVELOPE_VERSION,
					iv: iv.toString("base64url"),
					tag: tag.toString("base64url"),
					ciphertext: ciphertext.toString("base64url"),
				});
				await writePrivateJsonAtomic(secretPath(id), envelope);
			} finally {
				key.fill(0);
				plaintext.fill(0);
			}
		},

		async delete(id) {
			assertValidCustodyId(id, false);
			await rm(secretPath(id), { force: true });
		},
	};
}

export function defaultCustody(options?: LinuxCustodyOptions): SecretCustody {
	if (process.platform === "darwin") return keychainCustody();
	if (process.platform === "linux") return linuxEncryptedFileCustody(options);
	throw new CustodyError(`Unsupported platform for secret custody: ${process.platform}`);
}
