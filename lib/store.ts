import { createHash, randomUUID } from "node:crypto";
import { closeSync, constants, openSync } from "node:fs";
import { type FileHandle, lstat, mkdir, open, realpath, rename, rm, rmdir } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { isMainThread } from "node:worker_threads";

export const scopeCatalog = {
	google: ["gmail.readonly", "gmail.compose"],
	github: ["read:user", "repo"],
} as const;

export type Provider = keyof typeof scopeCatalog;

export type LocalPolicy = {
	status: "active" | "paused" | "revoked";
	allowedRepos?: string[];
	maxWindowHours?: number;
	allowDraftOnly?: boolean;
};

export type Connection = {
	id: string;
	provider: Provider;
	account: string;
	subject: string;
	grantedScopes: string[];
	allowedScopes: string[];
	policy: LocalPolicy;
};

export type Terms = Omit<Connection, "subject" | "account" | "grantedScopes">;

// The interface that staged a proposal, not the human or model behind it.
export type ProposalOrigin = "web" | "mcp" | "chat";

export type Proposal = {
	id: string;
	fingerprint: string;
	expiresAt: number;
	requiresReauth: boolean;
	origin?: ProposalOrigin;
	before: Connection | null;
	after: Terms;
};

export type Audit = {
	id: string;
	at: number;
	outcome: "approved" | "rejected" | "connected" | "revoked";
};

export type State = {
	connections: Connection[];
	proposals: Proposal[];
	audit: Audit[];
};

export type BearerSecret = {
	accessToken: string;
	refreshToken?: string;
};

export const unavailable = () => new Error("Connection operation unavailable.");

export class CustodyError extends Error {
	constructor(message = "Keychain unavailable or locked.", options?: ErrorOptions) {
		super(message, options);
		this.name = "CustodyError";
	}
}

export class ConnectionRefusal extends Error {
	readonly status: 400 | 409;

	constructor(status: 400 | 409 = 409) {
		super(
			status === 400
				? "Invalid connection request."
				: "Connection request refused. Refresh permissions before retrying.",
		);
		this.name = "ConnectionRefusal";
		this.status = status;
	}
}

export function isRecord(value: unknown): value is Record<string, unknown> {
	if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
	const prototype = Object.getPrototypeOf(value);
	return prototype === Object.prototype || prototype === null;
}

export function hasOnlyKeys(record: Record<string, unknown>, allowed: readonly string[]): boolean {
	if (Object.getOwnPropertySymbols(record).length > 0) return false;
	return Object.keys(record).every((key) => allowed.includes(key));
}

export const isOrigin = (value: unknown): value is ProposalOrigin =>
	value === "web" || value === "mcp" || value === "chat";

export const isProvider = (value: unknown): value is Provider => value === "google" || value === "github";

export const isId = (value: unknown): value is string =>
	typeof value === "string" && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/u.test(value);

export const isFingerprint = (value: unknown): value is string =>
	typeof value === "string" && /^[a-f0-9]{64}$/u.test(value);

export const isAccount = (value: unknown): value is string =>
	typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9_.+@-]{0,253}$/u.test(value);

export function isScopes(value: unknown, provider: Provider): value is string[] {
	const catalog: readonly string[] = scopeCatalog[provider];
	return (
		Array.isArray(value) &&
		value.length > 0 &&
		value.length <= catalog.length &&
		new Set(value).size === value.length &&
		value.every((scope) => catalog.includes(scope))
	);
}

export function isPolicy(value: unknown): value is LocalPolicy {
	if (!isRecord(value) || !hasOnlyKeys(value, ["status", "allowedRepos", "maxWindowHours", "allowDraftOnly"])) {
		return false;
	}
	const { status, allowedRepos, maxWindowHours, allowDraftOnly } = value;
	return (
		(status === "active" || status === "paused" || status === "revoked") &&
		(allowedRepos === undefined ||
			(Array.isArray(allowedRepos) &&
				allowedRepos.length <= 50 &&
				new Set(allowedRepos).size === allowedRepos.length &&
				allowedRepos.every(
					(repo) => typeof repo === "string" && /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/u.test(repo),
				))) &&
		(maxWindowHours === undefined ||
			(typeof maxWindowHours === "number" && Number.isSafeInteger(maxWindowHours) && maxWindowHours > 0)) &&
		(allowDraftOnly === undefined || typeof allowDraftOnly === "boolean")
	);
}

export const tokenString = (value: unknown): value is string =>
	typeof value === "string" && /^[\x21-\x7e]{1,4096}$/u.test(value);

export function parseBearerSecret(raw: string | undefined, maxBytes: number): BearerSecret {
	if (!raw || Buffer.byteLength(raw) > maxBytes) throw unavailable();
	let value: unknown;
	try {
		value = JSON.parse(raw);
	} catch {
		throw unavailable();
	}
	if (
		!isRecord(value) ||
		!tokenString(value.accessToken) ||
		(value.refreshToken !== undefined && !tokenString(value.refreshToken))
	) {
		throw unavailable();
	}
	return { accessToken: value.accessToken, refreshToken: value.refreshToken };
}

// --- Private I/O helpers (100% compatible with ~/.obo-connections/state.json & .lock) ---

function hasCode(error: unknown, code: string): boolean {
	return error instanceof Error && "code" in error && error.code === code;
}

export function optionalStat(path: string) {
	return lstat(path).catch((error: unknown) => {
		if (hasCode(error, "ENOENT")) return undefined;
		throw error;
	});
}

async function hasTrustedAncestry(path: string, uid: number): Promise<boolean> {
	for (let ancestor = path; ; ancestor = dirname(ancestor)) {
		const stat = await optionalStat(ancestor);
		if (
			!stat?.isDirectory() ||
			(stat.uid !== uid && stat.uid !== 0) ||
			((stat.mode & 0o022) !== 0 && !(stat.uid === 0 && (stat.mode & 0o1000) !== 0))
		) {
			return false;
		}
		if (dirname(ancestor) === ancestor) return true;
	}
}

export async function resolveTrustedHome(home: string, uid: number | undefined): Promise<string | undefined> {
	if (uid === undefined) return undefined;
	let canonical: string;
	try {
		canonical = await realpath(home);
	} catch {
		return undefined;
	}
	const stat = await optionalStat(canonical);
	if (!stat?.isDirectory() || stat.uid !== uid || !(await hasTrustedAncestry(canonical, uid))) return undefined;
	return canonical;
}

async function syncParent(path: string): Promise<void> {
	const directory = await open(dirname(path), constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
	try {
		await directory.sync();
	} finally {
		await directory.close();
	}
}

export async function writePrivateJsonAtomic(
	path: string,
	text: string,
	options?: { signal?: AbortSignal },
): Promise<void> {
	const scratch = join(dirname(path), `.${basename(path)}.${randomUUID()}.tmp`);
	const file = await open(scratch, "wx", 0o600);
	try {
		try {
			await file.writeFile(text);
			await file.sync();
		} finally {
			await file.close();
		}
		options?.signal?.throwIfAborted();
		await rename(scratch, path);
		await syncParent(path);
	} finally {
		await rm(scratch, { force: true });
	}
}

async function readBoundedFileBytes(
	file: FileHandle,
	size: number,
	changed: () => Error,
	signal?: AbortSignal,
): Promise<Buffer> {
	const bytes = Buffer.alloc(size + 1);
	try {
		let offset = 0;
		while (offset < bytes.length) {
			signal?.throwIfAborted();
			const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, offset);
			if (!bytesRead) break;
			offset += bytesRead;
		}
		signal?.throwIfAborted();
		if (offset !== size) throw changed();
		return bytes.subarray(0, offset);
	} catch (error) {
		bytes.fill(0);
		throw error;
	}
}

const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function parseJsonFileBytes(bytes: Buffer): unknown {
	return JSON.parse(utf8Decoder.decode(bytes));
}

async function privateLockAnchor(lock: string, uid: number | undefined, alreadyLocked: () => Error, create: boolean) {
	if (
		!isMainThread ||
		(process.platform !== "darwin" && process.platform !== "linux") ||
		uid === undefined ||
		uid !== process.getuid?.()
	) {
		throw alreadyLocked();
	}
	const parent = await lstat(dirname(lock));
	if (!parent.isDirectory() || parent.uid !== uid || (parent.mode & 0o077) !== 0) throw alreadyLocked();
	const sidecars = await Promise.all(["-journal", "-wal", "-shm"].map((suffix) => optionalStat(`${lock}${suffix}`)));
	if (sidecars.some(Boolean)) throw alreadyLocked();
	let anchor = await optionalStat(lock);
	if (!anchor && create) {
		try {
			closeSync(openSync(lock, "wx", 0o600));
		} catch (error) {
			if (!hasCode(error, "EEXIST")) throw error;
		}
		anchor = await lstat(lock);
	}
	if (
		anchor &&
		(!anchor.isFile() || anchor.uid !== uid || anchor.nlink !== 1 || anchor.size !== 0 || (anchor.mode & 0o077) !== 0)
	) {
		throw alreadyLocked();
	}
	return anchor;
}

async function withPrivateStoreLock<T>(
	lock: string,
	uid: number,
	alreadyLocked: () => Error,
	use: () => Promise<T>,
): Promise<T> {
	await privateLockAnchor(lock, uid, alreadyLocked, true);
	const { DatabaseSync } = await import("node:sqlite");
	const database = new DatabaseSync(lock);
	let completed = false;
	let closeError: unknown;
	let result!: T;
	try {
		try {
			database.exec("PRAGMA busy_timeout = 0; PRAGMA journal_mode = OFF; BEGIN EXCLUSIVE");
		} catch (error) {
			if (
				error instanceof Error &&
				"errcode" in error &&
				typeof error.errcode === "number" &&
				[5, 6].includes(error.errcode & 0xff)
			) {
				throw alreadyLocked();
			}
			throw error;
		}
		result = await use();
		completed = true;
	} finally {
		try {
			database.close();
		} catch (error) {
			closeError = error;
		}
	}
	if (completed && closeError !== undefined) throw closeError;
	return result;
}

export async function withLocalStoreLock<T>(
	lock: string,
	alreadyLocked: () => Error,
	use: () => Promise<T>,
	managed?: { privateUid: number },
): Promise<T> {
	if (managed) return withPrivateStoreLock(lock, managed.privateUid, alreadyLocked, use);
	try {
		await mkdir(lock, { mode: 0o700 });
	} catch (error) {
		if (hasCode(error, "EEXIST")) throw alreadyLocked();
		throw error;
	}
	let completed = false;
	try {
		const result = await use();
		completed = true;
		return result;
	} finally {
		await rmdir(lock).catch((error: unknown) => {
			if (completed) throw error;
		});
	}
}

// --- Connection Store (`~/.obo-connections/state.json`) ---

export const proposalLifetime = 5 * 60_000;
export const maxConnections = 64;

// `origin` is serialized last and omitted when absent, so proposals stored before origins existed keep their fingerprint.
export const fingerprint = ({ id, expiresAt, requiresReauth, before, after, origin }: Omit<Proposal, "fingerprint">) =>
	createHash("sha256").update(JSON.stringify({ id, expiresAt, requiresReauth, before, after, origin })).digest("hex");

const maxBytes = 512 * 1024;
const empty = (): State => ({ connections: [], proposals: [], audit: [] });
const termsKeys = ["id", "provider", "allowedScopes", "policy"] as const;

function validTerms(value: unknown): value is Terms {
	return (
		isRecord(value) &&
		isId(value.id) &&
		isProvider(value.provider) &&
		isScopes(value.allowedScopes, value.provider) &&
		isPolicy(value.policy)
	);
}

function validConnection(value: unknown): value is Connection {
	if (!isRecord(value)) return false;
	const { grantedScopes } = value;
	return (
		hasOnlyKeys(value, [...termsKeys, "account", "subject", "grantedScopes"]) &&
		isAccount(value.account) &&
		isAccount(value.subject) &&
		isProvider(value.provider) &&
		isScopes(grantedScopes, value.provider) &&
		validTerms(value) &&
		value.allowedScopes.every((scope) => grantedScopes.includes(scope))
	);
}

function validProposal(value: unknown): value is Proposal {
	if (
		!isRecord(value) ||
		!hasOnlyKeys(value, ["id", "fingerprint", "expiresAt", "requiresReauth", "origin", "before", "after"])
	) {
		return false;
	}
	const { id, expiresAt, requiresReauth, origin, before, after, fingerprint: digest } = value;
	return (
		isId(id) &&
		typeof expiresAt === "number" &&
		Number.isSafeInteger(expiresAt) &&
		typeof requiresReauth === "boolean" &&
		(origin === undefined || isOrigin(origin)) &&
		(before === null || validConnection(before)) &&
		isRecord(after) &&
		hasOnlyKeys(after, termsKeys) &&
		validTerms(after) &&
		(before === null || (before.id === after.id && before.provider === after.provider)) &&
		requiresReauth === (!before || after.allowedScopes.some((scope) => !before.allowedScopes.includes(scope))) &&
		digest === fingerprint({ id, expiresAt, requiresReauth, before, after, origin })
	);
}

function unique(items: { id: string }[]): boolean {
	return new Set(items.map((item) => item.id)).size === items.length;
}

function validState(value: unknown): value is State {
	if (!isRecord(value) || !hasOnlyKeys(value, ["connections", "proposals", "audit"])) return false;
	const { connections, proposals, audit } = value;
	return (
		Array.isArray(connections) &&
		connections.length <= maxConnections &&
		connections.every(validConnection) &&
		unique(connections) &&
		Array.isArray(proposals) &&
		proposals.length <= 64 &&
		proposals.every(validProposal) &&
		unique(proposals) &&
		Array.isArray(audit) &&
		audit.length <= 1024 &&
		audit.every(
			(entry) =>
				isRecord(entry) &&
				hasOnlyKeys(entry, ["id", "at", "outcome"]) &&
				isId(entry.id) &&
				Number.isSafeInteger(entry.at) &&
				typeof entry.outcome === "string" &&
				["approved", "rejected", "connected", "revoked"].includes(entry.outcome),
		)
	);
}

export function connectionStore(home: string) {
	const uid = process.getuid?.();

	async function directory(create: boolean) {
		if (uid === undefined) throw unavailable();
		const canonical = await resolveTrustedHome(home, uid);
		if (!canonical) throw unavailable();
		const root = join(canonical, ".obo-connections");
		if (create) {
			await mkdir(root, { mode: 0o700 }).catch((error: unknown) => {
				if (!hasCode(error, "EEXIST")) throw error;
			});
		}
		const stat = await optionalStat(root);
		if (!stat && !create) return undefined;
		if (!stat?.isDirectory() || stat.uid !== uid || (stat.mode & 0o7777) !== 0o700) throw unavailable();
		const anchor = await optionalStat(join(root, ".lock"));
		if (
			anchor &&
			(!anchor.isFile() ||
				anchor.uid !== uid ||
				anchor.nlink !== 1 ||
				anchor.size !== 0 ||
				(anchor.mode & 0o7777) !== 0o600)
		) {
			throw unavailable();
		}
		return { root, uid };
	}

	async function read(root: string): Promise<State> {
		const path = join(root, "state.json");
		const stat = await optionalStat(path);
		if (!stat) return empty();
		if (
			!stat.isFile() ||
			stat.uid !== uid ||
			stat.nlink !== 1 ||
			(stat.mode & 0o7777) !== 0o600 ||
			stat.size > maxBytes
		) {
			throw unavailable();
		}
		const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
		try {
			const actual = await handle.stat();
			if (
				actual.dev !== stat.dev ||
				actual.ino !== stat.ino ||
				actual.size !== stat.size ||
				actual.uid !== uid ||
				actual.nlink !== 1 ||
				(actual.mode & 0o7777) !== 0o600
			) {
				throw unavailable();
			}
			const result = parseJsonFileBytes(await readBoundedFileBytes(handle, stat.size, unavailable));
			if (!validState(result)) throw unavailable();
			return result;
		} catch {
			throw unavailable();
		} finally {
			await handle.close();
		}
	}

	async function locked<T>(operation: (state: State, root: string) => Promise<T>): Promise<T> {
		const dir = await directory(true);
		if (!dir) throw unavailable();
		const { root, uid: ownerUid } = dir;
		const busy = unavailable();
		for (let retry = 0; ; retry++) {
			try {
				return await withLocalStoreLock(
					join(root, ".lock"),
					() => busy,
					async () => operation(await read(root), root),
					{ privateUid: ownerUid },
				);
			} catch (error) {
				if (error !== busy || retry === 5) throw error;
				await delay(20);
			}
		}
	}

	return {
		async read(): Promise<State> {
			const dir = await directory(false);
			return dir ? read(dir.root) : empty();
		},
		withLockedState: <T>(operation: (state: State) => Promise<T>): Promise<T> => locked((state) => operation(state)),
		async update<T>(operation: (state: State) => T | Promise<T>): Promise<T> {
			return locked(async (state, root) => {
				const result = await operation(state);
				const text = JSON.stringify(state);
				if (!validState(state) || Buffer.byteLength(text) > maxBytes) throw unavailable();
				const path = join(root, "state.json");
				await writePrivateJsonAtomic(path, text);
				return result;
			});
		},
	};
}

export type ConnectionStore = ReturnType<typeof connectionStore>;
