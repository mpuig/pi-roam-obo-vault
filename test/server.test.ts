import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { BACKGROUND_CONTEXT as context, until } from "@earendil-works/pi-roam/v1";
import { type KindServer, kindServer, within } from "@earendil-works/pi-roam/v1/testing";
import { VaultConnectionKind } from "../contract.ts";
import {
	CustodyError,
	KEYCHAIN_SERVICE,
	keychainCustody,
	linuxEncryptedFileCustody,
	memoryCustody,
	type SecretCustody,
} from "../lib/custody.ts";
import { createExecutionGate } from "../lib/execution-gate.ts";
import { createJitGrantManager, JitGrantError } from "../lib/jit-grant.ts";
import { createVault, type Vault } from "../lib/vault.ts";
import { vaultPlugin } from "../plugin.ts";
import { createVaultServerFacet } from "../server.ts";

const ROOT = fileURLToPath(new URL("../", import.meta.url));

async function withTempDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
	const dir = await mkdtemp(join(tmpdir(), "obo-vault-test-"));
	try {
		return await fn(dir);
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
}

describe("VaultConnectionKind server facet", () => {
	let tempHome: string;
	let vault: Vault;
	let custody: SecretCustody;
	let k: KindServer<typeof VaultConnectionKind>;

	beforeEach(async () => {
		tempHome = await mkdtemp(join(tmpdir(), "obo-vault-server-"));
		custody = memoryCustody();
		vault = createVault({ home: tempHome, custody });
		k = await kindServer(
			{ name: vaultPlugin.name, root: ROOT, server: createVaultServerFacet(() => vault) },
			VaultConnectionKind,
			context,
		);
	});

	afterEach(async () => {
		await k.close();
		await vault.close();
		await rm(tempHome, { recursive: true, force: true });
	});

	it("lets an Admin update policy, pause, resume, and durably revoke a connection", async () => {
		const ann = await k.person("Ann");
		const connectionId = randomUUID();
		await vault.upsertConnection({
			id: connectionId,
			provider: "github",
			account: "octocat",
			subject: "gh-12345",
			grantedScopes: ["read:user", "repo"],
			allowedScopes: ["read:user"],
			policy: { status: "active", allowedRepos: ["acme/app"] },
			secret: JSON.stringify({ accessToken: "gho_secret_token_value" }),
		});

		const thing = await k.thingIn(k.pi, "GitHub Connection", { connectionId });
		await k.role(k.pi, thing, { kind: "person", person: ann.person }, "admin");

		await k.holding(ann, k.pi, thing, async (ref, ctx) => {
			await until(ref.connectionId!, (id) => id === connectionId, within("connectionId", ctx));
			await until(ref.accountLabel!, (label) => label === "octocat", within("accountLabel", ctx));
			await until(ref.status!, (s) => s === "active", within("initial status", ctx));

			await ref.updatePolicy!({ allowedRepos: ["acme/app", "acme/infra"] }, ctx);
			await until(
				ref.allowedRepos!,
				(repos) => repos.length === 2 && repos.includes("acme/infra"),
				within("updated repos", ctx),
			);

			await ref.pause!(ctx);
			await until(ref.status!, (s) => s === "paused", within("paused status", ctx));
			assert.equal((await vault.getConnection(connectionId))?.policy.status, "paused");

			await ref.resume!(ctx);
			await until(ref.status!, (s) => s === "active", within("resumed status", ctx));
			assert.equal((await vault.getConnection(connectionId))?.policy.status, "active");

			await ref.revoke!(ctx);
			await until(ref.status!, (s) => s === "revoked", within("revoked status", ctx));
			assert.equal((await vault.getConnection(connectionId))?.policy.status, "revoked");
			assert.equal(await custody.get(connectionId), undefined);
		});
	});

	it("lets a Viewer read redacted metadata but hides admin methods", async () => {
		const bob = await k.person("Bob");
		const thing = await k.thingIn(k.pi, "Google Mail", {
			provider: "google",
			accountLabel: "bob@example.com",
			allowedScopes: ["gmail.readonly"],
			allowDraftOnly: true,
		});
		await k.role(k.pi, thing, { kind: "person", person: bob.person }, "viewer");

		await k.holding(bob, k.pi, thing, async (ref, ctx) => {
			assert.equal(ref.updatePolicy, undefined);
			assert.equal(ref.pause, undefined);
			assert.equal(ref.resume, undefined);
			assert.equal(ref.revoke, undefined);
			await until(ref.provider!, (p) => p === "google", within("provider", ctx));
			await until(ref.allowDraftOnly!, (d) => d === true, within("allowDraftOnly", ctx));
		});
	});
});

describe("JIT single-use grants", () => {
	it("delivers secret once via withAuthorizedSecret, exhausts quota, and refuses secret exfiltration", async () => {
		let now = 1_000;
		const manager = createJitGrantManager({ now: () => now });
		const connectionId = randomUUID();
		const grant = manager.issue({
			connectionId,
			assignmentId: "run-1",
			allowedHosts: ["api.github.com"],
			allowedPathPrefixes: ["/repos/acme/app"],
			maxRequests: 1,
			ttlMs: 5_000,
			secretProvider: async () => "gho_single_use_secret",
		});

		// Rejects disallowed host and path prefix before consuming quota.
		await assert.rejects(
			() => grant.withAuthorizedSecret("evil.example.com", "/repos/acme/app/issues", async () => "no"),
			(err: unknown) => err instanceof JitGrantError && err.reason === "host-not-allowed",
		);
		await assert.rejects(
			() => grant.withAuthorizedSecret("api.github.com", "/repos/other/repo", async () => "no"),
			(err: unknown) => err instanceof JitGrantError && err.reason === "path-not-allowed",
		);
		assert.equal(grant.remainingRequests, 1);

		// Single-use execution succeeds and returns non-secret result.
		const result = await grant.withAuthorizedSecret("api.github.com", "/repos/acme/app/issues", async (secret) => {
			assert.equal(secret, "gho_single_use_secret");
			return { status: 200 };
		});
		assert.deepEqual(result, { status: 200 });
		assert.equal(grant.remainingRequests, 0);

		// Second use is refused with quota-exhausted.
		await assert.rejects(
			() => grant.withAuthorizedSecret("api.github.com", "/repos/acme/app/issues", async () => "again"),
			(err: unknown) => err instanceof JitGrantError && err.reason === "quota-exhausted",
		);

		// Returning the raw secret directly from withAuthorizedSecret is refused.
		const leakGrant = manager.issue({
			connectionId,
			assignmentId: "run-2",
			allowedHosts: ["api.github.com"],
			maxRequests: 1,
			ttlMs: 5_000,
			secretProvider: async () => "gho_must_not_leak",
		});
		await assert.rejects(
			() => leakGrant.withAuthorizedSecret("api.github.com", "/user", async (secret) => secret),
			(err: unknown) => err instanceof JitGrantError && err.reason === "invalid-request",
		);

		// Expiration ends the grant.
		const expiringGrant = manager.issue({
			connectionId,
			assignmentId: "run-3",
			allowedHosts: ["api.github.com"],
			maxRequests: 1,
			ttlMs: 1_000,
			secretProvider: async () => "gho_expiring",
		});
		now += 1_000;
		await assert.rejects(
			() => expiringGrant.withAuthorizedSecret("api.github.com", "/user", async () => "late"),
			(err: unknown) => err instanceof JitGrantError && err.reason === "expired",
		);
	});
});

describe("macOS Keychain custody compatibility", () => {
	it("uses org.obo.connections.v1 with v2 base64url encoding and reads legacy hex entries", async () => {
		const entries = new Map<string, string>();
		const custody = keychainCustody(async (args, stdin) => {
			if (args[0] === "-i") {
				const line = (stdin ?? Buffer.alloc(0)).toString("utf8").trim();
				const match = /^add-generic-password -s (\S+) -a (\S+) -U -w (\S+)$/u.exec(line);
				assert.ok(match, `unexpected security -i command: ${line}`);
				assert.equal(match[1], KEYCHAIN_SERVICE);
				entries.set(match[2]!, match[3]!);
				return { code: 0, output: Buffer.alloc(0) };
			}
			const serviceIdx = args.indexOf("-s");
			const accountIdx = args.indexOf("-a");
			assert.equal(args[serviceIdx + 1], KEYCHAIN_SERVICE);
			const account = args[accountIdx + 1]!;
			if (args[0] === "find-generic-password") {
				const stored = entries.get(account);
				if (stored === undefined) return { code: 44, output: Buffer.alloc(0) };
				return { code: 0, output: Buffer.from(`${stored}\n`, "utf8") };
			}
			if (args[0] === "delete-generic-password") {
				entries.delete(account);
				return { code: 0, output: Buffer.alloc(0) };
			}
			return { code: 1, output: Buffer.alloc(0) };
		});

		const id = randomUUID();
		const secret = JSON.stringify({ accessToken: "gho_keychain_v2_token" });
		await custody.put(id, secret);
		assert.ok(entries.get(id)?.startsWith("v2."));
		assert.equal(await custody.get(id), secret);

		// Legacy hex compatibility
		const legacyId = randomUUID();
		const legacySecret = JSON.stringify({ accessToken: "gho_legacy_hex" });
		entries.set(legacyId, Buffer.from(legacySecret, "utf8").toString("hex"));
		assert.equal(await custody.get(legacyId), legacySecret);

		await custody.delete(id);
		assert.equal(await custody.get(id), undefined);
	});
});

describe("Linux AES-256-GCM encrypted file custody", () => {
	it("round-trips secrets via OBO_VAULT_MASTER_KEY and never stores plaintext on disk", async () => {
		await withTempDir(async (dir) => {
			const vaultDir = join(dir, "vault");
			const masterKeyHex = randomBytes(32).toString("hex");
			const custody = linuxEncryptedFileCustody({
				vaultDir,
				env: { OBO_VAULT_MASTER_KEY: masterKeyHex },
			});
			const id = randomUUID();
			const secret = JSON.stringify({ accessToken: "ya29.super_secret_token", refreshToken: "1//refresh" });

			await custody.put(id, secret);
			assert.equal(await custody.get(id), secret);

			// Verify ciphertext on disk contains no plaintext token.
			const onDisk = await readFile(join(vaultDir, `${id}.enc`), "utf8");
			assert.equal(onDisk.includes("ya29.super_secret_token"), false);
			assert.equal(onDisk.includes("1//refresh"), false);

			// Wrong master key fails decryption with CustodyError.
			const wrongKeyCustody = linuxEncryptedFileCustody({
				vaultDir,
				env: { OBO_VAULT_MASTER_KEY: randomBytes(32).toString("hex") },
			});
			await assert.rejects(() => wrongKeyCustody.get(id), CustodyError);

			// Transplanting encrypted file to another connection ID fails AAD verification.
			const otherId = randomUUID();
			await writeFile(join(vaultDir, `${otherId}.enc`), onDisk, { mode: 0o600 });
			await assert.rejects(() => custody.get(otherId), CustodyError);

			await custody.delete(id);
			assert.equal(await custody.get(id), undefined);
		});
	});

	it("loads master key from CREDENTIALS_DIRECTORY/obo-vault-key for systemd deployments", async () => {
		await withTempDir(async (dir) => {
			const credDir = join(dir, "creds");
			const vaultDir = join(dir, "vault");
			await writeFile(join(dir, "obo-vault-key"), `${randomBytes(32).toString("base64url")}\n`, { mode: 0o600 });
			const custody = linuxEncryptedFileCustody({
				vaultDir,
				env: { CREDENTIALS_DIRECTORY: dir },
			});
			const id = randomUUID();
			await custody.put(id, JSON.stringify({ accessToken: "systemd_secret_token" }));
			assert.equal(await custody.get(id), JSON.stringify({ accessToken: "systemd_secret_token" }));
			// Missing key directory fails cleanly.
			const broken = linuxEncryptedFileCustody({
				vaultDir,
				env: { CREDENTIALS_DIRECTORY: credDir },
			});
			await assert.rejects(() => broken.get(id), CustodyError);
		});
	});
});

describe("Durable revocation order and cascading lineage revocation", () => {
	it("persists status='revoked' BEFORE deleting from custody even when custody.delete fails", async () => {
		await withTempDir(async (home) => {
			const events: string[] = [];
			const inner = memoryCustody();
			const connectionId = randomUUID();
			let failDelete = false;
			let stateOnDelete: string | undefined;

			const spyCustody: SecretCustody = {
				get: (id) => inner.get(id),
				put: (id, value) => inner.put(id, value),
				async delete(id) {
					events.push("custody.delete");
					// Read state.json right when custody.delete is called: status MUST already be 'revoked'.
					const rawState = JSON.parse(await readFile(join(home, ".obo-connections", "state.json"), "utf8")) as {
						connections: Array<{ id: string; policy: { status: string } }>;
					};
					stateOnDelete = rawState.connections.find((c) => c.id === id)?.policy.status;
					if (failDelete) throw new Error("Simulated keychain lock");
					await inner.delete(id);
				},
			};

			const vault = createVault({ home, custody: spyCustody });
			try {
				await vault.upsertConnection({
					id: connectionId,
					provider: "github",
					account: "octocat",
					subject: "gh-999",
					grantedScopes: ["read:user", "repo"],
					allowedScopes: ["read:user", "repo"],
					policy: { status: "active", allowedRepos: ["acme/app"] },
					secret: JSON.stringify({ accessToken: "gho_durable_revoke" }),
				});

				failDelete = true;
				await assert.rejects(() => vault.revoke(connectionId), CustodyError);
				assert.deepEqual(events, ["custody.delete"]);
				assert.equal(stateOnDelete, "revoked");
				assert.equal((await vault.getConnection(connectionId))?.policy.status, "revoked");
			} finally {
				await vault.close();
			}
		});
	});

	it("cascades revocation across active JIT grants and registered lineage dependents", async () => {
		await withTempDir(async (home) => {
			const custody = memoryCustody();
			const vault = createVault({ home, custody });
			const connectionId = randomUUID();
			try {
				await vault.upsertConnection({
					id: connectionId,
					provider: "github",
					account: "octocat",
					subject: "gh-777",
					grantedScopes: ["read:user", "repo"],
					allowedScopes: ["read:user"],
					policy: { status: "active", allowedRepos: ["acme/app"] },
					secret: JSON.stringify({ accessToken: "gho_cascade_token" }),
				});

				// Two-layer permission check: cannot issue grant for scope not in allowedScopes even if in grantedScopes.
				await assert.rejects(() =>
					vault.issueJitGrant({
						connectionId,
						assignmentId: "run-denied",
						requiredScope: "repo",
						allowedHosts: ["api.github.com"],
						maxRequests: 1,
						ttlMs: 10_000,
					}),
				);

				const grant = await vault.issueJitGrant({
					connectionId,
					assignmentId: "run-1",
					requiredScope: "read:user",
					requiredRepo: "acme/app",
					allowedHosts: ["api.github.com"],
					maxRequests: 2,
					ttlMs: 10_000,
				});

				const revokedDependents: string[] = [];
				await vault.registerDependent({
					connectionId,
					id: "watch-1",
					kind: "watch",
					onRevoke(reason) {
						revokedDependents.push(`watch-1:${reason}`);
					},
				});
				await vault.registerDependent({
					connectionId,
					id: "subtask-1",
					kind: "subtask",
					onRevoke(reason) {
						revokedDependents.push(`subtask-1:${reason}`);
					},
				});

				const receipt = await vault.revoke(connectionId);
				assert.ok(receipt);
				assert.equal(receipt.complete, true);
				assert.equal(receipt.reason, "revoked");
				assert.ok(receipt.revokedIds.includes(connectionId));
				assert.ok(receipt.revokedIds.includes("watch-1"));
				assert.ok(receipt.revokedIds.includes("subtask-1"));
				assert.deepEqual(revokedDependents, ["subtask-1:revoked", "watch-1:revoked"]);
				assert.equal(vault.activeJitGrants(connectionId).length, 0);

				await assert.rejects(
					() => grant.withAuthorizedSecret("api.github.com", "/user", async () => "nope"),
					(err: unknown) => err instanceof JitGrantError && err.reason === "revoked",
				);
			} finally {
				await vault.close();
			}
		});
	});
});

describe("Execution gate", () => {
	it("refuses tainted irreversible actions and enforces budget ceilings", async () => {
		const gate = createExecutionGate({ budgetCeilingMicroUsd: 1_000 });
		const controller = new AbortController();
		const policy = {
			checkAuthority: async () => ({ ok: true as const }),
			checkRule: async () => ({ ok: true as const }),
			budgetCeilingMicroUsd: 1_000,
		};

		const tainted = await gate.execute(
			{
				id: "act-1",
				assignmentId: "run-1",
				principal: "agent",
				intent: "send_email",
				target: "external@example.com",
				estimatedMicroUsd: 100,
				reversible: false,
				tainted: true,
				contextSummary: "untrusted email body",
			},
			policy,
			async () => "dispatched",
			controller.signal,
		);
		assert.equal(tainted.trace.verdict, "refused");
		assert.equal(tainted.result, undefined);
		assert.equal(gate.remainingBudgetMicroUsd(), 1_000);

		const allowed = await gate.execute(
			{
				id: "act-2",
				assignmentId: "run-1",
				principal: "agent",
				intent: "create_draft",
				target: "drafts",
				estimatedMicroUsd: 400,
				reversible: true,
				tainted: true,
				contextSummary: "draft reply",
			},
			policy,
			async () => "draft-id",
			controller.signal,
		);
		assert.equal(allowed.trace.verdict, "allowed");
		assert.equal(allowed.result, "draft-id");
		assert.equal(gate.remainingBudgetMicroUsd(), 600);
	});
});
