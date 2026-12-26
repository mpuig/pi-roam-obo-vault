// Worker facet and agent tool tests for obo.vault (`VaultToolsKind`):
// - `obo__vault__tools__list_connections`: reads redacted metadata from ~/.obo-connections/state.json (never secrets/subjects).
// - `obo__vault__tools__propose_permission`: raises VaultPermissionRequest for Admin review without modifying policy/custody.
// - Tool switches and workspace disabling follow Pi Roam's harness switch model.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { cp, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { BACKGROUND_CONTEXT as context, type Reference, until, Workspace } from "@earendil-works/pi-roam/v1";
import { OneThing } from "@earendil-works/pi-roam/v1/server";
import {
	owner,
	TEST_MODEL_PROVIDER,
	type TestHarness,
	type TestServer,
	testHarness,
	testServer,
	within,
} from "@earendil-works/pi-roam/v1/testing";
import { fauxAssistantMessage, fauxText, fauxToolCall } from "@earendil-works/pi-roam/v1/worker";
import { HeldThings } from "@earendil-works/pi-roam/v1/worker/harness";
import { type VaultToolsId, VaultToolsKind } from "../contract.ts";
import { memoryCustody } from "../lib/custody.ts";
import { createVault } from "../lib/vault.ts";

const ROOT = fileURLToPath(new URL("../", import.meta.url));

/** The script answering which of the namespace's tools it can call. */
const NAMES = 'return Object.keys(tools).filter((name) => name.startsWith("obo__vault__")).sort().join(" ");';

const PLUGIN_FILES = [
	"plugin.json",
	"package.json",
	"plugin.ts",
	"messages.ts",
	"contract.ts",
	"server.ts",
	"web.tsx",
	"worker.ts",
	"lib",
] as const;

/** Copies plugin source files without node_modules so Chord's bundler resolves @earendil-works/pi-roam/v1/* via its API. */
async function stagePlugin(): Promise<string> {
	const dir = await mkdtemp(join(tmpdir(), "obo-vault-plugin-"));
	for (const entry of PLUGIN_FILES) {
		await cp(join(ROOT, entry), join(dir, entry), { recursive: true });
	}
	return dir;
}

describe("VaultToolsKind worker facet", () => {
	let pluginDir: string;
	let tempHome: string;
	let previousVaultHome: string | undefined;
	let t: TestServer;
	let h: TestHarness;
	let vaultTools: VaultToolsId;

	beforeEach(async () => {
		pluginDir = await stagePlugin();
		tempHome = await mkdtemp(join(tmpdir(), "obo-vault-worker-"));
		previousVaultHome = process.env.OBO_VAULT_HOME;
		process.env.OBO_VAULT_HOME = tempHome;

		t = await testServer({ plugins: [pluginDir, TEST_MODEL_PROVIDER] }, context);
		h = await testHarness(t, { plugins: [pluginDir] }, context);
		const { thing } = await t.host.get(OneThing, { kind: VaultToolsKind.name }, context);
		vaultTools = (await until(thing, (id) => id !== "", within("the vault tools", context))) as VaultToolsId;
		await h.held(vaultTools, (held) => held.granted.has("use"), within("the vault tools held", context));
	});

	afterEach(async () => {
		try {
			await h?.close(context);
		} finally {
			try {
				await t?.close(context);
			} finally {
				if (previousVaultHome === undefined) {
					delete process.env.OBO_VAULT_HOME;
				} else {
					process.env.OBO_VAULT_HOME = previousVaultHome;
				}
				await rm(tempHome, { recursive: true, force: true });
				await rm(pluginDir, { recursive: true, force: true });
			}
		}
	});

	async function ran(code: string): Promise<string> {
		h.respond([
			fauxAssistantMessage([fauxToolCall("codemode", { code })], { stopReason: "toolUse" }),
			fauxAssistantMessage([fauxText("Done.")]),
		]);
		assert.equal((await h.ask("Run vault tool.", context)).status, "done");
		return h.results().at(-1)!.text;
	}

	it("lists redacted connections without exposing tokens, secrets, or subjects", async () => {
		// Empty state before any connections exist.
		const emptyOut = await ran("return await tools.obo__vault__tools__list_connections({});");
		assert.deepEqual(JSON.parse(emptyOut.slice(emptyOut.indexOf("{"))), { connections: [] });

		// Populate ~/.obo-connections/state.json via createVault.
		const vault = createVault({ home: tempHome, custody: memoryCustody() });
		const ghId = randomUUID();
		const googleId = randomUUID();
		try {
			await vault.upsertConnection({
				id: ghId,
				provider: "github",
				account: "octocat",
				subject: "gh-secret-subject-999",
				grantedScopes: ["read:user", "repo"],
				allowedScopes: ["read:user"],
				policy: { status: "active", allowedRepos: ["acme/app"] },
				secret: JSON.stringify({ accessToken: "gho_super_secret_token_never_leak" }),
			});
			await vault.upsertConnection({
				id: googleId,
				provider: "google",
				account: "alice@example.com",
				subject: "google-secret-subject-123",
				grantedScopes: ["gmail.readonly", "gmail.compose"],
				allowedScopes: ["gmail.readonly"],
				policy: { status: "paused", allowDraftOnly: true },
				secret: JSON.stringify({ accessToken: "ya29.secret_google_token_never_leak" }),
			});
		} finally {
			await vault.close();
		}

		const allOut = await ran("return await tools.obo__vault__tools__list_connections({});");
		assert.equal(allOut.includes("gho_super_secret_token_never_leak"), false);
		assert.equal(allOut.includes("ya29.secret_google_token_never_leak"), false);
		assert.equal(allOut.includes("gh-secret-subject-999"), false);
		assert.equal(allOut.includes("google-secret-subject-123"), false);
		assert.equal(allOut.includes("grantedScopes"), false);

		const parsedAll = JSON.parse(allOut.slice(allOut.indexOf("{"))) as {
			connections: Array<{
				connectionId: string;
				provider: string;
				accountLabel: string;
				status: string;
				allowedScopes: string[];
				allowedRepos: string[];
				allowDraftOnly: boolean;
			}>;
		};
		assert.equal(parsedAll.connections.length, 2);
		assert.deepEqual(
			parsedAll.connections.find((c) => c.connectionId === ghId),
			{
				connectionId: ghId,
				provider: "github",
				accountLabel: "octocat",
				status: "active",
				allowedScopes: ["read:user"],
				allowedRepos: ["acme/app"],
				allowDraftOnly: false,
			},
		);
		assert.deepEqual(
			parsedAll.connections.find((c) => c.connectionId === googleId),
			{
				connectionId: googleId,
				provider: "google",
				accountLabel: "alice@example.com",
				status: "paused",
				allowedScopes: ["gmail.readonly"],
				allowedRepos: [],
				allowDraftOnly: true,
			},
		);

		// Filter by provider and status.
		const filteredOut = await ran(
			'return await tools.obo__vault__tools__list_connections({ provider: "github", status: "active" });',
		);
		const parsedFiltered = JSON.parse(filteredOut.slice(filteredOut.indexOf("{"))) as {
			connections: Array<{ connectionId: string }>;
		};
		assert.equal(parsedFiltered.connections.length, 1);
		assert.equal(parsedFiltered.connections[0]!.connectionId, ghId);
	});

	it("raises a VaultPermissionRequest without self-approving or modifying local policy", async () => {
		const vault = createVault({ home: tempHome, custody: memoryCustody() });
		const ghId = randomUUID();
		try {
			await vault.upsertConnection({
				id: ghId,
				provider: "github",
				account: "octocat",
				subject: "gh-42",
				grantedScopes: ["read:user", "repo"],
				allowedScopes: ["read:user"],
				policy: { status: "active", allowedRepos: ["acme/app"] },
				secret: JSON.stringify({ accessToken: "gho_untouched_token" }),
			});

			const out = await ran(
				`return await tools.obo__vault__tools__propose_permission({
					connectionId: ${JSON.stringify(ghId)},
					provider: "github",
					reason: "Need repo access to open a draft PR on acme/infra",
					allowedScopes: ["read:user", "repo"],
					allowedRepos: ["acme/app", "acme/infra"],
				});`,
			);
			const parsed = JSON.parse(out.slice(out.indexOf("{"))) as {
				request: string;
				status: string;
				connectionId: string;
				provider: string;
			};
			assert.ok(parsed.request.length > 0);
			assert.equal(parsed.status, "open");
			assert.equal(parsed.connectionId, ghId);
			assert.equal(parsed.provider, "github");

			// Policy in ~/.obo-connections/state.json MUST remain unchanged (never self-approved).
			const unchanged = await vault.getConnection(ghId);
			assert.deepEqual(unchanged?.allowedScopes, ["read:user"]);
			assert.deepEqual(unchanged?.policy.allowedRepos, ["acme/app"]);
		} finally {
			await vault.close();
		}
	});

	it("rejects invalid propose_permission inputs without raising a request", async () => {
		const out = await ran(
			`const errors = [];
			try {
				await tools.obo__vault__tools__propose_permission({
					connectionId: "not-a-uuid",
					provider: "github",
					reason: "bad id",
					allowedScopes: ["read:user"],
				});
			} catch (e) { errors.push(String(e)); }
			try {
				await tools.obo__vault__tools__propose_permission({
					connectionId: ${JSON.stringify(randomUUID())},
					provider: "github",
					reason: "no changes",
				});
			} catch (e) { errors.push(String(e)); }
			try {
				await tools.obo__vault__tools__propose_permission({
					connectionId: ${JSON.stringify(randomUUID())},
					provider: "github",
					reason: "wrong scope",
					allowedScopes: ["gmail.readonly"],
				});
			} catch (e) { errors.push(String(e)); }
			return { errors };`,
		);
		const parsed = JSON.parse(out.slice(out.indexOf("{"))) as { errors: string[] };
		assert.equal(parsed.errors.length, 3);
		assert.match(parsed.errors[0]!, /UUID/);
		assert.match(parsed.errors[1]!, /At least one/);
		assert.match(parsed.errors[2]!, /Invalid scopes/);
	});

	it("follows its switches and disappears when disabled in the workspace", async () => {
		const principal = await owner(t, context);
		await t.host.root(
			async (ctx) => {
				const set = await ctx.get(VaultToolsKind.contract, { workspace: h.workspace, thing: vaultTools });
				await set.switchTool!({ tool: "propose_permission", on: false }, ctx);
			},
			context,
			{ principal },
		);

		const off = (ref: object) => (ref as Reference<typeof VaultToolsKind.contract>).disabled?.value;
		await h.held(
			vaultTools,
			(held) => off(held.ref)?.includes("propose_permission") === true,
			within("propose_permission off", context),
		);

		const remaining = await ran(NAMES);
		assert.match(remaining, /obo__vault__tools__config .*obo__vault__tools__list_connections/);
		assert.match(remaining, /obo__vault__tools__switch/);
		assert.doesNotMatch(remaining, /tools__propose_permission/);

		await t.host.root(
			async (ctx) => {
				const here = await ctx.get(Workspace, { workspace: h.workspace });
				await here.hideThing!({ thing: vaultTools, shown: false }, ctx);
			},
			context,
			{ principal },
		);
		await until(
			await h.host.registry(HeldThings, context),
			(holding) => holding !== null && (holding?.things.get(VaultToolsKind.name) ?? []).length === 0,
			within("the vault tools set gone", context),
		);
		const afterHide = await ran(NAMES);
		assert.doesNotMatch(afterHide, /tools__list_connections/);
		assert.doesNotMatch(afterHide, /tools__propose_permission/);
	});
});
