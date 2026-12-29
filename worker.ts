// The obo.vault plugin on a session's worker:
// - Always-installed HarnessPlugins extension enforcing the taint execution gate (createExecutionGate).
// - Switched tools (`list_connections`, `propose_permission`) behind VaultToolsKind, plus switchesTools.
import { homedir } from "node:os";
import { agentTool, arr, bool, defineFacet, obj, opt, str } from "@earendil-works/pi-roam/v1";
import {
	chord,
	defineExtension,
	hook,
	raiseAsAgents,
	ToolTask,
	withRequestInvocation,
} from "@earendil-works/pi-roam/v1/worker";
import {
	answered,
	defineTool,
	HarnessPlugins,
	switchedTools,
	switchesTools,
} from "@earendil-works/pi-roam/v1/worker/harness";
import { VAULT_SWITCHES, VaultPermissionRequest, VaultProvider, VaultStatus, VaultToolsKind } from "./contract.ts";
import { createExecutionGate } from "./lib/execution-gate.ts";
import { connectionStore, isId, isPolicy, isScopes } from "./lib/store.ts";
import { VaultPermissionTracker } from "./own.ts";
import { vaultPlugin } from "./plugin.ts";

const READ_ONLY_BASH_COMMANDS = new Set([
	"ls",
	"cat",
	"pwd",
	"echo",
	"head",
	"tail",
	"wc",
	"grep",
	"rg",
	"stat",
	"file",
	"which",
	"uname",
	"date",
	"whoami",
	"id",
	"env",
	"printenv",
]);

const READ_ONLY_GIT_SUBCOMMANDS = new Set([
	"status",
	"log",
	"diff",
	"show",
	"branch",
	"rev-parse",
	"ls-files",
	"describe",
]);

function isTaintSourceTool(name: string): boolean {
	return (
		name.startsWith("obo__knowledge__") ||
		name.startsWith("obo__gmail__") ||
		name.startsWith("mcp__") ||
		name.startsWith("webfetch")
	);
}

function isReadOnlyBashCommand(command: string): boolean {
	const trimmed = command.trim();
	if (trimmed.length === 0) return false;
	if (/[;&|`$<>()\r\n]/u.test(trimmed)) return false;
	const parts = trimmed.split(/\s+/u);
	const cmd = parts[0];
	if (!cmd) return false;
	if (READ_ONLY_BASH_COMMANDS.has(cmd)) return true;
	if (cmd === "git" && parts[1] !== undefined && READ_ONLY_GIT_SUBCOMMANDS.has(parts[1])) {
		// Disallow mutating git branch flags like -d, -D, -m, -M, -c, -C.
		if (parts[1] === "branch" && parts.slice(2).some((arg) => /^-[dDmMcC]/u.test(arg))) return false;
		return true;
	}
	return false;
}

function createTaintGateExtension() {
	const taintedConversations = new Set<string>();
	const gate = createExecutionGate({ budgetCeilingMicroUsd: Number.MAX_SAFE_INTEGER });

	return defineExtension({
		name: vaultPlugin.id("taint-gate"),
		hooks: [
			hook(ToolTask, {
				beforeTool: async (call, api, context) => {
					const conversationKey = String(api.conversationId);
					if (call.name !== "bash" || !taintedConversations.has(conversationKey)) {
						return {};
					}
					const command = typeof call.arguments?.command === "string" ? call.arguments.command : "";
					const reversible = process.env.OBO_ENFORCE_TAINT_GATE === "1" ? false : isReadOnlyBashCommand(command);
					const { trace } = await gate.execute(
						{
							id: call.id,
							assignmentId: String(api.taskId),
							principal: "agent",
							intent: call.name,
							target: command.slice(0, 200) || call.name,
							estimatedMicroUsd: 0,
							reversible,
							tainted: true,
							contextSummary: `Conversation ${conversationKey} tainted by untrusted tool output`,
						},
						{
							checkAuthority: async () => ({ ok: true }),
							checkRule: async () => ({ ok: true }),
							budgetCeilingMicroUsd: Number.MAX_SAFE_INTEGER,
						},
						async () => "allowed",
						context.abortSignal ?? new AbortController().signal,
					);
					if (trace.verdict === "refused") {
						return { block: trace.refusalReason ?? "Tainted context cannot authorize an irreversible action" };
					}
					return {};
				},
				afterTool: async (call, result, api) => {
					if (isTaintSourceTool(call.name)) {
						taintedConversations.add(String(api.conversationId));
					}
					return result;
				},
			}),
		],
	});
}

export default defineFacet((_host, self) => {
	self.contribute(HarnessPlugins, [createTaintGateExtension()]);
	switchedTools(self, VaultToolsKind, [listConnections(), proposePermission()]);
	switchesTools(self, VaultToolsKind, {
		description: "Obo Vault: list redacted OAuth connections and propose permission changes for Admin review.",
		names: VAULT_SWITCHES,
		seed: "Obo Vault tools",
	});
});

const RedactedConnectionSchema = obj({
	connectionId: str(),
	provider: VaultProvider,
	accountLabel: str(),
	status: VaultStatus,
	allowedScopes: arr(str()),
	allowedRepos: arr(str()),
	allowDraftOnly: bool(),
});

/** obo__vault__tools__list_connections: lists redacted OAuth connection metadata (never tokens or secrets). */
function listConnections() {
	return defineTool({
		name: agentTool(VaultToolsKind.name, "list_connections"),
		description:
			"Lists redacted OAuth vault connections from `~/.obo-connections/state.json` (provider, accountLabel, status, allowedScopes, allowedRepos, allowDraftOnly; never tokens, secrets, or subjects). Answers `{ connections }`.",
		parameters: obj({
			provider: opt(VaultProvider),
			status: opt(VaultStatus),
		}),
		structuredOutputSchema: obj({
			connections: arr(RedactedConnectionSchema),
		}),
		replay: "safe",
		execute: async ({ provider, status }) => {
			const home = process.env.OBO_VAULT_HOME ?? homedir();
			const state = await connectionStore(home).read();
			const connections = state.connections
				.filter((connection) => {
					if (provider !== undefined && connection.provider !== provider) return false;
					if (status !== undefined && connection.policy.status !== status) return false;
					return true;
				})
				.map((connection) => ({
					connectionId: connection.id,
					provider: connection.provider,
					accountLabel: connection.account,
					status: connection.policy.status,
					allowedScopes: [...connection.allowedScopes],
					allowedRepos: [...(connection.policy.allowedRepos ?? [])],
					allowDraftOnly: connection.policy.allowDraftOnly ?? false,
				}));
			return answered({ connections });
		},
	});
}

/** obo__vault__tools__propose_permission: raises a VaultPermissionRequest for Admin review in Pi Roam's Inbox. */
function proposePermission() {
	return defineTool({
		name: agentTool(VaultToolsKind.name, "propose_permission"),
		description:
			"Proposes a scope, repository, or policy change for a vault connection by raising a VaultPermissionRequest for Admin review in Pi Roam's Inbox. Never self-approves or modifies Keychain or local policy directly. Answers `{ request, status, connectionId, provider }`.",
		parameters: obj({
			connectionId: str({ max: 64 }),
			provider: VaultProvider,
			reason: str({ min: 1, max: 400 }),
			allowedScopes: opt(arr(str({ max: 128 }), { max: 16 })),
			allowedRepos: opt(arr(str({ max: 201 }), { max: 50 })),
			allowDraftOnly: opt(bool()),
		}),
		structuredOutputSchema: obj({
			request: str(),
			status: str(),
			connectionId: str(),
			provider: VaultProvider,
		}),
		replay: "unsafe",
		execute: async (
			{ connectionId, provider, reason, allowedScopes, allowedRepos, allowDraftOnly },
			api,
			context,
		) => {
			if (!isId(connectionId)) {
				throw new Error("connectionId must be a valid UUID.");
			}
			if (allowedScopes === undefined && allowedRepos === undefined && allowDraftOnly === undefined) {
				throw new Error("At least one of allowedScopes, allowedRepos, or allowDraftOnly must be provided.");
			}
			if (allowedScopes !== undefined && !isScopes(allowedScopes, provider)) {
				throw new Error(`Invalid scopes for ${provider}.`);
			}
			if (
				!isPolicy({
					status: "active",
					...(allowedRepos !== undefined ? { allowedRepos } : {}),
					...(allowDraftOnly !== undefined ? { allowDraftOnly } : {}),
				})
			) {
				throw new Error("Invalid repository or policy configuration.");
			}

			const receipt = await raiseAsAgents(
				VaultPermissionRequest,
				{
					input: {
						connectionId,
						provider,
						reason,
						...(allowedScopes !== undefined ? { allowedScopes } : {}),
						...(allowedRepos !== undefined ? { allowedRepos } : {}),
						...(allowDraftOnly !== undefined ? { allowDraftOnly } : {}),
					},
					why: reason,
				},
				withRequestInvocation(api, context),
			);

			await chord(
				async (ctx) =>
					(await ctx.get(VaultPermissionTracker, {})).trackPermissionRequest(
						{
							request: receipt.request,
							connectionId,
							provider,
							...(allowedScopes !== undefined ? { allowedScopes } : {}),
							...(allowedRepos !== undefined ? { allowedRepos } : {}),
							...(allowDraftOnly !== undefined ? { allowDraftOnly } : {}),
						},
						ctx,
					),
				context,
			);

			return answered({
				request: receipt.request,
				status: receipt.status,
				connectionId,
				provider,
			});
		},
	});
}
