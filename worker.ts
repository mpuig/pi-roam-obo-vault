// The obo.vault plugin on a session's worker: its tools, each given while the vault tools in effect where the session
// sits have it on, and the set's own `make`, `config` and `switch` beside them, for agents that may change the set.
import { homedir } from "node:os";
import { agentTool, arr, bool, defineFacet, obj, opt, str } from "@earendil-works/pi-roam/v1";
import { raiseAsAgents, withRequestInvocation } from "@earendil-works/pi-roam/v1/worker";
import { answered, defineTool, switchedTools, switchesTools } from "@earendil-works/pi-roam/v1/worker/harness";
import { VAULT_SWITCHES, VaultPermissionRequest, VaultProvider, VaultStatus, VaultToolsKind } from "./contract.ts";
import { connectionStore, isId, isPolicy, isScopes } from "./lib/store.ts";

export default defineFacet((_host, self) => {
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

			return answered({
				request: receipt.request,
				status: receipt.status,
				connectionId,
				provider,
			});
		},
	});
}
