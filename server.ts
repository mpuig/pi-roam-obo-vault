// The obo.vault server facet: serves VaultAuthority (local cross-plugin contract), VaultPermissionRequest,
// VaultPermissionTracker (automatic application of admin-approved permission requests), VaultToolsKind,
// and VaultConnectionKind backed by the Obo vault store.
import { randomUUID } from "node:crypto";
import { homedir } from "node:os";
import {
	allow,
	arr,
	BACKGROUND_CONTEXT,
	bool,
	type Ctx,
	constant,
	defineFacet,
	deny,
	obj,
	type PiRoamPrincipal,
	str,
	until,
} from "@earendil-works/pi-roam/v1";
import { switchesValue } from "@earendil-works/pi-roam/v1/harness";
import { RequestOutcomeOf, ServerRuntime, serveRequestTypes, thingServer } from "@earendil-works/pi-roam/v1/server";
import { serveToolSwitches } from "@earendil-works/pi-roam/v1/server/harness";
import { VaultAuthority } from "./contract.server.ts";
import {
	VAULT_SWITCHES,
	VaultConnectionKind,
	VaultPermissionRequest,
	VaultProvider,
	VaultStatus,
	VaultToolsKind,
} from "./contract.ts";
import { isAccount, isId, isPolicy, isRecord, isScopes, type Provider, scopeCatalog } from "./lib/store.ts";
import { createVault, type RedactedConnection, type Vault } from "./lib/vault.ts";
import { VaultPermissionTracker } from "./own.ts";
import { vaultPlugin } from "./plugin.ts";

const DEFAULT_JIT_TTL_MS = 60_000;

const ConnectionRecordSchema = obj({
	connectionId: str(),
	provider: VaultProvider,
	accountLabel: str(),
	status: VaultStatus,
	allowedScopes: arr(str()),
	allowedRepos: arr(str()),
	allowDraftOnly: bool(),
	hasCredential: bool(),
});

type ConnectionRecord = {
	connectionId: string;
	provider: Provider;
	accountLabel: string;
	status: "active" | "paused" | "revoked";
	allowedScopes: string[];
	allowedRepos: string[];
	allowDraftOnly: boolean;
	hasCredential: boolean;
};

const EMPTY_RECORD: ConnectionRecord = {
	connectionId: "",
	provider: "github",
	accountLabel: "",
	status: "paused",
	allowedScopes: [],
	allowedRepos: [],
	allowDraftOnly: false,
	hasCredential: false,
};

/** Stored redacted connection metadata per VaultConnectionKind thing (never holds tokens). */
const ConnectionRecordValue = vaultPlugin.thingValue(VaultConnectionKind, "record", {
	version: 2,
	schema: ConnectionRecordSchema,
	empty: EMPTY_RECORD,
	migrate: (old): ConnectionRecord => {
		const prev = isRecord(old) ? old : {};
		const provider: Provider =
			prev.provider === "google" || prev.provider === "github" ? prev.provider : EMPTY_RECORD.provider;
		const status: ConnectionRecord["status"] =
			prev.status === "active" || prev.status === "paused" || prev.status === "revoked"
				? prev.status
				: EMPTY_RECORD.status;
		return {
			connectionId: typeof prev.connectionId === "string" ? prev.connectionId : EMPTY_RECORD.connectionId,
			provider,
			accountLabel: typeof prev.accountLabel === "string" ? prev.accountLabel : EMPTY_RECORD.accountLabel,
			status,
			allowedScopes: Array.isArray(prev.allowedScopes)
				? prev.allowedScopes.filter((s): s is string => typeof s === "string")
				: EMPTY_RECORD.allowedScopes,
			allowedRepos: Array.isArray(prev.allowedRepos)
				? prev.allowedRepos.filter((s): s is string => typeof s === "string")
				: EMPTY_RECORD.allowedRepos,
			allowDraftOnly: typeof prev.allowDraftOnly === "boolean" ? prev.allowDraftOnly : EMPTY_RECORD.allowDraftOnly,
			hasCredential: typeof prev.hasCredential === "boolean" ? prev.hasCredential : false,
		};
	},
});

/** The switches off, per vault tools thing. */
const VaultSwitches = vaultPlugin.thingValue(VaultToolsKind, "switches", switchesValue(VAULT_SWITCHES));

function defaultScopesFor(provider: Provider): string[] {
	return [scopeCatalog[provider][0]];
}

function validatePolicyInputs(
	provider: Provider,
	allowedScopes: string[],
	allowedRepos: string[],
	allowDraftOnly: boolean,
): void {
	if (!isScopes(allowedScopes, provider)) {
		throw new Error(`Invalid scopes for ${provider}.`);
	}
	if (
		!isPolicy({
			status: "active",
			...(allowedRepos.length > 0 ? { allowedRepos } : {}),
			allowDraftOnly,
		})
	) {
		throw new Error("Invalid repository or policy configuration.");
	}
}

function fallbackAccount(provider: Provider, connectionId: string, accountLabel: string): string {
	const trimmed = accountLabel.trim();
	if (isAccount(trimmed)) return trimmed;
	return `${provider}-${connectionId.slice(0, 8)}`;
}

function workerOnly(_params: object, principal: PiRoamPrincipal) {
	return constant(
		principal.kind === "worker" ? allow({ session: principal.session }) : deny("obo.vault: a session's worker only"),
	);
}

type LiveSync = {
	readonly connectionId: () => string;
	readonly sync: (updated: RedactedConnection, ctx: Ctx<PiRoamPrincipal>) => Promise<void>;
};

export function createVaultServerFacet(getVault?: () => Vault) {
	return defineFacet((host, self) => {
		let lazyVault: Vault | undefined;
		const resolveVault = (): Vault => {
			if (getVault) return getVault();
			if (!lazyVault) {
				lazyVault = createVault({ home: process.env.OBO_VAULT_HOME ?? homedir() });
			}
			return lazyVault;
		};

		const liveSyncs = new Set<LiveSync>();
		const trackedRequests = new Set<string>();

		serveRequestTypes(self, [VaultPermissionRequest]);
		serveToolSwitches(host, VaultToolsKind, VAULT_SWITCHES, VaultSwitches);

		host.serve(VaultAuthority, () => ({
			listConnections: async ({ provider }) => {
				const vault = resolveVault();
				const connections = await vault.listConnections();
				return connections
					.filter((connection) => provider === undefined || connection.provider === provider)
					.map((connection) => ({
						id: connection.id,
						provider: connection.provider,
						account: connection.account,
						allowedScopes: [...connection.allowedScopes],
						allowedRepos: [...(connection.policy.allowedRepos ?? [])],
						allowDraftOnly: connection.policy.allowDraftOnly ?? false,
						status: connection.policy.status,
					}));
			},

			selectConnection: async ({ provider, requiredScope, requiredRepo, connectionId }) => {
				const vault = resolveVault();
				const matched = await vault.selectConnection({
					provider,
					requiredScope,
					...(requiredRepo !== undefined ? { requiredRepo } : {}),
					...(connectionId !== undefined ? { connectionId } : {}),
				});
				return { connectionId: matched.id };
			},

			consumeJitBearer: async ({
				connectionId,
				assignmentId,
				provider,
				requiredScope,
				requiredRepo,
				host: targetHost,
				path,
				ttlMs,
			}) => {
				const vault = resolveVault();
				const matched = await vault.selectConnection({
					provider,
					requiredScope,
					...(requiredRepo !== undefined ? { requiredRepo } : {}),
					...(connectionId !== undefined ? { connectionId } : {}),
				});
				const grant = await vault.issueJitGrant({
					connectionId: matched.id,
					assignmentId,
					requiredScope,
					...(requiredRepo !== undefined ? { requiredRepo } : {}),
					allowedHosts: [targetHost],
					allowedPathPrefixes: [path],
					maxRequests: 1,
					ttlMs: ttlMs ?? DEFAULT_JIT_TTL_MS,
				});
				const bearerToken = await grant.consume(targetHost, path);
				return {
					connectionId: matched.id,
					grantId: grant.grantId,
					bearerToken,
					expiresAt: grant.expiresAt,
				};
			},
		}));

		host.serve(
			VaultPermissionTracker,
			(_params, _principal, _admitted, trackerSelf) => {
				const runtime = trackerSelf.registry(ServerRuntime);
				return {
					trackPermissionRequest: async ({
						request,
						connectionId,
						provider,
						allowedScopes,
						allowedRepos,
						allowDraftOnly,
					}) => {
						if (!isId(connectionId)) {
							throw new Error("connectionId must be a valid UUID.");
						}
						if (allowedScopes === undefined && allowedRepos === undefined && allowDraftOnly === undefined) {
							throw new Error("At least one policy field must be specified.");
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
						if (trackedRequests.has(request)) return null;
						trackedRequests.add(request);

						const serverHost = runtime.value.host;
						void serverHost
							.root(async (watchCtx) => {
								try {
									const outcomeRef = await watchCtx.get(RequestOutcomeOf, { request });
									const settled = await until(outcomeRef.outcome, (o) => o.kind !== "open", watchCtx);
									if (
										settled.kind !== "resolved" ||
										!isRecord(settled.result) ||
										settled.result.allow !== true
									) {
										return;
									}
									const vault = resolveVault();
									const current = await vault.getConnection(connectionId);
									if (!current || current.provider !== provider || current.policy.status === "revoked") {
										return;
									}
									const updated = await vault.updatePolicy(connectionId, {
										...(allowedScopes !== undefined ? { allowedScopes: [...allowedScopes] } : {}),
										...(allowedRepos !== undefined ? { allowedRepos: [...allowedRepos] } : {}),
										...(allowDraftOnly !== undefined ? { allowDraftOnly } : {}),
									});
									for (const entry of liveSyncs) {
										if (entry.connectionId() === connectionId) {
											await entry.sync(updated, watchCtx).catch(() => {});
										}
									}
								} finally {
									trackedRequests.delete(request);
								}
							}, BACKGROUND_CONTEXT)
							.catch(() => {
								trackedRequests.delete(request);
							});

						return null;
					},
				};
			},
			{ admit: workerOnly },
		);

		thingServer(host, VaultConnectionKind, {
			values: [ConnectionRecordValue],
			making: async ({ thing, input }, ctx) => {
				const vault = resolveVault();
				if (input.connectionId !== undefined) {
					if (!isId(input.connectionId)) throw new Error("connectionId must be a valid UUID.");
					const existing = await vault.getConnection(input.connectionId);
					if (existing) {
						const hasCredential = await vault.hasCredential(existing.id);
						await ConnectionRecordValue.start(
							thing,
							{
								connectionId: existing.id,
								provider: existing.provider,
								accountLabel: existing.account,
								status: existing.policy.status,
								allowedScopes: [...existing.allowedScopes],
								allowedRepos: [...(existing.policy.allowedRepos ?? [])],
								allowDraftOnly: existing.policy.allowDraftOnly ?? false,
								hasCredential,
							},
							ctx,
						);
						return;
					}
				}
				const connectionId = input.connectionId ?? randomUUID();
				const provider: Provider = input.provider ?? "github";
				const accountLabel = input.accountLabel ?? "";
				const allowedScopes = input.allowedScopes ? [...input.allowedScopes] : defaultScopesFor(provider);
				const allowedRepos = input.allowedRepos ? [...input.allowedRepos] : [];
				const allowDraftOnly = input.allowDraftOnly ?? false;
				validatePolicyInputs(provider, allowedScopes, allowedRepos, allowDraftOnly);
				await vault.upsertConnection({
					id: connectionId,
					provider,
					account: fallbackAccount(provider, connectionId, accountLabel),
					subject: `roam-${connectionId}`,
					grantedScopes: [...scopeCatalog[provider]],
					allowedScopes,
					policy: {
						status: "active",
						...(allowedRepos.length > 0 ? { allowedRepos } : {}),
						allowDraftOnly,
					},
				});
				await ConnectionRecordValue.start(
					thing,
					{
						connectionId,
						provider,
						accountLabel,
						status: "active",
						allowedScopes,
						allowedRepos,
						allowDraftOnly,
						hasCredential: false,
					},
					ctx,
				);
			},
			implement: ({ thing, self: thingSelf }) => {
				const record = ConnectionRecordValue.at(thingSelf, thing);
				const syncEntry: LiveSync = {
					connectionId: () => record.value.value.connectionId,
					sync: async (updated, ctx) => {
						await record.update(
							(prev) => ({
								...prev,
								status: updated.policy.status,
								allowedScopes: [...updated.allowedScopes],
								allowedRepos: [...(updated.policy.allowedRepos ?? [])],
								allowDraftOnly: updated.policy.allowDraftOnly ?? false,
							}),
							ctx,
						);
					},
				};
				thingSelf.open(
					async () => {
						liveSyncs.add(syncEntry);
						return syncEntry;
					},
					(entry) => {
						liveSyncs.delete(entry);
					},
				);
				return {
					connectionId: () => thingSelf.derive([record.value], ([r]) => r.connectionId),
					provider: () => thingSelf.derive([record.value], ([r]) => r.provider),
					accountLabel: () => thingSelf.derive([record.value], ([r]) => r.accountLabel),
					status: () => thingSelf.derive([record.value], ([r]) => r.status),
					allowedScopes: () => thingSelf.derive([record.value], ([r]) => r.allowedScopes),
					allowedRepos: () => thingSelf.derive([record.value], ([r]) => r.allowedRepos),
					allowDraftOnly: () => thingSelf.derive([record.value], ([r]) => r.allowDraftOnly),
					hasCredential: () => thingSelf.derive([record.value], ([r]) => r.hasCredential),

					updatePolicy: async ({ allowedScopes, allowedRepos, allowDraftOnly }, ctx) => {
						const current = record.value.value;
						if (current.status === "revoked") throw new Error("Cannot update a revoked connection.");
						const nextScopes = allowedScopes !== undefined ? [...allowedScopes] : current.allowedScopes;
						const nextRepos = allowedRepos !== undefined ? [...allowedRepos] : current.allowedRepos;
						const nextDraftOnly = allowDraftOnly !== undefined ? allowDraftOnly : current.allowDraftOnly;
						validatePolicyInputs(current.provider, nextScopes, nextRepos, nextDraftOnly);

						const vault = resolveVault();
						if (isId(current.connectionId) && (await vault.getConnection(current.connectionId))) {
							const updated = await vault.updatePolicy(current.connectionId, {
								allowedScopes: nextScopes,
								allowedRepos: nextRepos,
								allowDraftOnly: nextDraftOnly,
							});
							await record.update(
								(prev) => ({
									...prev,
									status: updated.policy.status,
									allowedScopes: [...updated.allowedScopes],
									allowedRepos: [...(updated.policy.allowedRepos ?? [])],
									allowDraftOnly: updated.policy.allowDraftOnly ?? false,
								}),
								ctx,
							);
							return null;
						}
						await record.update(
							(prev) => ({
								...prev,
								allowedScopes: nextScopes,
								allowedRepos: nextRepos,
								allowDraftOnly: nextDraftOnly,
							}),
							ctx,
						);
						return null;
					},

					setCredential: async ({ accessToken, refreshToken, accountLabel, grantedScopes }, ctx) => {
						const current = record.value.value;
						if (current.status === "revoked") throw new Error("Cannot set credentials on a revoked connection.");
						const vault = resolveVault();
						const existing = isId(current.connectionId)
							? await vault.getConnection(current.connectionId)
							: undefined;
						const nextAccountLabel = accountLabel !== undefined ? accountLabel.trim() : current.accountLabel;
						const nextGranted =
							grantedScopes !== undefined
								? [...grantedScopes]
								: existing
									? [...existing.grantedScopes]
									: [...scopeCatalog[current.provider]];
						if (!isScopes(nextGranted, current.provider)) {
							throw new Error(`Invalid granted scopes for ${current.provider}.`);
						}
						const filteredAllowed = current.allowedScopes.filter((scope) => nextGranted.includes(scope));
						const effectiveAllowed = filteredAllowed.length > 0 ? filteredAllowed : [nextGranted[0]!];
						const account = isAccount(nextAccountLabel)
							? nextAccountLabel
							: (existing?.account ?? fallbackAccount(current.provider, current.connectionId, nextAccountLabel));
						const secret = JSON.stringify({
							accessToken,
							...(refreshToken !== undefined ? { refreshToken } : {}),
						});
						await vault.upsertConnection({
							id: current.connectionId,
							provider: current.provider,
							account,
							subject: `roam-${current.connectionId}`,
							grantedScopes: nextGranted,
							allowedScopes: effectiveAllowed,
							policy: {
								status: current.status,
								...(current.allowedRepos.length > 0 ? { allowedRepos: current.allowedRepos } : {}),
								allowDraftOnly: current.allowDraftOnly,
							},
							secret,
						});
						await record.update(
							(prev) => ({
								...prev,
								accountLabel: nextAccountLabel,
								allowedScopes: effectiveAllowed,
								hasCredential: true,
							}),
							ctx,
						);
						return null;
					},

					pause: async (ctx) => {
						const current = record.value.value;
						if (current.status === "revoked") throw new Error("Cannot pause a revoked connection.");
						const vault = resolveVault();
						if (isId(current.connectionId) && (await vault.getConnection(current.connectionId))) {
							await vault.pause(current.connectionId);
						}
						await record.update((prev) => ({ ...prev, status: "paused" }), ctx);
						return null;
					},

					resume: async (ctx) => {
						const current = record.value.value;
						if (current.status === "revoked") throw new Error("Cannot resume a revoked connection.");
						const vault = resolveVault();
						if (isId(current.connectionId) && (await vault.getConnection(current.connectionId))) {
							await vault.resume(current.connectionId);
						}
						await record.update((prev) => ({ ...prev, status: "active" }), ctx);
						return null;
					},

					revoke: async (ctx) => {
						const current = record.value.value;
						const vault = resolveVault();
						if (isId(current.connectionId) && (await vault.getConnection(current.connectionId))) {
							await vault.revoke(current.connectionId);
						}
						await record.update((prev) => ({ ...prev, status: "revoked", hasCredential: false }), ctx);
						return null;
					},
				};
			},
		});
	});
}

export default createVaultServerFacet();
