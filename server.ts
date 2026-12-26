// The obo.vault server facet: serves VaultPermissionRequest and VaultConnectionKind backed by the Obo vault store.
import { randomUUID } from "node:crypto";
import { homedir } from "node:os";
import { arr, bool, defineFacet, obj, str } from "@earendil-works/pi-roam/v1";
import { switchesValue } from "@earendil-works/pi-roam/v1/harness";
import { serveRequestTypes, thingServer } from "@earendil-works/pi-roam/v1/server";
import { serveToolSwitches } from "@earendil-works/pi-roam/v1/server/harness";
import {
	VAULT_SWITCHES,
	VaultConnectionKind,
	VaultPermissionRequest,
	VaultProvider,
	VaultStatus,
	VaultToolsKind,
} from "./contract.ts";
import { isId, isPolicy, isScopes, type Provider, scopeCatalog } from "./lib/store.ts";
import { createVault, type Vault } from "./lib/vault.ts";
import { vaultPlugin } from "./plugin.ts";

const ConnectionRecordSchema = obj({
	connectionId: str(),
	provider: VaultProvider,
	accountLabel: str(),
	status: VaultStatus,
	allowedScopes: arr(str()),
	allowedRepos: arr(str()),
	allowDraftOnly: bool(),
});

type ConnectionRecord = {
	connectionId: string;
	provider: Provider;
	accountLabel: string;
	status: "active" | "paused" | "revoked";
	allowedScopes: string[];
	allowedRepos: string[];
	allowDraftOnly: boolean;
};

const EMPTY_RECORD: ConnectionRecord = {
	connectionId: "",
	provider: "github",
	accountLabel: "",
	status: "paused",
	allowedScopes: [],
	allowedRepos: [],
	allowDraftOnly: false,
};

/** Stored redacted connection metadata per VaultConnectionKind thing (never holds tokens). */
const ConnectionRecordValue = vaultPlugin.thingValue(VaultConnectionKind, "record", {
	version: 1,
	schema: ConnectionRecordSchema,
	empty: EMPTY_RECORD,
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

		serveRequestTypes(self, [VaultPermissionRequest]);
		serveToolSwitches(host, VaultToolsKind, VAULT_SWITCHES, VaultSwitches);

		thingServer(host, VaultConnectionKind, {
			values: [ConnectionRecordValue],
			making: async ({ thing, input }, ctx) => {
				const vault = resolveVault();
				if (input.connectionId !== undefined) {
					if (!isId(input.connectionId)) throw new Error("connectionId must be a valid UUID.");
					const existing = await vault.getConnection(input.connectionId);
					if (existing) {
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
							},
							ctx,
						);
						return;
					}
				}
				const provider: Provider = input.provider ?? "github";
				const allowedScopes = input.allowedScopes ? [...input.allowedScopes] : defaultScopesFor(provider);
				const allowedRepos = input.allowedRepos ? [...input.allowedRepos] : [];
				const allowDraftOnly = input.allowDraftOnly ?? false;
				validatePolicyInputs(provider, allowedScopes, allowedRepos, allowDraftOnly);
				await ConnectionRecordValue.start(
					thing,
					{
						connectionId: input.connectionId ?? randomUUID(),
						provider,
						accountLabel: input.accountLabel ?? "",
						status: "active",
						allowedScopes,
						allowedRepos,
						allowDraftOnly,
					},
					ctx,
				);
			},
			implement: ({ thing, self: thingSelf }) => {
				const record = ConnectionRecordValue.at(thingSelf, thing);
				return {
					connectionId: () => thingSelf.derive([record.value], ([r]) => r.connectionId),
					provider: () => thingSelf.derive([record.value], ([r]) => r.provider),
					accountLabel: () => thingSelf.derive([record.value], ([r]) => r.accountLabel),
					status: () => thingSelf.derive([record.value], ([r]) => r.status),
					allowedScopes: () => thingSelf.derive([record.value], ([r]) => r.allowedScopes),
					allowedRepos: () => thingSelf.derive([record.value], ([r]) => r.allowedRepos),
					allowDraftOnly: () => thingSelf.derive([record.value], ([r]) => r.allowDraftOnly),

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
						await record.update((prev) => ({ ...prev, status: "revoked" }), ctx);
						return null;
					},
				};
			},
		});
	});
}

export default createVaultServerFacet();
