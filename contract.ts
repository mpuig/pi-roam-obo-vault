// The obo.vault plugin contract. Data only: every facet imports it.
//
// - `VaultConnectionKind` (`obo.vault.connection`): redacted metadata and local policy for an OAuth connection
//   backed by Obo's custody store (macOS Keychain or Linux AES-256-GCM). Never exposes tokens or subjects.
// - `VaultPermissionRequest` (`obo.vault.permission`): raised by agents to propose a scope/repo/policy change,
//   surfaced in Pi Roam's native Inbox for an Admin to approve or decline.

import { admin, arr, bool, type IdOf, method, obj, oneOf, opt, str, viewer } from "@earendil-works/pi-roam/v1";
import { toolSwitches } from "@earendil-works/pi-roam/v1/harness";
import { messages } from "./messages.ts";
import { vaultPlugin } from "./plugin.ts";

/** The switches, each its tool's last part (`obo__vault__tools__list_connections`), in the order Settings shows them. */
export const VAULT_SWITCHES = ["list_connections", "propose_permission"] as const;

/** The vault tools: which of them are off, who switches them, and the one in Pi. */
export const VaultToolsKind = vaultPlugin.thing("tools", toolSwitches(VAULT_SWITCHES, "Obo Vault tools"));

/** A vault tools thing's id. */
export type VaultToolsId = IdOf<typeof VaultToolsKind>;
export const VaultToolsId = str<VaultToolsId>();

export const VaultProvider = oneOf("google", "github");
export const VaultStatus = oneOf("active", "paused", "revoked");

/** The vault connection's main view (`obo.vault.connection`). */
export const VaultConnectionView = vaultPlugin.view("connection");

/** A redacted OAuth vault connection and its local policy controls. */
export const VaultConnectionKind = vaultPlugin.thing("connection", {
	version: 1,
	make: { atLeast: admin },
	placeAtLeast: admin,
	state: {
		connectionId: str(),
		provider: VaultProvider,
		accountLabel: str(),
		status: VaultStatus,
		allowedScopes: arr(str()),
		allowedRepos: arr(str()),
		allowDraftOnly: bool(),
		hasCredential: bool(),
	},
	methods: {
		/** Updates local allowed scopes, allowed repositories, or draft-only mode. */
		updatePolicy: method(
			obj({
				allowedScopes: opt(arr(str({ max: 128 }), { max: 16 })),
				allowedRepos: opt(arr(str({ max: 201 }), { max: 50 })),
				allowDraftOnly: opt(bool()),
			}),
		),
		/** Stores or rotates an OAuth access/refresh token in custody (write-only, admin-only). */
		setCredential: method(
			obj({
				accessToken: str({ min: 1, max: 4096 }),
				refreshToken: opt(str({ min: 1, max: 4096 })),
				accountLabel: opt(str({ max: 254 })),
				grantedScopes: opt(arr(str({ max: 128 }), { max: 16 })),
			}),
		),
		/** Pauses the connection and immediately withdraws active JIT grants and lineage dependents. */
		pause: method(),
		/** Resumes a paused connection. */
		resume: method(),
		/** Durably revokes the connection, cascades lineage revocation, and deletes the credential from custody. */
		revoke: method(),
	},
	ticks: {
		read: {
			label: messages.message("tickRead"),
			gives: [
				"connectionId",
				"provider",
				"accountLabel",
				"status",
				"allowedScopes",
				"allowedRepos",
				"allowDraftOnly",
				"hasCredential",
			],
			atLeast: viewer,
		},
		edit: {
			label: messages.message("tickEdit"),
			for: "people",
			gives: ["read", "updatePolicy", "setCredential", "pause", "resume", "revoke"],
			atLeast: admin,
		},
	},
	input: obj({
		connectionId: opt(str({ max: 64 })),
		provider: opt(VaultProvider),
		accountLabel: opt(str({ max: 254 })),
		allowedScopes: opt(arr(str({ max: 128 }), { max: 16 })),
		allowedRepos: opt(arr(str({ max: 201 }), { max: 50 })),
		allowDraftOnly: opt(bool()),
	}),
});

/** Proposed scope, repository, or policy change raised by an agent for Admin approval in the Inbox. */
export const VaultPermissionRequest = vaultPlugin.request("permission", {
	version: 1,
	input: obj({
		connectionId: str({ max: 64 }),
		provider: VaultProvider,
		reason: str({ max: 400 }),
		allowedScopes: opt(arr(str({ max: 128 }), { max: 16 })),
		allowedRepos: opt(arr(str({ max: 201 }), { max: 50 })),
		allowDraftOnly: opt(bool()),
	}),
	answer: obj({ allow: bool() }),
	answeredBy: { atLeast: admin },
	raisedBy: "agents",
	workerRaise: true,
	notice: false,
	title: messages.message("requestTitle"),
	describe: ({ provider, connectionId, reason, allowedScopes, allowedRepos }) => {
		const parts = [`${provider} (${connectionId})`];
		if (allowedScopes && allowedScopes.length > 0) parts.push(`scopes: ${allowedScopes.join(", ")}`);
		if (allowedRepos && allowedRepos.length > 0) parts.push(`repos: ${allowedRepos.join(", ")}`);
		return `${parts.join(" · ")} — ${reason}`;
	},
	waiting: "Waiting for an admin to review the vault permission change",
});
