// Internal contract shared only between obo.vault's own server and worker facets.
// Allows `propose_permission` on a session worker to register a newly raised VaultPermissionRequest
// so the server watches `RequestOutcomeOf({ request })` and applies the policy change only when
// an Admin resolves the request with `{ allow: true }`.

import { arr, bool, method, obj, opt, type RequestId, Server, SessionId, str } from "@earendil-works/pi-roam/v1";
import { VaultProvider } from "./contract.ts";
import { vaultPlugin } from "./plugin.ts";

export const VaultPermissionTracker = vaultPlugin.remote("permission-tracker", {
	version: 1,
	params: {},
	hostAddress: () => Server(),
	admission: obj({ session: SessionId }),
	state: {},
	methods: {
		trackPermissionRequest: method(
			obj({
				request: str<RequestId>(),
				connectionId: str({ max: 64 }),
				provider: VaultProvider,
				allowedScopes: opt(arr(str({ max: 128 }), { max: 16 })),
				allowedRepos: opt(arr(str({ max: 201 }), { max: 50 })),
				allowDraftOnly: opt(bool()),
			}),
		),
	},
});
