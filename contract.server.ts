// Server-only cross-plugin contract for obo.vault (`VaultAuthority`).
// Declared as `local` so only server-host facets (e.g. obo.github, obo.gmail) can call it;
// session workers and browser pages can never reach it.

import { arr, bool, int, method, obj, oneOf, opt, str } from "@earendil-works/pi-roam/v1";
import { vaultPlugin } from "./plugin.ts";

export const VaultAuthority = vaultPlugin.local("authority", {
	version: 1,
	params: {},
	members: {
		listConnections: method(
			obj({ provider: opt(oneOf("google", "github")) }),
			arr(
				obj({
					id: str(),
					provider: oneOf("google", "github"),
					account: str(),
					allowedScopes: arr(str()),
					allowedRepos: arr(str()),
					allowDraftOnly: bool(),
					status: oneOf("active", "paused", "revoked"),
				}),
			),
		),
		selectConnection: method(
			obj({
				provider: oneOf("google", "github"),
				requiredScope: str({ max: 128 }),
				requiredRepo: opt(str({ max: 201 })),
				connectionId: opt(str({ max: 64 })),
			}),
			obj({ connectionId: str() }),
		),
		consumeJitBearer: method(
			obj({
				connectionId: opt(str({ max: 64 })),
				assignmentId: str({ max: 128 }),
				provider: oneOf("google", "github"),
				requiredScope: str({ max: 128 }),
				requiredRepo: opt(str({ max: 201 })),
				host: str({ max: 255 }),
				path: str({ max: 512 }),
				ttlMs: opt(int({ min: 1, max: 1_800_000 })),
			}),
			obj({
				connectionId: str(),
				grantId: str(),
				bearerToken: str(),
				expiresAt: int(),
			}),
		),
	},
});
