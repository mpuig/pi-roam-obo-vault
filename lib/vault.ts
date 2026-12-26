import { CustodyError, defaultCustody, maxSecretBytes, type SecretCustody } from "./custody.ts";
import { createJitGrantManager, type IssueGrant, type JitGrantHandle } from "./jit-grant.ts";
import { createLineageRegistry, type LineageRegistration, type RevocationReceipt } from "./lineage.ts";
import {
	type Audit,
	type BearerSecret,
	type Connection,
	ConnectionRefusal,
	connectionStore,
	isAccount,
	isId,
	isPolicy,
	isProvider,
	isRecord,
	isScopes,
	type LocalPolicy,
	maxConnections,
	type Provider,
	parseBearerSecret,
	type State,
	unavailable,
} from "./store.ts";

export type RedactedConnection = Omit<Connection, "subject">;

export type SelectConnectionInput = {
	provider: Provider;
	requiredScope: string;
	requiredRepo?: string;
	connectionId?: string;
};

export type RefreshBearerSecret = (input: {
	connection: RedactedConnection;
	secret: BearerSecret;
}) => Promise<BearerSecret | undefined>;

export type JitGrantRequest = Omit<IssueGrant, "secretProvider"> & {
	requiredScope: string;
	requiredRepo?: string;
};

export type DependentRegistration = Pick<LineageRegistration, "id" | "budgetMicroUsd" | "onRevoke"> & {
	connectionId: string;
	kind: "watch" | "run" | "subtask";
};

export type UpsertConnectionInput = {
	id: string;
	provider: Provider;
	account: string;
	subject: string;
	grantedScopes: string[];
	allowedScopes: string[];
	policy: LocalPolicy;
	secret?: string;
};

export type PolicyUpdate = {
	allowedScopes?: string[];
	allowedRepos?: string[];
	maxWindowHours?: number;
	allowDraftOnly?: boolean;
};

const canonical = (value: unknown): string =>
	JSON.stringify(value, (_key, child: unknown) =>
		isRecord(child)
			? Object.fromEntries(
					Object.keys(child)
						.sort()
						.map((key) => [key, child[key]]),
				)
			: child,
	);

const same = (a: unknown, b: unknown) => canonical(a) === canonical(b);
const refuse = (status?: 400 | 409): never => {
	throw new ConnectionRefusal(status);
};

const find = (state: State, id: string) => state.connections.find((connection) => connection.id === id);
const live = (state: State) => state.connections.filter((connection) => connection.policy.status !== "revoked").length;
const publicConnection = ({ subject: _subject, ...connection }: Connection): RedactedConnection => connection;

export function createVault({
	home,
	custody = defaultCustody(),
	now = Date.now,
	refreshIfNeeded,
}: {
	home: string;
	custody?: SecretCustody;
	now?: () => number;
	refreshIfNeeded?: RefreshBearerSecret;
}) {
	const store = connectionStore(home);
	const lifetime = new AbortController();
	const jitGrants = createJitGrantManager({ now });
	const connectionLineages = new Map<
		string,
		{ lineage: ReturnType<typeof createLineageRegistry>; grantIds: Set<string> }
	>();
	const revocationReceipts = new Map<string, RevocationReceipt>();

	const record = (state: State, id: string, outcome: Audit["outcome"]) => {
		state.audit.push({ id, outcome, at: now() });
		if (state.audit.length > 1024) state.audit.shift();
	};

	function replace(state: State, connection: Connection) {
		const kept = state.connections.filter((item) => item.id !== connection.id);
		while (kept.length >= maxConnections) {
			const oldest = kept.findIndex((item) => item.policy.status === "revoked");
			if (oldest < 0) throw unavailable();
			kept.splice(oldest, 1);
		}
		state.connections = [...kept, connection];
	}

	function lineageFor(connectionId: string) {
		const existing = connectionLineages.get(connectionId);
		if (existing) return existing;
		const lineage = createLineageRegistry({
			now: () => {
				try {
					const date = new Date(now());
					if (Number.isFinite(date.getTime())) return date;
				} catch {
					// Use system clock if injected clock fails.
				}
				return new Date();
			},
		});
		lineage.register({
			id: connectionId,
			kind: "connection",
			budgetMicroUsd: Number.MAX_SAFE_INTEGER,
			onRevoke() {},
		});
		const entry = { lineage, grantIds: new Set<string>() };
		connectionLineages.set(connectionId, entry);
		return entry;
	}

	function pruneGrantLineage({ lineage, grantIds }: ReturnType<typeof lineageFor>, liveIds: readonly string[]) {
		const remaining = new Set(liveIds);
		for (const id of grantIds) {
			if (remaining.has(id)) continue;
			lineage.unregisterLeaf(id);
			grantIds.delete(id);
		}
	}

	function lineageForRegistration(connectionId: string) {
		const entry = lineageFor(connectionId);
		pruneGrantLineage(
			entry,
			jitGrants.activeGrants(connectionId).map((grant) => grant.grantId),
		);
		return entry;
	}

	function withdraw(connectionId: string, reason: "paused" | "revoked"): RevocationReceipt {
		const entry = lineageFor(connectionId);
		let revokedGrantIds: string[] | undefined;
		let receipt: RevocationReceipt;
		// No await between cancelling grant reads and closing lineage attachment points.
		try {
			({ revokedGrantIds } = jitGrants.revokeByConnection(connectionId));
		} finally {
			if (revokedGrantIds) pruneGrantLineage(entry, revokedGrantIds);
			receipt = entry.lineage.cascadeRevoke(connectionId, reason);
			connectionLineages.delete(connectionId);
			revocationReceipts.delete(connectionId);
			revocationReceipts.set(connectionId, receipt);
			if (revocationReceipts.size > maxConnections) {
				const oldestKey = revocationReceipts.keys().next().value;
				if (oldestKey !== undefined) revocationReceipts.delete(oldestKey);
			}
		}
		return structuredClone(receipt);
	}

	function markRevoked(state: State, connection: Connection, auditId: string): RevocationReceipt {
		const receipt = withdraw(connection.id, "revoked");
		replace(state, { ...connection, policy: { ...connection.policy, status: "revoked" } });
		record(state, auditId, "revoked");
		return receipt;
	}

	async function deleteRevokedSecret(id: string): Promise<void> {
		try {
			await custody.delete(id);
		} catch (error) {
			throw new CustodyError(`Connection ${id} is revoked, but removing its credential from custody failed.`, {
				cause: error,
			});
		}
	}

	function allowsScope(connection: Connection, scope: string): boolean {
		return connection.grantedScopes.includes(scope) && connection.allowedScopes.includes(scope);
	}

	function matchesSelection(
		connection: Connection,
		provider: Provider,
		requiredScope: string,
		requiredRepo?: string,
	): boolean {
		if (connection.provider !== provider) return false;
		if (connection.policy.status !== "active") return false;
		if (!allowsScope(connection, requiredScope)) return false;
		if (requiredRepo !== undefined) {
			if (connection.provider !== "github" || !connection.policy.allowedRepos?.includes(requiredRepo)) {
				return false;
			}
		}
		return true;
	}

	function requireActive(state: State, connectionId: string, scope?: string): Connection {
		const connection = find(state, connectionId);
		if (
			lifetime.signal.aborted ||
			!connection ||
			connection.policy.status !== "active" ||
			(scope !== undefined && !allowsScope(connection, scope))
		) {
			return refuse();
		}
		return connection;
	}

	function lastRevocationReceipt(connectionId: string): RevocationReceipt | undefined {
		const receipt = revocationReceipts.get(connectionId);
		return receipt ? structuredClone(receipt) : undefined;
	}

	return {
		async listConnections(): Promise<RedactedConnection[]> {
			const state = await store.read();
			return state.connections.map(publicConnection);
		},

		async getConnection(id: string): Promise<RedactedConnection | undefined> {
			if (!isId(id)) return undefined;
			const state = await store.read();
			const found = find(state, id);
			return found ? publicConnection(found) : undefined;
		},

		async hasCredential(id: string): Promise<boolean> {
			if (!isId(id)) return false;
			try {
				return (await custody.get(id)) !== undefined;
			} catch {
				return false;
			}
		},

		async selectConnection({
			provider,
			requiredScope,
			requiredRepo,
			connectionId,
		}: SelectConnectionInput): Promise<RedactedConnection> {
			if (!isProvider(provider) || typeof requiredScope !== "string") return refuse(400);
			if (connectionId !== undefined && !isId(connectionId)) return refuse(400);
			if (lifetime.signal.aborted) return refuse();
			const state = await store.read();
			if (connectionId !== undefined) {
				const found = find(state, connectionId);
				if (!found || !matchesSelection(found, provider, requiredScope, requiredRepo)) {
					return refuse();
				}
				return publicConnection(found);
			}
			const matched = state.connections.find((connection) =>
				matchesSelection(connection, provider, requiredScope, requiredRepo),
			);
			if (!matched) return refuse();
			return publicConnection(matched);
		},

		async upsertConnection(input: UpsertConnectionInput): Promise<RedactedConnection> {
			if (
				!isId(input.id) ||
				!isProvider(input.provider) ||
				!isAccount(input.account) ||
				!isAccount(input.subject) ||
				!isScopes(input.grantedScopes, input.provider) ||
				!isScopes(input.allowedScopes, input.provider) ||
				!input.allowedScopes.every((scope) => input.grantedScopes.includes(scope)) ||
				!isPolicy(input.policy)
			) {
				return refuse(400);
			}
			const connection: Connection = {
				id: input.id,
				provider: input.provider,
				account: input.account,
				subject: input.subject,
				grantedScopes: [...input.grantedScopes],
				allowedScopes: [...input.allowedScopes],
				policy: { ...input.policy },
			};
			if (input.secret !== undefined) {
				parseBearerSecret(input.secret, maxSecretBytes);
			}
			await store.update(async (state) => {
				const existing = find(state, connection.id);
				if (!existing && live(state) >= maxConnections) refuse();
				if (input.secret !== undefined) {
					await custody.put(connection.id, input.secret);
				}
				replace(state, connection);
				record(state, connection.id, "connected");
			});
			return publicConnection(connection);
		},

		async updatePolicy(id: string, update: PolicyUpdate): Promise<RedactedConnection> {
			if (!isId(id)) return refuse(400);
			return store.update((state) => {
				const before = find(state, id) ?? refuse();
				if (before.policy.status === "revoked") refuse();
				const allowedScopes = update.allowedScopes ?? before.allowedScopes;
				if (!isScopes(allowedScopes, before.provider)) return refuse(400);
				// Two-layer permission check: local allowedScopes can never exceed provider grantedScopes.
				if (!allowedScopes.every((scope) => before.grantedScopes.includes(scope))) return refuse();
				const nextPolicy: LocalPolicy = {
					status: before.policy.status,
					...(update.allowedRepos !== undefined
						? { allowedRepos: update.allowedRepos }
						: before.policy.allowedRepos !== undefined
							? { allowedRepos: before.policy.allowedRepos }
							: {}),
					...(update.maxWindowHours !== undefined
						? { maxWindowHours: update.maxWindowHours }
						: before.policy.maxWindowHours !== undefined
							? { maxWindowHours: before.policy.maxWindowHours }
							: {}),
					...(update.allowDraftOnly !== undefined
						? { allowDraftOnly: update.allowDraftOnly }
						: before.policy.allowDraftOnly !== undefined
							? { allowDraftOnly: before.policy.allowDraftOnly }
							: {}),
				};
				if (!isPolicy(nextPolicy)) return refuse(400);
				const updated: Connection = { ...before, allowedScopes: [...allowedScopes], policy: nextPolicy };
				replace(state, updated);
				record(state, id, "approved");
				return publicConnection(updated);
			});
		},

		async pause(id: string): Promise<{ connection: RedactedConnection; receipt?: RevocationReceipt }> {
			if (!isId(id)) return refuse(400);
			return store.update((state) => {
				const before = find(state, id) ?? refuse();
				if (before.policy.status === "revoked") refuse();
				const receipt = before.policy.status === "active" ? withdraw(id, "paused") : undefined;
				const updated: Connection = { ...before, policy: { ...before.policy, status: "paused" } };
				replace(state, updated);
				return { connection: publicConnection(updated), receipt };
			});
		},

		async resume(id: string): Promise<RedactedConnection> {
			if (!isId(id)) return refuse(400);
			return store.update((state) => {
				const before = find(state, id) ?? refuse();
				if (before.policy.status === "revoked") refuse();
				const updated: Connection = { ...before, policy: { ...before.policy, status: "active" } };
				replace(state, updated);
				return publicConnection(updated);
			});
		},

		/**
		 * Durable revocation order:
		 * 1. Synchronously withdraw active JIT grants and cascade-revoke lineage dependents.
		 * 2. Persist `status: 'revoked'` durably to state.json BEFORE touching custody.
		 * 3. Delete the secret from Keychain / encrypted custody.
		 */
		async revoke(id: string, signal?: AbortSignal): Promise<RevocationReceipt | undefined> {
			if (!isId(id)) return refuse(400);
			const receipt = await store.update((state) => {
				signal?.throwIfAborted();
				const before = find(state, id) ?? refuse();
				return before.policy.status === "revoked" ? lastRevocationReceipt(id) : markRevoked(state, before, id);
			});
			await deleteRevokedSecret(id);
			return receipt;
		},

		async issueJitGrant({
			connectionId,
			requiredScope,
			requiredRepo,
			...limits
		}: JitGrantRequest): Promise<JitGrantHandle> {
			if (!isId(connectionId) || typeof requiredScope !== "string") return refuse(400);
			return store.withLockedState(async (state) => {
				const initial = requireActive(state, connectionId, requiredScope);
				if (
					requiredRepo !== undefined &&
					(initial.provider !== "github" || !initial.policy.allowedRepos?.includes(requiredRepo))
				) {
					refuse();
				}
				const { lineage, grantIds } = lineageForRegistration(connectionId);
				const verify = async () => {
					const current = requireActive(await store.read(), connectionId, requiredScope);
					if (!same(initial, current)) refuse();
				};
				const grant = jitGrants.issue({
					...limits,
					connectionId,
					async secretProvider() {
						await verify();
						const raw = await custody.get(connectionId);
						await verify();
						let parsed = parseBearerSecret(raw, maxSecretBytes);
						if (refreshIfNeeded) {
							const refreshed = await refreshIfNeeded({
								connection: publicConnection(initial),
								secret: parsed,
							});
							if (refreshed !== undefined) {
								const serialized = JSON.stringify(refreshed);
								parseBearerSecret(serialized, maxSecretBytes);
								await verify();
								await custody.put(connectionId, serialized);
								parsed = refreshed;
							}
						}
						return parsed.accessToken;
					},
				});
				try {
					lineage.register({
						id: grant.grantId,
						kind: "grant",
						parentId: connectionId,
						onRevoke() {
							grant.revoke();
						},
					});
					grantIds.add(grant.grantId);
					return grant;
				} catch {
					grant.revoke();
					return refuse();
				}
			});
		},

		async registerDependent({ connectionId, id, kind, budgetMicroUsd, onRevoke }: DependentRegistration) {
			if (
				!isId(connectionId) ||
				typeof id !== "string" ||
				!/^[A-Za-z0-9_-]{1,128}$/u.test(id) ||
				(kind !== "watch" && kind !== "run" && kind !== "subtask") ||
				typeof onRevoke !== "function"
			) {
				return refuse(400);
			}
			return store.withLockedState(async (state) => {
				requireActive(state, connectionId);
				const { lineage } = lineageForRegistration(connectionId);
				try {
					lineage.register({ id, kind, budgetMicroUsd, onRevoke, parentId: connectionId });
				} catch {
					refuse();
				}
				return () => {
					if (connectionLineages.get(connectionId)?.lineage === lineage) lineage.unregisterLeaf(id);
				};
			});
		},

		activeJitGrants: jitGrants.activeGrants,
		lastRevocationReceipt,

		async close(): Promise<void> {
			lifetime.abort();
			for (const { grantIds } of connectionLineages.values()) {
				for (const id of grantIds) jitGrants.revokeGrant(id);
			}
			connectionLineages.clear();
		},
	};
}

export type Vault = ReturnType<typeof createVault>;
