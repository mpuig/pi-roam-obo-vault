import { randomUUID } from "node:crypto";
import { isIP } from "node:net";
import { domainToASCII } from "node:url";

export type EndReason = "revoked" | "expired" | "quota-exhausted";
export type RefusalReason =
	| EndReason
	| "invalid-request"
	| "capacity-exceeded"
	| "host-not-allowed"
	| "path-not-allowed"
	| "secret-unavailable";

export class JitGrantError extends Error {
	readonly reason: RefusalReason;

	constructor(reason: RefusalReason) {
		super(reason);
		this.name = "JitGrantError";
		this.reason = reason;
	}
}

export type ResolveSecret = (connectionId: string) => string | undefined | Promise<string | undefined>;

export type IssueGrant = {
	connectionId: string;
	assignmentId: string;
	allowedHosts: readonly string[];
	allowedPathPrefixes?: readonly string[];
	maxRequests: number;
	ttlMs: number;
	secretProvider: ResolveSecret;
};

export type GrantMetadata = {
	grantId: string;
	connectionId: string;
	assignmentId: string;
	expiresAt: number;
	remainingRequests: number;
};

type GrantState = {
	metadata: GrantMetadata;
	hosts: ReadonlySet<string>;
	prefixes: readonly string[] | undefined;
	resolveSecret: ResolveSecret | undefined;
	pending: Set<(reason: EndReason) => void>;
	ended?: EndReason;
};

export function normalizeHost(input: string): string | undefined {
	const bare = input.startsWith("[") && input.endsWith("]") ? input.slice(1, -1) : input;
	if (isIP(bare) === 6) {
		if (bare.includes("%")) return undefined;
		return new URL(`https://[${bare}]/`).hostname.slice(1, -1);
	}
	if (bare !== input || /[\s%:/\\@#?[\]*]/u.test(input)) return undefined;
	const ascii = domainToASCII(input).toLowerCase().replace(/\.$/, "");
	if (ascii.length === 0 || ascii.length > 253) return undefined;
	if (!ascii.split(".").every((part) => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/.test(part))) return undefined;
	return ascii;
}

function isCanonicalPath(path: string): boolean {
	return (
		typeof path === "string" &&
		path.startsWith("/") &&
		!/[^A-Za-z0-9/._~-]/.test(path) &&
		!path.includes("//") &&
		!path.split("/").some((segment) => segment === "." || segment === "..")
	);
}

function matchesPathPrefix(path: string, prefix: string): boolean {
	return path === prefix || path.startsWith(prefix.endsWith("/") ? prefix : `${prefix}/`);
}

function isPositiveSafeInteger(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

export function createJitGrantManager({
	now = Date.now,
	maxActiveGrants = 256,
}: {
	now?: () => number;
	maxActiveGrants?: number;
} = {}) {
	if (!isPositiveSafeInteger(maxActiveGrants)) throw new JitGrantError("invalid-request");
	const grants = new Map<string, GrantState>();

	function readTime(): number {
		try {
			const time = now();
			if (Number.isSafeInteger(time) && time >= 0) return time;
		} catch {
			// Clock diagnostics are not part of a refusal.
		}
		throw new JitGrantError("invalid-request");
	}

	function end(grant: GrantState, reason: EndReason): void {
		if (grant.ended) return;
		grant.ended = reason;
		grant.resolveSecret = undefined;
		grants.delete(grant.metadata.grantId);
		for (const cancel of grant.pending) cancel(reason);
		grant.pending.clear();
	}

	function expire(grant: GrantState, time: number): void {
		if (time >= grant.metadata.expiresAt) end(grant, "expired");
	}

	function pruneExpired(time: number): void {
		for (const grant of grants.values()) expire(grant, time);
	}

	function checkLive(grant: GrantState): void {
		if (!grant.ended) expire(grant, readTime());
		if (grant.ended) throw new JitGrantError(grant.ended);
	}

	function makeHandle(grant: GrantState) {
		const { grantId, expiresAt, connectionId } = grant.metadata;

		function authorizeRequest(host: string, path: string): void {
			checkLive(grant);
			if (grant.metadata.remainingRequests === 0) throw new JitGrantError("quota-exhausted");
			const canonicalHost = typeof host === "string" ? normalizeHost(host) : undefined;
			if (!canonicalHost || !grant.hosts.has(canonicalHost)) throw new JitGrantError("host-not-allowed");
			if (!isCanonicalPath(path)) throw new JitGrantError("invalid-request");
			if (grant.prefixes && !grant.prefixes.some((prefix) => matchesPathPrefix(path, prefix))) {
				throw new JitGrantError("path-not-allowed");
			}
		}

		async function useSecret<T>(host: string, path: string, use: (secret: string) => T | Promise<T>): Promise<T> {
			authorizeRequest(host, path);
			const resolveSecret = grant.resolveSecret;
			if (!resolveSecret) throw new JitGrantError("secret-unavailable");
			grant.metadata.remainingRequests--;
			let cancel!: (reason: EndReason) => void;
			const cancellation = new Promise<never>((_, reject) => {
				cancel = (reason) => reject(new JitGrantError(reason));
			});
			grant.pending.add(cancel);
			try {
				const custody = (async () => resolveSecret(connectionId))().catch(() => undefined);
				const secret = await Promise.race([cancellation, custody]);
				checkLive(grant);
				if (typeof secret !== "string" || secret.length === 0) throw new JitGrantError("secret-unavailable");
				return await use(secret);
			} finally {
				grant.pending.delete(cancel);
				if (grant.metadata.remainingRequests === 0 && grant.pending.size === 0) end(grant, "quota-exhausted");
			}
		}

		return {
			grantId,
			expiresAt,
			get remainingRequests(): number {
				return grant.metadata.remainingRequests;
			},
			authorizeRequest,
			consume: (host: string, path: string): Promise<string> => useSecret(host, path, (secret) => secret),
			withAuthorizedSecret<T>(host: string, path: string, use: (secret: string) => Promise<T>): Promise<T> {
				return useSecret<T>(host, path, async (secret) => {
					const result = await use(secret);
					if (result === secret) throw new JitGrantError("invalid-request");
					return result;
				});
			},
			revoke: (): void => end(grant, "revoked"),
		};
	}

	return {
		issue({
			connectionId,
			assignmentId,
			allowedHosts,
			allowedPathPrefixes,
			maxRequests,
			ttlMs,
			secretProvider,
		}: IssueGrant) {
			if (
				typeof connectionId !== "string" ||
				!connectionId.trim() ||
				typeof assignmentId !== "string" ||
				!assignmentId.trim() ||
				typeof secretProvider !== "function" ||
				!isPositiveSafeInteger(maxRequests) ||
				!isPositiveSafeInteger(ttlMs) ||
				!Array.isArray(allowedHosts) ||
				allowedHosts.length === 0 ||
				(allowedPathPrefixes !== undefined && !Array.isArray(allowedPathPrefixes))
			) {
				throw new JitGrantError("invalid-request");
			}
			const hosts = new Set<string>();
			for (const host of allowedHosts) {
				const canonicalHost = typeof host === "string" ? normalizeHost(host) : undefined;
				if (!canonicalHost) throw new JitGrantError("invalid-request");
				hosts.add(canonicalHost);
			}
			const prefixes = allowedPathPrefixes && [...allowedPathPrefixes];
			if (prefixes && !prefixes.every(isCanonicalPath)) throw new JitGrantError("invalid-request");
			const time = readTime();
			const expiresAt = time + ttlMs;
			if (!Number.isSafeInteger(expiresAt)) throw new JitGrantError("invalid-request");
			pruneExpired(time);
			if (grants.size >= maxActiveGrants) throw new JitGrantError("capacity-exceeded");
			const grantId = randomUUID();
			const grant: GrantState = {
				metadata: { grantId, connectionId, assignmentId, expiresAt, remainingRequests: maxRequests },
				hosts,
				prefixes,
				resolveSecret: secretProvider,
				pending: new Set(),
			};
			grants.set(grantId, grant);
			return makeHandle(grant);
		},
		revokeGrant(grantId: string): void {
			const grant = grants.get(grantId);
			if (grant) end(grant, "revoked");
		},
		revokeByConnection(connectionId: string): {
			connectionId: string;
			revokedGrantIds: string[];
			revokedAt: number;
		} {
			let revokedAt: number;
			const revokedGrantIds: string[] = [];
			try {
				revokedAt = readTime();
				pruneExpired(revokedAt);
			} finally {
				// A failed receipt timestamp must not prevent withdrawal.
				for (const [grantId, grant] of grants) {
					if (grant.metadata.connectionId !== connectionId) continue;
					end(grant, "revoked");
					revokedGrantIds.push(grantId);
				}
			}
			return { connectionId, revokedGrantIds, revokedAt };
		},
		activeGrants(connectionId?: string): GrantMetadata[] {
			pruneExpired(readTime());
			return [...grants.values()]
				.filter(({ metadata }) => connectionId === undefined || metadata.connectionId === connectionId)
				.map(({ metadata }) => ({ ...metadata }));
		},
	};
}

export type JitGrantManager = ReturnType<typeof createJitGrantManager>;
export type JitGrantHandle = ReturnType<JitGrantManager["issue"]>;
