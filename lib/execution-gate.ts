export type ActionEnvelope = Readonly<{
	id: string;
	assignmentId: string;
	principal: string;
	intent: string;
	target: string;
	estimatedMicroUsd: number;
	reversible: boolean;
	tainted?: boolean;
	contextSummary: string;
}>;

export type CheckDecision = Readonly<{ ok: true } | { ok: false; reason: string }>;
export type GateCheck = (envelope: ActionEnvelope, signal: AbortSignal) => Promise<CheckDecision>;

export type GatePolicy = Readonly<{
	checkAuthority: GateCheck;
	checkRule: GateCheck;
	budgetCeilingMicroUsd: number;
}>;

type PolicySnapshot = {
	initialAuthority?: CheckDecision;
	rule?: CheckDecision;
	finalAuthority?: CheckDecision;
};

export type DecisionTrace = Readonly<
	Pick<
		ActionEnvelope,
		"id" | "assignmentId" | "principal" | "intent" | "target" | "reversible" | "tainted" | "contextSummary"
	> & {
		policy: Readonly<PolicySnapshot>;
		checkedAt: number;
		completedAt?: number;
		verdict: "allowed" | "refused" | "failed";
		refusalReason?: string;
		budgetReservedMicroUsd: number;
		budgetSpentMicroUsd?: number;
		outcomeSummary?: string;
	}
>;

export type ExecuteOptions<T = unknown> = Readonly<{
	settleMicroUsd?: (result: T) => number | undefined;
}>;

export type EvaluateGateActionOptions<T = unknown> = ExecuteOptions<T> &
	Readonly<{
		now?: () => number;
	}>;

function isNonNegativeSafeInteger(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

async function observeCheck(check: GateCheck, envelope: ActionEnvelope, signal: AbortSignal): Promise<CheckDecision> {
	try {
		const decision = await check(envelope, signal);
		if (decision.ok === true) return Object.freeze({ ok: true });
		if (decision.ok === false && typeof decision.reason === "string") {
			return Object.freeze({ ok: false, reason: decision.reason });
		}
	} catch {
		// A check that cannot provide an explicit decision cannot authorize dispatch.
	}
	return Object.freeze({ ok: false, reason: "Policy check unavailable" });
}

function resolveSettledMicroUsd<T>(
	estimatedMicroUsd: number,
	result: T,
	settleMicroUsd?: (result: T) => number | undefined,
): number {
	if (!settleMicroUsd) return estimatedMicroUsd;
	try {
		const settled = settleMicroUsd(result);
		if (settled !== undefined && isNonNegativeSafeInteger(settled)) return settled;
	} catch {
		// Retain the reserved estimate if actual spend settlement throws.
	}
	return estimatedMicroUsd;
}

async function runGateAction<T>(
	input: ActionEnvelope,
	checks: GatePolicy,
	action: (envelope: ActionEnvelope, signal: AbortSignal) => T | Promise<T>,
	signal: AbortSignal,
	{
		now = Date.now,
		settleMicroUsd,
		canReserve,
		reserve,
		adjustReservation,
		recordTrace,
	}: {
		now?: () => number;
		settleMicroUsd?: (result: T) => number | undefined;
		canReserve: (estimatedMicroUsd: number, policyCeiling: number) => boolean;
		reserve: (estimatedMicroUsd: number) => void;
		adjustReservation?: (deltaMicroUsd: number) => void;
		recordTrace?: (trace: DecisionTrace) => void;
	},
): Promise<{ trace: DecisionTrace; result: T | undefined }> {
	const envelope = Object.freeze({ ...input });
	const { id, assignmentId, principal, intent, target, reversible, tainted, contextSummary, estimatedMicroUsd } =
		envelope;
	const checkedAt = now();
	const policy: PolicySnapshot = {};
	const complete = (
		outcome: Pick<
			DecisionTrace,
			"verdict" | "refusalReason" | "budgetReservedMicroUsd" | "budgetSpentMicroUsd" | "outcomeSummary"
		>,
	): DecisionTrace => {
		const trace = Object.freeze({
			id,
			assignmentId,
			principal,
			intent,
			target,
			reversible,
			contextSummary,
			...(tainted !== undefined && { tainted }),
			checkedAt,
			policy: Object.freeze(policy),
			completedAt: now(),
			...outcome,
		});
		recordTrace?.(trace);
		return trace;
	};
	const refuse = (refusalReason: string) => ({
		trace: complete({ verdict: "refused", refusalReason, budgetReservedMicroUsd: 0 }),
		result: undefined,
	});

	if (tainted && !reversible) return refuse("Tainted context cannot authorize an irreversible action");
	if (signal.aborted) return refuse("Action aborted before dispatch");
	if (!isNonNegativeSafeInteger(estimatedMicroUsd)) return refuse("Invalid estimated microUSD");
	const { budgetCeilingMicroUsd: policyCeiling, checkAuthority, checkRule } = checks;
	if (!isNonNegativeSafeInteger(policyCeiling)) return refuse("Invalid policy budget ceiling");
	if (!canReserve(estimatedMicroUsd, policyCeiling)) return refuse("Budget ceiling exceeded");

	policy.initialAuthority = await observeCheck(checkAuthority, envelope, signal);
	if (!policy.initialAuthority.ok) return refuse(policy.initialAuthority.reason);
	if (signal.aborted) return refuse("Action aborted before dispatch");

	policy.rule = await observeCheck(checkRule, envelope, signal);
	if (!policy.rule.ok) return refuse(policy.rule.reason);
	if (signal.aborted) return refuse("Action aborted before dispatch");

	policy.finalAuthority = await observeCheck(checkAuthority, envelope, signal);
	if (!policy.finalAuthority.ok) return refuse(policy.finalAuthority.reason);
	if (signal.aborted) return refuse("Action aborted before dispatch");

	// Keep the final budget check, reservation and dispatch in the same synchronous turn.
	if (!canReserve(estimatedMicroUsd, policyCeiling)) return refuse("Budget ceiling exceeded");
	reserve(estimatedMicroUsd);
	let result: T;
	try {
		result = await action(envelope, signal);
	} catch {
		return {
			trace: complete({
				verdict: "failed",
				budgetReservedMicroUsd: estimatedMicroUsd,
				outcomeSummary: "Action failed after dispatch",
			}),
			result: undefined,
		};
	}
	const budgetSpentMicroUsd = resolveSettledMicroUsd(estimatedMicroUsd, result, settleMicroUsd);
	adjustReservation?.(budgetSpentMicroUsd - estimatedMicroUsd);
	return {
		trace: complete({
			verdict: "allowed",
			budgetReservedMicroUsd: estimatedMicroUsd,
			budgetSpentMicroUsd,
			outcomeSummary: "Action completed",
		}),
		result,
	};
}

export function evaluateGateAction<T>(
	input: ActionEnvelope,
	checks: GatePolicy,
	action: (envelope: ActionEnvelope, signal: AbortSignal) => T | Promise<T>,
	signal: AbortSignal,
	options?: EvaluateGateActionOptions<T>,
): Promise<{ trace: DecisionTrace; result: T | undefined }> {
	return runGateAction(input, checks, action, signal, {
		now: options?.now,
		settleMicroUsd: options?.settleMicroUsd,
		canReserve: (estimatedMicroUsd, policyCeiling) => estimatedMicroUsd <= policyCeiling,
		reserve: () => undefined,
	});
}

export function createExecutionGate({
	budgetCeilingMicroUsd,
	now = Date.now,
	maxTraces = 256,
}: {
	budgetCeilingMicroUsd: number;
	now?: () => number;
	maxTraces?: number;
}) {
	if (!isNonNegativeSafeInteger(budgetCeilingMicroUsd)) throw new RangeError("Invalid gate budget ceiling");
	if (!Number.isSafeInteger(maxTraces) || maxTraces < 1) throw new RangeError("Invalid trace limit");

	let reservedMicroUsd = 0;
	const traces: DecisionTrace[] = [];

	function execute<T>(
		input: ActionEnvelope,
		checks: GatePolicy,
		action: (envelope: ActionEnvelope, signal: AbortSignal) => T | Promise<T>,
		signal: AbortSignal,
		options?: ExecuteOptions<T>,
	): Promise<{ trace: DecisionTrace; result: T | undefined }> {
		return runGateAction(input, checks, action, signal, {
			now,
			settleMicroUsd: options?.settleMicroUsd,
			canReserve: (estimatedMicroUsd, policyCeiling) =>
				estimatedMicroUsd <= Math.min(budgetCeilingMicroUsd, policyCeiling) - reservedMicroUsd,
			reserve: (estimatedMicroUsd) => {
				reservedMicroUsd += estimatedMicroUsd;
			},
			adjustReservation: (deltaMicroUsd) => {
				reservedMicroUsd += deltaMicroUsd;
			},
			recordTrace: (trace) => {
				if (traces.length === maxTraces) traces.shift();
				traces.push(trace);
			},
		});
	}

	return {
		execute,
		traces: (): readonly DecisionTrace[] => Object.freeze(traces.slice()),
		remainingBudgetMicroUsd: () => Math.max(0, budgetCeilingMicroUsd - reservedMicroUsd),
	};
}

export type ExecutionGate = ReturnType<typeof createExecutionGate>;
