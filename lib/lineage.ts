export interface LineageRegistration {
	readonly id: string;
	readonly kind: "connection" | "watch" | "run" | "grant" | "subtask";
	readonly parentId?: string;
	readonly budgetMicroUsd?: number;
	readonly onRevoke: (reason: string) => void;
}

export interface LineageOptions {
	readonly maxDepth?: number;
	readonly maxChildrenPerNode?: number;
	readonly now?: () => Date;
}

export interface RevocationReceipt {
	readonly rootId: string;
	readonly reason: string;
	readonly revokedAt: string;
	readonly revokedIds: readonly string[];
	readonly failedIds: readonly string[];
	readonly complete: boolean;
}

export interface LineageRegistry {
	register(registration: LineageRegistration): void;
	unregisterLeaf(id: string): void;
	descendants(id: string): string[];
	cascadeRevoke(id: string, reason: string): RevocationReceipt;
}

interface LineageNode {
	readonly id: string;
	readonly depth: number;
	readonly children: LineageNode[];
	readonly parent: LineageNode | undefined;
	readonly onRevoke: LineageRegistration["onRevoke"];
	remainingBudgetMicroUsd: number;
	revocation: "active" | "revoked" | "failed";
}

function validateLimit(name: string, value: number): void {
	if (!Number.isSafeInteger(value) || value < 0) {
		throw new RangeError(`${name} must be a non-negative safe integer`);
	}
}

function breadthFirst(root: LineageNode): LineageNode[] {
	const nodes = [root];
	for (const node of nodes) {
		for (const child of node.children) nodes.push(child);
	}
	return nodes;
}

export function createLineageRegistry({
	maxDepth = 32,
	maxChildrenPerNode = 256,
	now = () => new Date(),
}: LineageOptions = {}): LineageRegistry {
	validateLimit("maxDepth", maxDepth);
	validateLimit("maxChildrenPerNode", maxChildrenPerNode);
	const nodes = new Map<string, LineageNode>();
	let revocationInProgress = false;

	function lookup(id: string): LineageNode {
		const node = nodes.get(id);
		if (!node) throw new Error(`Unknown lineage ID: ${id}`);
		return node;
	}

	return {
		register({ id, parentId, budgetMicroUsd = 0, onRevoke }) {
			if (nodes.has(id)) throw new Error(`Duplicate lineage ID: ${id}`);
			// With immutable links to existing nodes, only a self-link can introduce a cycle.
			if (parentId === id) throw new Error(`Lineage cycle: ${id} cannot be its own parent`);
			validateLimit("budgetMicroUsd", budgetMicroUsd);
			const parent = parentId === undefined ? undefined : nodes.get(parentId);
			if (parentId !== undefined && !parent) throw new Error(`Unknown lineage parent: ${parentId}`);
			const depth = parent ? parent.depth + 1 : 0;
			if (parent && parent.revocation !== "active") throw new Error(`Revoked lineage parent: ${parent.id}`);
			if (depth > maxDepth) throw new RangeError(`Lineage depth exceeds maxDepth: ${id}`);
			if (parent && parent.children.length >= maxChildrenPerNode) {
				throw new RangeError(`Lineage child limit reached: ${parent.id}`);
			}
			if (parent && budgetMicroUsd > parent.remainingBudgetMicroUsd) {
				throw new RangeError(`Lineage budget exceeds remaining parent budget: ${id}`);
			}

			const node: LineageNode = {
				id,
				depth,
				children: [],
				parent,
				onRevoke,
				remainingBudgetMicroUsd: budgetMicroUsd,
				revocation: "active",
			};
			nodes.set(id, node);
			if (parent) {
				parent.children.push(node);
				parent.remainingBudgetMicroUsd -= budgetMicroUsd;
			}
		},

		unregisterLeaf(id) {
			const node = lookup(id);
			const { parent } = node;
			if (
				revocationInProgress ||
				!parent ||
				node.children.length > 0 ||
				node.remainingBudgetMicroUsd !== 0 ||
				node.revocation !== "active"
			) {
				throw new Error(`Cannot unregister lineage leaf: ${id}`);
			}
			parent.children.splice(parent.children.indexOf(node), 1);
			nodes.delete(id);
		},

		descendants(id) {
			return breadthFirst(lookup(id))
				.slice(1)
				.map((node) => node.id);
		},

		cascadeRevoke(rootId, reason) {
			if (revocationInProgress) throw new Error("Lineage revocation already in progress");
			const root = lookup(rootId);
			revocationInProgress = true;
			try {
				const revokedAt = now().toISOString();
				const subtree = breadthFirst(root);
				const newlyRevoked = subtree.filter((node) => node.revocation === "active");
				// Close every attachment point before any hook can observe the registry.
				for (const node of newlyRevoked) node.revocation = "revoked";
				for (const node of newlyRevoked.reverse()) {
					const { onRevoke } = node;
					try {
						onRevoke(reason);
					} catch {
						node.revocation = "failed";
					}
				}
				const revokedIds = subtree.map((node) => node.id);
				const failedIds = subtree.filter((node) => node.revocation === "failed").map((node) => node.id);
				return { rootId, reason, revokedAt, revokedIds, failedIds, complete: failedIds.length === 0 };
			} finally {
				revocationInProgress = false;
			}
		},
	};
}
