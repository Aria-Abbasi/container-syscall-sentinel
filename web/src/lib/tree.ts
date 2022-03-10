import type { ProcessNode } from "../types";

export interface TreeNode extends ProcessNode {
  children: TreeNode[];
  depth: number;
}

function isCyclic(start: TreeNode, byPid: Map<number, TreeNode>): boolean {
  const seen = new Set<number>();
  let current = start.ppid === start.pid ? undefined : byPid.get(start.ppid);
  while (current !== undefined) {
    if (current.pid === start.pid) {
      return true;
    }
    if (seen.has(current.pid)) {
      return false;
    }
    seen.add(current.pid);
    current = current.ppid === current.pid ? undefined : byPid.get(current.ppid);
  }
  return false;
}

export function buildProcessTree(nodes: ProcessNode[]): TreeNode[] {
  const byPid = new Map<number, TreeNode>();
  for (const node of nodes) {
    byPid.set(node.pid, { ...node, children: [], depth: 0 });
  }

  const roots: TreeNode[] = [];
  for (const node of byPid.values()) {
    const parent = node.ppid === node.pid ? undefined : byPid.get(node.ppid);
    if (parent === undefined || isCyclic(node, byPid)) {
      roots.push(node);
    } else {
      parent.children.push(node);
    }
  }

  const visited = new Set<number>();
  const assign = (item: TreeNode, depth: number): void => {
    if (visited.has(item.pid)) {
      return;
    }
    visited.add(item.pid);
    item.depth = depth;
    item.children.sort((a, b) => a.pid - b.pid);
    for (const child of item.children) {
      assign(child, depth + 1);
    }
  };

  roots.sort((a, b) => a.pid - b.pid);
  for (const root of roots) {
    assign(root, 0);
  }
  return roots;
}

export function flattenTree(roots: TreeNode[]): TreeNode[] {
  const flattened: TreeNode[] = [];
  const walk = (items: TreeNode[]): void => {
    for (const item of items) {
      flattened.push(item);
      walk(item.children);
    }
  };
  walk(roots);
  return flattened;
}

export function treeSize(roots: TreeNode[]): number {
  return flattenTree(roots).length;
}
