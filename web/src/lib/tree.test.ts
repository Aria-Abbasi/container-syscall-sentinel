import { describe, expect, it } from "vitest";

import { makeNode } from "../test/fixtures";
import { buildProcessTree, flattenTree, treeSize } from "./tree";

describe("process tree builder", () => {
  it("links children to parents and assigns depths", () => {
    const roots = buildProcessTree([
      makeNode({ pid: 100, ppid: 1, comm: "nginx" }),
      makeNode({ pid: 101, ppid: 100, comm: "bash" }),
      makeNode({ pid: 102, ppid: 101, comm: "curl" }),
      makeNode({ pid: 1, ppid: 0, comm: "systemd" })
    ]);
    expect(roots.map((node) => node.pid)).toEqual([1]);
    expect(roots[0].children.map((node) => node.pid)).toEqual([100]);
    expect(roots[0].children[0].depth).toBe(1);
    expect(roots[0].children[0].children[0].depth).toBe(2);
    expect(roots[0].children[0].children[0].children[0].depth).toBe(3);
    expect(treeSize(roots)).toBe(4);
  });

  it("keeps orphan processes at the root", () => {
    const roots = buildProcessTree([makeNode({ pid: 500, ppid: 999 })]);
    expect(roots).toHaveLength(1);
    expect(roots[0].pid).toBe(500);
    expect(roots[0].depth).toBe(0);
  });

  it("breaks parent cycles instead of recursing forever", () => {
    const roots = buildProcessTree([
      makeNode({ pid: 30, ppid: 31, comm: "first" }),
      makeNode({ pid: 31, ppid: 30, comm: "second" }),
      makeNode({ pid: 32, ppid: 30, comm: "child" })
    ]);
    expect(roots.map((node) => node.pid)).toEqual([30, 31]);
    const flattened = flattenTree(roots);
    expect(flattened.map((node) => node.pid)).toEqual([30, 32, 31]);
  });

  it("flattens breadth-first per branch in pre-order", () => {
    const roots = buildProcessTree([
      makeNode({ pid: 10, ppid: 0 }),
      makeNode({ pid: 11, ppid: 10 }),
      makeNode({ pid: 12, ppid: 0 })
    ]);
    expect(flattenTree(roots).map((node) => node.pid)).toEqual([10, 11, 12]);
  });

  it("handles an empty process table", () => {
    expect(buildProcessTree([])).toEqual([]);
    expect(flattenTree([])).toEqual([]);
  });
});
