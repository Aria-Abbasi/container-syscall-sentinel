import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { buildProcessTree } from "../lib/tree";
import { makeNode } from "../test/fixtures";
import { ProcessTree } from "./ProcessTree";

const tree = buildProcessTree([
  makeNode({ pid: 100, ppid: 1, comm: "nginx" }),
  makeNode({ pid: 101, ppid: 100, comm: "bash", argv: ["bash", "-i"], uid: 101 }),
  makeNode({ pid: 102, ppid: 101, comm: "curl", argv: ["curl", "http://example.test"] })
]);

describe("ProcessTree", () => {
  it("renders process metadata and containers", () => {
    render(
      <ProcessTree
        nodes={tree}
        containerNames={{ "container-web": "web-frontend" }}
      />
    );
    expect(screen.getByText("nginx")).toBeTruthy();
    expect(screen.getByText("pid 100")).toBeTruthy();
    expect(screen.getAllByText("uid 101").length).toBeGreaterThan(0);
    expect(screen.getAllByText("web-frontend").length).toBeGreaterThan(0);
    expect(screen.getByText("3 processes")).toBeTruthy();
  });

  it("collapses and expands child processes", () => {
    render(<ProcessTree nodes={tree} containerNames={{}} />);
    expect(screen.getByText("bash")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Collapse nginx pid 100" }));
    expect(screen.queryByText("bash")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Expand nginx pid 100" }));
    expect(screen.getByText("bash")).toBeTruthy();
  });

  it("expands and collapses the whole tree", () => {
    render(<ProcessTree nodes={tree} containerNames={{}} />);
    fireEvent.click(screen.getByRole("button", { name: "Collapse all" }));
    expect(screen.queryByText("bash")).toBeNull();
    expect(screen.getByText("nginx")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Expand all" }));
    expect(screen.getByText("curl")).toBeTruthy();
  });

  it("shows an empty state without processes", () => {
    render(<ProcessTree nodes={[]} containerNames={{}} />);
    expect(screen.getByText("No processes observed")).toBeTruthy();
  });
});
