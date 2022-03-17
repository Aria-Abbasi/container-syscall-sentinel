import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { makeRule } from "../test/fixtures";
import { RuleInspector } from "./RuleInspector";

describe("RuleInspector", () => {
  it("renders rule match conditions and aggregation", () => {
    render(
      <RuleInspector rules={[makeRule()]} pendingRuleId={null} error={null} onToggle={() => undefined} />
    );
    expect(screen.getByText("Interactive shell inside a web container")).toBeTruthy();
    expect(screen.getByText("interactive-shell-in-web")).toBeTruthy();
    expect(screen.getByText("comm_in")).toBeTruthy();
    expect(screen.getByText("bash, sh")).toBeTruthy();
    expect(screen.getByText("1/1 enabled")).toBeTruthy();
  });

  it("calls onToggle with the next enabled state", () => {
    const onToggle = vi.fn();
    const rule = makeRule();
    render(
      <RuleInspector rules={[rule]} pendingRuleId={null} error={null} onToggle={onToggle} />
    );
    const checkbox = screen.getByRole("checkbox", {
      name: "Enable Interactive shell inside a web container"
    }) as HTMLInputElement;
    expect(checkbox.checked).toBe(true);
    fireEvent.click(checkbox);
    expect(onToggle).toHaveBeenCalledWith(rule, false);
  });

  it("disables the switch while an update is pending", () => {
    const rule = makeRule();
    render(
      <RuleInspector rules={[rule]} pendingRuleId={rule.id} error={null} onToggle={() => undefined} />
    );
    const checkbox = screen.getByRole("checkbox", {
      name: "Enable Interactive shell inside a web container"
    }) as HTMLInputElement;
    expect(checkbox.disabled).toBe(true);
  });

  it("renders allowlists and an error banner", () => {
    render(
      <RuleInspector
        rules={[makeRule({ allowlist: [{ container_name_glob: ["*-debug"] }] })]}
        pendingRuleId={null}
        error="update failed"
        onToggle={() => undefined}
      />
    );
    expect(screen.getByText("Allowlist: 1 entry")).toBeTruthy();
    expect(screen.getByText("update failed")).toBeTruthy();
  });

  it("shows an empty state when no rules load", () => {
    render(<RuleInspector rules={[]} pendingRuleId={null} error={null} onToggle={() => undefined} />);
    expect(screen.getByText("No rules loaded")).toBeTruthy();
  });
});
