import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { SeverityFilter } from "./SeverityFilter";

const counts = { critical: 2, high: 1, medium: 0, low: 3 };

describe("SeverityFilter", () => {
  it("renders counts for every severity", () => {
    render(<SeverityFilter selected={[]} counts={counts} onChange={() => undefined} />);
    expect(screen.getByText("critical")).toBeTruthy();
    expect(screen.getByText("2")).toBeTruthy();
    expect(screen.getAllByRole("button")).toHaveLength(4);
  });

  it("adds a severity to the selection", () => {
    const onChange = vi.fn();
    render(<SeverityFilter selected={[]} counts={counts} onChange={onChange} />);
    fireEvent.click(screen.getByRole("button", { name: /high 1/i }));
    expect(onChange).toHaveBeenCalledWith(["high"]);
  });

  it("removes an active severity and clears all", () => {
    const onChange = vi.fn();
    render(<SeverityFilter selected={["critical", "low"]} counts={counts} onChange={onChange} />);
    fireEvent.click(screen.getByRole("button", { name: /critical 2/i }));
    expect(onChange).toHaveBeenCalledWith(["low"]);
    fireEvent.click(screen.getByRole("button", { name: "Clear" }));
    expect(onChange).toHaveBeenLastCalledWith([]);
  });

  it("marks selected chips as pressed", () => {
    render(<SeverityFilter selected={["high"]} counts={counts} onChange={() => undefined} />);
    const high = screen.getByRole("button", { name: /high 1/i });
    expect(high.getAttribute("aria-pressed")).toBe("true");
  });
});
