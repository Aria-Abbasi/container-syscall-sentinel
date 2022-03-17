import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ErrorBoundary } from "./ErrorBoundary";

function Broken(): JSX.Element {
  throw new Error("component exploded");
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("ErrorBoundary", () => {
  it("renders children when nothing throws", () => {
    render(
      <ErrorBoundary>
        <p>healthy dashboard</p>
      </ErrorBoundary>
    );
    expect(screen.getByText("healthy dashboard")).toBeTruthy();
  });

  it("renders a recoverable crash screen", () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    render(
      <ErrorBoundary>
        <Broken />
      </ErrorBoundary>
    );
    expect(screen.getByRole("alert")).toBeTruthy();
    expect(screen.getByText("component exploded")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Reload dashboard" })).toBeTruthy();
  });
});
