import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { makeAlert } from "../test/fixtures";
import { AlertFeed } from "./AlertFeed";

function renderFeed(overrides: Partial<Parameters<typeof AlertFeed>[0]> = {}) {
  const props = {
    alerts: [],
    loading: false,
    error: null,
    hasMore: false,
    loadingMore: false,
    onLoadMore: () => undefined,
    onRetry: () => undefined,
    ...overrides
  };
  return render(<AlertFeed {...props} />);
}

describe("AlertFeed", () => {
  it("renders alert details, severity, and aggregate count", () => {
    renderFeed({ alerts: [makeAlert({ count: 3 })] });
    expect(screen.getByText("bash executed in web-frontend: bash -i")).toBeTruthy();
    expect(screen.getByText("Interactive shell inside a web container")).toBeTruthy();
    expect(screen.getByText("high")).toBeTruthy();
    expect(screen.getByText("score 82")).toBeTruthy();
    expect(screen.getByText("x3")).toBeTruthy();
    expect(screen.getByText("web-frontend")).toBeTruthy();
  });

  it("shows an empty state when no alerts match", () => {
    renderFeed();
    expect(screen.getByText("No matching alerts")).toBeTruthy();
  });

  it("calls onLoadMore when older alerts are requested", () => {
    const onLoadMore = vi.fn();
    renderFeed({ alerts: [makeAlert()], hasMore: true, onLoadMore });
    fireEvent.click(screen.getByRole("button", { name: "Load older alerts" }));
    expect(onLoadMore).toHaveBeenCalledTimes(1);
  });

  it("disables the pager while older alerts load", () => {
    renderFeed({ alerts: [makeAlert()], hasMore: true, loadingMore: true });
    const button = screen.getByRole("button", { name: "Loading..." });
    expect((button as HTMLButtonElement).disabled).toBe(true);
  });

  it("renders a retry action for feed errors", () => {
    const onRetry = vi.fn();
    renderFeed({ error: "network down", onRetry });
    expect(screen.getByText("network down")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });
});
