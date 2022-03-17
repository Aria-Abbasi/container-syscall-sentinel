import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { TokenGate } from "./TokenGate";

describe("TokenGate", () => {
  it("requires a non-empty token before connecting", () => {
    const onSubmit = vi.fn();
    render(<TokenGate error={null} onSubmit={onSubmit} />);
    const button = screen.getByRole("button", { name: "Connect" }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("API bearer token"), {
      target: { value: "supersecret-token" }
    });
    expect(button.disabled).toBe(false);
    fireEvent.click(button);
    expect(onSubmit).toHaveBeenCalledWith("supersecret-token");
  });

  it("trims whitespace and explains header-only transport", () => {
    const onSubmit = vi.fn();
    render(<TokenGate error={null} onSubmit={onSubmit} />);
    fireEvent.change(screen.getByLabelText("API bearer token"), {
      target: { value: "  token-with-spaces  " }
    });
    fireEvent.click(screen.getByRole("button", { name: "Connect" }));
    expect(onSubmit).toHaveBeenCalledWith("token-with-spaces");
    expect(screen.getByText(/never in a URL/i)).toBeTruthy();
  });

  it("renders an authentication error", () => {
    render(<TokenGate error="a valid bearer token is required" onSubmit={() => undefined} />);
    expect(screen.getByRole("alert").textContent).toContain("bearer token is required");
  });
});
