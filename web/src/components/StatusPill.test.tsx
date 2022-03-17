import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { StatusPill } from "./StatusPill";

describe("StatusPill", () => {
  it("announces the live stream status", () => {
    render(<StatusPill status="live" />);
    const status = screen.getByRole("status");
    expect(status.textContent).toContain("Live");
    expect(status.getAttribute("aria-live")).toBe("polite");
  });

  it("announces reconnecting and offline states", () => {
    const { rerender } = render(<StatusPill status="reconnecting" />);
    expect(screen.getByRole("status").textContent).toContain("Reconnecting");
    rerender(<StatusPill status="offline" />);
    expect(screen.getByRole("status").textContent).toContain("Offline");
  });
});
