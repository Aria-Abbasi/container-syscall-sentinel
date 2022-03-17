import { describe, expect, it } from "vitest";

import { SseParser } from "./sse";

describe("SSE frame parser", () => {
  it("parses a complete alert frame", () => {
    const parser = new SseParser();
    const frames = parser.push('id: 42\nevent: alert\ndata: {"id":"42"}\n\n');
    expect(frames).toHaveLength(1);
    expect(frames[0].event).toBe("alert");
    expect(frames[0].id).toBe("42");
    expect(frames[0].data).toBe('{"id":"42"}');
    expect(parser.lastEventId).toBe("42");
  });

  it("buffers partial frames across chunks", () => {
    const parser = new SseParser();
    expect(parser.push("event: alert\nda")).toEqual([]);
    const frames = parser.push('ta: {"count":2}\n\n');
    expect(frames).toHaveLength(1);
    expect(frames[0].data).toBe('{"count":2}');
  });

  it("joins multi-line data fields", () => {
    const parser = new SseParser();
    const frames = parser.push("event: alert\ndata: line-one\ndata: line-two\n\n");
    expect(frames[0].data).toBe("line-one\nline-two");
  });

  it("ignores comment heartbeats", () => {
    const parser = new SseParser();
    expect(parser.push(": heartbeat 1\n\n")).toEqual([]);
    expect(parser.lastEventId).toBeUndefined();
  });

  it("keeps frame ids scoped to their own frame", () => {
    const parser = new SseParser();
    const frames = parser.push(
      "id: 7\nevent: alert\ndata: {}\n\nevent: heartbeat\ndata: {}\n\n"
    );
    expect(frames).toHaveLength(2);
    expect(frames[0].id).toBe("7");
    expect(frames[1].id).toBeUndefined();
    expect(parser.lastEventId).toBe("7");
  });

  it("supports CRLF framing", () => {
    const parser = new SseParser();
    const frames = parser.push("event: alert\r\ndata: {}\r\n\r\n");
    expect(frames).toHaveLength(1);
    expect(frames[0].event).toBe("alert");
    expect(frames[0].data).toBe("{}");
  });
});
