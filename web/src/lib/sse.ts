export interface SseFrame {
  id?: string;
  event: string;
  data: string;
}

export class SseParser {
  private buffer = "";
  private eventName = "";
  private dataLines: string[] = [];
  private frameId: string | undefined;
  private lastId: string | undefined;

  constructor(lastId?: string) {
    this.lastId = lastId;
  }

  get lastEventId(): string | undefined {
    return this.lastId;
  }

  push(chunk: string): SseFrame[] {
    this.buffer += chunk;
    const frames: SseFrame[] = [];
    let newline = this.buffer.indexOf("\n");
    while (newline !== -1) {
      let line = this.buffer.slice(0, newline);
      this.buffer = this.buffer.slice(newline + 1);
      if (line.endsWith("\r")) {
        line = line.slice(0, -1);
      }
      const frame = this.consume(line);
      if (frame !== null) {
        frames.push(frame);
      }
      newline = this.buffer.indexOf("\n");
    }
    return frames;
  }

  private consume(line: string): SseFrame | null {
    if (line === "") {
      if (this.dataLines.length === 0 && this.eventName === "") {
        return null;
      }
      const frame: SseFrame = {
        event: this.eventName === "" ? "message" : this.eventName,
        data: this.dataLines.join("\n")
      };
      if (this.frameId !== undefined) {
        frame.id = this.frameId;
      }
      this.eventName = "";
      this.dataLines = [];
      this.frameId = undefined;
      return frame;
    }
    if (line.startsWith(":")) {
      return null;
    }
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) {
      value = value.slice(1);
    }
    if (field === "event") {
      this.eventName = value;
    } else if (field === "data") {
      this.dataLines.push(value);
    } else if (field === "id") {
      this.frameId = value;
      this.lastId = value;
    }
    return null;
  }
}
