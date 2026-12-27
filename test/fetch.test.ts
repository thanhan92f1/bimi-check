import { describe, expect, it } from "vitest";
import { fetchLimited, mediaType } from "../src/fetch.js";

const opts = { maxBytes: 10, timeoutMs: 1000, accept: "*/*" };

describe("fetchLimited", () => {
  it("reads small bodies completely", async () => {
    const result = await fetchLimited(
      async () => new Response("hello", { headers: { "content-type": "text/plain" } }),
      "https://example.com/a",
      opts,
    );
    expect(new TextDecoder().decode(result.body)).toBe("hello");
    expect(result).toMatchObject({
      url: "https://example.com/a",
      status: 200,
      contentType: "text/plain",
      truncated: false,
    });
  });

  it("stops reading past the limit", async () => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(6));
        controller.enqueue(new Uint8Array(6));
        controller.enqueue(new Uint8Array(6));
        controller.close();
      },
    });
    const result = await fetchLimited(
      async () => new Response(stream),
      "https://example.com/a",
      opts,
    );
    expect(result.truncated).toBe(true);
    expect(result.body.byteLength).toBe(6);
  });

  it("trusts a large Content-Length without reading", async () => {
    const result = await fetchLimited(
      async () => new Response("x", { headers: { "content-length": "999" } }),
      "https://example.com/a",
      opts,
    );
    expect(result.truncated).toBe(true);
    expect(result.body.byteLength).toBe(0);
  });

  it("handles empty bodies", async () => {
    const result = await fetchLimited(
      async () => new Response(null, { status: 204 }),
      "https://example.com/a",
      opts,
    );
    expect(result.status).toBe(204);
    expect(result.body.byteLength).toBe(0);
  });

  it("sends an Accept header and a timeout signal", async () => {
    let seen: RequestInit | undefined;
    await fetchLimited(
      async (_url, init) => {
        seen = init;
        return new Response("");
      },
      "https://example.com/a",
      { ...opts, accept: "image/svg+xml" },
    );
    expect(seen?.headers).toMatchObject({ accept: "image/svg+xml" });
    expect(seen?.signal).toBeInstanceOf(AbortSignal);
  });
});

describe("mediaType", () => {
  it("strips parameters and lower-cases", () => {
    expect(mediaType("Image/SVG+XML; charset=utf-8")).toBe("image/svg+xml");
    expect(mediaType(undefined)).toBeUndefined();
    expect(mediaType("")).toBeUndefined();
  });
});
