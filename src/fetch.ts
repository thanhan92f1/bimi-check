import type { Fetcher } from "./types.js";

export interface FetchedBody {
  /** Final URL after redirects (falls back to the requested URL). */
  url: string;
  status: number;
  contentType?: string;
  body: Uint8Array;
  /** True when the body was larger than the limit and reading stopped early. */
  truncated: boolean;
}

/**
 * Fetches a URL and reads at most `maxBytes` of its body, so a hostile or
 * misconfigured server cannot make the checker download unbounded data.
 */
export async function fetchLimited(
  fetcher: Fetcher,
  url: string,
  options: { maxBytes: number; timeoutMs: number; accept: string },
): Promise<FetchedBody> {
  const response = await fetcher(url, {
    redirect: "follow",
    signal: AbortSignal.timeout(options.timeoutMs),
    headers: { accept: options.accept, "user-agent": "bimi-check" },
  });
  const result: FetchedBody = {
    url: response.url !== "" ? response.url : url,
    status: response.status,
    body: new Uint8Array(0),
    truncated: false,
  };
  const contentType = response.headers.get("content-type");
  if (contentType !== null) result.contentType = contentType;

  const declared = Number(response.headers.get("content-length") ?? NaN);
  if (Number.isFinite(declared) && declared > options.maxBytes) {
    await response.body?.cancel();
    result.truncated = true;
    return result;
  }
  if (response.body === null) {
    return result;
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > options.maxBytes) {
      result.truncated = true;
      await reader.cancel();
      break;
    }
    chunks.push(value);
  }
  const body = new Uint8Array(Math.min(total, options.maxBytes));
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  result.body = result.truncated ? body.subarray(0, offset) : body;
  return result;
}

/** Returns the media type of a Content-Type header, lower-cased, without parameters. */
export function mediaType(contentType: string | undefined): string | undefined {
  if (contentType === undefined) return undefined;
  const type = contentType.split(";")[0]?.trim().toLowerCase();
  return type === "" ? undefined : type;
}
