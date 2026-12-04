import worker from "./index";

const TEST_HOST = "elearning.ssi.com.vn";
const FAKE_ORIGIN_HOST = "127.0.0.1:18788";
const realFetch = globalThis.fetch;

// Test-only origin shim: requests that production would pass through to
// elearning.ssi.com.vn are redirected to the local fake origin instead.
globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
  const rawUrl = typeof input === "string" || input instanceof URL ? String(input) : input.url;
  const url = new URL(rawUrl);
  if (url.hostname === TEST_HOST) {
    url.protocol = "http:";
    url.host = FAKE_ORIGIN_HOST;
    if (typeof input === "string" || input instanceof URL) return realFetch(url.toString(), init);
    return realFetch(new Request(url.toString(), input), init);
  }
  return realFetch(input, init);
}) as typeof fetch;

export default {
  async fetch(request: Request, env: unknown, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    url.protocol = "https:";
    url.host = TEST_HOST;
    return worker.fetch(new Request(url.toString(), request), env as never, ctx);
  },
} satisfies ExportedHandler<never>;
