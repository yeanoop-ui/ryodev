/**
 * XHTTP Relay — Vercel Edge Runtime
 *
 * Design goals:
 *   1. Zero-copy stream passthrough  — body never buffered
 *   2. Full hop-by-hop header hygiene — both directions
 *   3. Stealth response normalization — no infrastructure leakage
 *   4. Deterministic client-IP forwarding
 *   5. Silent error surface — no proxy fingerprinting in responses
 *
 * Environment:
 *   TARGET_DOMAIN  — full origin URL, e.g. https://my-xray-backend.example.com
 */

export const config = { runtime: "edge" };

// ─── Config ──────────────────────────────────────────────────────────────────

const TARGET_BASE = (process.env.TARGET_DOMAIN ?? "").replace(/\/+$/, "");

// ─── Header Filter Sets ───────────────────────────────────────────────────────

/**
 * Hop-by-hop + proxy-revealing headers to strip from the INBOUND request
 * before forwarding upstream.
 *
 * RFC 7230 §6.1 mandates stripping hop-by-hop headers at each proxy hop.
 * Additional entries hide the Vercel/CDN origin from the upstream server.
 */
const REQ_STRIP = new Set([
  // RFC 7230 hop-by-hop
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  // Proxy identity
  "forwarded",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-forwarded-port",
  // Vercel / Cloudflare infrastructure headers — hidden from upstream
  "cf-connecting-ip",
  "cf-ipcountry",
  "cf-ray",
  "cf-visitor",
  "cdn-loop",
  "x-real-ip",          // handled explicitly below
  "x-forwarded-for",    // handled explicitly below
]);

/**
 * Headers to strip from the UPSTREAM response before returning to the client.
 *
 * These reveal backend infrastructure identity. A clean response looks like
 * it came directly from a first-party server.
 */
const RES_STRIP = new Set([
  // Generic proxy/CDN traces
  "server",
  "via",
  "x-cache",
  "x-cache-hits",
  "x-cache-status",
  "x-served-by",
  "x-timer",
  "x-powered-by",
  "x-request-id",
  "x-runtime",
  // AWS CloudFront
  "x-amz-cf-id",
  "x-amz-cf-pop",
  "x-amz-request-id",
  "x-amz-id-2",
  // GCP / GCS
  "x-goog-generation",
  "x-goog-metageneration",
  "x-goog-stored-content-encoding",
  "x-goog-stored-content-length",
  "x-goog-hash",
  // Fastly
  "fastly-restarts",
  "x-fastly-request-id",
  // Alt-Svc can advertise QUIC/HTTP3 endpoints — suppress
  "alt-svc",
]);

// ─── Handler ──────────────────────────────────────────────────────────────────

export default async function handler(req) {
  // Fail fast with an opaque 500 — do not reveal misconfiguration details.
  if (!TARGET_BASE) {
    return new Response(null, { status: 500 });
  }

  // ── URL Construction ────────────────────────────────────────────────────────
  //
  // Using the URL API is the only correct approach here. String slicing with
  // hardcoded offsets (e.g. indexOf("/", 8)) breaks on IPv6 hosts, non-default
  // ports, and query strings without a path.

  let targetUrl;
  try {
    const { pathname, search } = new URL(req.url);
    targetUrl = TARGET_BASE + pathname + search;
  } catch {
    // Malformed request URL — return opaque 400.
    return new Response(null, { status: 400 });
  }

  // ── Request Header Forwarding ───────────────────────────────────────────────
  //
  // Strategy:
  //   • Strip all hop-by-hop and infrastructure headers.
  //   • Strip all "x-vercel-*" headers (Vercel injects many of these).
  //   • Collect the real client IP from x-real-ip (preferred) or the first
  //     address in x-forwarded-for, then set a single clean x-forwarded-for.
  //
  // We do ONE pass over req.headers — no second iteration, no conditional
  // re-assignment races. clientIp resolution is done with explicit priority.

  const outReqHeaders = new Headers();

  // Resolve client IP with explicit priority: x-real-ip > first XFF entry.
  // Both are excluded from the general loop below.
  const rawRealIp = req.headers.get("x-real-ip");
  const rawXff    = req.headers.get("x-forwarded-for");

  const clientIp = rawRealIp?.trim()
    ?? rawXff?.split(",")[0]?.trim()
    ?? null;

  for (const [key, value] of req.headers) {
    // toLowerCase() is O(n) per key but unavoidable — Header names are
    // case-insensitive per RFC 7230. The Set lookup is O(1).
    if (REQ_STRIP.has(key) || key.startsWith("x-vercel-")) continue;
    outReqHeaders.set(key, value);
  }

  if (clientIp) {
    outReqHeaders.set("x-forwarded-for", clientIp);
  }

  // ── Upstream Fetch ──────────────────────────────────────────────────────────
  //
  // duplex: "half" is required by the Fetch spec when the request body is a
  // ReadableStream (which req.body is in edge runtimes). Without it, the
  // runtime will throw before even initiating the connection.
  //
  // redirect: "manual" — we pass Location headers through as-is rather than
  // following them internally. This preserves XHTTP session semantics and
  // avoids redirect loops between relay and upstream.

  const hasBody = req.method !== "GET" && req.method !== "HEAD";

  let upstream;
  try {
    upstream = await fetch(targetUrl, {
      method:   req.method,
      headers:  outReqHeaders,
      body:     hasBody ? req.body : undefined,
      // @ts-ignore — duplex is a non-standard but required Fetch extension
      duplex:   "half",
      redirect: "manual",
    });
  } catch {
    // Network-level error. Return opaque 502 — no body, no details.
    return new Response(null, { status: 502 });
  }

  // ── Response Header Forwarding ──────────────────────────────────────────────
  //
  // Strip every header that reveals backend infrastructure identity.
  // Anything left is passed through verbatim — including content-type,
  // content-length, cache-control, set-cookie, and all XHTTP-specific headers.

  const outResHeaders = new Headers();
  for (const [key, value] of upstream.headers) {
    if (RES_STRIP.has(key)) continue;
    outResHeaders.set(key, value);
  }

  // ── Stream Response ─────────────────────────────────────────────────────────
  //
  // Passing upstream.body directly — zero-copy passthrough.
  // The edge runtime pipes the ReadableStream straight to the client socket
  // without buffering the entire body in memory. This is critical for XHTTP
  // which uses long-lived chunked responses.

  return new Response(upstream.body, {
    status:     upstream.status,
    statusText: upstream.statusText,
    headers:    outResHeaders,
  });
}
