/**
 * In-memory rate limiter for /api/* (v0.3).
 *
 * Uses `rate-limiter-flexible`'s in-memory backend — single-instance
 * self-hosted, so we don't need a distributed store. The limiter is
 * keyed by client IP (see `clientIp`): the first untrusted address
 * when walking from the socket peer back through `X-Forwarded-For`,
 * with the trusted proxies configured by `TRUSTED_PROXIES`.
 *
 * Defaults: 100 req/min per IP. Configurable via
 * `RATE_LIMIT_PER_MINUTE` env var. The /health/* and /metrics paths
 * are excluded — healthchecks and Prometheus scrapes can be much
 * more frequent than user-driven API traffic and would otherwise
 * trigger 429s.
 *
 * v0.4: also bumps two Prometheus counters for the Grafana dashboard:
 *   - `sslert_rate_limit_hits_total{path}` on every 429
 *   - `sslert_http_requests_total{method, path, status}` on every
 *     request that gets through (and on 429, with status="429" so the
 *     dashboard's "top error endpoints" panel catches rate-limited
 *     routes).
 */
import type { Context, MiddlewareHandler } from "hono";
import { getConnInfo } from "@hono/node-server/conninfo";
import { BlockList, isIP, isIPv6 } from "node:net";
import { RateLimiterMemory } from "rate-limiter-flexible";
import { logger } from "../services/logger.js";
import {
  httpRequestDurationSeconds,
  httpRequestsTotal,
  rateLimitHitsTotal,
} from "../lib/metrics.js";

const DEFAULT_RPM = 100;

/**
 * Singleton limiter. `rate-limiter-flexible` is designed to be
 * process-shared — one instance per process, never per-request.
 */
let limiter: RateLimiterMemory | null = null;

function getLimiter(): RateLimiterMemory {
  if (limiter) return limiter;
  const points = parseInt(process.env.RATE_LIMIT_PER_MINUTE ?? `${DEFAULT_RPM}`, 10) || DEFAULT_RPM;
  limiter = new RateLimiterMemory({
    points,
    duration: 60,
  });
  return limiter;
}

/**
 * Reset the singleton — used by tests that want a fresh per-test
 * limiter. Not exported via the API.
 */
export function __resetRateLimiterForTests(): void {
  limiter = null;
}

/**
 * Trusted reverse proxies, from `TRUSTED_PROXIES` (comma-separated):
 * `loopback`, `private` (RFC 1918 + ULA + CGNAT-free link-local), single
 * IPs, or CIDRs (`10.1.0.0/16`, `fd00::/8`). Default `loopback,private`
 * fits both bundled deployments: nginx in the same container (loopback)
 * and nginx on the compose network (private). Set it to `loopback` (or
 * an explicit list) when the API port is reachable from untrusted
 * private networks.
 */
function buildTrustedProxies(spec: string): BlockList {
  const list = new BlockList();
  for (const raw of spec.split(",")) {
    const token = raw.trim().toLowerCase();
    if (!token) continue;
    if (token === "loopback") {
      list.addSubnet("127.0.0.0", 8, "ipv4");
      list.addAddress("::1", "ipv6");
    } else if (token === "private") {
      list.addSubnet("10.0.0.0", 8, "ipv4");
      list.addSubnet("172.16.0.0", 12, "ipv4");
      list.addSubnet("192.168.0.0", 16, "ipv4");
      list.addSubnet("fc00::", 7, "ipv6");
    } else if (token.includes("/")) {
      const [addr, bits] = token.split("/");
      const type = isIPv6(addr!) ? "ipv6" : "ipv4";
      if (isIP(addr!)) list.addSubnet(addr!, Number(bits), type);
    } else if (isIP(token)) {
      list.addAddress(token, isIPv6(token) ? "ipv6" : "ipv4");
    } else {
      logger.warn({ token }, "TRUSTED_PROXIES: ignoring unrecognised entry");
    }
  }
  return list;
}

let trusted: { spec: string; list: BlockList } | null = null;
function isTrustedProxy(addr: string): boolean {
  const spec = process.env.TRUSTED_PROXIES ?? "loopback,private";
  if (!trusted || trusted.spec !== spec) trusted = { spec, list: buildTrustedProxies(spec) };
  const a = addr.replace(/^::ffff:/i, "");
  if (!isIP(a)) return false;
  return trusted.list.check(a, isIPv6(a) ? "ipv6" : "ipv4");
}

/**
 * Extract the client IP used as the rate-limit key.
 *
 * Start from the socket peer and walk `X-Forwarded-For` from the RIGHT,
 * skipping trusted proxies: each proxy appends the address it received
 * the request from, so the first untrusted hop is the real client. Any
 * values a client prepends itself sit to the left of that hop and are
 * never reached. (The leftmost-entry approach let a client choose its
 * own key and bypass the limit.)
 *
 * Without socket info (`app.request()` in tests) the walk starts as if
 * the peer were a trusted proxy.
 */
export function clientIp(c: Context): string {
  let peer: string | undefined;
  try {
    peer = getConnInfo(c).remote.address;
  } catch {
    peer = undefined;
  }
  if (peer && !isTrustedProxy(peer)) return peer;

  const hops = (c.req.header("x-forwarded-for") ?? "")
    .split(",")
    .map((h) => h.trim())
    .filter(Boolean);
  let candidate: string | undefined;
  for (let i = hops.length - 1; i >= 0; i--) {
    candidate = hops[i];
    if (!isTrustedProxy(candidate!)) return candidate!;
  }
  // Every hop was trusted (or there was no XFF): use the leftmost known
  // address, then X-Real-IP, then the peer.
  return candidate || c.req.header("x-real-ip")?.trim() || peer || "unknown";
}

/**
 * Use the route's matched path template (e.g. "/api/domains/:id") as
 * the `path` label, not the literal URL. This is what the Grafana
 * dashboard's "top 10 error endpoints" panel expects — it groups all
 * `/api/domains/42` and `/api/domains/7` calls into a single series
 * `/api/domains/:id` so cardinality stays bounded.
 *
 * Hono exposes the matched route at `c.req.routePath` — but only once
 * routing has run, so this must be read AFTER `await next()` (before
 * it, it is this middleware's own pattern, `/api/*`). Unmatched
 * requests keep `/api/*`, which is bounded. For 429s (handler never
 * ran) we bucket the literal path to its first two segments.
 */
function routeLabel(c: Context): string {
  const rp = c.req.routePath;
  return rp && rp.length > 0 ? rp : bucketedPath(c);
}

function bucketedPath(c: Context): string {
  const segs = c.req.path.split("/").filter(Boolean);
  if (segs.length <= 2) return c.req.path;
  return "/" + segs.slice(0, 2).join("/") + "/*";
}

/**
 * Returns a Hono middleware that consumes one token from the per-IP
 * bucket and returns 429 with `Retry-After` when exhausted.
 *
 * The middleware is mounted on /api/* — /health and /metrics are
 * registered before this middleware in `index.ts`, so they are
 * automatically excluded.
 */
export function createRateLimitMiddleware(): MiddlewareHandler {
  return async (c, next) => {
    const start = process.hrtime.bigint();
    // AUTH_DISABLED dev mode is a special case; we still rate-limit
    // to keep dev behaviour close to prod.
    const ip = clientIp(c);
    const method = c.req.method;
    try {
      await getLimiter().consume(ip, 1);
    } catch (rej) {
      // rate-limiter-flexible rejects with a `RateLimiterRes` object
      // containing `msBeforeNext`. Map to HTTP 429 + Retry-After.
      const msBeforeNext =
        typeof rej === "object" && rej !== null && "msBeforeNext" in rej
          ? Number((rej as { msBeforeNext: number }).msBeforeNext)
          : 60_000;
      const retryAfterSec = Math.max(1, Math.ceil(msBeforeNext / 1000));
      logger.warn({ ip, path: c.req.path, retryAfterSec }, "rate limit exceeded");
      c.header("Retry-After", String(retryAfterSec));
      const path = bucketedPath(c);
      rateLimitHitsTotal.inc({ path });
      httpRequestsTotal.inc({ method, path, status: "429" });
      return c.json(
        { error: "Too many requests", retryAfter: retryAfterSec },
        429
      );
    }
    let status = 500;
    try {
      await next();
      status = c.res?.status ?? 200;
    } finally {
      // Recorded after the handler so both the real status code and the
      // matched route template are known.
      const path = routeLabel(c);
      httpRequestsTotal.inc({ method, path, status: String(status) });
      const elapsedSec = Number(process.hrtime.bigint() - start) / 1e9;
      httpRequestDurationSeconds.observe(
        { result: status >= 500 ? "error" : status >= 400 ? "client_error" : "ok", method },
        elapsedSec
      );
    }
  };
}
