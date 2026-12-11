/**
 * Webhook-style URL validator. Closes H-1 (port/channel URL hardening).
 *
 * Alert channels (webhook, slack, ntfy) accept a URL we will POST to. The
 * URL must be public https (loopback http is allowed for dev/test) and
 * must not resolve to a private/loopback/link-local address. The same
 * guard powers the channel senders so the SSRF check runs at send time
 * (DNS-rebinding defence).
 */
import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import { Agent, fetch as undiciFetch, type RequestInit, type Response } from "undici";
import { isPrivateAddress, isPrivateIPv4, isPrivateIPv6 } from "./ssrf-guard.js";

export interface UrlGuardResult {
  ok: boolean;
  error?: string;
}

const isLoopbackHostname = (h: string): boolean =>
  h === "localhost" || h === "127.0.0.1" || h === "::1";

/**
 * Validate a webhook-style URL.
 *
 * Rules:
 * - Must parse as a URL.
 * - Protocol must be https, EXCEPT http://localhost or http://127.0.0.1
 *   is allowed (dev/test escape hatch — the same way most teams exercise
 *   webhook receivers locally).
 * - Hostname must not resolve to a private/loopback/link-local address,
 *   unless ALLOW_PRIVATE_HOSTS=1 is set (air-gapped deployments).
 */
export async function validateWebhookUrl(rawUrl: string): Promise<UrlGuardResult> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return { ok: false, error: "Invalid URL" };
  }

  if (url.protocol !== "https:" && url.protocol !== "http:") {
    return { ok: false, error: "URL must use https://" };
  }
  if (url.protocol === "http:" && !isLoopbackHostname(url.hostname)) {
    return { ok: false, error: "http:// is only allowed for localhost (dev/test)" };
  }

  if (process.env.ALLOW_PRIVATE_HOSTS !== "1") {
    if (await isPrivateAddress(url.hostname)) {
      return {
        ok: false,
        error: "URL hostname is private/loopback/link-local",
      };
    }
  }

  return { ok: true };
}

function privateAllowed(): boolean {
  return process.env.ALLOW_PRIVATE_HOSTS === "1";
}

function isPrivateResolved(addr: LookupAddress): boolean {
  return addr.family === 6 ? isPrivateIPv6(addr.address) : isPrivateIPv4(addr.address);
}

/**
 * `lookup` replacement used for the actual socket connect. It re-checks
 * every address the connection will use, so a hostname that resolved to
 * a public IP during `validateWebhookUrl` and to a private one a moment
 * later (DNS rebinding) is still refused.
 */
type LookupCallback = (
  err: NodeJS.ErrnoException | null,
  address: string | LookupAddress[],
  family?: number
) => void;

export function guardedLookup(
  hostname: string,
  options: { all?: boolean; family?: number } | number | LookupCallback,
  maybeCallback?: LookupCallback
): void {
  const callback = (typeof options === "function" ? options : maybeCallback) as LookupCallback;
  const opts = typeof options === "object" ? options : {};
  dnsLookup(hostname, { all: true, family: opts.family ?? 0 }, (err, addresses) => {
    if (err) return callback(err, opts.all ? [] : "", 0);
    if (!privateAllowed() && addresses.some(isPrivateResolved)) {
      const e: NodeJS.ErrnoException = new Error(
        `Refusing to connect to ${hostname}: resolves to a private/loopback/link-local address`
      );
      e.code = "ESSRF";
      return callback(e, opts.all ? [] : "", 0);
    }
    if (opts.all) return callback(null, addresses);
    const first = addresses[0];
    if (!first) {
      const e: NodeJS.ErrnoException = new Error(`No address for ${hostname}`);
      e.code = "ENOTFOUND";
      return callback(e, "", 0);
    }
    callback(null, first.address, first.family);
  });
}

let pinnedAgent: Agent | null = null;
function getPinnedAgent(): Agent {
  if (!pinnedAgent) {
    pinnedAgent = new Agent({ connect: { lookup: guardedLookup as never } });
  }
  return pinnedAgent;
}

/**
 * Fetch an operator-supplied URL (webhook / Slack / ntfy) safely:
 *
 * 1. `validateWebhookUrl` — scheme + private-address check.
 * 2. Connect through an agent whose DNS lookup re-applies the private
 *    address check (closes the check-then-connect DNS-rebinding gap).
 *    IP-literal hosts never hit `lookup`, but those were already fully
 *    checked in step 1.
 * 3. `redirect: "manual"` — a public URL answering `302 Location:
 *    http://169.254.169.254/` must not be followed. Redirects are
 *    reported as an error.
 */
export async function safeFetch(rawUrl: string, init: RequestInit = {}): Promise<Response> {
  const v = await validateWebhookUrl(rawUrl);
  if (!v.ok) throw new Error(v.error ?? "Invalid URL");
  const res = await undiciFetch(rawUrl, {
    ...init,
    redirect: "manual",
    dispatcher: getPinnedAgent(),
  });
  if (res.status >= 300 && res.status < 400) {
    await res.body?.cancel().catch(() => undefined);
    throw new Error(`Refusing to follow redirect (HTTP ${res.status})`);
  }
  return res;
}

/** Exposed for tests only. */
export const __guardedLookupForTests = guardedLookup;
