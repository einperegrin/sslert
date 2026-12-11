/**
 * Deterministic stand-in for `node:dns/promises` so unit tests never
 * depend on real DNS (CI sandboxes and offline laptops have none).
 *
 * Usage in a test file:
 *   vi.mock("node:dns/promises", () => import("../test/fake-dns.js"));
 */
const TABLE: Record<string, Array<{ address: string; family: 4 | 6 }>> = {
  localhost: [{ address: "127.0.0.1", family: 4 }],
};

/** Any `*.example.com`, `example.com` or `hooks.slack.com` → public TEST address. */
function resolveFake(host: string): Array<{ address: string; family: 4 | 6 }> | null {
  const h = host.toLowerCase();
  if (TABLE[h]) return TABLE[h]!;
  if (h === "example.com" || h.endsWith(".example.com") || h === "hooks.slack.com" || h === "ntfy.sh") {
    return [{ address: "93.184.215.14", family: 4 }];
  }
  if (h.endsWith(".internal") || h.endsWith(".local")) {
    return [{ address: "10.0.0.5", family: 4 }];
  }
  return null;
}

export async function lookup(
  host: string,
  opts?: { all?: boolean }
): Promise<unknown> {
  const res = resolveFake(host);
  if (!res) {
    const err: NodeJS.ErrnoException = new Error(`getaddrinfo ENOTFOUND ${host}`);
    err.code = "ENOTFOUND";
    throw err;
  }
  return opts?.all ? res : res[0];
}

export default { lookup };
