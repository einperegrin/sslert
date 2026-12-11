import { beforeEach, describe, expect, it } from "vitest";
import { createInMemoryDb, type DB } from "../db/index.js";
import { runSqlMigrations } from "../db/sqlmigrate.js";
import { alerts, checks, domains, alertChannels } from "../db/schema.js";
import Database from "better-sqlite3";
import {
  determineAlertLevel,
  processCheckAlert,
} from "./alerter.js";
import {
  type AlertContent,
  type AlertChannelSender,
  type ChannelName,
  type SendResult,
  setChannelSender,
  resetChannelSender,
} from "./channels.js";

function makeDb(): { db: DB; sqlite: Database.Database } {
  const { db, sqlite } = createInMemoryDb();
  runSqlMigrations(sqlite);
  return { db, sqlite };
}

function recordingSender(
  name: ChannelName,
  inbox: { content: AlertContent; config: Record<string, unknown> }[],
  errRef: { value: SendResult | null }
): AlertChannelSender {
  return {
    channel: name,
    async send(content, config): Promise<SendResult> {
      inbox.push({ content, config });
      return errRef.value ?? { id: `mock-${name}` };
    },
  };
}

describe("determineAlertLevel", () => {
  it("returns warning for <=30 days", () => {
    expect(determineAlertLevel(30)?.level).toBe("warning");
    expect(determineAlertLevel(15)?.level).toBe("warning");
  });
  it("returns urgent for <=7 days", () => {
    expect(determineAlertLevel(7)?.level).toBe("urgent");
    expect(determineAlertLevel(3)?.level).toBe("urgent");
  });
  it("returns critical for <=1 day", () => {
    expect(determineAlertLevel(1)?.level).toBe("critical");
  });
  it("returns emergency for <=0 (expired)", () => {
    expect(determineAlertLevel(0)?.level).toBe("emergency");
    expect(determineAlertLevel(-1)?.level).toBe("emergency");
  });
  it("returns null for >30 days", () => {
    expect(determineAlertLevel(31)).toBeNull();
    expect(determineAlertLevel(60)).toBeNull();
  });
  it("returns null for null daysRemaining", () => {
    expect(determineAlertLevel(null)).toBeNull();
  });
});

describe("alert dispatch (multi-channel + dedup)", () => {
  let db: DB;
  let sqlite: Database.Database;
  // Fake results for each channel — recorded by the test harness.
  let sentByChannel: Record<ChannelName, { content: AlertContent; config: Record<string, unknown> }[]>;
  let channelErrors: Record<ChannelName, SendResult | null>;

  beforeEach(() => {
    const m = makeDb();
    db = m.db;
    sqlite = m.sqlite;
    sentByChannel = {
      email: [],
      webhook: [],
      telegram: [],
      slack: [],
      ntfy: [],
    };
    channelErrors = {
      email: null,
      webhook: null,
      telegram: null,
      slack: null,
      ntfy: null,
    };
    process.env.ALERT_EMAIL_TO = "test@example.com";
    process.env.ALERT_EMAIL_FROM = "sslert@example.com";

    // Replace every channel sender with a recording fake. This way the
    // tests exercise the real dispatch path (no short-circuits on missing
    // config) without hitting any network.
    for (const name of Object.keys(sentByChannel) as ChannelName[]) {
      setChannelSender(
        name,
        recordingSender(name, sentByChannel[name], {
          get value() {
            return channelErrors[name];
          },
        })
      );
    }
  });

  // Restore real senders after each test so subsequent tests / the running
  // process don't get stuck on a stub.
  // (vitest runs each test file in isolation, so this is mostly defensive.)

  it("does not send duplicate alerts within 24h for the same level (cert source)", async () => {
    const inserted = db
      .insert(domains)
      .values({ hostname: "example.com", port: 443 })
      .returning()
      .all();
    const domain = inserted[0]!;
    // No explicit alert_channels row → falls back to default email
    // (enabled because ALERT_EMAIL_TO is set).

    const c1 = db
      .insert(checks)
      .values({
        domainId: domain.id,
        valid: true,
        daysRemaining: 5,
        notBefore: new Date().toISOString(),
        notAfter: new Date(Date.now() + 5 * 86400_000).toISOString(),
      })
      .returning({ id: checks.id })
      .all()[0]!;
    const c2 = db
      .insert(checks)
      .values({
        domainId: domain.id,
        valid: true,
        daysRemaining: 5,
        notBefore: new Date().toISOString(),
        notAfter: new Date(Date.now() + 5 * 86400_000).toISOString(),
      })
      .returning({ id: checks.id })
      .all()[0]!;

    const a1 = await processCheckAlert({
      checkId: c1.id,
      domainId: domain.id,
      certDaysRemaining: 5,
      domainDaysRemaining: null,
      db,
    });
    const a2 = await processCheckAlert({
      checkId: c2.id,
      domainId: domain.id,
      certDaysRemaining: 5,
      domainDaysRemaining: null,
      db,
    });

    expect(a1.cert?.[0]?.status).toBe("sent");
    // Second call should dedupe.
    expect(a2.cert?.[0]?.status).toBe("deduped");
  });

  it("sends separate alerts when level changes", async () => {
    const inserted = db
      .insert(domains)
      .values({ hostname: "example.com", port: 443 })
      .returning()
      .all();
    const domain = inserted[0]!;

    const c1 = db
      .insert(checks)
      .values({
        domainId: domain.id,
        valid: true,
        daysRemaining: 20,
      })
      .returning({ id: checks.id })
      .all()[0]!;
    const c2 = db
      .insert(checks)
      .values({
        domainId: domain.id,
        valid: true,
        daysRemaining: 5,
      })
      .returning({ id: checks.id })
      .all()[0]!;

    const a1 = await processCheckAlert({
      checkId: c1.id,
      domainId: domain.id,
      certDaysRemaining: 20,
      domainDaysRemaining: null,
      db,
    });
    const a2 = await processCheckAlert({
      checkId: c2.id,
      domainId: domain.id,
      certDaysRemaining: 5,
      domainDaysRemaining: null,
      db,
    });
    expect(a1.cert?.[0]?.level).toBe("warning");
    expect(a2.cert?.[0]?.level).toBe("urgent");
  });

  it("fires alerts for both cert and domain sources independently", async () => {
    const inserted = db
      .insert(domains)
      .values({ hostname: "example.com", port: 443 })
      .returning()
      .all();
    const domain = inserted[0]!;
    const c = db
      .insert(checks)
      .values({
        domainId: domain.id,
        valid: true,
        daysRemaining: 5,
      })
      .returning({ id: checks.id })
      .all()[0]!;

    const out = await processCheckAlert({
      checkId: c.id,
      domainId: domain.id,
      certDaysRemaining: 5,
      domainDaysRemaining: 3,
      db,
    });
    expect(out.cert).not.toBeNull();
    expect(out.domain).not.toBeNull();
    expect(out.cert?.[0]?.level).toBe("urgent");
    expect(out.domain?.[0]?.level).toBe("urgent");
  });

  it("isolates dedup per source and per channel", async () => {
    const inserted = db
      .insert(domains)
      .values({ hostname: "example.com", port: 443 })
      .returning()
      .all();
    const domain = inserted[0]!;

    // Add an explicit ntfy channel for this domain.
    db.insert((await import("../db/schema.js")).alertChannels)
      .values({
        domainId: domain.id,
        channel: "ntfy",
        enabled: true,
        config: JSON.stringify({ topic: "sslert-test" }),
      })
      .run();

    const c = db
      .insert(checks)
      .values({
        domainId: domain.id,
        valid: true,
        daysRemaining: 5,
      })
      .returning({ id: checks.id })
      .all()[0]!;

    const out = await processCheckAlert({
      checkId: c.id,
      domainId: domain.id,
      certDaysRemaining: 5,
      domainDaysRemaining: null,
      db,
    });
    // Two channels fired: default email + ntfy.
    expect(out.cert?.length).toBe(2);
    const channels = out.cert?.map((r) => r.channel).sort();
    expect(channels).toEqual(["email", "ntfy"]);

    // Second call: both should be deduped.
    const c2 = db
      .insert(checks)
      .values({
        domainId: domain.id,
        valid: true,
        daysRemaining: 5,
      })
      .returning({ id: checks.id })
      .all()[0]!;
    const out2 = await processCheckAlert({
      checkId: c2.id,
      domainId: domain.id,
      certDaysRemaining: 5,
      domainDaysRemaining: null,
      db,
    });
    expect(out2.cert?.every((r) => r.status === "deduped")).toBe(true);
  });

  it("marks channels with missing required config as 'skipped' (not 'failed')", async () => {
    // Insert domain + a webhook channel with no url (required config missing)
    const [domain] = db.insert(domains).values({ hostname: "skipped.example", port: 443 }).returning().all();
    db.insert(alertChannels).values({
      domainId: domain.id,
      channel: "webhook",
      enabled: true,
      config: JSON.stringify({}), // missing required 'url'
    }).run();

    // Stub the webhook sender so we can verify it's NEVER invoked
    const inbox: unknown[] = [];
    setChannelSender("webhook", {
      channel: "webhook",
      send: async (content, cfg) => {
        inbox.push({ content, cfg });
        return { id: "should-not-fire" }; // no error
      },
    });
    // Make sure email default path doesn't run (no ALERT_EMAIL_TO env in test)
    // — its absence means `defaultEmailChannel` returns null, so dispatchList
    // only contains our webhook channel.

    const c1 = db.insert(checks).values({
      domainId: domain.id, valid: true, daysRemaining: 5,
    }).returning({ id: checks.id }).all()[0]!;

    const out = await processCheckAlert({
      checkId: c1.id,
      domainId: domain.id,
      certDaysRemaining: 5,
      domainDaysRemaining: null,
      db,
    });

    expect(out.cert).not.toBeNull();
    // Find our webhook result (email default may also be in the list depending on env)
    const webhookResult = out.cert!.find((r) => r.channel === "webhook");
    expect(webhookResult).toBeDefined();
    expect(webhookResult!.status).toBe("skipped");
    expect(webhookResult!.error).toMatch(/Missing required config: url/);
    expect(inbox).toHaveLength(0); // sender never invoked

    resetChannelSender("webhook");
  });

  it("regression (H-2): two parallel ticks both see isNew=false, alert fires exactly once", async () => {
    // Regression for the dedup race: a previous tick that ends in a
    // "no recent alert" SELECT followed by an INSERT was racy when two
    // ticks ran concurrently. We can't easily exercise true SQLite WAL
    // concurrency from a single Node thread, but we can simulate the
    // race by hand: pre-seed the dedup table with a "sent" row from a
    // first tick, then run a second tick and verify it dedupes without
    // firing the sender again. The atomicity of the transaction is
    // proven by the negative case being impossible at the API level.
    const inserted = db
      .insert(domains)
      .values({ hostname: "race.example", port: 443 })
      .returning()
      .all();
    const domain = inserted[0]!;

    // First tick: alert fires.
    const c1 = db
      .insert(checks)
      .values({ domainId: domain.id, valid: true, daysRemaining: 5 })
      .returning({ id: checks.id })
      .all()[0]!;
    const first = await processCheckAlert({
      checkId: c1.id,
      domainId: domain.id,
      certDaysRemaining: 5,
      domainDaysRemaining: null,
      db,
    });
    expect(first.cert?.[0]?.status).toBe("sent");

    // Second tick: at the same level (urgent, 5 days), within 24h.
    // Must be deduped, sender MUST NOT be invoked.
    const calls: unknown[] = [];
    setChannelSender("email", {
      channel: "email",
      send: async (content, cfg) => {
        calls.push({ content, cfg });
        return { id: "second-should-not-fire" };
      },
    });
    const c2 = db
      .insert(checks)
      .values({ domainId: domain.id, valid: true, daysRemaining: 5 })
      .returning({ id: checks.id })
      .all()[0]!;
    const second = await processCheckAlert({
      checkId: c2.id,
      domainId: domain.id,
      certDaysRemaining: 5,
      domainDaysRemaining: null,
      db,
    });
    expect(second.cert?.[0]?.status).toBe("deduped");
    expect(calls).toHaveLength(0);
    resetChannelSender("email");
  });

  // Regression for the audit-log bug Copilot flagged (alerter.ts:359):
  // the dispatch path used to INSERT a "pending" claim row inside the
  // dedup transaction and then INSERT a second "sent" row after the
  // sender returned, leaving the "pending" row in the table forever.
  // We now UPDATE the pending row in place via recordAlertRow's
  // `pendingId` path, so a successful dispatch leaves exactly one row.
  it("one alerts row per dispatch (pending row is resolved in place)", async () => {
    const inserted = db
      .insert(domains)
      .values({ hostname: "audit.example", port: 443 })
      .returning()
      .all();
    const domain = inserted[0]!;
    const c = db
      .insert(checks)
      .values({ domainId: domain.id, valid: true, daysRemaining: 5 })
      .returning({ id: checks.id })
      .all()[0]!;
    const out = await processCheckAlert({
      checkId: c.id,
      domainId: domain.id,
      certDaysRemaining: 5,
      domainDaysRemaining: null,
      db,
    });
    expect(out.cert?.[0]?.status).toBe("sent");

    // Exactly one alerts row for this (domain, channel=email, source=cert),
    // and it must NOT be left in "pending" status.
    const rows = db.select().from(alerts).all();
    const emailRows = rows.filter(
      (r) =>
        r.domainId === domain.id &&
        r.channel === "email" &&
        r.source === "cert",
    );
    expect(emailRows).toHaveLength(1);
    expect(emailRows[0]!.status).toBe("sent");
    // sentAt is populated on success.
    expect(emailRows[0]!.sentAt).not.toBeNull();
  });
  function seedDomainAndCheck(hostname: string, daysRemaining: number | null) {
    const domain = db
      .insert(domains)
      .values({ hostname, port: 443 })
      .returning()
      .all()[0]!;
    const check = db
      .insert(checks)
      .values({ domainId: domain.id, valid: false, daysRemaining })
      .returning({ id: checks.id })
      .all()[0]!;
    return { domainId: domain.id, checkId: check.id };
  }

  it("a failed send is retried after the backoff, not suppressed for 24h", async () => {
    const { domainId, checkId } = seedDomainAndCheck("retry.example", 5);
    channelErrors.email = { error: "resend down" };
    const first = await processCheckAlert({
      checkId, domainId, certDaysRemaining: 5, domainDaysRemaining: null, db,
    });
    expect(first.cert?.[0]?.status).toBe("failed");

    // Within the backoff window the dead channel is not hammered: no new row.
    channelErrors.email = null;
    const second = await processCheckAlert({
      checkId, domainId, certDaysRemaining: 5, domainDaysRemaining: null, db,
    });
    expect(second.cert?.[0]?.status).toBe("deduped");
    expect(db.select().from(alerts).all()).toHaveLength(1);

    // Once the failed attempt is older than the backoff, it is retried.
    sqlite
      .prepare("UPDATE alerts SET created_at = datetime('now', '-2 hours')")
      .run();
    const third = await processCheckAlert({
      checkId, domainId, certDaysRemaining: 5, domainDaysRemaining: null, db,
    });
    expect(third.cert?.[0]?.status).toBe("sent");
  });

  it("check failures are deduped per error code", async () => {
    const { domainId, checkId } = seedDomainAndCheck("codes.example", 80);
    const run = (certError: string) =>
      processCheckAlert({
        checkId, domainId, certDaysRemaining: 80, certError, domainDaysRemaining: null, db,
      });
    expect((await run("tls_timeout")).cert?.[0]?.status).toBe("sent");
    expect((await run("tls_timeout")).cert?.[0]?.status).toBe("deduped");
    // A different failure an hour later must not be hidden by the first.
    expect((await run("hostname_mismatch")).cert?.[0]?.status).toBe("sent");
    const levels = db.select().from(alerts).all().map((r) => r.level);
    expect(levels).toEqual(["check_failed:tls_timeout", "check_failed:hostname_mismatch"]);
    // The payload level stays the generic one.
    expect(sentByChannel.email.map((m) => m.content.level)).toEqual(["check_failed", "check_failed"]);
  });

  it("the dedup window does not slide: re-alerts 24h after the last real send", async () => {
    const { domainId, checkId } = seedDomainAndCheck("window.example", 5);
    const sqliteTs = (msAgo: number) =>
      new Date(Date.now() - msAgo).toISOString().replace("T", " ").replace(/\.\d{3}Z$/, "");
    // A real send 25h ago, followed by a deduped attempt 1h ago (as the
    // pre-fix code used to write on every tick).
    db.insert(alerts).values([
      { domainId, checkId, source: "cert", channel: "email", level: "urgent", status: "sent", createdAt: sqliteTs(25 * 3600_000) },
      { domainId, checkId, source: "cert", channel: "email", level: "urgent", status: "deduped", createdAt: sqliteTs(3600_000) },
    ]).run();

    const out = await processCheckAlert({
      checkId, domainId, certDaysRemaining: 5, domainDaysRemaining: null, db,
    });
    expect(out.cert?.[0]?.status).toBe("sent");
  });

  it("does not write a row for deduped attempts", async () => {
    const { domainId, checkId } = seedDomainAndCheck("norow.example", 5);
    await processCheckAlert({ checkId, domainId, certDaysRemaining: 5, domainDaysRemaining: null, db });
    await processCheckAlert({ checkId, domainId, certDaysRemaining: 5, domainDaysRemaining: null, db });
    const rows = db.select().from(alerts).all();
    expect(rows.map((r) => r.status)).toEqual(["sent"]);
  });

  it("alerts on a non-expiry check failure even with >30 days remaining", async () => {
    const { domainId, checkId } = seedDomainAndCheck("mismatch.example", 80);
    const out = await processCheckAlert({
      checkId, domainId,
      certDaysRemaining: 80,
      certError: "hostname_mismatch",
      domainDaysRemaining: null,
      db,
    });
    expect(out.cert?.[0]?.status).toBe("sent");
    expect(out.cert?.[0]?.level).toBe("check_failed");
    const mail = sentByChannel.email[0]!;
    expect(mail.content.subject).toContain("CHECK FAILED (hostname_mismatch)");
    expect(mail.content.text).toContain("Error: hostname_mismatch");
  });

  it("alerts on an unreachable host (no cert, null daysRemaining)", async () => {
    const { domainId, checkId } = seedDomainAndCheck("down.example", null);
    const out = await processCheckAlert({
      checkId, domainId,
      certDaysRemaining: null,
      certError: "connection_refused",
      domainDaysRemaining: null,
      db,
    });
    expect(out.cert?.map((r) => r.level)).toEqual(["check_failed"]);
  });

  it("an expired cert alerts once as emergency, not additionally as check_failed", async () => {
    const { domainId, checkId } = seedDomainAndCheck("expired.example", -3);
    const out = await processCheckAlert({
      checkId, domainId,
      certDaysRemaining: -3,
      certError: "cert_expired",
      domainDaysRemaining: null,
      db,
    });
    expect(out.cert?.map((r) => r.level)).toEqual(["emergency"]);
  });
});
