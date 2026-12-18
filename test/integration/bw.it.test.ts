/**
 * End-to-end tests against a real Vaultwarden server and the real Bitwarden CLI.
 * Skipped unless BWMCP_IT_SERVER is set. See test/integration/README.md.
 */
import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ApprovalRouter, StaticChannel } from "../../src/approval/types.js";
import { WebChannel } from "../../src/approval/web.js";
import { AuditLog } from "../../src/audit/log.js";
import { Broker } from "../../src/broker.js";
import { parsePolicy } from "../../src/config.js";
import { callContext } from "../../src/context.js";
import { redact } from "../../src/redact.js";
import { makeUnlocker } from "../../src/unlock.js";
import { BwCliBackend, BwCliLock } from "../../src/vault/bwCli.js";
import { LockingVault } from "../../src/vault/locking.js";
import { VaultSession } from "../../src/vault/session.js";
import { registerAccount } from "./vaultwarden.js";

const SERVER = process.env.BWMCP_IT_SERVER;
const BW = process.env.BW_BINARY ?? "bw";
const PASSWORD = `it-master-${Math.random().toString(36).slice(2)} pw`;
const EMAIL = `it-${Date.now()}@example.com`;

describe.skipIf(!SERVER)("integration: real bw CLI against Vaultwarden", () => {
  let appDataDir: string;
  let pwFile: string;
  const logs: string[] = [];
  const log = (m: string) => logs.push(redact(m));
  let web: WebChannel;

  beforeAll(async () => {
    // The CLI talks to the test server directly; a corporate/sandbox proxy would get in the way.
    for (const k of Object.keys(process.env)) if (/^(https?|no|all)_proxy$/i.test(k)) delete process.env[k];
    appDataDir = mkdtempSync(join(tmpdir(), "bwmcp-it-"));
    const env = { ...process.env, BITWARDENCLI_APPDATA_DIR: appDataDir, BWMCP_IT_PW: PASSWORD };
    execFileSync(BW, ["config", "server", SERVER!, "--nointeraction"], { env, stdio: "ignore" });
    await registerAccount(SERVER!, EMAIL, PASSWORD);
    execFileSync(BW, ["login", EMAIL, "--passwordenv", "BWMCP_IT_PW", "--raw", "--nointeraction"], { env, stdio: "ignore" });
    execFileSync(BW, ["lock", "--nointeraction"], { env, stdio: "ignore" });
    pwFile = join(mkdtempSync(join(tmpdir(), "bwmcp-it-pw-")), "master");
    writeFileSync(pwFile, PASSWORD + "\n");
    chmodSync(pwFile, 0o600);
    web = new WebChannel({ host: "127.0.0.1", port: 0, openBrowser: false });
  }, 120_000);

  afterAll(async () => {
    await web?.stop();
  });

  function stack(opts: { idleLockMs?: number; maxUnlockedMs?: number } = {}) {
    const lock = new BwCliLock({ binary: BW, appDataDir }, log);
    const audit = new AuditLog(null);
    const events: string[] = [];
    const session = new VaultSession(lock, {
      idleLockMs: opts.idleLockMs ?? 0,
      maxUnlockedMs: opts.maxUnlockedMs ?? 0,
      retryCooldownMs: 0,
      log,
      onEvent: (e) => events.push(e.event),
    });
    const router = new ApprovalRouter([new StaticChannel(true)], 1000);
    session.setUnlocker(makeUnlocker({ mode: "password_file", passwordFile: pwFile, approval: "auto", router, web, timeoutMs: 5000, maxAttempts: 3, openBrowser: false, log }));
    const backend = new BwCliBackend({ binary: BW, appDataDir, session: () => lock.sessionKey() });
    const vault = new LockingVault(backend, session);
    return { lock, session, vault, events, audit, router };
  }

  it("reports setup state and rejects a wrong master password", async () => {
    const lock = new BwCliLock({ binary: BW, appDataDir });
    expect(await lock.setupState()).toBe("ready");
    expect(await lock.status(undefined)).toBe("locked");
    expect(await lock.unlock("definitely not it")).toBe(false);
    expect(lock.isUnlocked()).toBe(false);

    const fresh = new BwCliLock({ binary: BW, appDataDir: mkdtempSync(join(tmpdir(), "bwmcp-it-empty-")) });
    expect(await fresh.setupState()).toBe("needs_setup");
  }, 60_000);

  it("unlocks on demand, then create / search / read / TOTP / edit / delete work through the broker", async () => {
    const { vault, session, events } = stack();
    expect(session.isUnlocked()).toBe(false);
    const created = await vault.create({ name: "IT eBay", username: "seller@example.com", password: "ebay-secret-pw", uris: ["https://www.ebay.com/signin"], totp: "JBSWY3DPEHPK3PXP" });
    expect(session.isUnlocked()).toBe(true);
    expect(events).toEqual(["unlocked"]);

    const policy = parsePolicy(`
version: 1
scopes:
  - name: shopping
    match: { domains: [ebay.com] }
    fields: [username, password, totp]
    approval: auto
`);
    const broker = new Broker(policy, vault, new ApprovalRouter([new StaticChannel(false)], 1000), new AuditLog(null));
    const found = await broker.search({ domain: "ebay.com" });
    expect(found.results.map((r) => r.name)).toEqual(["IT eBay"]);
    const creds = await broker.requestCredentials({ item_ids: [created.id], fields: ["username", "password"], reason: "update listing" });
    expect(creds.items[0]).toMatchObject({ username: "seller@example.com", password: "ebay-secret-pw" });
    const totp = await broker.getTotp({ item_id: created.id, reason: "2FA" });
    expect(totp.code).toMatch(/^\d{6}$/);

    const updated = await vault.update(created.id, { name: "IT eBay (main)", totp: "steam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ" });
    const steam = await broker.getTotp({ item_id: created.id, reason: "Steam Guard" });
    expect(steam.code).toMatch(/^[23456789BCDFGHJKMNPQRTVWXY]{5}$/);
    expect(updated.name).toBe("IT eBay (main)");
    await vault.delete(created.id);
    expect(await vault.getSummary(created.id)).toMatchObject({ id: created.id }); // in trash, still fetchable by id
    await session.close();
  }, 120_000);

  it("auto-locks when idle (the old session key stops working) and re-unlocks on the next request", async () => {
    const { vault, session, lock, events } = stack({ idleLockMs: 1500 });
    await vault.search({ query: "anything" });
    const key = lock.sessionKey()!;
    expect(await lock.status(key)).toBe("unlocked");
    await new Promise((r) => setTimeout(r, 4000));
    expect(session.isUnlocked()).toBe(false);
    expect(await lock.status(key)).toBe("locked"); // `bw lock` invalidated it
    await vault.search({ query: "anything" });
    expect(session.isUnlocked()).toBe(true);
    expect(events).toEqual(["unlocked", "locked", "unlocked"]);
    await session.close();
  }, 120_000);

  it("recovers when someone locks the CLI behind the server's back", async () => {
    const { vault, session, lock, events } = stack();
    await vault.search({ query: "x" });
    execFileSync(BW, ["lock", "--nointeraction"], { env: { ...process.env, BITWARDENCLI_APPDATA_DIR: appDataDir, BW_SESSION: lock.sessionKey() }, stdio: "ignore" });
    await callContext.run({ tool: "search_logins" }, () => vault.search({ query: "x" }));
    expect(session.isUnlocked()).toBe(true);
    expect(events).toEqual(["unlocked", "locked", "unlocked"]);
    await session.close();
  }, 120_000);

  it("never writes the master password or session key to logs", async () => {
    const { vault, session, lock } = stack();
    await vault.search({ query: "x" });
    const key = lock.sessionKey()!;
    log(`debug: key=${key}`); // even if something tried to log the live session key, it's scrubbed
    await session.close();
    const all = logs.join("\n");
    expect(all).toContain("key=[redacted]");
    expect(all).not.toContain(PASSWORD);
    expect(all).not.toContain(key);
  }, 120_000);
});
