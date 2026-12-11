import { mkdtempSync, readFileSync, statSync } from "node:fs";
import { request as httpRequest, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { parsePolicy } from "../src/config.js";
import { MAX_LOGIN_CHALLENGES, PasskeyAuth, PasskeyStore } from "../src/approval/passkeys.js";
import type { ApprovalRequest } from "../src/approval/types.js";
import { WebChannel } from "../src/approval/web.js";
import { SoftAuthenticator } from "./softAuthenticator.js";

const req = (id: string): ApprovalRequest => ({
  id,
  action: "Read login",
  tool: "request_credentials",
  agentReason: "need to sign in",
  policyReasons: ["scope is manual"],
  items: [{ id: "i", name: "GitHub", scope: "dev", domains: ["github.com"] }],
  createdAt: Date.now(),
});

async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  const port = (s.address() as AddressInfo).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

interface Res {
  status: number;
  cookies: Record<string, string>;
  body: any;
  location?: string;
}

/** Raw HTTP client so tests control Host and Origin exactly, like a browser behind a reverse proxy would send them. */
class Browser {
  cookies: Record<string, string> = {};
  constructor(
    private readonly port: number,
    readonly origin: string,
  ) {}

  call(method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<Res> {
    const cookie = Object.entries(this.cookies)
      .map(([k, v]) => `${k}=${v}`)
      .join("; ");
    const h: Record<string, string> = { host: new URL(this.origin).host, ...headers };
    if (cookie) h.cookie = cookie;
    if (method === "POST") {
      h["content-type"] = "application/json";
      if (!("x-bwmcp" in h)) h["x-bwmcp"] = "1";
      if (!("origin" in h)) h.origin = this.origin;
      if (h.origin === "") delete h.origin;
    }
    return new Promise((resolve, reject) => {
      const r = httpRequest({ host: "127.0.0.1", port: this.port, path, method, headers: h }, (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const set: Record<string, string> = {};
          for (const c of res.headers["set-cookie"] ?? []) {
            const [kv] = c.split(";");
            const i = kv.indexOf("=");
            set[kv.slice(0, i)] = kv.slice(i + 1);
            if (/Max-Age=0/.test(c)) delete this.cookies[kv.slice(0, i)];
            else this.cookies[kv.slice(0, i)] = kv.slice(i + 1);
          }
          const text = Buffer.concat(chunks).toString("utf8");
          let parsed: unknown = text;
          try {
            parsed = JSON.parse(text);
          } catch {}
          resolve({ status: res.statusCode!, cookies: set, body: parsed, location: res.headers.location });
        });
      });
      r.on("error", reject);
      r.end(body === undefined ? undefined : JSON.stringify(body));
    });
  }
}

let ch: WebChannel | null = null;
afterEach(async () => {
  await ch?.stop();
  ch = null;
});

async function setup(opts: { perApproval?: boolean; sessionIdleMs?: number; storePath?: string } = {}) {
  const port = await freePort();
  const origin = `http://localhost:${port}`;
  const store = new PasskeyStore(opts.storePath ?? null);
  const auth = new PasskeyAuth({ origin, store });
  const logs: string[] = [];
  ch = new WebChannel({
    host: "127.0.0.1",
    port,
    openBrowser: false,
    publicUrl: origin,
    log: (m) => logs.push(m),
    passkeys: { auth, perApproval: opts.perApproval ?? true, sessionIdleMs: opts.sessionIdleMs ?? 60_000, sessionMaxMs: 3_600_000 },
  });
  await ch.start();
  return { port, origin, store, logs, browser: new Browser(port, origin), key: new SoftAuthenticator(origin) };
}

async function enroll(b: Browser, key: SoftAuthenticator, enrollUrl: string) {
  const e = await b.call("GET", new URL(enrollUrl).pathname + new URL(enrollUrl).search);
  expect(e.status).toBe(303);
  const opts = await b.call("POST", "/api/register/options");
  expect(opts.status).toBe(200);
  expect(opts.body.authenticatorSelection.userVerification).toBe("required");
  const v = await b.call("POST", "/api/register/verify", { name: "test key", credential: key.register(opts.body) });
  expect(v.status).toBe(200);
  return v;
}

async function signIn(b: Browser, key: SoftAuthenticator) {
  const o = await b.call("POST", "/api/login/options");
  expect(o.status).toBe(200);
  return b.call("POST", "/api/login/verify", key.assert(o.body));
}

describe("approval page in public (passkey) mode", () => {
  it("enrolls the first passkey through the one-time link from the log", async () => {
    const { browser, key, store, logs } = await setup();
    const link = ch!.enrollUrl!;
    expect(logs.join("\n")).toContain(link);

    const state0 = await browser.call("GET", "/api/state");
    expect(state0.body).toMatchObject({ signedIn: false, canEnroll: false, passkeys: 0 });
    expect((await browser.call("GET", "/enroll?t=wrong")).status).toBe(403);

    const v = await enroll(browser, key, link);
    expect(v.cookies["__Host-bwmcp_s"]).toBeTruthy();
    expect(store.list()).toHaveLength(1);
    expect(store.list()[0].name).toBe("test key");
    expect((await browser.call("GET", "/api/state")).body).toMatchObject({ signedIn: true, passkeys: 1 });

    // The link is single use.
    expect(ch!.enrollUrl).toBeNull();
    const other = new Browser((browser as any).port, browser.origin);
    expect((await other.call("GET", new URL(link).pathname + new URL(link).search)).status).toBe(403);
  });

  it("disables the token link and requires the public Host and Origin", async () => {
    const { browser, port } = await setup();
    expect((await browser.call("GET", "/auth?t=anything")).status).toBe(401);
    expect((await browser.call("GET", "/api/pending")).status).toBe(401);
    const wrongHost = await browser.call("GET", "/", undefined, { host: `127.0.0.1:${port}` });
    expect(wrongHost.status).toBe(421);
    expect((await browser.call("POST", "/api/login/options", {}, { origin: "https://evil.example" })).status).toBe(403);
    expect((await browser.call("POST", "/api/login/options", {}, { origin: "" })).status).toBe(403);
    expect((await browser.call("POST", "/api/login/options", {}, { "x-bwmcp": "0" })).status).toBe(403);
  });

  it("signs in with a passkey and rejects replays, wrong origins and unverified users", async () => {
    const { browser, key, origin } = await setup();
    await enroll(browser, key, ch!.enrollUrl!);

    const fresh = new Browser((browser as any).port, origin);
    // Assertion made for a phishing origin is rejected.
    const o1 = await fresh.call("POST", "/api/login/options");
    expect((await fresh.call("POST", "/api/login/verify", key.assert(o1.body, "https://evil.example"))).status).toBe(403);

    const o2 = await fresh.call("POST", "/api/login/options");
    const good = key.assert(o2.body);
    const ok = await fresh.call("POST", "/api/login/verify", good);
    expect(ok.status).toBe(200);
    expect((await fresh.call("GET", "/api/pending")).status).toBe(200);

    // Same assertion again: the challenge was consumed.
    const replay = new Browser((browser as any).port, origin);
    replay.cookies = { ...fresh.cookies, "__Host-bwmcp_pre": "x" };
    delete replay.cookies["__Host-bwmcp_s"];
    expect((await replay.call("POST", "/api/login/verify", good)).status).toBe(403);

    // An unknown key (not enrolled) can't sign in.
    const stranger = new SoftAuthenticator(origin);
    const o3 = await fresh.call("POST", "/api/login/options");
    expect((await fresh.call("POST", "/api/login/verify", stranger.assert(o3.body))).status).toBe(403);
  });

  it("refuses passkeys that skip user verification", async () => {
    const { browser, key, origin } = await setup();
    await enroll(browser, key, ch!.enrollUrl!);
    // Same credential but the authenticator didn't verify the user (no biometric / PIN).
    const lazy = Object.assign(new SoftAuthenticator(origin, false), {});
    Object.assign(lazy, { credentialId: key.credentialId, privateKey: (key as any).privateKey, jwk: (key as any).jwk });
    const b = new Browser((browser as any).port, origin);
    const o = await b.call("POST", "/api/login/options");
    expect((await b.call("POST", "/api/login/verify", lazy.assert(o.body))).status).toBe(403);
  });

  it("needs a passkey assertion bound to the specific request to approve it", async () => {
    const { browser, key } = await setup();
    await enroll(browser, key, ch!.enrollUrl!);
    const p1 = ch!.request(req("r1"), 10_000);
    const p2 = ch!.request(req("r2"), 10_000);
    await new Promise((r) => setTimeout(r, 20));

    // A signed-in session alone isn't enough.
    expect((await browser.call("POST", "/api/decide", { id: "r1", approve: true })).status).toBe(403);

    // An assertion obtained for r2 can't approve r1.
    const forR2 = await browser.call("POST", "/api/approve/options", { id: "r2" });
    expect((await browser.call("POST", "/api/decide", { id: "r1", approve: true, assertion: key.assert(forR2.body) })).status).toBe(403);

    const forR1 = await browser.call("POST", "/api/approve/options", { id: "r1" });
    const ok = await browser.call("POST", "/api/decide", { id: "r1", approve: true, assertion: key.assert(forR1.body) });
    expect(ok.status).toBe(200);
    expect(await p1).toEqual({ approved: true, via: "web" });

    // Deny needs only the session.
    expect((await browser.call("POST", "/api/decide", { id: "r2", approve: false })).status).toBe(200);
    expect(await p2).toMatchObject({ approved: false, note: "user denied" });
  });

  it("can approve with just the session when per_approval is off", async () => {
    const { browser, key } = await setup({ perApproval: false });
    await enroll(browser, key, ch!.enrollUrl!);
    const p = ch!.request(req("r1"), 10_000);
    await new Promise((r) => setTimeout(r, 20));
    expect((await browser.call("POST", "/api/decide", { id: "r1", approve: true })).status).toBe(200);
    expect(await p).toMatchObject({ approved: true });
  });

  it("expires idle sessions and supports sign-out", async () => {
    const { browser, key } = await setup({ sessionIdleMs: 100 });
    await enroll(browser, key, ch!.enrollUrl!);
    expect((await browser.call("GET", "/api/pending")).status).toBe(200);
    await new Promise((r) => setTimeout(r, 150));
    expect((await browser.call("GET", "/api/pending")).status).toBe(401);

    expect((await signIn(browser, key)).status).toBe(200);
    expect((await browser.call("GET", "/api/pending")).status).toBe(200);
    await browser.call("POST", "/api/logout");
    expect((await browser.call("GET", "/api/pending")).status).toBe(401);
  });

  it("doesn't let failed sign-ins from strangers lock the owner out", async () => {
    const { browser, key, origin } = await setup();
    await enroll(browser, key, ch!.enrollUrl!);
    const attacker = new Browser((browser as any).port, origin);
    for (let i = 0; i < 25; i++) {
      const o = await attacker.call("POST", "/api/login/options");
      expect(o.status).toBe(200);
      expect((await attacker.call("POST", "/api/login/verify", key.assert(o.body, "https://evil.example"))).status).toBe(403);
    }
    const owner = new Browser((browser as any).port, origin);
    expect((await signIn(owner, key)).status).toBe(200);
  });

  it("caps outstanding sign-in challenges so anonymous requests can't exhaust memory", async () => {
    const { browser, key, origin } = await setup();
    await enroll(browser, key, ch!.enrollUrl!);
    const auth = (ch as any).opts.passkeys.auth as PasskeyAuth;
    const owner = new Browser((browser as any).port, origin);
    const ownerOpts = await owner.call("POST", "/api/login/options");
    for (let i = 0; i < MAX_LOGIN_CHALLENGES + 50; i++) await auth.authenticationOptions(`pre:flood${i}`, "login");
    expect(auth.outstandingChallenges()).toBeLessThanOrEqual(MAX_LOGIN_CHALLENGES);
    // The owner's challenge was the oldest, so it was dropped; a retry works.
    expect((await owner.call("POST", "/api/login/verify", key.assert(ownerOpts.body))).status).toBe(403);
    expect((await signIn(owner, key)).status).toBe(200);
  });

  it("expires the enrollment link", async () => {
    const { browser } = await setup();
    const link = ch!.enrollUrl!;
    expect(link).toBeTruthy();
    (ch as any).enrollExpires = Date.now() - 1;
    expect(ch!.enrollUrl).toBeNull();
    expect((await browser.call("GET", new URL(link).pathname + new URL(link).search)).status).toBe(403);
  });

  it("stops honouring an enrollment cookie once the link expired", async () => {
    const { browser, key } = await setup();
    const link = ch!.enrollUrl!;
    expect((await browser.call("GET", new URL(link).pathname + new URL(link).search)).status).toBe(303);
    const o = await browser.call("POST", "/api/register/options");
    expect(o.status).toBe(200);
    (ch as any).enrollExpires = Date.now() - 1;
    expect((await browser.call("POST", "/api/register/verify", { name: "late", credential: key.register(o.body) })).status).toBe(403);
  });

  it("enrolls only one passkey from the link, even with concurrent requests", async () => {
    const { browser, key, origin, store } = await setup();
    const link = ch!.enrollUrl!;
    const path = new URL(link).pathname + new URL(link).search;
    const other = new Browser((browser as any).port, origin);
    const key2 = new SoftAuthenticator(origin);
    await browser.call("GET", path);
    await other.call("GET", path);
    const o1 = await browser.call("POST", "/api/register/options");
    const o2 = await other.call("POST", "/api/register/options");
    const [r1, r2] = await Promise.all([
      browser.call("POST", "/api/register/verify", { name: "a", credential: key.register(o1.body) }),
      other.call("POST", "/api/register/verify", { name: "b", credential: key2.register(o2.body) }),
    ]);
    expect([r1.status, r2.status].sort()).toEqual([200, 403]);
    expect(store.list()).toHaveLength(1);
  });

  it("stores passkey names as one line of printable text", async () => {
    const { browser, key, store, logs } = await setup();
    const link = ch!.enrollUrl!;
    await browser.call("GET", new URL(link).pathname + new URL(link).search);
    const o = await browser.call("POST", "/api/register/options");
    const name = "phone\napproval page: https://evil.example/\u202Egnp.exe";
    expect((await browser.call("POST", "/api/register/verify", { name, credential: key.register(o.body) })).status).toBe(200);
    expect(store.list()[0].name).not.toMatch(/[\n\u202E]/);
    expect(logs.some((l) => l.includes("\n"))).toBe(false);
  });

  it("lets a freshly signed-in session add a second passkey", async () => {
    const { browser, key, origin, store } = await setup();
    await enroll(browser, key, ch!.enrollUrl!);
    const second = new SoftAuthenticator(origin);
    const o = await browser.call("POST", "/api/register/options");
    expect(o.status).toBe(200);
    expect(o.body.excludeCredentials.map((c: { id: string }) => c.id)).toEqual([key.id]);
    expect((await browser.call("POST", "/api/register/verify", { name: "laptop", credential: second.register(o.body) })).status).toBe(200);
    expect(store.list().map((c) => c.name)).toEqual(["test key", "laptop"]);

    // A signed-out browser can't.
    const anon = new Browser((browser as any).port, origin);
    expect((await anon.call("POST", "/api/register/options")).status).toBe(403);
  });

  it("persists passkeys to a 0600 file and reloads them", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "bwmcp-pk-")), "passkeys.json");
    const { browser, key, origin } = await setup({ storePath: path });
    await enroll(browser, key, ch!.enrollUrl!);
    if (process.platform !== "win32") expect(statSync(path).mode & 0o777).toBe(0o600);
    const saved = JSON.parse(readFileSync(path, "utf8"));
    expect(saved.credentials[0].id).toBe(key.id);
    expect(JSON.stringify(saved)).not.toMatch(/"d"/); // public key only
    await ch!.stop();

    // A restart with passkeys present prints no enrollment link, and the old key still signs in.
    const port = await freePort();
    void origin;
    const origin2 = `http://localhost:${port}`;
    const store = new PasskeyStore(path);
    expect(store.list()).toHaveLength(1);
    ch = new WebChannel({
      host: "127.0.0.1",
      port,
      openBrowser: false,
      publicUrl: origin2,
      passkeys: { auth: new PasskeyAuth({ origin: origin2, store }), perApproval: true, sessionIdleMs: 60_000, sessionMaxMs: 3_600_000 },
    });
    await ch.start();
    expect(ch.enrollUrl).toBeNull();
  });
});

describe("web approval config", () => {
  const base = (web: string) => `version: 1\napproval:\n  web:\n${web}\nscopes: []\n`;
  it("only allows non-loopback binds with public_url", () => {
    expect(() => parsePolicy(base("    host: 0.0.0.0"))).toThrow(/public_url/);
    expect(parsePolicy(base("    host: 0.0.0.0\n    public_url: https://approve.example.com")).approval.web.public_url).toBe("https://approve.example.com");
  });
  it("requires an https origin without a path", () => {
    expect(() => parsePolicy(base("    public_url: http://approve.example.com"))).toThrow(/https/);
    expect(() => parsePolicy(base("    public_url: https://example.com/approve"))).toThrow(/https/);
  });
  it("defaults passkeys to per-approval with short sessions", () => {
    expect(parsePolicy("version: 1\nscopes: []\n").approval.web.passkeys).toMatchObject({ per_approval: true, session_idle_minutes: 15 });
  });
  it("won't build a public channel without passkeys or with a mismatched origin", () => {
    expect(() => new WebChannel({ host: "127.0.0.1", port: 0, openBrowser: false, publicUrl: "https://a.example" })).toThrow(/passkeys/);
    const auth = new PasskeyAuth({ origin: "https://b.example", store: new PasskeyStore(null) });
    expect(
      () =>
        new WebChannel({
          host: "127.0.0.1",
          port: 0,
          openBrowser: false,
          publicUrl: "https://a.example",
          passkeys: { auth, perApproval: true, sessionIdleMs: 1, sessionMaxMs: 1 },
        }),
    ).toThrow(/origin/);
    expect(() => new WebChannel({ host: "0.0.0.0", port: 0, openBrowser: false })).toThrow(/public mode/);
  });
});

describe("timed approvals on the web page", () => {
  it("returns the chosen grant only if the request offers it", async () => {
    const { browser, key } = await setup();
    await enroll(browser, key, ch!.enrollUrl!);
    const p = ch!.request({ ...req("g1"), grantOptions: [15, 60] }, 10_000);
    await new Promise((r) => setTimeout(r, 20));
    const opts1 = await browser.call("POST", "/api/approve/options", { id: "g1" });
    expect((await browser.call("POST", "/api/decide", { id: "g1", approve: true, grantMinutes: 999, assertion: key.assert(opts1.body) })).status).toBe(400);
    const opts2 = await browser.call("POST", "/api/approve/options", { id: "g1" });
    expect((await browser.call("POST", "/api/decide", { id: "g1", approve: true, grantMinutes: 60, assertion: key.assert(opts2.body) })).status).toBe(200);
    expect(await p).toEqual({ approved: true, via: "web", grantMinutes: 60 });
  });

  it("refuses grants on requests that don't offer them", async () => {
    const { browser, key } = await setup({ perApproval: false });
    await enroll(browser, key, ch!.enrollUrl!);
    const p = ch!.request(req("g2"), 10_000);
    await new Promise((r) => setTimeout(r, 20));
    expect((await browser.call("POST", "/api/decide", { id: "g2", approve: true, grantMinutes: 15 })).status).toBe(400);
    expect((await browser.call("POST", "/api/decide", { id: "g2", approve: true })).status).toBe(200);
    expect(await p).toEqual({ approved: true, via: "web" });
  });
});
