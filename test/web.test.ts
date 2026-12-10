import { afterEach, describe, expect, it } from "vitest";
import { hashPin } from "../src/approval/pin.js";
import type { ApprovalRequest } from "../src/approval/types.js";
import { WebChannel } from "../src/approval/web.js";

const req = (id: string): ApprovalRequest => ({
  id,
  action: "Read login",
  tool: "request_credentials",
  agentReason: "<img src=x onerror=alert(1)>",
  policyReasons: ["bulk request"],
  items: [{ id: "i", name: "GitHub", scope: "dev", domains: ["github.com"] }],
  createdAt: Date.now(),
});

let ch: WebChannel | null = null;
afterEach(async () => {
  await ch?.stop();
  ch = null;
});

async function login(c: WebChannel) {
  const r = await fetch(c.url, { redirect: "manual" });
  expect(r.status).toBe(303);
  const cookie = r.headers.get("set-cookie")!.split(";")[0];
  const base = new URL(c.url).origin;
  return { cookie, base };
}

describe("web approval channel", () => {
  it("requires the token, then approves via the API", async () => {
    ch = new WebChannel({ host: "127.0.0.1", port: 0, openBrowser: false });
    const pending = ch.request(req("r1"), 5000);
    await new Promise((r) => setTimeout(r, 50));
    const base = new URL(ch.url).origin;
    expect((await fetch(`${base}/api/pending`)).status).toBe(403);
    expect((await fetch(`${base}/auth?t=wrong`)).status).toBe(403);

    const { cookie } = await login(ch);
    const list = await (await fetch(`${base}/api/pending`, { headers: { cookie } })).json();
    expect(list.map((x: ApprovalRequest) => x.id)).toEqual(["r1"]);

    // Missing CSRF header is rejected.
    const noHeader = await fetch(`${base}/api/decide`, { method: "POST", headers: { cookie }, body: JSON.stringify({ id: "r1", approve: true }) });
    expect(noHeader.status).toBe(403);

    const ok = await fetch(`${base}/api/decide`, { method: "POST", headers: { cookie, "x-bwmcp": "1" }, body: JSON.stringify({ id: "r1", approve: true }) });
    expect(ok.status).toBe(200);
    expect(await pending).toEqual({ approved: true, via: "web" });
  });

  it("serves a page with a strict CSP and no inline agent text", async () => {
    ch = new WebChannel({ host: "127.0.0.1", port: 0, openBrowser: false });
    await ch.start();
    const { cookie, base } = await login(ch);
    const r = await fetch(`${base}/`, { headers: { cookie } });
    expect(r.headers.get("content-security-policy")).toMatch(/default-src 'none'/);
    expect(await r.text()).not.toContain("onerror");
  });

  it("times out to a denial", async () => {
    ch = new WebChannel({ host: "127.0.0.1", port: 0, openBrowser: false });
    expect(await ch.request(req("r2"), 50)).toMatchObject({ approved: false, via: "timeout" });
  });

  it("requires the PIN when configured and locks out after repeated failures", async () => {
    ch = new WebChannel({ host: "127.0.0.1", port: 0, openBrowser: false, pinHash: hashPin("correct horse") });
    const pending = ch.request(req("r3"), 10_000);
    await new Promise((r) => setTimeout(r, 50));
    const { cookie, base } = await login(ch);
    const decide = (pin: string) =>
      fetch(`${base}/api/decide`, { method: "POST", headers: { cookie, "x-bwmcp": "1" }, body: JSON.stringify({ id: "r3", approve: true, pin }) });
    for (let i = 0; i < 4; i++) expect((await decide("nope")).status).toBe(403);
    expect((await decide("nope")).status).toBe(403);
    expect(await pending).toMatchObject({ approved: false, note: expect.stringMatching(/PIN/) });
  });

  it("rejects requests with a non-loopback Host header (DNS rebinding)", async () => {
    ch = new WebChannel({ host: "127.0.0.1", port: 0, openBrowser: false });
    await ch.start();
    const { port } = new URL(ch.url);
    const http = await import("node:http");
    const status = await new Promise<number>((resolve) => {
      http.get({ host: "127.0.0.1", port, path: "/auth", headers: { host: "evil.example" } }, (res) => resolve(res.statusCode!));
    });
    expect(status).toBe(421);
  });
});
