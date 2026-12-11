import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { afterEach, describe, expect, it } from "vitest";
import { ElicitationChannel } from "../src/approval/elicitation.js";
import { ApprovalRouter, StaticChannel } from "../src/approval/types.js";
import { WebChannel } from "../src/approval/web.js";
import { makeUnlocker, readPasswordFileStrict as readPasswordFile } from "../src/unlock.js";
import type { UnlockContext } from "../src/vault/session.js";

const ctx: UnlockContext = { lockedBecause: "it was idle for 60 minutes", tool: "get_totp", agentReason: "log in to eBay" };
let web: WebChannel | null = null;
afterEach(async () => {
  await web?.stop();
  web = null;
});

function newWeb() {
  web = new WebChannel({ host: "127.0.0.1", port: 0, openBrowser: false });
  return web;
}

function tmpFile(content: string, mode = 0o600) {
  const p = join(mkdtempSync(join(tmpdir(), "bwmcp-")), "pw");
  writeFileSync(p, content);
  chmodSync(p, mode);
  return p;
}

const checker = (correct: string) => {
  const tried: string[] = [];
  return { tried, fn: async (pw: string) => (tried.push(pw), pw === correct) };
};

describe("password_file unlock", () => {
  it("unlocks silently when unlock_approval is auto", async () => {
    const approvals = new StaticChannel(false);
    const u = makeUnlocker({ mode: "password_file", passwordFile: tmpFile("correct horse\n"), approval: "auto", router: new ApprovalRouter([approvals], 1000), web: newWeb(), timeoutMs: 1000, maxAttempts: 3, openBrowser: false });
    const c = checker("correct horse");
    await u(ctx, c.fn);
    expect(c.tried).toEqual(["correct horse"]);
    expect(approvals.seen).toHaveLength(0);
  });

  it("asks for approval first when unlock_approval is manual, and stops if denied", async () => {
    const approvals = new StaticChannel(false);
    const u = makeUnlocker({ mode: "password_file", passwordFile: tmpFile("correct horse"), approval: "manual", router: new ApprovalRouter([approvals], 1000), web: newWeb(), timeoutMs: 1000, maxAttempts: 3, openBrowser: false });
    const c = checker("correct horse");
    await expect(u(ctx, c.fn)).rejects.toThrow(/denied/);
    expect(c.tried).toEqual([]);
    expect(approvals.seen[0]).toMatchObject({ action: "Unlock vault", tool: "get_totp", agentReason: "log in to eBay" });
    expect(approvals.seen[0].policyReasons.join(" ")).toMatch(/idle for 60 minutes/);
  });

  it("refuses a password file other users can read, without leaking its contents", async () => {
    const p = tmpFile("correct horse", 0o644);
    expect(() => readPasswordFile(p)).toThrow(/chmod 600/);
    const u = makeUnlocker({ mode: "password_file", passwordFile: p, approval: "auto", router: new ApprovalRouter([], 1000), web: newWeb(), timeoutMs: 1000, maxAttempts: 3, openBrowser: false });
    const err = await u(ctx, checker("correct horse").fn).catch((e: Error) => e);
    expect(String(err)).not.toContain("correct horse");
  });

  it("reports a wrong stored password", async () => {
    const u = makeUnlocker({ mode: "password_file", passwordFile: tmpFile("wrong"), approval: "auto", router: new ApprovalRouter([], 1000), web: newWeb(), timeoutMs: 1000, maxAttempts: 3, openBrowser: false });
    await expect(u(ctx, checker("right").fn)).rejects.toThrow(/wrong master password/);
  });

  it("reads systemd credentials via credential:NAME", () => {
    const p = tmpFile("from systemd\n");
    process.env.CREDENTIALS_DIRECTORY = join(p, "..");
    try {
      expect(readPasswordFile("credential:pw")).toBe("from systemd");
      expect(() => readPasswordFile("credential:../etc/passwd")).toThrow(/invalid credential name/);
      expect(() => readPasswordFile("credential:..")).toThrow(/invalid credential name/);
      expect(() => readPasswordFile("credential:.")).toThrow(/invalid credential name/);
    } finally {
      delete process.env.CREDENTIALS_DIRECTORY;
    }
  });

  it("accepts a systemd credential mounted 0440, which is how systemd always mounts them", async () => {
    const p = tmpFile("correct horse\n", 0o440);
    process.env.CREDENTIALS_DIRECTORY = join(p, "..");
    try {
      expect(readPasswordFile("credential:pw")).toBe("correct horse");
      const u = makeUnlocker({ mode: "password_file", passwordFile: "credential:pw", approval: "auto", router: new ApprovalRouter([], 1000), web: newWeb(), timeoutMs: 1000, maxAttempts: 3, openBrowser: false });
      const c = checker("correct horse");
      await u(ctx, c.fn);
      expect(c.tried).toEqual(["correct horse"]);
      // The same mode on a plain path is still refused.
      expect(() => readPasswordFile(p)).toThrow(/chmod 600/);
    } finally {
      delete process.env.CREDENTIALS_DIRECTORY;
    }
  });
});

async function login(c: WebChannel) {
  const r = await fetch(c.url, { redirect: "manual" });
  return { cookie: r.headers.get("set-cookie")!.split(";")[0], base: new URL(c.url).origin };
}

async function waitFor<T>(fn: () => T | undefined, ms = 2000): Promise<T> {
  const end = Date.now() + ms;
  for (;;) {
    const v = fn();
    if (v) return v;
    if (Date.now() > end) throw new Error("timed out waiting");
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe("prompt unlock on the local page", () => {
  it("takes the master password on the page, counts wrong attempts, and never lists the password", async () => {
    const w = newWeb();
    const u = makeUnlocker({ mode: "prompt", approval: "auto", router: new ApprovalRouter([], 1000), web: w, timeoutMs: 5000, maxAttempts: 3, openBrowser: false });
    const c = checker("correct horse");
    const done = u(ctx, c.fn);
    const id = await waitFor(() => w.pendingUnlockIds()[0]);
    const { cookie, base } = await login(w);

    const pending = await (await fetch(`${base}/api/pending`, { headers: { cookie } })).json();
    expect(pending[0]).toMatchObject({ kind: "unlock", id, lockedBecause: ctx.lockedBecause, tool: "get_totp", attemptsLeft: 3 });

    const post = (body: object, headers: Record<string, string> = { "x-bwmcp": "1" }) =>
      fetch(`${base}/api/unlock`, { method: "POST", headers: { cookie, ...headers }, body: JSON.stringify(body) });
    expect((await post({ id, password: "correct horse" }, {})).status).toBe(403); // no CSRF header
    const wrong = await post({ id, password: "nope" });
    expect(wrong.status).toBe(403);
    expect(await wrong.text()).toMatch(/2 attempts left/);
    expect((await post({ id, password: "correct horse" })).status).toBe(200);
    await done;
    expect(c.tried).toEqual(["nope", "correct horse"]);
    expect(w.pendingUnlockIds()).toEqual([]);
  });

  it("refuses after too many wrong passwords", async () => {
    const w = newWeb();
    const u = makeUnlocker({ mode: "prompt", approval: "auto", router: new ApprovalRouter([], 1000), web: w, timeoutMs: 5000, maxAttempts: 2, openBrowser: false });
    const done = u(ctx, checker("x").fn).catch((e: Error) => e);
    const id = await waitFor(() => w.pendingUnlockIds()[0]);
    const { cookie, base } = await login(w);
    const post = (password: string) => fetch(`${base}/api/unlock`, { method: "POST", headers: { cookie, "x-bwmcp": "1" }, body: JSON.stringify({ id, password }) });
    await post("a");
    expect((await post("b")).status).toBe(403);
    expect(String(await done)).toMatch(/too many wrong master passwords/);
  });

  it("can be cancelled from the page, and times out to a refusal", async () => {
    const w = newWeb();
    const u = makeUnlocker({ mode: "prompt", approval: "auto", router: new ApprovalRouter([], 1000), web: w, timeoutMs: 5000, maxAttempts: 2, openBrowser: false });
    const done = u(ctx, checker("x").fn).catch((e: Error) => e);
    const id = await waitFor(() => w.pendingUnlockIds()[0]);
    const { cookie, base } = await login(w);
    await fetch(`${base}/api/unlock`, { method: "POST", headers: { cookie, "x-bwmcp": "1" }, body: JSON.stringify({ id, cancel: true }) });
    expect(String(await done)).toMatch(/denied/);

    const u2 = makeUnlocker({ mode: "prompt", approval: "auto", router: new ApprovalRouter([], 1000), web: w, timeoutMs: 50, maxAttempts: 2, openBrowser: false });
    await expect(u2(ctx, checker("x").fn)).rejects.toThrow(/timed out/);
  });
});

describe("prompt unlock through the MCP client (URL elicitation)", () => {
  async function connect(answer: "accept" | "decline") {
    const mcp = new McpServer({ name: "t", version: "0" });
    const client = new Client({ name: "c", version: "0" }, { capabilities: { elicitation: { form: {}, url: {} } } });
    const asked: { mode?: string; url?: string; message: string }[] = [];
    client.setRequestHandler(ElicitRequestSchema, async (r) => {
      asked.push(r.params as never);
      return { action: answer };
    });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await Promise.all([mcp.connect(a), client.connect(b)]);
    return { elicitation: new ElicitationChannel(mcp.server), asked };
  }

  it("sends the user to the unlock page via the client; the password never goes through MCP", async () => {
    const { elicitation, asked } = await connect("accept");
    const w = newWeb();
    const u = makeUnlocker({ mode: "prompt", approval: "auto", router: new ApprovalRouter([], 1000), web: w, elicitation, timeoutMs: 5000, maxAttempts: 2, openBrowser: false });
    const done = u(ctx, checker("correct horse").fn);
    const id = await waitFor(() => w.pendingUnlockIds()[0]);
    await waitFor(() => asked[0]);
    expect(asked[0]).toMatchObject({ mode: "url", url: w.url });
    const { cookie, base } = await login(w);
    await fetch(`${base}/api/unlock`, { method: "POST", headers: { cookie, "x-bwmcp": "1" }, body: JSON.stringify({ id, password: "correct horse" }) });
    await done;
    expect(JSON.stringify(asked)).not.toContain("correct horse");
  });

  it("treats declining the client prompt as a refusal", async () => {
    const { elicitation } = await connect("decline");
    const u = makeUnlocker({ mode: "prompt", approval: "auto", router: new ApprovalRouter([], 1000), web: newWeb(), elicitation, timeoutMs: 5000, maxAttempts: 2, openBrowser: false });
    await expect(u(ctx, checker("x").fn)).rejects.toThrow(/declined/);
  });
});
