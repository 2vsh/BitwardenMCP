import { createHash, randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { GrantStore } from "../src/approval/grants.js";
import { hashPin } from "../src/approval/pin.js";
import { StaticChannel } from "../src/approval/types.js";
import type { AuditEvent } from "../src/audit/log.js";
import { parsePolicy } from "../src/config.js";
import { demoVault } from "../src/demo.js";
import { createRemoteApp } from "../src/remote/http.js";
import { identitiesOf, policyForIdentity } from "../src/remote/identity.js";
import { revokeAllGrants } from "../src/remote/oauth.js";
import { examplePolicyText, IDS } from "./helpers.js";

const PASS = "correct horse battery staple";
const PASS_HASH = hashPin(PASS);
const REDIRECT = "http://127.0.0.1:9999/callback";

async function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = createServer().listen(0, "127.0.0.1", () => {
      const p = (s.address() as { port: number }).port;
      s.close(() => resolve(p));
    });
  });
}

function remotePolicy(port: number, statePath: string, extra = "") {
  return `${examplePolicyText}
remote:
  public_url: http://127.0.0.1:${port}
  port: ${port}
  owner_passphrase_hash: "${PASS_HASH}"
  state_path: ${statePath}
  identities:
    - name: dev-only
      description: Developer tools only
      scopes: [dev-tools]
    - name: full
${extra}`;
}

const b64url = (b: Buffer) => b.toString("base64url");
function pkce() {
  const verifier = b64url(randomBytes(32));
  return { verifier, challenge: b64url(createHash("sha256").update(verifier).digest()) };
}

describe("remote mode (Streamable HTTP + OAuth 2.1)", () => {
  let base: string;
  let close: () => Promise<void>;
  let statePath: string;
  let remote: ReturnType<typeof createRemoteApp>;
  const audit: AuditEvent[] = [];
  const web = new StaticChannel(false, "web");

  beforeAll(async () => {
    const port = await freePort();
    statePath = join(mkdtempSync(join(tmpdir(), "bwmcp-")), "oauth-state.json");
    const policy = parsePolicy(remotePolicy(port, statePath));
    remote = createRemoteApp({
      policy,
      vault: demoVault(),
      audit: { write: (e) => audit.push(e) },
      channels: { web },
      version: "test",
    });
    const l = await remote.listen();
    close = l.close;
    base = `http://127.0.0.1:${port}`;
  });
  afterAll(async () => close?.());

  async function register(redirect = REDIRECT, metadata: Record<string, unknown> = {}) {
    const r = await fetch(`${base}/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_name: "Test client", redirect_uris: [redirect], token_endpoint_auth_method: "none", ...metadata }),
    });
    return { status: r.status, body: (await r.json()) as { client_id: string; error?: string } };
  }

  async function startAuthorize(clientId: string, challenge: string, extra: Record<string, string> = {}) {
    const q = new URLSearchParams({
      response_type: "code",
      client_id: clientId,
      redirect_uri: REDIRECT,
      code_challenge: challenge,
      code_challenge_method: "S256",
      state: "xyz",
      resource: `${base}/mcp`,
      ...extra,
    });
    const r = await fetch(`${base}/authorize?${q}`, { redirect: "manual" });
    const html = await r.text();
    return { r, html, pending: /name="pending" value="([^"]+)"/.exec(html)?.[1] };
  }

  async function consent(pending: string, passphrase: string, identity: string, decision = "approve") {
    return fetch(`${base}/oauth/consent`, {
      method: "POST",
      redirect: "manual",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ pending, passphrase, identity, decision }),
    });
  }

  async function exchange(clientId: string, code: string, verifier: string) {
    const r = await fetch(`${base}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", client_id: clientId, code, code_verifier: verifier, redirect_uri: REDIRECT, resource: `${base}/mcp` }),
    });
    return { status: r.status, body: (await r.json()) as Record<string, string> };
  }

  async function connectFlow(identity: string) {
    const { body: client } = await register(REDIRECT, { grant_types: ["authorization_code", "refresh_token"] });
    const { verifier, challenge } = pkce();
    const { pending } = await startAuthorize(client.client_id, challenge, { scope: "bitwarden offline_access" });
    const res = await consent(pending!, PASS, identity);
    const code = new URL(res.headers.get("location")!).searchParams.get("code")!;
    const { body } = await exchange(client.client_id, code, verifier);
    return { clientId: client.client_id, tokens: body };
  }

  async function mcpClient(accessToken: string, answer?: "approve" | "deny") {
    const client = new Client({ name: "t", version: "0" }, { capabilities: answer ? { elicitation: { form: {} } } : {} });
    if (answer) client.setRequestHandler(ElicitRequestSchema, async () => ({ action: "accept", content: { decision: answer } }));
    const transport = new StreamableHTTPClientTransport(new URL(`${base}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${accessToken}` } },
    });
    await client.connect(transport);
    return { client, transport };
  }

  const text = (r: unknown) => (r as { content: { text: string }[] }).content[0].text;

  it("publishes protected resource and authorization server metadata", async () => {
    const prm = await (await fetch(`${base}/.well-known/oauth-protected-resource/mcp`)).json();
    expect(prm.resource).toBe(`${base}/mcp`);
    expect(prm.authorization_servers[0]).toMatch(new RegExp(`^${base}/?$`));
    const as = await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json();
    expect(as.code_challenge_methods_supported).toEqual(["S256"]);
    expect(as.registration_endpoint).toBe(`${base}/register`);
  });

  it("answers unauthenticated MCP calls with 401 and a resource_metadata pointer", async () => {
    const r = await fetch(`${base}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    expect(r.status).toBe(401);
    expect(r.headers.get("www-authenticate")).toMatch(/resource_metadata="[^"]+\/\.well-known\/oauth-protected-resource\/mcp"/);
  });

  it("rejects bogus and garbage bearer tokens", async () => {
    const r = await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: "Bearer nope", "content-type": "application/json" }, body: "{}" });
    expect(r.status).toBe(401);
  });

  it("refuses client registration with a redirect URI outside the allowlist", async () => {
    const { status, body } = await register("https://evil.example/callback");
    expect(status).toBe(400);
    expect(body.error).toBe("invalid_client_metadata");
    expect((await register("https://claude.ai/api/mcp/auth_callback")).status).toBe(201);
    expect((await register("http://localhost:4123/callback")).status).toBe(201);
  });

  it("shows a consent page that names the redirect host, with strict CSP", async () => {
    const { body: client } = await register();
    const { r, html } = await startAuthorize(client.client_id, pkce().challenge);
    expect(r.status).toBe(200);
    expect(html).toContain("127.0.0.1:9999");
    expect(html).toContain("dev-only");
    expect(r.headers.get("content-security-policy")).toMatch(/default-src 'none'.*frame-ancestors 'none'/);
    expect(r.headers.get("x-frame-options")).toBe("DENY");
    // Otherwise Chromium/Brave send "Origin: null" on the consent POST and it is refused.
    expect(r.headers.get("referrer-policy")).toBe("same-origin");
  });

  it("escapes a hostile client name on the consent page", async () => {
    const r = await fetch(`${base}/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_name: "<script>alert(1)</script>", redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" }),
    });
    const client = (await r.json()) as { client_id: string };
    const { html } = await startAuthorize(client.client_id, pkce().challenge);
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("&lt;script&gt;");
  });

  it("refuses tokens for another resource (audience)", async () => {
    const { body: client } = await register();
    const { r } = await startAuthorize(client.client_id, pkce().challenge, { resource: "https://other.example/mcp" });
    expect(r.status).toBe(302);
    const loc = new URL(r.headers.get("location")!);
    expect(loc.searchParams.get("error")).toBe("invalid_target");
  });

  it("needs the owner passphrase, and a deny sends access_denied", async () => {
    const { body: client } = await register();
    const { pending } = await startAuthorize(client.client_id, pkce().challenge);
    const wrong = await consent(pending!, "wrong passphrase!!", "full");
    expect(wrong.status).toBe(400);
    expect(await wrong.text()).toContain("Wrong passphrase");
    const denied = await consent(pending!, "", "full", "deny");
    const loc = new URL(denied.headers.get("location")!);
    expect(loc.searchParams.get("error")).toBe("access_denied");
    expect(loc.searchParams.get("state")).toBe("xyz");
    expect(audit.some((e) => e.tool === "oauth_consent" && e.detail === "wrong owner passphrase")).toBe(true);
  });

  it("refuses cross-origin consent posts", async () => {
    const r = await fetch(`${base}/oauth/consent`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", origin: "https://evil.example" },
      body: new URLSearchParams({ pending: "x", passphrase: PASS, identity: "full", decision: "approve" }),
    });
    expect(r.status).toBe(403);
  });

  it("accepts a consent post with Origin: null only when the browser marks it same-origin", async () => {
    const { body: client } = await register();
    const { pending } = await startAuthorize(client.client_id, pkce().challenge);
    const post = (headers: Record<string, string>) =>
      fetch(`${base}/oauth/consent`, {
        method: "POST",
        redirect: "manual",
        headers: { "content-type": "application/x-www-form-urlencoded", origin: "null", ...headers },
        body: new URLSearchParams({ pending: pending!, passphrase: PASS, identity: "full", decision: "approve" }),
      });
    expect((await post({ "sec-fetch-site": "cross-site" })).status).toBe(403);
    expect((await post({})).status).toBe(403);
    expect((await post({ "sec-fetch-site": "same-origin" })).status).toBe(302);
  });

  it("enforces PKCE and burns the code after a wrong verifier", async () => {
    const { body: client } = await register();
    const { verifier, challenge } = pkce();
    const { pending } = await startAuthorize(client.client_id, challenge);
    const res = await consent(pending!, PASS, "full");
    expect(res.status).toBe(302);
    const loc = new URL(res.headers.get("location")!);
    expect(loc.searchParams.get("state")).toBe("xyz");
    expect(loc.searchParams.get("iss")).toMatch(new RegExp(`^${base}`));
    const code = loc.searchParams.get("code")!;
    expect((await exchange(client.client_id, code, pkce().verifier)).body.error).toBe("invalid_grant");
    expect((await exchange(client.client_id, code, verifier)).body.error).toBe("invalid_grant");
  });

  it("a code can only be redeemed once", async () => {
    const { body: client } = await register();
    const { verifier, challenge } = pkce();
    const { pending } = await startAuthorize(client.client_id, challenge);
    const code = new URL((await consent(pending!, PASS, "full")).headers.get("location")!).searchParams.get("code")!;
    expect((await exchange(client.client_id, code, verifier)).status).toBe(200);
    expect((await exchange(client.client_id, code, verifier)).body.error).toBe("invalid_grant");
  });

  it("serves MCP to an authorized client, limited to its identity's scopes", async () => {
    const { tokens } = await connectFlow("dev-only");
    expect(tokens.access_token).toMatch(/^bwmcp_at_/);
    expect(JSON.parse(readFileSync(statePath, "utf8")).grants).toBeTypeOf("object");
    expect(readFileSync(statePath, "utf8")).not.toContain(tokens.refresh_token);
    if (process.platform !== "win32") expect(statSync(statePath).mode & 0o077).toBe(0);

    const { client } = await mcpClient(tokens.access_token);
    const scopes = JSON.parse(text(await client.callTool({ name: "list_scopes", arguments: {} })));
    expect(scopes.scopes.map((s: { name: string }) => s.name)).toEqual(["dev-tools"]);

    const totp = await client.callTool({ name: "get_totp", arguments: { item_id: IDS.github, reason: "2FA prompt" } });
    expect(JSON.parse(text(totp)).code).toMatch(/^\d{6}$/);

    const staging = await client.callTool({ name: "request_credentials", arguments: { item_ids: [IDS.staging], fields: ["password"], reason: "check" } });
    expect(staging.isError).toBe(true);
    expect(text(staging)).toMatch(/not found or not in any allowed scope/);

    const released = audit.find((e) => e.tool === "get_totp" && e.event === "released");
    expect(released?.actor?.identity).toBe("dev-only");
    await client.close();
  });

  it("requires independent approval even when a remote client would approve its own request", async () => {
    const { tokens } = await connectFlow("full");
    const args = { name: "request_credentials", arguments: { item_ids: [IDS.staging], fields: ["password"], reason: "check staging" } };
    for (const answer of ["approve", undefined] as const) {
      const { client } = await mcpClient(tokens.access_token, answer);
      try {
        const before = web.seen.length;
        const denied = await client.callTool(args);
        expect(denied.isError).toBe(true);
        expect(text(denied)).not.toContain("demo-staging-pw");
        expect(web.seen).toHaveLength(before + 1);
      } finally {
        await client.close();
      }
    }
  });

  it("isolates timed approvals for two clients with the same identity", async () => {
    const a = await mcpClient((await connectFlow("full")).tokens.access_token);
    const b = await mcpClient((await connectFlow("full")).tokens.access_token);
    const args = { name: "request_credentials", arguments: { item_ids: [IDS.staging], fields: ["password"], reason: "test" } };
    const prompt = vi.spyOn(web, "request").mockResolvedValueOnce({ approved: true, via: "web", grantMinutes: 15 });
    try {
      expect(text(await a.client.callTool(args))).toContain("demo-staging-pw");
      expect(text(await a.client.callTool(args))).toContain("demo-staging-pw");
      expect(prompt).toHaveBeenCalledTimes(1);
      expect((await b.client.callTool(args)).isError).toBe(true);
      expect(prompt).toHaveBeenCalledTimes(2);
    } finally {
      prompt.mockRestore();
      await Promise.all([a.client.close(), b.client.close()]);
    }
  });

  it("invalidates existing grants when scope permissions expand", async () => {
    const { tokens } = await connectFlow("dev-only");
    const policy = parsePolicy(remotePolicy(Number(new URL(base).port), statePath).replace("only\n      scopes: [dev-tools]", "only\n      scopes: [dev-tools, staging]"));
    createRemoteApp({ policy, vault: demoVault(), audit: { write: () => {} }, channels: {}, version: "test" });
    expect(JSON.parse(readFileSync(statePath, "utf8")).grants).toEqual({});
    await expect(remote.provider.verifyAccessToken(tokens.access_token)).rejects.toThrow();
  });

  it("binds a session to the grant that opened it", async () => {
    const a = await connectFlow("full");
    const b = await connectFlow("full");
    const { transport } = await mcpClient(a.tokens.access_token);
    const sid = transport.sessionId!;
    const r = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${b.tokens.access_token}`,
        "mcp-session-id": sid,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-protocol-version": "2025-06-18",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(r.status).toBe(404);
  });

  // Exercise the same registration logic without exhausting the shared HTTP rate limit.
  function scopeClient(metadata: { grant_types?: string[]; scope?: string }) {
    const client = { client_id: randomUUID(), redirect_uris: [REDIRECT], token_endpoint_auth_method: "none", ...metadata };
    return remote.provider.clientsStore.registerClient!(client);
  }

  it("does not issue a refresh token without offline consent", async () => {
    const c = await scopeClient({ grant_types: ["authorization_code", "refresh_token"] });
    const { verifier, challenge } = pkce();
    const { pending, html } = await startAuthorize(c.client_id, challenge, { scope: "bitwarden" });
    expect(html).toContain("No automatic renewal.");
    expect(html).toContain("independent, self-hosted");
    expect(html).toContain("Never enter your Bitwarden master password");
    expect(html).toContain("Reads —");
    expect(html).toContain("Writes —");
    const res = await consent(pending!, PASS, "dev-only");
    const code = new URL(res.headers.get("location")!).searchParams.get("code")!;
    const { body } = await exchange(c.client_id, code, verifier);
    expect(body.scope).toBe("bitwarden");
    expect(body.refresh_token).toBeUndefined();
    expect((await remote.provider.verifyAccessToken(body.access_token)).clientId).toBe(c.client_id);
    const renewable = await startAuthorize(c.client_id, challenge, { scope: "bitwarden offline_access" });
    expect(renewable.html).toContain("30 days (offline_access)");
  });

  it("requires both registration and authorization to allow renewal", async () => {
    for (const metadata of [{}, { grant_types: ["authorization_code"] }, { grant_types: ["authorization_code", "refresh_token"], scope: "bitwarden" }]) {
      const c = await scopeClient(metadata);
      for (const scope of ["bitwarden offline_access", "unknown", "offline_access"]) {
        const { r } = await startAuthorize(c.client_id, pkce().challenge, { scope });
        expect(new URL(r.headers.get("location")!).searchParams.get("error")).toBe("invalid_scope");
      }
    }
  });

  it("rotates refresh tokens and revokes the grant when an old one is reused", async () => {
    const { clientId, tokens } = await connectFlow("full");
    const refresh = (rt: string) =>
      fetch(`${base}/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ grant_type: "refresh_token", client_id: clientId, refresh_token: rt }),
      }).then(async (r) => ({ status: r.status, body: (await r.json()) as Record<string, string> }));

    const first = await refresh(tokens.refresh_token);
    expect(first.status).toBe(200);
    expect(first.body.refresh_token).not.toBe(tokens.refresh_token);

    // The old access token died with the rotation.
    const old = await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${tokens.access_token}`, "content-type": "application/json" }, body: "{}" });
    expect(old.status).toBe(401);

    const reuse = await refresh(tokens.refresh_token);
    expect(reuse.body.error).toBe("invalid_grant");
    // Theft response: the whole grant is gone, including the newest tokens.
    expect((await refresh(first.body.refresh_token)).body.error).toBe("invalid_grant");
    const r = await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${first.body.access_token}`, "content-type": "application/json" }, body: "{}" });
    expect(r.status).toBe(401);
  });

  it("revoke-grants takes effect on a running server", async () => {
    const { tokens } = await connectFlow("full");
    await new Promise((r) => setTimeout(r, 20));
    expect(revokeAllGrants(statePath, false)).toBeGreaterThan(0);
    const r = await fetch(`${base}/mcp`, { method: "POST", headers: { authorization: `Bearer ${tokens.access_token}`, "content-type": "application/json" }, body: "{}" });
    expect(r.status).toBe(401);
  });

  it("rejects requests for other Host headers (DNS rebinding)", async () => {
    const status = await new Promise<number>((resolve, reject) => {
      const u = new URL(base);
      const req = httpRequest({ host: u.hostname, port: u.port, path: "/.well-known/oauth-authorization-server", headers: { host: "attacker.example" } }, (res) => {
        res.resume();
        resolve(res.statusCode!);
      });
      req.on("error", reject);
      req.end();
    });
    expect(status).toBe(421);
  });

  it("locks consent after repeated wrong passphrases", async () => {
    const { body: client } = await register();
    for (let i = 0; i < 5; i++) {
      const { pending } = await startAuthorize(client.client_id, pkce().challenge);
      await consent(pending!, `wrong-${i}-passphrase`, "full");
    }
    const { pending } = await startAuthorize(client.client_id, pkce().challenge);
    const r = await consent(pending!, PASS, "full");
    expect(r.status).toBe(200);
    expect(await r.text()).toContain("locked");
  });
});

describe("remote config", () => {
  it("refuses to build remote mode without a remote section", () => {
    expect(() =>
      createRemoteApp({ policy: parsePolicy(examplePolicyText), vault: demoVault(), audit: { write: () => {} }, channels: {}, version: "t" }),
    ).toThrow(/remote/);
  });

  it("requires https for a public URL and a passphrase hash", () => {
    const base = (url: string, hash = PASS_HASH) => `${examplePolicyText}\nremote:\n  public_url: ${url}\n  owner_passphrase_hash: "${hash}"\n`;
    expect(() => parsePolicy(base("http://bw.example.com"))).toThrow(/https/);
    expect(() => parsePolicy(base("https://bw.example.com/sub"))).toThrow(/bare origin/);
    expect(() => parsePolicy(base("https://bw.example.com", "plaintext"))).toThrow(/hash-passphrase/);
    expect(parsePolicy(base("https://bw.example.com")).remote?.host).toBe("127.0.0.1");
  });

  it("rejects identities that name unknown scopes", () => {
    const t = `${examplePolicyText}\nremote:\n  public_url: https://bw.example.com\n  owner_passphrase_hash: "${PASS_HASH}"\n  identities:\n    - name: x\n      scopes: [nope]\n`;
    expect(() => parsePolicy(t)).toThrow(/unknown scope "nope"/);
  });

  it("timed grants made for one identity don't cover another", () => {
    const root = new GrantStore();
    const a = root.forOwner("a");
    const b = root.forOwner("b");
    a.add({ itemIds: [IDS.staging], fields: ["password"], minutes: 15, via: "t", requestId: "r" });
    expect(a.find([IDS.staging], ["password"])).not.toBeNull();
    expect(b.find([IDS.staging], ["password"])).toBeNull();
    expect(root.active()).toHaveLength(1);
    expect(root.revokeAll()).toBe(1);
    expect(a.find([IDS.staging], ["password"])).toBeNull();
  });

  it("starts with no permissions when identities are omitted or explicitly empty in scope", () => {
    const policy = parsePolicy(examplePolicyText);
    const named = parsePolicy(remotePolicy(8877, "/tmp/oauth.json").replace("only\n      scopes: [dev-tools]", "only\n      scopes: []"));
    for (const id of [identitiesOf(policy)[0], identitiesOf(named)[0]]) {
      expect(policyForIdentity(policy, id).scopes.every(s => s.approval === "deny" && s.writes.create === "deny")).toBe(true);
    }
  });

  it("identity filtering keeps scope order, so excluded scopes can't let items fall through", () => {
    const policy = parsePolicy(examplePolicyText);
    const p = policyForIdentity(policy, { name: "x", scopes: ["staging"], force_manual: true, allow_writes: false });
    expect(p.scopes.map((s) => s.name)).toEqual(policy.scopes.map((s) => s.name));
    expect(p.scopes.find((s) => s.name === "dev-tools")?.approval).toBe("deny");
    expect(p.scopes.find((s) => s.name === "staging")?.writes).toEqual({ create: "deny", edit: "deny", delete: "deny" });
    const forced = policyForIdentity(policy, { name: "y", force_manual: true, allow_writes: true });
    expect(forced.scopes.find((s) => s.name === "dev-tools")?.approval).toBe("manual");
  });
});

describe("remote mode hardening", () => {
  async function start(publicUrl?: (port: number) => string) {
    const port = await freePort();
    const statePath = join(mkdtempSync(join(tmpdir(), "bwmcp-")), "oauth-state.json");
    let text = remotePolicy(port, statePath);
    if (publicUrl) text = text.replace(`public_url: http://127.0.0.1:${port}`, `public_url: ${publicUrl(port)}`);
    const remote = createRemoteApp({ policy: parsePolicy(text), vault: demoVault(), audit: { write: () => {} }, channels: {}, version: "test" });
    const l = await remote.listen();
    return { base: `http://127.0.0.1:${port}`, statePath, remote, close: l.close, fingerprint: createHash("sha256").update(JSON.stringify(parsePolicy(text))).digest("hex") };
  }
  const reg = (base: string, body: unknown) =>
    fetch(`${base}/register`, { method: "POST", headers: { "content-type": "application/json" }, body: typeof body === "string" ? body : JSON.stringify(body) });

  it("limits what an unauthenticated client registration can store", async () => {
    const s = await start();
    try {
      expect((await reg(s.base, { client_name: "x".repeat(101), redirect_uris: [REDIRECT] })).status).toBe(400);
      expect((await reg(s.base, { redirect_uris: Array(6).fill(REDIRECT) })).status).toBe(400);
      const big = JSON.stringify({ redirect_uris: [REDIRECT], software_statement: "x".repeat(20_000) });
      expect((await reg(s.base, big)).status).toBe(413);

      const r = await reg(s.base, { client_name: "ok", redirect_uris: [REDIRECT], logo_uri: "https://evil.example/x.png", contacts: ["a@b.c"], software_id: "s" });
      expect(r.status).toBe(201);
      const { client_id } = (await r.json()) as { client_id: string };
      const stored = JSON.parse(readFileSync(s.statePath, "utf8")).clients[client_id];
      expect(stored.client_name).toBe("ok");
      expect(stored.logo_uri).toBeUndefined();
      expect(stored.contacts).toBeUndefined();
      expect(stored.software_id).toBeUndefined();
    } finally {
      await s.close();
    }
  });

  it("client secrets don't expire before the grant does", async () => {
    const s = await start();
    try {
      const r = await reg(s.base, { client_name: "confidential", redirect_uris: [REDIRECT] });
      const c = (await r.json()) as { client_id: string; client_secret: string; client_secret_expires_at: number };
      expect(c.client_secret).toBeTruthy();
      expect(c.client_secret_expires_at).toBe(0);
      // A client stored by an older version with an already-passed expiry still authenticates.
      const state = JSON.parse(readFileSync(s.statePath, "utf8"));
      state.clients[c.client_id].client_secret_expires_at = 1;
      writeFileSync(s.statePath, JSON.stringify(state));
      const t = await fetch(`${s.base}/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ grant_type: "refresh_token", client_id: c.client_id, client_secret: c.client_secret, refresh_token: "nope" }),
      });
      expect(((await t.json()) as { error: string }).error).toBe("invalid_grant");
      const bad = await fetch(`${s.base}/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ grant_type: "refresh_token", client_id: c.client_id, client_secret: "wrong", refresh_token: "nope" }),
      });
      expect(((await bad.json()) as { error: string }).error).toBe("invalid_client");
    } finally {
      await s.close();
    }
  });

  it("drops expired grants so their clients can be evicted", async () => {
    const s = await start();
    try {
      const r = await reg(s.base, { client_name: "old", redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" });
      const { client_id } = (await r.json()) as { client_id: string };
      const state = JSON.parse(readFileSync(s.statePath, "utf8"));
      state.grants.g1 = { policy_fingerprint: s.fingerprint, id: "g1", client_id, identity: "full", resource: `${s.base}/mcp`, created_at: 0, refresh_hash: "x", refresh_expires_at: 1, used_refresh_hashes: [] };
      state.grants.g2 = { policy_fingerprint: s.fingerprint, id: "g2", client_id, identity: "full", resource: `${s.base}/mcp`, created_at: 0, refresh_hash: "y", refresh_expires_at: Date.now() + 86_400_000, used_refresh_hashes: [] };
      writeFileSync(s.statePath, JSON.stringify(state));
      await new Promise((res) => setTimeout(res, 20));
      expect((await reg(s.base, { redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" })).status).toBe(201);
      const after = JSON.parse(readFileSync(s.statePath, "utf8"));
      expect(Object.keys(after.grants)).toEqual(["g2"]);
    } finally {
      await s.close();
    }
  });

  it("sends HSTS when the public URL is https", async () => {
    const s = await start((port) => `https://127.0.0.1:${port}`);
    try {
      const r = await fetch(`${s.base}/.well-known/oauth-protected-resource/mcp`);
      expect(r.headers.get("strict-transport-security")).toMatch(/max-age=\d+/);
    } finally {
      await s.close();
    }
    const plain = await start();
    try {
      const r = await fetch(`${plain.base}/.well-known/oauth-protected-resource/mcp`);
      expect(r.headers.get("strict-transport-security")).toBeNull();
    } finally {
      await plain.close();
    }
  });
});

describe("consent lockout", () => {
  it("locks out the guessing address, not the owner, until many addresses fail", async () => {
    const port = await freePort();
    const statePath = join(mkdtempSync(join(tmpdir(), "bwmcp-")), "oauth-state.json");
    const remote = createRemoteApp({ policy: parsePolicy(remotePolicy(port, statePath)), vault: demoVault(), audit: { write: () => {} }, channels: {}, version: "test" });
    const l = await remote.listen();
    const base = `http://127.0.0.1:${port}`;
    try {
      const reg = await fetch(`${base}/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" }),
      });
      const { client_id } = (await reg.json()) as { client_id: string };
      // The test talks to the server over loopback, which trust_proxy "loopback" trusts, so X-Forwarded-For sets the client IP.
      const attempt = async (ip: string, passphrase: string) => {
        const q = new URLSearchParams({ response_type: "code", client_id, redirect_uri: REDIRECT, code_challenge: pkce().challenge, code_challenge_method: "S256" });
        const html = await (await fetch(`${base}/authorize?${q}`, { headers: { "x-forwarded-for": ip } })).text();
        const pending = /name="pending" value="([^"]+)"/.exec(html)![1];
        return fetch(`${base}/oauth/consent`, {
          method: "POST",
          redirect: "manual",
          headers: { "content-type": "application/x-www-form-urlencoded", "x-forwarded-for": ip },
          body: new URLSearchParams({ pending, passphrase, identity: "full", decision: "approve" }),
        });
      };
      for (let i = 0; i < 5; i++) await attempt("203.0.113.9", `wrong-${i}`);
      const attacker = await attempt("203.0.113.9", PASS);
      expect(attacker.status).toBe(200);
      expect(await attacker.text()).toContain("locked");
      // The owner, on another address, can still approve.
      expect((await attempt("198.51.100.1", PASS)).status).toBe(302);

      // Many addresses failing together lock consent for everyone.
      for (let i = 0; i < 20; i++) await attempt(`192.0.2.${i + 1}`, "wrong");
      const owner = await attempt("198.51.100.1", PASS);
      expect(owner.status).toBe(200);
      expect(await owner.text()).toContain("locked");
    } finally {
      await l.close();
    }
  });
});
