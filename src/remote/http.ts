import { createHash, randomUUID } from "node:crypto";
import type { Server as HttpServer } from "node:http";
import { BlockList, isIP, type AddressInfo } from "node:net";
import express, { type NextFunction, type Request, type Response } from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
import { getOAuthProtectedResourceMetadataUrl, mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { ApprovalRouter, type ApprovalChannel } from "../approval/types.js";
import { GrantStore } from "../approval/grants.js";
import { withActor, type AuditSink } from "../audit/log.js";
import { Broker } from "../broker.js";
import { expandHome, type IdentityConfig, type Policy } from "../config.js";
import { PolicyEngine } from "../policy/engine.js";
import { registerTools } from "../server.js";
import type { VaultSession } from "../vault/session.js";
import type { VaultBackend } from "../vault/types.js";
import { identitiesOf, policyForIdentity } from "./identity.js";
import { OAUTH_SCOPE, OwnerOAuthProvider } from "./oauth.js";

export interface RemoteServerOptions {
  policy: Policy;
  vault: VaultBackend;
  /** Lock state, for the vault_status / lock_vault tools. */
  session?: VaultSession;
  audit: AuditSink;
  /** Owner-controlled channels by name (web, ntfy, telegram). */
  channels: Partial<Record<string, ApprovalChannel>>;
  /** Phone push channels asked alongside the primary channel (policy.approval.push). */
  alsoNotify?: ApprovalChannel[];
  /** Shared timed-approval store; each OAuth grant gets its own view of it. */
  grants?: GrantStore;
  version: string;
  log?: (msg: string) => void;
}

interface Session {
  transport: StreamableHTTPServerTransport;
  server: McpServer;
  grantId: string;
  identity: string;
  lastSeen: number;
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

function blockListFrom(entries: string[]): BlockList {
  const bl = new BlockList();
  for (const e of entries) {
    const [addr, bits] = e.split("/");
    const type = isIP(addr) === 6 ? "ipv6" : isIP(addr) === 4 ? "ipv4" : null;
    if (!type) throw new Error(`remote.allowed_client_ips: "${e}" is not an IP address or CIDR`);
    if (bits === undefined) bl.addAddress(addr, type);
    else bl.addSubnet(addr, Number(bits), type);
  }
  return bl;
}

function ipAllowed(bl: BlockList, ip: string | undefined): boolean {
  if (!ip) return false;
  const mapped = ip.startsWith("::ffff:") ? ip.slice(7) : ip;
  const type = isIP(mapped) === 6 ? "ipv6" : "ipv4";
  return bl.check(mapped, type);
}

/**
 * Remote mode: Streamable HTTP MCP endpoint at /mcp, protected by this server's own OAuth 2.1 authorization server.
 * Refuses to build without a `remote` section in the policy (public URL + owner passphrase hash).
 */
export function createRemoteApp(opts: RemoteServerOptions) {
  const remote = opts.policy.remote;
  if (!remote) throw new Error("remote mode needs a `remote:` section in the policy (public_url, owner_passphrase_hash). See README → Remote mode.");
  const log = opts.log ?? (() => {});

  const issuer = new URL(remote.public_url);
  const resource = new URL("/mcp", issuer);
  const resourceMetadataUrl = getOAuthProtectedResourceMetadataUrl(resource);
  const identities = identitiesOf(opts.policy);
  const allowedIps = remote.allowed_client_ips ? blockListFrom(remote.allowed_client_ips) : null;

  // The remote caller controls elicitation responses. Only independent owner channels
  // may authorize a request. ApprovalRouter denies if none are available.
  const channels = opts.policy.approval.channels.flatMap((c): ApprovalChannel[] => {
    if (c === "elicitation") return [];
    const ch = opts.channels[c];
    return ch ? [ch] : [];
  });
  const router = new ApprovalRouter(channels, opts.policy.approval.timeout_seconds * 1000, opts.alsoNotify ?? []);

  // One engine per identity, shared by all of its sessions, so rate limits hold across reconnects.
  const grants = opts.grants ?? new GrantStore();
  const perIdentity = new Map<string, { identity: IdentityConfig; policy: Policy; engine: PolicyEngine }>();
  for (const identity of identities) {
    const policy = policyForIdentity(opts.policy, identity);
    perIdentity.set(identity.name, { identity, policy, engine: new PolicyEngine(policy) });
  }

  const provider = new OwnerOAuthProvider({
    issuer,
    resource,
    // Bind consent to the parsed policy. Conservative invalidation includes changes to
    // ordered scope rules, identities, vault selection and the owner passphrase.
    policyFingerprint: createHash("sha256").update(JSON.stringify(opts.policy)).digest("hex"),
    ownerPassphraseHash: remote.owner_passphrase_hash,
    statePath: expandHome(remote.state_path),
    identities,
    policyForConsent: (name) => perIdentity.get(name)!.policy,
    allowedRedirectUris: remote.allowed_redirect_uris,
    accessTokenTtlSeconds: remote.access_token_ttl_seconds,
    refreshTokenTtlDays: remote.refresh_token_ttl_days,
    audit: opts.audit,
    log,
  });

  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", remote.trust_proxy);

  // DNS-rebinding / misrouting guard: only answer for the public host or loopback.
  const allowedHosts = new Set([issuer.host.toLowerCase()]);
  app.use((req: Request, res: Response, next: NextFunction) => {
    const host = (req.headers.host ?? "").toLowerCase();
    const hostname = host.startsWith("[") ? host.slice(0, host.indexOf("]") + 1) : host.split(":")[0];
    if (!allowedHosts.has(host) && !LOOPBACK_HOSTS.has(hostname)) {
      res.status(421).json({ error: "misdirected_request" });
      return;
    }
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Cache-Control", "no-store");
    if (issuer.protocol === "https:") res.setHeader("Strict-Transport-Security", "max-age=31536000");
    next();
  });

  // Client registration is unauthenticated. Parse its body here with a small limit (the SDK's own parser allows 100kb
  // and then skips an already-parsed body).
  app.post("/register", express.json({ limit: "16kb" }));

  app.use(
    mcpAuthRouter({
      provider,
      issuerUrl: issuer,
      resourceServerUrl: resource,
      scopesSupported: [OAUTH_SCOPE, "offline_access"],
      resourceName: "Bitwarden MCP",
      // The SDK's default makes client secrets expire after 30 days, which silently breaks refresh for confidential
      // clients when refresh_token_ttl_days is longer. A secret is worth nothing without an owner-approved grant, and
      // grants carry their own expiry, so secrets don't expire on their own.
      clientRegistrationOptions: { clientSecretExpirySeconds: 0 },
    }),
  );

  app.post("/oauth/consent", express.urlencoded({ extended: false, limit: "8kb" }), (req, res, next) => {
    // Same-origin form posts only (no Origin header is fine: some browsers omit it on same-origin navigations).
    // "Origin: null" is what Chromium sends for a form POST from a page with Referrer-Policy: no-referrer; accept it
    // only when the browser itself vouches that the request is same-origin (Sec-Fetch-Site can't be set by a page).
    const origin = req.headers.origin;
    const sameOriginNull = origin === "null" && req.headers["sec-fetch-site"] === "same-origin";
    if (origin && origin !== issuer.origin && !sameOriginNull) {
      res.status(403).send("cross-origin request refused");
      return;
    }
    provider.handleConsent(req.body ?? {}, res).catch(next);
  });

  // ---- MCP endpoint --------------------------------------------------------

  const sessions = new Map<string, Session>();
  const idleMs = remote.session_idle_minutes * 60_000;
  const closeSession = (id: string) => {
    const s = sessions.get(id);
    if (!s) return;
    sessions.delete(id);
    s.transport.close().catch(() => {});
    s.server.close().catch(() => {});
  };
  const sweep = setInterval(() => {
    for (const [id, s] of sessions) if (Date.now() - s.lastSeen > idleMs) closeSession(id);
  }, 60_000);
  sweep.unref();

  const bearer = requireBearerAuth({ verifier: provider, resourceMetadataUrl, expectedResource: resource });
  const rpcError = (res: Response, status: number, message: string) =>
    res.status(status).json({ jsonrpc: "2.0", error: { code: -32000, message }, id: null });

  const mcpHandler = async (req: Request, res: Response) => {
    if (allowedIps && !ipAllowed(allowedIps, req.ip)) {
      rpcError(res, 403, "client IP not allowed");
      return;
    }
    const origin = req.headers.origin;
    if (origin && origin !== issuer.origin) {
      rpcError(res, 403, "origin not allowed");
      return;
    }
    const auth = req.auth!;
    const grantId = String(auth.extra?.grantId ?? "");
    const identityName = String(auth.extra?.identity ?? "");
    const sid = req.headers["mcp-session-id"];

    if (typeof sid === "string") {
      const s = sessions.get(sid);
      // A session belongs to the grant that opened it. Another token can't use it, even a valid one.
      if (!s || s.grantId !== grantId) {
        rpcError(res, 404, "session not found");
        return;
      }
      s.lastSeen = Date.now();
      await s.transport.handleRequest(req, res, req.body);
      if (req.method === "DELETE") closeSession(sid);
      return;
    }

    if (req.method !== "POST" || !isInitializeRequest(req.body)) {
      rpcError(res, 400, "missing mcp-session-id; send initialize first");
      return;
    }
    const entry = perIdentity.get(identityName);
    if (!entry) {
      rpcError(res, 403, "this connection's identity no longer exists in the policy; reconnect");
      return;
    }
    if (sessions.size >= remote.max_sessions) {
      const oldest = [...sessions.entries()].sort((a, b) => a[1].lastSeen - b[1].lastSeen)[0];
      closeSession(oldest[0]);
    }

    const server = new McpServer({ name: "bitwarden-mcp", version: opts.version }, { capabilities: { tools: {} } });
    const actor = { identity: identityName, client_id: auth.clientId, client_name: auth.extra?.clientName as string | undefined };
    registerTools(server, new Broker(entry.policy, opts.vault, router, withActor(opts.audit, actor), entry.engine, grants.forOwner(grantId)), opts.session);

    const transport: StreamableHTTPServerTransport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
      onsessioninitialized: (id) => {
        sessions.set(id, { transport, server, grantId, identity: identityName, lastSeen: Date.now() });
      },
    });
    transport.onclose = () => {
      if (transport.sessionId) sessions.delete(transport.sessionId);
    };
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
    log(`session opened for identity "${identityName}" (client ${actor.client_name ?? actor.client_id})`);
  };

  app.all("/mcp", bearer, express.json({ limit: "256kb" }), (req, res, next) => {
    mcpHandler(req, res).catch(next);
  });

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    // Body-parser errors (oversized or malformed bodies) are the client's fault: answer them as such.
    const status = (err as { status?: number })?.status;
    if (typeof status === "number" && status >= 400 && status < 500) {
      if (!res.headersSent) res.status(status).json({ error: status === 413 ? "request_too_large" : "invalid_request" });
      return;
    }
    log(`http error: ${(err as Error)?.message ?? err}`);
    if (!res.headersSent) res.status(500).json({ error: "server_error" });
  });

  return {
    app,
    provider,
    sessions,
    resource,
    async listen(): Promise<{ server: HttpServer; port: number; close: () => Promise<void> }> {
      if (!LOOPBACK_HOSTS.has(remote.host) && remote.host !== "::1") {
        log(`warning: listening on ${remote.host}, not loopback. Make sure only your TLS proxy can reach port ${remote.port}.`);
      }
      const server = await new Promise<HttpServer>((resolve, reject) => {
        const s = app.listen(remote.port, remote.host, (err?: Error) => (err ? reject(err) : resolve(s)));
      });
      const port = (server.address() as AddressInfo).port;
      return {
        server,
        port,
        close: async () => {
          clearInterval(sweep);
          for (const id of [...sessions.keys()]) closeSession(id);
          await new Promise<void>((r) => server.close(() => r()));
        },
      };
    },
  };
}
