import { createHash, randomBytes, randomUUID } from "node:crypto";
import { chownSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { Response } from "express";
import type { OAuthRegisteredClientsStore } from "@modelcontextprotocol/sdk/server/auth/clients.js";
import {
  InvalidClientMetadataError,
  InvalidGrantError,
  InvalidScopeError,
  InvalidTargetError,
  InvalidTokenError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { redirectUriMatches } from "@modelcontextprotocol/sdk/server/auth/handlers/authorize.js";
import type { AuthorizationParams, OAuthServerProvider } from "@modelcontextprotocol/sdk/server/auth/provider.js";
import type { AuthInfo } from "@modelcontextprotocol/sdk/server/auth/types.js";
import type { OAuthClientInformationFull, OAuthTokenRevocationRequest, OAuthTokens } from "@modelcontextprotocol/sdk/shared/auth.js";
import { verifyPin } from "../approval/pin.js";
import type { AuditSink } from "../audit/log.js";
import type { IdentityConfig, Policy } from "../config.js";
import { renderConsentPage, renderMessagePage } from "./consentPage.js";

export const OAUTH_SCOPE = "bitwarden";

const OFFLINE_SCOPE = "offline_access";
const RENEWABLE = OAUTH_SCOPE + " " + OFFLINE_SCOPE;
function mayRefresh(client: OAuthClientInformationFull) {
  return client.grant_types?.includes("refresh_token") && client.scope?.split(" ").includes(OFFLINE_SCOPE);
}

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const token = (prefix: string) => `${prefix}_${randomBytes(32).toString("base64url")}`;
const now = () => Date.now();
/** The client address as Express computed it (honours remote.trust_proxy, so it is the real client behind nginx/Caddy). */
const clientIp = (res: Response) => res.req?.ip ?? "-";

const CODE_TTL_MS = 60_000;
const PENDING_TTL_MS = 10 * 60_000;
const MAX_PENDING = 50;
const MAX_CLIENTS = 100;
const MAX_FAILURES_PER_PENDING = 3;
/** Wrong passphrases from one client IP before that IP is locked out for LOCKOUT_WINDOW_MS. */
const LOCKOUT_FAILURES = 5;
const LOCKOUT_WINDOW_MS = 15 * 60_000;
/**
 * Wrong passphrases from all IPs together, per hour, before consent is locked for everyone for an hour. Per-IP
 * lockout alone would let a botnet guess faster; a global-only lockout let anyone lock the owner out with 5 tries.
 * Either way the guessing rate stays around 20 per hour.
 */
const GLOBAL_LOCKOUT_FAILURES = 20;
const GLOBAL_LOCKOUT_WINDOW_MS = 60 * 60_000;
const MAX_TRACKED_IPS = 1000;
const USED_REFRESH_KEPT = 20;
/** Registration is unauthenticated: keep what a client can make us store (and show on the consent page) small. */
const MAX_CLIENT_NAME = 100;
const MAX_REDIRECT_URIS = 5;

interface Grant {
  policy_fingerprint: string;
  id: string;
  client_id: string;
  identity: string;
  resource: string;
  created_at: number;
  refresh_hash?: string;
  refresh_expires_at: number;
  /** Hashes of refresh tokens already rotated away. Presenting one again means it leaked: the grant is revoked. */
  used_refresh_hashes: string[];
}

interface State {
  version: 1;
  clients: Record<string, OAuthClientInformationFull>;
  grants: Record<string, Grant>;
}

interface PendingAuth {
  id: string;
  client: OAuthClientInformationFull;
  params: AuthorizationParams;
  createdAt: number;
  failures: number;
}

interface AuthCode {
  clientId: string;
  redirectUri: string;
  challenge: string;
  resource: string;
  identity: string;
  expiresAt: number;
  challengeIssued: boolean;
  offline: boolean;
}

interface AccessToken {
  grantId: string;
  clientId: string;
  identity: string;
  resource: string;
  expiresAt: number;
}

export interface OwnerOAuthOptions {
  policyFingerprint: string;
  /** Issuer / public origin, e.g. https://bw.example.com */
  issuer: URL;
  /** The protected resource (the MCP endpoint URL). Tokens are bound to it. */
  resource: URL;
  ownerPassphraseHash: string;
  statePath: string;
  identities: IdentityConfig[];
  policyForConsent: (name: string) => Policy;
  allowedRedirectUris: string[];
  accessTokenTtlSeconds: number;
  refreshTokenTtlDays: number;
  audit: AuditSink;
  log?: (msg: string) => void;
}

/**
 * A single-owner OAuth 2.1 authorization server for remote mode.
 *
 *  - Clients self-register (DCR), but registering grants nothing. A connection only gets tokens after the owner
 *    approves it on the consent page with the owner passphrase and picks which policy identity it acts as.
 *  - PKCE S256 is enforced by the SDK's token handler; each code is single-use and allows only one PKCE attempt.
 *  - Tokens are opaque random strings, stored only as SHA-256 hashes, and bound to this server's resource URL (audience).
 *  - Refresh tokens rotate on every use. Reusing an old one revokes the whole grant.
 *  - Redirect URIs must be on an allowlist (Claude's callback and loopback by default).
 */
export class OwnerOAuthProvider implements OAuthServerProvider {
  private state: State = { version: 1, clients: {}, grants: {} };
  private stateMtime = 0;
  private readonly pending = new Map<string, PendingAuth>();
  private readonly codes = new Map<string, AuthCode>();
  private readonly accessTokens = new Map<string, AccessToken>();
  private failures: number[] = [];
  private readonly ipFailures = new Map<string, number[]>();
  private lockedUntil = 0;
  readonly clientsStore: OAuthRegisteredClientsStore;

  constructor(private readonly opts: OwnerOAuthOptions) {
    this.load();
    this.clientsStore = {
      getClient: (id) => {
        this.reloadIfChanged();
        const c = this.state.clients[id];
        // Clients registered before secrets stopped expiring carry a 30-day expiry; ignore it (see http.ts).
        return c && { ...c, client_secret_expires_at: c.client_secret ? 0 : undefined };
      },
      registerClient: (client) => this.registerClient(client as OAuthClientInformationFull),
    };
  }

  // ---- persistence -------------------------------------------------------

  private load() {
    if (!existsSync(this.opts.statePath)) return;
    const parsed = JSON.parse(readFileSync(this.opts.statePath, "utf8")) as State;
    if (parsed.version !== 1) throw new Error(`unsupported OAuth state file version in ${this.opts.statePath}`);
    this.state = { version: 1, clients: parsed.clients ?? {}, grants: parsed.grants ?? {} };
    // Persist revocations so reverting a policy cannot revive old or pre-upgrade grants.
    let changed = false;
    for (const [id, grant] of Object.entries(this.state.grants)) {
      if (grant.policy_fingerprint !== this.opts.policyFingerprint) {
        delete this.state.grants[id];
        changed = true;
      }
    }
    if (changed) this.save();
    this.stateMtime = statSync(this.opts.statePath).mtimeMs;
    if (process.platform !== "win32" && statSync(this.opts.statePath).mode & 0o077) {
      this.opts.log?.(`warning: ${this.opts.statePath} is readable by other users; chmod 600 it`);
    }
  }

  /** Picks up `bitwarden-mcp revoke-grants` run while the server is up. */
  private reloadIfChanged() {
    if (!existsSync(this.opts.statePath)) {
      if (this.stateMtime) {
        this.state = { version: 1, clients: {}, grants: {} };
        this.stateMtime = 0;
      }
      return;
    }
    const m = statSync(this.opts.statePath).mtimeMs;
    if (m !== this.stateMtime) this.load();
  }

  /** Expired grants can never be refreshed again. Dropping them keeps the file small and lets their clients be evicted. */
  private pruneExpiredGrants() {
    for (const [id, g] of Object.entries(this.state.grants)) if (now() > g.refresh_expires_at) delete this.state.grants[id];
  }

  private save() {
    this.pruneExpiredGrants();
    mkdirSync(dirname(this.opts.statePath), { recursive: true, mode: 0o700 });
    const tmp = `${this.opts.statePath}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.state, null, 2), { mode: 0o600 });
    renameSync(tmp, this.opts.statePath);
    this.stateMtime = statSync(this.opts.statePath).mtimeMs;
  }

  // ---- clients -----------------------------------------------------------

  redirectAllowed(uri: string): boolean {
    return this.opts.allowedRedirectUris.some((allowed) => redirectUriMatches(uri, allowed));
  }

  private registerClient(client: OAuthClientInformationFull): OAuthClientInformationFull {
    this.reloadIfChanged();
    if (!client.redirect_uris?.length) throw new InvalidClientMetadataError("redirect_uris is required");
    if (client.redirect_uris.length > MAX_REDIRECT_URIS) throw new InvalidClientMetadataError(`at most ${MAX_REDIRECT_URIS} redirect_uris`);
    if (client.client_name !== undefined && client.client_name.length > MAX_CLIENT_NAME) {
      throw new InvalidClientMetadataError(`client_name is longer than ${MAX_CLIENT_NAME} characters`);
    }
    for (const uri of client.redirect_uris) {
      if (!this.redirectAllowed(String(uri))) {
        throw new InvalidClientMetadataError(`redirect_uri ${uri} is not allowed by this server (see remote.allowed_redirect_uris)`);
      }
    }
    const grantTypes = client.grant_types ?? ["authorization_code"];
    if (!grantTypes.includes("authorization_code")) throw new InvalidClientMetadataError("authorization_code is required");
    const scopes = client.scope?.split(" ");
    if (scopes && (!scopes.includes(OAUTH_SCOPE) || scopes.some((s) => s !== OAUTH_SCOPE && s !== OFFLINE_SCOPE))) {
      throw new InvalidClientMetadataError("unsupported scope");
    }
    const renewable = grantTypes.includes("refresh_token") && (!scopes || scopes.includes(OFFLINE_SCOPE));
    if (grantTypes.some((g) => g !== "authorization_code" && g !== "refresh_token")) {
      throw new InvalidClientMetadataError("only authorization_code and refresh_token grants are supported");
    }
    // Registration is unauthenticated, so cap stored clients. Evict the oldest clients that hold no grant.
    this.pruneExpiredGrants();
    const ids = Object.keys(this.state.clients);
    if (ids.length >= MAX_CLIENTS) {
      const withGrants = new Set(Object.values(this.state.grants).map((g) => g.client_id));
      const evictable = ids
        .filter((id) => !withGrants.has(id))
        .sort((a, b) => (this.state.clients[a].client_id_issued_at ?? 0) - (this.state.clients[b].client_id_issued_at ?? 0));
      if (!evictable.length) throw new InvalidClientMetadataError("too many registered clients");
      delete this.state.clients[evictable[0]];
    }
    // Keep only the fields this server uses. The rest (logo_uri, jwks, contacts, software_statement, ...) is never read,
    // and storing it would let anyone grow the state file that is rewritten on every token refresh.
    const stored: OAuthClientInformationFull = {
      client_id: client.client_id,
      client_id_issued_at: client.client_id_issued_at,
      client_secret: client.client_secret,
      client_secret_expires_at: client.client_secret_expires_at,
      client_name: client.client_name,
      redirect_uris: client.redirect_uris,
      token_endpoint_auth_method: client.token_endpoint_auth_method,
      grant_types: grantTypes,
      response_types: client.response_types,
      scope: renewable ? RENEWABLE : OAUTH_SCOPE,
    };
    this.state.clients[stored.client_id] = stored;
    this.save();
    return stored;
  }

  // ---- authorization (consent page) --------------------------------------

  private checkResource(resource: URL | string | undefined) {
    if (resource === undefined) return;
    const r = new URL(String(resource));
    r.hash = "";
    if (r.href.replace(/\/$/, "") !== this.opts.resource.href.replace(/\/$/, "")) {
      throw new InvalidTargetError(`this server only issues tokens for ${this.opts.resource.href}`);
    }
  }

  private locked(ip: string): boolean {
    if (now() < this.lockedUntil) return true;
    const recent = (this.ipFailures.get(ip) ?? []).filter((t) => now() - t < LOCKOUT_WINDOW_MS);
    return recent.length >= LOCKOUT_FAILURES;
  }

  private recordFailure(ip: string) {
    const t = now();
    this.failures = [...this.failures.filter((f) => t - f < GLOBAL_LOCKOUT_WINDOW_MS), t];
    if (this.failures.length >= GLOBAL_LOCKOUT_FAILURES) {
      this.lockedUntil = t + GLOBAL_LOCKOUT_WINDOW_MS;
      this.opts.log?.("consent locked for everyone for an hour after many wrong passphrases from several addresses");
    }
    const mine = [...(this.ipFailures.get(ip) ?? []).filter((f) => t - f < LOCKOUT_WINDOW_MS), t];
    this.ipFailures.set(ip, mine);
    if (mine.length === LOCKOUT_FAILURES) this.opts.log?.(`consent locked for 15 minutes for ${ip} after repeated wrong passphrases`);
    if (this.ipFailures.size > MAX_TRACKED_IPS) {
      for (const [k, v] of this.ipFailures) if (!v.some((f) => t - f < LOCKOUT_WINDOW_MS)) this.ipFailures.delete(k);
      // Still too many live entries: drop the oldest. The global limit still holds.
      while (this.ipFailures.size > MAX_TRACKED_IPS) this.ipFailures.delete(this.ipFailures.keys().next().value!);
    }
  }

  async authorize(client: OAuthClientInformationFull, params: AuthorizationParams, res: Response): Promise<void> {
    if (!this.redirectAllowed(params.redirectUri)) {
      res.status(400).type("html").send(renderMessagePage("Redirect not allowed", "This client's redirect address is not on the server's allowlist."));
      return;
    }
    this.checkResource(params.resource);
    const requested = params.scopes?.length ? params.scopes : [OAUTH_SCOPE];
    if (!client.grant_types?.includes("authorization_code") || !requested.includes(OAUTH_SCOPE) ||
        requested.some((s) => s !== OAUTH_SCOPE && !(s === OFFLINE_SCOPE && mayRefresh(client)))) {
      throw new InvalidScopeError("requested scope not allowed for this client");
    }
    for (const [id, p] of this.pending) if (now() - p.createdAt > PENDING_TTL_MS) this.pending.delete(id);
    if (this.pending.size >= MAX_PENDING) {
      const oldest = [...this.pending.values()].sort((a, b) => a.createdAt - b.createdAt)[0];
      this.pending.delete(oldest.id);
    }
    const pending: PendingAuth = { id: randomBytes(32).toString("base64url"), client, params, createdAt: now(), failures: 0 };
    this.pending.set(pending.id, pending);
    this.sendConsent(res, pending);
  }

  private sendConsent(res: Response, p: PendingAuth, error?: string) {
    const nonce = randomBytes(16).toString("base64");
    const redirectOrigin = new URL(p.params.redirectUri).origin;
    res.setHeader(
      "Content-Security-Policy",
      `default-src 'none'; style-src 'nonce-${nonce}'; form-action 'self' ${redirectOrigin}; frame-ancestors 'none'; base-uri 'none'`,
    );
    res.setHeader("X-Frame-Options", "DENY");
    // With the site-wide "no-referrer", Chromium-based browsers send "Origin: null" on the consent form POST,
    // which the same-origin check refuses. "same-origin" sends the real Origin to us and nothing to the client.
    res.setHeader("Referrer-Policy", "same-origin");
    res.status(error ? 400 : 200).type("html").send(
      renderConsentPage({
        nonce,
        pendingId: p.id,
        clientName: p.client.client_name ?? "(unnamed client)",
        clientId: p.client.client_id,
        redirectUri: p.params.redirectUri,
        identities: this.opts.identities,
        policyForConsent: this.opts.policyForConsent,
        accessSeconds: this.opts.accessTokenTtlSeconds,
        refreshDays: p.params.scopes?.includes(OFFLINE_SCOPE) ? this.opts.refreshTokenTtlDays : undefined,
        error: this.locked(clientIp(res)) ? "Too many wrong passphrases. Approvals are locked for a few minutes." : error,
      }),
    );
  }

  /** POST /oauth/consent */
  async handleConsent(body: Record<string, unknown>, res: Response): Promise<void> {
    const get = (k: string) => (typeof body[k] === "string" ? (body[k] as string) : "");
    const p = this.pending.get(get("pending"));
    if (!p || now() - p.createdAt > PENDING_TTL_MS) {
      res.status(400).type("html").send(renderMessagePage("Request expired", "Start the connection again from your MCP client."));
      return;
    }
    const identity = this.opts.identities.find((i) => i.name === get("identity"));
    const actor = { identity: identity?.name ?? "-", client_id: p.client.client_id, client_name: p.client.client_name };
    const redirect = (params: Record<string, string>) => {
      const u = new URL(p.params.redirectUri);
      for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
      if (p.params.state !== undefined) u.searchParams.set("state", p.params.state);
      u.searchParams.set("iss", this.opts.issuer.href);
      res.redirect(302, u.href);
    };

    if (get("decision") !== "approve") {
      this.pending.delete(p.id);
      this.opts.audit.write({ request_id: randomUUID(), tool: "oauth_consent", event: "denied", actor, detail: "owner declined the connection" });
      redirect({ error: "access_denied", error_description: "the owner declined this connection" });
      return;
    }
    if (this.locked(clientIp(res))) {
      this.sendConsent(res, p);
      return;
    }
    if (!identity) {
      this.sendConsent(res, p, "Pick an identity for this connection.");
      return;
    }
    if (!verifyPin(get("passphrase"), this.opts.ownerPassphraseHash)) {
      p.failures++;
      this.recordFailure(clientIp(res));
      this.opts.audit.write({ request_id: randomUUID(), tool: "oauth_consent", event: "denied", actor, detail: "wrong owner passphrase" });
      if (p.failures >= MAX_FAILURES_PER_PENDING) {
        this.pending.delete(p.id);
        redirect({ error: "access_denied", error_description: "too many wrong passphrases" });
        return;
      }
      this.sendConsent(res, p, "Wrong passphrase.");
      return;
    }

    this.pending.delete(p.id);
    const code = randomBytes(32).toString("base64url");
    this.codes.set(code, {
      clientId: p.client.client_id,
      redirectUri: p.params.redirectUri,
      challenge: p.params.codeChallenge,
      resource: this.opts.resource.href,
      identity: identity.name,
      expiresAt: now() + CODE_TTL_MS,
      challengeIssued: false,
      offline: p.params.scopes?.includes(OFFLINE_SCOPE) ?? false,
    });
    this.opts.audit.write({
      request_id: randomUUID(),
      tool: "oauth_consent",
      event: "approved",
      actor: { ...actor, identity: identity.name },
      detail: `redirect=${new URL(p.params.redirectUri).origin}`,
    });
    redirect({ code });
  }

  // ---- tokens ------------------------------------------------------------

  private liveCode(client: OAuthClientInformationFull, code: string): AuthCode {
    const c = this.codes.get(code);
    if (!c || c.clientId !== client.client_id || now() > c.expiresAt) {
      this.codes.delete(code);
      throw new InvalidGrantError("invalid or expired authorization code");
    }
    return c;
  }

  async challengeForAuthorizationCode(client: OAuthClientInformationFull, code: string): Promise<string> {
    const c = this.liveCode(client, code);
    // One PKCE attempt per code: a failed verifier burns the code.
    if (c.challengeIssued) {
      this.codes.delete(code);
      throw new InvalidGrantError("authorization code already used");
    }
    c.challengeIssued = true;
    return c.challenge;
  }

  async exchangeAuthorizationCode(
    client: OAuthClientInformationFull,
    code: string,
    _verifier?: string,
    redirectUri?: string,
    resource?: URL,
  ): Promise<OAuthTokens> {
    const c = this.liveCode(client, code);
    this.codes.delete(code);
    if (!c.challengeIssued) throw new InvalidGrantError("PKCE verification is required");
    if (redirectUri !== undefined && redirectUri !== c.redirectUri) throw new InvalidGrantError("redirect_uri does not match the authorization request");
    this.checkResource(resource);
    this.reloadIfChanged();
    if (!client.grant_types?.includes("authorization_code") || (c.offline && !mayRefresh(client))) {
      throw new InvalidGrantError("client registration no longer permits this grant");
    }
    const refresh = c.offline ? token("bwmcp_rt") : undefined;
    const grant: Grant = {
      id: randomUUID(),
      client_id: client.client_id,
      identity: c.identity,
      policy_fingerprint: this.opts.policyFingerprint,
      resource: c.resource,
      created_at: now(),
      refresh_hash: refresh ? sha256(refresh) : undefined,
      refresh_expires_at: now() + (refresh ? this.opts.refreshTokenTtlDays * 86_400_000 : this.opts.accessTokenTtlSeconds * 1000),
      used_refresh_hashes: [],
    };
    this.state.grants[grant.id] = grant;
    this.save();
    return this.issueAccess(grant, refresh);
  }

  private issueAccess(grant: Grant, refresh?: string): OAuthTokens {
    const access = token("bwmcp_at");
    const issued = now();
    const expiresAt = Math.min(grant.refresh_expires_at, issued + this.opts.accessTokenTtlSeconds * 1000);
    this.accessTokens.set(sha256(access), {
      grantId: grant.id,
      clientId: grant.client_id,
      identity: grant.identity,
      resource: grant.resource,
      expiresAt,
    });
    for (const [h, t] of this.accessTokens) if (now() > t.expiresAt) this.accessTokens.delete(h);
    return {
      access_token: access,
      token_type: "Bearer",
      expires_in: Math.ceil((expiresAt - issued) / 1000),
      refresh_token: refresh,
      scope: refresh ? RENEWABLE : OAUTH_SCOPE,
    };
  }

  private revokeGrant(id: string, why: string) {
    const g = this.state.grants[id];
    if (!g) return;
    delete this.state.grants[id];
    for (const [h, t] of this.accessTokens) if (t.grantId === id) this.accessTokens.delete(h);
    this.save();
    this.opts.audit.write({ request_id: randomUUID(), tool: "oauth", event: "denied", actor: { identity: g.identity, client_id: g.client_id }, detail: `grant revoked: ${why}` });
    this.opts.log?.(`OAuth grant ${id} revoked: ${why}`);
  }

  async exchangeRefreshToken(client: OAuthClientInformationFull, refreshToken: string, scopes?: string[], resource?: URL): Promise<OAuthTokens> {
    this.reloadIfChanged();
    const h = sha256(refreshToken);
    const grants = Object.values(this.state.grants);
    const reused = grants.find((g) => g.used_refresh_hashes.includes(h));
    if (reused) {
      this.revokeGrant(reused.id, "an old refresh token was used again (possible token theft)");
      throw new InvalidGrantError("refresh token was already used");
    }
    const grant = grants.find((g) => g.refresh_hash === h);
    if (!grant || grant.client_id !== client.client_id) throw new InvalidGrantError("invalid refresh token");
    if (!mayRefresh(client)) throw new InvalidGrantError("client not registered for refresh");
    if (scopes && (!scopes.includes(OAUTH_SCOPE) || scopes.some((s) => s !== OAUTH_SCOPE && s !== OFFLINE_SCOPE))) {
      throw new InvalidScopeError("invalid refresh scope");
    }
    if (now() >= grant.refresh_expires_at) {
      this.revokeGrant(grant.id, "refresh token expired");
      throw new InvalidGrantError("refresh token expired");
    }
    this.checkResource(resource);
    const refresh = !scopes || scopes.includes(OFFLINE_SCOPE) ? token("bwmcp_rt") : undefined;
    grant.used_refresh_hashes = [...grant.used_refresh_hashes, h].slice(-USED_REFRESH_KEPT);
    grant.refresh_hash = refresh ? sha256(refresh) : undefined;
    if (!refresh) grant.refresh_expires_at = Math.min(grant.refresh_expires_at, now() + this.opts.accessTokenTtlSeconds * 1000);
    for (const [k, t] of this.accessTokens) if (t.grantId === grant.id) this.accessTokens.delete(k);
    this.save();
    return this.issueAccess(grant, refresh);
  }

  async verifyAccessToken(accessToken: string): Promise<AuthInfo> {
    const t = this.accessTokens.get(sha256(accessToken));
    if (!t || now() > t.expiresAt) throw new InvalidTokenError("invalid or expired access token");
    this.reloadIfChanged();
    if (!this.state.grants[t.grantId]) {
      this.accessTokens.delete(sha256(accessToken));
      throw new InvalidTokenError("access token was revoked");
    }
    const client = this.state.clients[t.clientId];
    return {
      token: accessToken,
      clientId: t.clientId,
      scopes: [OAUTH_SCOPE],
      expiresAt: Math.floor(t.expiresAt / 1000),
      resource: new URL(t.resource),
      extra: { identity: t.identity, grantId: t.grantId, clientName: client?.client_name },
    };
  }

  async revokeToken(client: OAuthClientInformationFull, request: OAuthTokenRevocationRequest): Promise<void> {
    const h = sha256(request.token);
    const access = this.accessTokens.get(h);
    if (access && access.clientId === client.client_id) {
      this.accessTokens.delete(h);
      return;
    }
    this.reloadIfChanged();
    const grant = Object.values(this.state.grants).find((g) => g.refresh_hash === h && g.client_id === client.client_id);
    if (grant) this.revokeGrant(grant.id, "revoked by client");
  }
}

/** For the `revoke-grants` command: drops every grant (and optionally every registered client). */
export function revokeAllGrants(statePath: string, alsoClients: boolean): number {
  if (!existsSync(statePath)) return 0;
  const state = JSON.parse(readFileSync(statePath, "utf8")) as State;
  const n = Object.keys(state.grants ?? {}).length;
  state.grants = {};
  if (alsoClients) state.clients = {};
  const tmp = `${statePath}.revoke.tmp`;
  writeFileSync(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
  // Run with sudo, the new file would belong to root and the server (its own user) could no longer read it,
  // which breaks every OAuth request. Keep the original owner.
  if (process.getuid?.() === 0) {
    const st = statSync(statePath);
    chownSync(tmp, st.uid, st.gid);
  }
  renameSync(tmp, statePath);
  return n;
}
