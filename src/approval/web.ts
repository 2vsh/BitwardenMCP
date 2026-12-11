import { execFile } from "node:child_process";
import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import type { PasskeyAuth } from "./passkeys.js";
import { verifyPin } from "./pin.js";
import { displaySafe, MAX_REASON_CHARS, type ApprovalChannel, type ApprovalRequest, type ApprovalResult } from "./types.js";

export interface WebPasskeyOptions {
  auth: PasskeyAuth;
  /** Require a fresh passkey assertion, bound to the request, for every approval (not just to sign in). */
  perApproval: boolean;
  /** Sign-in session lifetime. */
  sessionIdleMs: number;
  sessionMaxMs: number;
  /** Print a one-time enrollment link even if passkeys are already registered. */
  enroll?: boolean;
}

export interface WebChannelOptions {
  /** Bind address. Anything other than loopback is only allowed in public mode (behind a TLS reverse proxy). */
  host: string;
  port: number;
  openBrowser: boolean;
  pinHash?: string;
  log?: (msg: string) => void;
  /**
   * Public mode: the HTTPS URL a reverse proxy serves this page at (e.g. https://approve.example.com).
   * The per-run token link is disabled and you sign in with a passkey instead.
   */
  publicUrl?: string;
  passkeys?: WebPasskeyOptions;
}

interface Pending {
  req: ApprovalRequest;
  resolve: (r: ApprovalResult) => void;
  pinFailures: number;
}

interface Session {
  createdAt: number;
  lastSeen: number;
}

interface PendingUnlock {
  info: UnlockInfo;
  tryPassword: (password: string) => Promise<boolean>;
  attemptsLeft: number;
  busy: boolean;
  finish: (err?: Error) => void;
}

/** What the unlock card on the page shows. Agent-supplied text is rendered as plain text. */
export interface UnlockInfo {
  id: string;
  lockedBecause: string;
  tool?: string;
  agentReason?: string;
  createdAt: number;
}

const MAX_PIN_FAILURES = 5;
/** The one-time enrollment link stops working this long after it was printed. */
export const ENROLL_LINK_TTL_MS = 30 * 60_000;
/** A signed-in session can add another passkey only this soon after signing in. */
const ADD_PASSKEY_FRESHNESS_MS = 5 * 60_000;

const SESSION_COOKIE = "__Host-bwmcp_s";
const PRE_COOKIE = "__Host-bwmcp_pre";
const ENROLL_COOKIE = "__Host-bwmcp_enr";

function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

function openUrl(url: string) {
  const [cmd, args] =
    process.platform === "darwin"
      ? ["open", [url]]
      : process.platform === "win32"
        ? ["cmd", ["/c", "start", "", url]]
        : ["xdg-open", [url]];
  execFile(cmd as string, args as string[], () => {});
}

function getCookie(req: IncomingMessage, name: string): string | undefined {
  const cookie = req.headers.cookie ?? "";
  for (const part of cookie.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return undefined;
}

const secureCookie = (name: string, value: string, maxAgeS?: number) =>
  `${name}=${value}; Secure; HttpOnly; SameSite=Strict; Path=/${maxAgeS !== undefined ? `; Max-Age=${maxAgeS}` : ""}`;

const LOOPBACK = new Set(["127.0.0.1", "::1"]);

/**
 * Approval page. Started lazily the first time a request needs it (or eagerly in public mode).
 *
 * Local mode (default):
 *  - binds to loopback only, and rejects requests whose Host header isn't loopback (DNS rebinding)
 *  - a random per-process token is required; it is exchanged for an HttpOnly SameSite=Strict cookie
 *  - optional PIN (scrypt hash in the policy) so a local process that finds the URL still can't approve
 *
 * Public mode (publicUrl set, meant to sit behind a TLS reverse proxy such as Caddy):
 *  - Host and Origin must match the public URL exactly
 *  - sign-in is a WebAuthn passkey with user verification; there is no token link
 *  - by default every approval needs its own passkey assertion, bound to that request
 *  - the first passkey is enrolled through a one-time link printed only to the server log
 *  - __Host- Secure cookies, server-side sessions with idle and absolute expiry, HSTS
 *
 * Both modes: state-changing calls need a custom header and same-origin Origin, strict CSP,
 * and all agent-supplied text is rendered with textContent.
 */
export class WebChannel implements ApprovalChannel {
  readonly name = "web";
  private server: Server | null = null;
  private starting: Promise<void> | null = null;
  private readonly token = randomBytes(32).toString("base64url");
  private readonly pending = new Map<string, Pending>();
  private readonly unlocks = new Map<string, PendingUnlock>();
  private port = 0;
  private readonly publicOrigin: string | null;
  private readonly publicHost: string | null;
  private readonly sessions = new Map<string, Session>();
  private enrollToken: string | null = null;
  private enrollExpires = 0;
  /** Set while an enrollment through the one-time link is being verified, so the link can't enroll twice. */
  private enrollInFlight = false;

  constructor(private readonly opts: WebChannelOptions) {
    if (opts.publicUrl) {
      const u = new URL(opts.publicUrl);
      if (u.protocol !== "https:" && u.hostname !== "localhost") throw new Error("approval.web.public_url must be https");
      if (!opts.passkeys) throw new Error("public mode requires passkeys");
      if (opts.passkeys.auth.origin !== u.origin) throw new Error("passkey origin must match approval.web.public_url");
      this.publicOrigin = u.origin;
      this.publicHost = u.host.toLowerCase();
    } else {
      if (!LOOPBACK.has(opts.host)) throw new Error("the approval page may only bind to a non-loopback address in public mode");
      this.publicOrigin = null;
      this.publicHost = null;
    }
  }

  private get isPublic(): boolean {
    return this.publicOrigin !== null;
  }

  available(): boolean {
    return true;
  }

  /** The link to give the user. In public mode it carries no secret. */
  get url(): string {
    if (this.publicOrigin) return `${this.publicOrigin}/`;
    return `http://127.0.0.1:${this.port}/auth?t=${this.token}`;
  }

  /** Public mode only: the one-time enrollment link, if enrollment is open. */
  get enrollUrl(): string | null {
    return this.publicOrigin && this.liveEnrollToken() ? `${this.publicOrigin}/enroll?t=${this.enrollToken}` : null;
  }

  /** The enrollment token while it is still usable (not used, not expired). */
  private liveEnrollToken(): string | null {
    if (this.enrollToken && Date.now() > this.enrollExpires) this.enrollToken = null;
    return this.enrollToken;
  }

  async start(): Promise<void> {
    if (this.server) return;
    if (!this.starting) this.starting = this.listen();
    await this.starting;
  }

  private listen(): Promise<void> {
    const server = createServer((req, res) => {
      this.handle(req, res).catch(() => {
        if (!res.headersSent) res.writeHead(500);
        res.end();
      });
    });
    const tryPort = (port: number) =>
      new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, this.opts.host, () => {
          server.off("error", reject);
          resolve();
        });
      });
    return tryPort(this.opts.port)
      .catch((e: NodeJS.ErrnoException) => {
        // In public mode the reverse proxy points at a fixed port, so don't silently move.
        if (e.code === "EADDRINUSE" && !this.isPublic) return tryPort(0);
        throw e;
      })
      .then(() => {
        this.server = server;
        this.port = (server.address() as AddressInfo).port;
        if (this.isPublic) {
          const pk = this.opts.passkeys!;
          const count = pk.auth.store.list().length;
          if (count === 0 || pk.enroll) {
            this.enrollToken = randomBytes(32).toString("base64url");
            this.enrollExpires = Date.now() + ENROLL_LINK_TTL_MS;
          }
          this.opts.log?.(`approval page: ${this.url} (listening on ${this.opts.host}:${this.port}, ${count} passkey(s) registered)`);
          if (this.enrollUrl) {
            this.opts.log?.(
              `one-time passkey enrollment link (keep private, expires in ${ENROLL_LINK_TTL_MS / 60_000} min): ${this.enrollUrl}`,
            );
          }
        } else {
          this.opts.log?.(`approval page: ${this.url}`);
        }
      });
  }

  async stop(): Promise<void> {
    for (const p of this.pending.values()) p.resolve({ approved: false, via: this.name, note: "server shutting down" });
    this.pending.clear();
    for (const u of this.unlocks.values()) u.finish(new Error("server shutting down"));
    this.unlocks.clear();
    await new Promise<void>((r) => (this.server ? this.server.close(() => r()) : r()));
    this.server = null;
    this.starting = null;
  }

  async request(req: ApprovalRequest, timeoutMs: number, signal?: AbortSignal): Promise<ApprovalResult> {
    await this.start();
    if (signal?.aborted) throw new Error("answered on another channel");
    this.opts.log?.(`approval needed (${req.action}); open ${this.url}`);
    if (this.opts.openBrowser && !this.isPublic) openUrl(this.url);
    return new Promise<ApprovalResult>((resolve, reject) => {
      const timer = setTimeout(() => finish({ approved: false, via: "timeout", note: "no decision before the approval timeout" }), timeoutMs);
      const onAbort = () => {
        clearTimeout(timer);
        if (this.pending.delete(req.id)) reject(new Error("answered on another channel"));
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      const finish = (r: ApprovalResult) => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        if (this.pending.delete(req.id)) resolve(r);
      };
      this.pending.set(req.id, { req, resolve: finish, pinFailures: 0 });
    });
  }

  /** Test hook: list pending ids. */
  pendingIds(): string[] {
    return [...this.pending.keys()];
  }

  /** Returns the session id if the request carries a valid, unexpired session. */
  /**
   * Shows a master-password form on the page and resolves once `tryPassword` accepted one.
   * The password goes from the page straight to `tryPassword` and is never stored or logged.
   * Rejects on cancel, timeout, or too many wrong passwords.
   */
  async requestUnlock(
    info: UnlockInfo,
    opts: { timeoutMs: number; maxAttempts: number; openBrowser?: boolean },
    tryPassword: (password: string) => Promise<boolean>,
  ): Promise<void> {
    // Skip the await when already running so the request is registered synchronously.
    if (!this.server) await this.start();
    this.opts.log?.(`vault unlock needed; open ${this.url}`);
    if (opts.openBrowser ?? this.opts.openBrowser) openUrl(this.url);
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => finish(new Error("unlock timed out")), opts.timeoutMs);
      const finish = (err?: Error) => {
        clearTimeout(timer);
        if (!this.unlocks.delete(info.id)) return;
        if (err) reject(err);
        else resolve();
      };
      const shown: UnlockInfo = {
        ...info,
        lockedBecause: displaySafe(info.lockedBecause),
        ...(info.tool !== undefined ? { tool: displaySafe(info.tool) } : {}),
        ...(info.agentReason !== undefined ? { agentReason: displaySafe(info.agentReason, MAX_REASON_CHARS) } : {}),
      };
      this.unlocks.set(info.id, { info: shown, tryPassword, attemptsLeft: opts.maxAttempts, busy: false, finish });
    });
  }

  /** Opens the page in the user's default browser. */
  openInBrowser() {
    openUrl(this.url);
  }

  /** Ends a pending unlock request with an error (e.g. the user declined it elsewhere). */
  cancelUnlock(id: string, reason: string) {
    this.unlocks.get(id)?.finish(new Error(reason));
  }

  pendingUnlockIds(): string[] {
    return [...this.unlocks.keys()];
  }

  private session(req: IncomingMessage): string | null {
    if (!this.isPublic) {
      const t = getCookie(req, "bwmcp");
      return t && safeEqual(t, this.token) ? "local" : null;
    }
    const sid = getCookie(req, SESSION_COOKIE);
    const s = sid ? this.sessions.get(sid) : undefined;
    if (!sid || !s) return null;
    const pk = this.opts.passkeys!;
    const now = Date.now();
    if (now - s.lastSeen > pk.sessionIdleMs || now - s.createdAt > pk.sessionMaxMs) {
      this.sessions.delete(sid);
      return null;
    }
    s.lastSeen = now;
    return sid;
  }

  private newSession(): string {
    const sid = randomBytes(32).toString("base64url");
    const now = Date.now();
    this.sessions.set(sid, { createdAt: now, lastSeen: now });
    return sid;
  }

  /** What the current browser may enroll as, if anything. */
  private enrollBinding(req: IncomingMessage, sid: string | null): string | null {
    const t = getCookie(req, ENROLL_COOKIE);
    const live = this.liveEnrollToken();
    if (t && live && !this.enrollInFlight && safeEqual(t, live)) return `enroll:${t}`;
    const s = sid ? this.sessions.get(sid) : undefined;
    if (sid && s && Date.now() - s.createdAt <= ADD_PASSKEY_FRESHNESS_MS) return `session:${sid}`;
    return null;
  }

  private async handle(req: IncomingMessage, res: ServerResponse) {
    const host = (req.headers.host ?? "").toLowerCase();
    const hostOk = this.isPublic ? host === this.publicHost : host === `127.0.0.1:${this.port}` || host === `localhost:${this.port}`;
    if (!hostOk) {
      res.writeHead(421).end("bad host");
      return;
    }
    const origin = this.publicOrigin ?? `http://${host}`;
    const url = new URL(req.url ?? "/", origin);
    const security: Record<string, string> = {
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Cross-Origin-Opener-Policy": "same-origin",
    };
    if (this.isPublic && this.publicOrigin!.startsWith("https:")) security["Strict-Transport-Security"] = "max-age=31536000";
    const json = (status: number, body: unknown, extra: Record<string, string | string[]> = {}) =>
      res.writeHead(status, { ...security, "Content-Type": "application/json", ...extra }).end(JSON.stringify(body));

    if (req.method === "POST") {
      // Cross-site pages can't set this header without a CORS preflight we never grant.
      const originHeader = req.headers.origin;
      const originOk = this.isPublic ? originHeader === origin : !originHeader || originHeader === origin;
      if (req.headers["x-bwmcp"] !== "1" || !originOk) {
        res.writeHead(403, security).end("forbidden");
        return;
      }
    }

    // ---- routes that work without a session ----
    if (req.method === "GET" && url.pathname === "/auth" && !this.isPublic) {
      const t = url.searchParams.get("t") ?? "";
      if (!safeEqual(t, this.token)) {
        res.writeHead(403, security).end("invalid token");
        return;
      }
      res.writeHead(303, { ...security, Location: "/", "Set-Cookie": `bwmcp=${this.token}; HttpOnly; SameSite=Strict; Path=/` }).end();
      return;
    }

    if (req.method === "GET" && url.pathname === "/enroll" && this.isPublic) {
      const t = url.searchParams.get("t") ?? "";
      const live = this.liveEnrollToken();
      if (!live || !safeEqual(t, live)) {
        res.writeHead(403, security).end("This enrollment link is invalid or has already been used. Restart the server with --enroll-passkey for a new one.");
        return;
      }
      const maxAge = Math.max(1, Math.floor((this.enrollExpires - Date.now()) / 1000));
      res.writeHead(303, { ...security, Location: "/", "Set-Cookie": secureCookie(ENROLL_COOKIE, t, maxAge) }).end();
      return;
    }

    if (req.method === "GET" && url.pathname === "/") {
      if (!this.isPublic && !this.session(req)) {
        res.writeHead(403, security).end("Open the approval link printed by the bitwarden-mcp server.");
        return;
      }
      const nonce = randomBytes(16).toString("base64");
      res
        .writeHead(200, {
          ...security,
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'`,
        })
        .end(page(nonce));
      return;
    }

    if (this.isPublic) {
      const handled = await this.handlePasskeyRoutes(req, res, url, json);
      if (handled) return;
    }

    // ---- everything below needs a session ----
    const sid = this.session(req);
    if (!sid) {
      res.writeHead(this.isPublic ? 401 : 403, security).end(this.isPublic ? "sign in with your passkey" : "Open the approval link printed by the bitwarden-mcp server.");
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/state") {
      json(200, { mode: "local", signedIn: true, canEnroll: false, passkeys: 0, perApproval: false, needsPin: !!this.opts.pinHash });
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/pending") {
      json(200, [
        ...[...this.unlocks.values()].map((u) => ({ kind: "unlock", ...u.info, attemptsLeft: u.attemptsLeft })),
        ...[...this.pending.values()].map((p) => ({ kind: "approval", ...p.req })),
      ]);
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/unlock") {
      const parsed = await readJson(req);
      const u = parsed && typeof parsed.id === "string" ? this.unlocks.get(parsed.id) : undefined;
      if (!u) return json(404, { error: "no such unlock request" });
      if (parsed!.cancel === true) {
        u.finish(new Error("unlock was denied by the user"));
        return json(200, { ok: true });
      }
      if (u.busy) return json(409, { error: "an unlock attempt is already running" });
      const password = parsed!.password;
      parsed!.password = undefined;
      if (typeof password !== "string" || !password) return json(400, { error: "enter the master password" });
      u.busy = true;
      let ok = false;
      try {
        ok = await u.tryPassword(password);
      } catch (e) {
        u.finish(new Error(`unlock failed: ${(e as Error).message}`));
        return json(500, { error: "unlock failed; see the server log" });
      } finally {
        u.busy = false;
      }
      if (ok) {
        u.finish();
        return json(200, { ok: true });
      }
      u.attemptsLeft--;
      if (u.attemptsLeft <= 0) {
        u.finish(new Error("too many wrong master passwords"));
        return json(403, { error: "too many wrong master passwords; unlock refused" });
      }
      return json(403, { error: `wrong master password (${u.attemptsLeft} attempt${u.attemptsLeft === 1 ? "" : "s"} left)` });
    }

    if (req.method === "POST" && url.pathname === "/api/approve/options" && this.isPublic) {
      const body = await readJson(req);
      const id = typeof body?.id === "string" ? body.id : "";
      if (!this.pending.has(id)) return json(404, { error: "no such pending request" });
      json(200, await this.opts.passkeys!.auth.authenticationOptions(`session:${sid}`, "approve", id));
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/decide") {
      const parsed = await readJson(req);
      if (!parsed) {
        res.writeHead(400, security).end("bad json");
        return;
      }
      const p = typeof parsed.id === "string" ? this.pending.get(parsed.id) : undefined;
      if (!p) {
        res.writeHead(404, security).end("no such pending request");
        return;
      }
      if (parsed.approve === true) {
        const g = parsed.grantMinutes;
        if (g !== undefined && !(typeof g === "number" && (p.req.grantOptions ?? []).includes(g))) {
          res.writeHead(400, security).end("that timed approval isn't offered for this request");
          return;
        }
        if (this.isPublic && this.opts.passkeys!.perApproval) {
          try {
            await this.opts.passkeys!.auth.verifyAuthentication(parsed.assertion as never, `session:${sid}`, "approve", p.req.id);
          } catch (e) {
            res.writeHead(403, security).end(`passkey check failed: ${(e as Error).message}`);
            return;
          }
        }
        if (this.opts.pinHash && !verifyPin(String(parsed.pin ?? ""), this.opts.pinHash)) {
          p.pinFailures++;
          if (p.pinFailures >= MAX_PIN_FAILURES) {
            p.resolve({ approved: false, via: this.name, note: "too many wrong PIN attempts" });
            res.writeHead(403, security).end("too many wrong PIN attempts; request denied");
          } else {
            res.writeHead(403, security).end("wrong PIN");
          }
          return;
        }
        p.resolve(g === undefined ? { approved: true, via: this.name } : { approved: true, via: this.name, grantMinutes: g });
      } else {
        p.resolve({ approved: false, via: this.name, note: "user denied" });
      }
      json(200, { ok: true });
      return;
    }
    res.writeHead(404, security).end("not found");
  }

  /** Public-mode routes for state, sign-in and enrollment. Returns true if it handled the request. */
  private async handlePasskeyRoutes(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    json: (status: number, body: unknown, extra?: Record<string, string | string[]>) => void,
  ): Promise<boolean> {
    const pk = this.opts.passkeys!;
    const route = `${req.method} ${url.pathname}`;

    if (route === "GET /api/state") {
      const sid = this.session(req);
      json(200, {
        mode: "public",
        signedIn: !!sid,
        canEnroll: !!this.enrollBinding(req, sid),
        passkeys: pk.auth.store.list().length,
        perApproval: pk.perApproval,
        needsPin: !!this.opts.pinHash,
      });
      return true;
    }

    // No lockout after failed sign-ins: a passkey assertion can't be guessed, so a lockout would only let
    // anyone on the internet keep you out of your own approval page. PasskeyAuth caps open challenges.
    if (route === "POST /api/login/options") {
      if (pk.auth.store.list().length === 0) return json(409, { error: "no passkey is registered yet; use the enrollment link from the server log" }), true;
      const pre = randomBytes(32).toString("base64url");
      json(200, await pk.auth.authenticationOptions(`pre:${pre}`, "login"), { "Set-Cookie": secureCookie(PRE_COOKIE, pre, 300) });
      return true;
    }

    if (route === "POST /api/login/verify") {
      const pre = getCookie(req, PRE_COOKIE) ?? "";
      const body = await readJson(req);
      try {
        await pk.auth.verifyAuthentication(body as never, `pre:${pre}`, "login");
      } catch (e) {
        json(403, { error: `sign-in failed: ${(e as Error).message}` });
        return true;
      }
      const sid = this.newSession();
      json(200, { ok: true }, { "Set-Cookie": [secureCookie(SESSION_COOKIE, sid), secureCookie(PRE_COOKIE, "", 0)] });
      return true;
    }

    if (route === "POST /api/logout") {
      const sid = getCookie(req, SESSION_COOKIE);
      if (sid) this.sessions.delete(sid);
      json(200, { ok: true }, { "Set-Cookie": secureCookie(SESSION_COOKIE, "", 0) });
      return true;
    }

    if (route === "POST /api/register/options") {
      const binding = this.enrollBinding(req, this.session(req));
      if (!binding) return json(403, { error: "enrollment is not open for this browser" }), true;
      json(200, await pk.auth.registrationOptions(binding));
      return true;
    }

    if (route === "POST /api/register/verify") {
      const binding = this.enrollBinding(req, this.session(req));
      if (!binding) return json(403, { error: "enrollment is not open for this browser" }), true;
      const viaLink = binding.startsWith("enroll:");
      // Claim the one-time link before the first await, so two concurrent requests can't both enroll with it.
      if (viaLink) this.enrollInFlight = true;
      try {
        const body = await readJson(req);
        const name = typeof body?.name === "string" ? body.name : "passkey";
        const stored = await pk.auth.verifyRegistration(body?.credential as never, binding, name);
        this.opts.log?.(`passkey "${stored.name}" registered`);
      } catch (e) {
        json(400, { error: `registration failed: ${(e as Error).message}` });
        return true;
      } finally {
        if (viaLink) this.enrollInFlight = false;
      }
      const cookies = [secureCookie(ENROLL_COOKIE, "", 0)];
      if (viaLink) {
        this.enrollToken = null; // single use
        cookies.push(secureCookie(SESSION_COOKIE, this.newSession()));
      }
      json(200, { ok: true }, { "Set-Cookie": cookies });
      return true;
    }

    return false;
  }
}

async function readJson(req: IncomingMessage): Promise<Record<string, unknown> | null> {
  try {
    const v = JSON.parse(await readBody(req));
    return v && typeof v === "object" ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function readBody(req: IncomingMessage, limit = 64 * 1024): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > limit) {
        reject(new Error("body too large"));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

export const newRequestId = () => randomUUID();

function page(nonce: string): string {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Bitwarden MCP approvals</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style nonce="${nonce}">
  :root { color-scheme: light dark; font-family: system-ui, sans-serif; }
  body { max-width: 760px; margin: 2rem auto; padding: 0 1rem; }
  .card { border: 1px solid #8884; border-radius: 10px; padding: 1rem 1.25rem; margin: 1rem 0; }
  .reason { background: #8881; padding: .5rem .75rem; border-radius: 6px; white-space: pre-wrap; }
  .why { color: #b45309; }
  button { font-size: 1rem; padding: .5rem 1.1rem; margin: .25rem .5rem .25rem 0; border-radius: 6px; border: 1px solid #8886; cursor: pointer; }
  .approve, .primary { background: #15803d; color: white; border-color: #15803d; }
  .deny { background: #b91c1c; color: white; border-color: #b91c1c; }
  input { font-size: 1rem; padding: .4rem; margin-right: .5rem; }
  .muted { opacity: .7; font-size: .9rem; }
  .err { color: #b91c1c; }
  .hidden { display: none; }
  header { display: flex; justify-content: space-between; align-items: center; gap: 1rem; flex-wrap: wrap; }
</style></head>
<body>
<header><h1>Bitwarden MCP approvals</h1><div id="account"></div></header>
<div id="auth"></div>
<p id="intro" class="muted hidden">An AI agent is asking for access that your policy says needs your OK. Requests deny automatically when they time out.</p>
<div id="list"></div>
<script nonce="${nonce}">
"use strict";
const list = document.getElementById("list"), authBox = document.getElementById("auth"), account = document.getElementById("account"), intro = document.getElementById("intro");
let state = { mode: "local", signedIn: true, needsPin: false, perApproval: false, canEnroll: false, passkeys: 0 };
function el(tag, text, cls) { const e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; }
const b64 = {
  enc(buf) { const b = new Uint8Array(buf); let s = ""; for (const x of b) s += String.fromCharCode(x); return btoa(s).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, ""); },
  dec(s) { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; return Uint8Array.from(atob(s), c => c.charCodeAt(0)); },
};
function credToJSON(c) {
  const r = c.response, out = { id: c.id, rawId: b64.enc(c.rawId), type: c.type, clientExtensionResults: c.getClientExtensionResults(), authenticatorAttachment: c.authenticatorAttachment || undefined, response: { clientDataJSON: b64.enc(r.clientDataJSON) } };
  if (r.attestationObject) { out.response.attestationObject = b64.enc(r.attestationObject); out.response.transports = r.getTransports ? r.getTransports() : []; }
  else { out.response.authenticatorData = b64.enc(r.authenticatorData); out.response.signature = b64.enc(r.signature); if (r.userHandle) out.response.userHandle = b64.enc(r.userHandle); }
  return out;
}
async function post(path, body) {
  return fetch(path, { method: "POST", headers: { "Content-Type": "application/json", "X-BWMCP": "1" }, body: JSON.stringify(body || {}) });
}
async function errText(r) { const t = await r.text(); try { return JSON.parse(t).error || t; } catch { return t; } }
async function getAssertion(optionsPath, body) {
  const r = await post(optionsPath, body);
  if (!r.ok) throw new Error(await errText(r));
  const o = await r.json();
  const publicKey = { ...o, challenge: b64.dec(o.challenge), allowCredentials: (o.allowCredentials || []).map(c => ({ ...c, id: b64.dec(c.id) })) };
  return credToJSON(await navigator.credentials.get({ publicKey }));
}
async function signIn(errEl) {
  errEl.textContent = "";
  try {
    const assertion = await getAssertion("/api/login/options");
    const r = await post("/api/login/verify", assertion);
    if (!r.ok) throw new Error(await errText(r));
    await loadState();
  } catch (e) { errEl.textContent = e.message || String(e); }
}
async function enroll(nameInput, errEl) {
  errEl.textContent = "";
  try {
    const r = await post("/api/register/options");
    if (!r.ok) throw new Error(await errText(r));
    const o = await r.json();
    const publicKey = { ...o, challenge: b64.dec(o.challenge), user: { ...o.user, id: b64.dec(o.user.id) }, excludeCredentials: (o.excludeCredentials || []).map(c => ({ ...c, id: b64.dec(c.id) })) };
    const cred = await navigator.credentials.create({ publicKey });
    const v = await post("/api/register/verify", { name: nameInput.value || "passkey", credential: credToJSON(cred) });
    if (!v.ok) throw new Error(await errText(v));
    await loadState();
  } catch (e) { errEl.textContent = e.message || String(e); }
}
function renderAuth() {
  authBox.replaceChildren(); account.replaceChildren();
  if (state.mode !== "public") return;
  if (state.canEnroll) {
    const first = !state.passkeys;
    const box = el(first ? "div" : "details", null, "card");
    box.append(first ? el("h2", "Set up your passkey") : el("summary", "Add another passkey"));
    box.append(el("p", "Your passkey is what lets you sign in here and approve requests. Use your phone or password manager.", "muted"));
    const name = el("input"); name.placeholder = "Name, e.g. iPhone"; name.maxLength = 64;
    const err = el("p", "", "err");
    const b = el("button", "Create passkey", "primary"); b.onclick = () => enroll(name, err);
    box.append(name, b, err);
    authBox.append(box);
  }
  if (!state.signedIn) {
    if (state.passkeys) {
      const box = el("div", null, "card");
      const err = el("p", "", "err");
      const b = el("button", "Sign in with passkey", "primary"); b.onclick = () => signIn(err);
      box.append(el("p", "Sign in to see pending requests."), b, err);
      authBox.append(box);
    } else if (!state.canEnroll) {
      authBox.append(el("p", "No passkey is registered yet. Open the one-time enrollment link from the server log.", "muted"));
    }
  } else {
    const out = el("button", "Sign out"); out.onclick = async () => { await post("/api/logout"); await loadState(); };
    account.append(out);
  }
}
function grantLabel(m) { return m % 60 === 0 ? (m / 60) + " h" : m + " min"; }
async function decide(req, approve, pinInput, errEl, grantMinutes) {
  errEl.textContent = "";
  try {
    const body = { id: req.id, approve };
    if (approve && grantMinutes) body.grantMinutes = grantMinutes;
    if (approve && state.needsPin) body.pin = pinInput.value;
    if (approve && state.perApproval) body.assertion = await getAssertion("/api/approve/options", { id: req.id });
    const r = await post("/api/decide", body);
    if (!r.ok) throw new Error(await errText(r));
    delete list.dataset.ids;
    refresh();
  } catch (e) { errEl.textContent = e.message || String(e); }
}
function unlockCard(req) {
  const c = el("div", null, "card");
  c.append(el("h2", "Unlock vault"));
  c.append(el("p", "The vault is locked because " + req.lockedBecause + "."));
  if (req.tool) c.append(el("p", "Triggered by the agent calling " + req.tool + ".", "muted"));
  if (req.agentReason) { c.append(el("p", "Agent's reason (written by the agent, may be inaccurate):", "muted")); c.append(el("div", req.agentReason, "reason")); }
  c.append(el("p", "Your master password goes only to the vault on this server. It is not stored or shown to the agent. Unlocking gives the agent nothing by itself: your scopes still decide what it gets.", "muted"));
  const pw = el("input"); pw.type = "password"; pw.placeholder = "Master password"; pw.autocomplete = "off";
  const err = el("p", "", "err");
  const go = el("button", "Unlock", "approve");
  const no = el("button", "Keep locked", "deny");
  async function send(body) {
    err.textContent = ""; go.disabled = true;
    try {
      const r = await post("/api/unlock", body);
      if (!r.ok) throw new Error(await errText(r));
      delete list.dataset.ids;
      refresh();
    } catch (e) { err.textContent = e.message || String(e); }
    finally { go.disabled = false; pw.value = ""; }
  }
  go.onclick = () => send({ id: req.id, password: pw.value });
  pw.onkeydown = (e) => { if (e.key === "Enter") go.click(); };
  no.onclick = () => send({ id: req.id, cancel: true });
  const row = el("div"); row.append(pw, go, no);
  c.append(row, err, el("p", "Request " + req.id + " · " + new Date(req.createdAt).toLocaleTimeString(), "muted"));
  return c;
}
async function refresh() {
  if (!state.signedIn) { list.replaceChildren(); intro.classList.add("hidden"); return; }
  intro.classList.remove("hidden");
  const r = await fetch("/api/pending");
  if (r.status === 401) { await loadState(); return; }
  if (!r.ok) { list.textContent = "Session expired: reopen the approval link."; return; }
  const items = await r.json();
  const ids = items.map(i => i.id).join(",");
  if (list.dataset.ids === ids) return;
  list.dataset.ids = ids;
  list.replaceChildren();
  if (!items.length) list.append(el("p", "No pending requests.", "muted"));
  for (const req of items) {
    if (req.kind === "unlock") { list.append(unlockCard(req)); continue; }
    const c = el("div", null, "card");
    c.append(el("h2", req.action));
    const ul = el("ul");
    for (const it of req.items) ul.append(el("li", it.name + (it.domains.length ? " (" + it.domains.join(", ") + ")" : "") + "  [scope: " + it.scope + "]"));
    c.append(ul);
    if (req.fields && req.fields.length) c.append(el("p", "Fields: " + req.fields.join(", ")));
    if (req.changes) { const pre = el("pre", Object.entries(req.changes).map(([k, v]) => k + ": " + v).join("\\n")); c.append(pre); }
    c.append(el("p", "Agent's reason (written by the agent, may be inaccurate):", "muted"));
    c.append(el("div", req.agentReason, "reason"));
    c.append(el("p", "Needs approval because: " + req.policyReasons.join("; "), "why"));
    const pin = el("input"); pin.type = "password"; pin.placeholder = "Approval PIN"; pin.autocomplete = "off";
    const err = el("p", "", "err");
    const grants = req.grantOptions || [];
    const a = el("button", (grants.length ? "Approve once" : "Approve") + (state.perApproval ? " with passkey" : ""), "approve"); a.onclick = () => decide(req, true, pin, err);
    const timed = grants.map(m => { const b = el("button", "Approve " + grantLabel(m), "approve"); b.title = "Also approve the same items and fields (or fewer) for " + grantLabel(m); b.onclick = () => decide(req, true, pin, err, m); return b; });
    const d = el("button", "Deny", "deny"); d.onclick = () => decide(req, false, pin, err);
    const row = el("div");
    if (state.needsPin) row.append(pin);
    row.append(a, ...timed, d);
    if (grants.length) c.append(el("p", "A timed approval also covers later reads of the same items and fields until it expires. Restarting the server revokes it.", "muted"));
    c.append(row, err, el("p", "Request " + req.id + " · " + new Date(req.createdAt).toLocaleTimeString(), "muted"));
    list.append(c);
  }
}
async function loadState() {
  const r = await fetch("/api/state");
  if (r.ok) state = await r.json();
  renderAuth();
  delete list.dataset.ids;
  await refresh();
}
loadState(); setInterval(refresh, 2000);
</script></body></html>`;
}
