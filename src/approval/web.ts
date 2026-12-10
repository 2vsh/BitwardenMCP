import { execFile } from "node:child_process";
import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { verifyPin } from "./pin.js";
import type { ApprovalChannel, ApprovalRequest, ApprovalResult } from "./types.js";

export interface WebChannelOptions {
  host: "127.0.0.1";
  port: number;
  openBrowser: boolean;
  pinHash?: string;
  log?: (msg: string) => void;
}

interface Pending {
  req: ApprovalRequest;
  resolve: (r: ApprovalResult) => void;
  pinFailures: number;
}

const MAX_PIN_FAILURES = 5;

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

/**
 * Local approval page on 127.0.0.1. Started lazily the first time a request needs it.
 *
 * Protections:
 *  - binds to loopback only, and rejects requests whose Host header isn't loopback (DNS rebinding)
 *  - a random per-process token is required; it is exchanged for an HttpOnly SameSite=Strict cookie
 *  - state-changing calls need a custom header, which cross-site pages can't send without a CORS preflight we never grant
 *  - optional PIN (scrypt hash in the policy) so a local process that finds the URL still can't approve
 *  - strict CSP; all agent-supplied text is rendered with textContent
 */
export class WebChannel implements ApprovalChannel {
  readonly name = "web";
  private server: Server | null = null;
  private starting: Promise<void> | null = null;
  private readonly token = randomBytes(32).toString("base64url");
  private readonly pending = new Map<string, Pending>();
  private port = 0;

  constructor(private readonly opts: WebChannelOptions) {}

  available(): boolean {
    return true;
  }

  get url(): string {
    return `http://127.0.0.1:${this.port}/auth?t=${this.token}`;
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
        if (e.code === "EADDRINUSE") return tryPort(0);
        throw e;
      })
      .then(() => {
        this.server = server;
        this.port = (server.address() as AddressInfo).port;
        this.opts.log?.(`approval page: ${this.url}`);
      });
  }

  async stop(): Promise<void> {
    for (const p of this.pending.values()) p.resolve({ approved: false, via: this.name, note: "server shutting down" });
    this.pending.clear();
    await new Promise<void>((r) => (this.server ? this.server.close(() => r()) : r()));
    this.server = null;
    this.starting = null;
  }

  async request(req: ApprovalRequest, timeoutMs: number, signal?: AbortSignal): Promise<ApprovalResult> {
    await this.start();
    if (signal?.aborted) throw new Error("answered on another channel");
    this.opts.log?.(`approval needed (${req.action}); open ${this.url}`);
    if (this.opts.openBrowser) openUrl(this.url);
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

  private authed(req: IncomingMessage): boolean {
    const cookie = req.headers.cookie ?? "";
    const m = /(?:^|;\s*)bwmcp=([^;]+)/.exec(cookie);
    return !!m && safeEqual(m[1], this.token);
  }

  private async handle(req: IncomingMessage, res: ServerResponse) {
    const host = (req.headers.host ?? "").toLowerCase();
    if (host !== `127.0.0.1:${this.port}` && host !== `localhost:${this.port}`) {
      res.writeHead(421).end("bad host");
      return;
    }
    const url = new URL(req.url ?? "/", `http://${host}`);
    const security = {
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    };

    if (req.method === "GET" && url.pathname === "/auth") {
      const t = url.searchParams.get("t") ?? "";
      if (!safeEqual(t, this.token)) {
        res.writeHead(403, security).end("invalid token");
        return;
      }
      res.writeHead(303, { ...security, Location: "/", "Set-Cookie": `bwmcp=${this.token}; HttpOnly; SameSite=Strict; Path=/` }).end();
      return;
    }
    if (!this.authed(req)) {
      res.writeHead(403, security).end("Open the approval link printed by the bitwarden-mcp server.");
      return;
    }
    if (req.method === "GET" && url.pathname === "/") {
      const nonce = randomBytes(16).toString("base64");
      res
        .writeHead(200, {
          ...security,
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'`,
        })
        .end(page(nonce, !!this.opts.pinHash));
      return;
    }
    if (req.method === "GET" && url.pathname === "/api/pending") {
      const list = [...this.pending.values()].map((p) => p.req);
      res.writeHead(200, { ...security, "Content-Type": "application/json" }).end(JSON.stringify(list));
      return;
    }
    if (req.method === "POST" && url.pathname === "/api/decide") {
      if (req.headers["x-bwmcp"] !== "1" || (req.headers.origin && req.headers.origin !== `http://${host}`)) {
        res.writeHead(403, security).end("forbidden");
        return;
      }
      const body = await readBody(req);
      let parsed: { id?: string; approve?: boolean; pin?: string };
      try {
        parsed = JSON.parse(body);
      } catch {
        res.writeHead(400, security).end("bad json");
        return;
      }
      const p = parsed.id ? this.pending.get(parsed.id) : undefined;
      if (!p) {
        res.writeHead(404, security).end("no such pending request");
        return;
      }
      if (parsed.approve === true) {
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
        p.resolve({ approved: true, via: this.name });
      } else {
        p.resolve({ approved: false, via: this.name, note: "user denied" });
      }
      res.writeHead(200, { ...security, "Content-Type": "application/json" }).end('{"ok":true}');
      return;
    }
    res.writeHead(404, security).end("not found");
  }
}

function readBody(req: IncomingMessage, limit = 16 * 1024): Promise<string> {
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

function page(nonce: string, needsPin: boolean): string {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Bitwarden MCP approvals</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style nonce="${nonce}">
  :root { color-scheme: light dark; font-family: system-ui, sans-serif; }
  body { max-width: 760px; margin: 2rem auto; padding: 0 1rem; }
  .card { border: 1px solid #8884; border-radius: 10px; padding: 1rem 1.25rem; margin: 1rem 0; }
  .reason { background: #8881; padding: .5rem .75rem; border-radius: 6px; white-space: pre-wrap; }
  .why { color: #b45309; }
  button { font-size: 1rem; padding: .5rem 1.1rem; margin-right: .5rem; border-radius: 6px; border: 1px solid #8886; cursor: pointer; }
  .approve { background: #15803d; color: white; border-color: #15803d; }
  .deny { background: #b91c1c; color: white; border-color: #b91c1c; }
  input { font-size: 1rem; padding: .4rem; margin-right: .5rem; }
  .muted { opacity: .7; font-size: .9rem; }
  .err { color: #b91c1c; }
</style></head>
<body>
<h1>Bitwarden MCP approvals</h1>
<p class="muted">An AI agent is asking for access that your policy says needs your OK. Requests deny automatically when they time out.</p>
<div id="list"></div>
<script nonce="${nonce}">
const NEEDS_PIN = ${needsPin ? "true" : "false"};
const list = document.getElementById("list");
function el(tag, text, cls) { const e = document.createElement(tag); if (text != null) e.textContent = text; if (cls) e.className = cls; return e; }
async function decide(id, approve, pinInput, errEl) {
  const body = { id, approve };
  if (approve && NEEDS_PIN) body.pin = pinInput.value;
  const r = await fetch("/api/decide", { method: "POST", headers: { "Content-Type": "application/json", "X-BWMCP": "1" }, body: JSON.stringify(body) });
  if (!r.ok) errEl.textContent = await r.text(); else refresh();
}
async function refresh() {
  const r = await fetch("/api/pending");
  if (!r.ok) { list.textContent = "Session expired: reopen the approval link."; return; }
  const items = await r.json();
  const ids = items.map(i => i.id).join(",");
  if (list.dataset.ids === ids) return;
  list.dataset.ids = ids;
  list.replaceChildren();
  if (!items.length) list.append(el("p", "No pending requests.", "muted"));
  for (const req of items) {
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
    const a = el("button", "Approve", "approve"); a.onclick = () => decide(req.id, true, pin, err);
    const d = el("button", "Deny", "deny"); d.onclick = () => decide(req.id, false, pin, err);
    const row = el("div");
    if (NEEDS_PIN) row.append(pin);
    row.append(a, d);
    c.append(row, err, el("p", "Request " + req.id + " · " + new Date(req.createdAt).toLocaleTimeString(), "muted"));
    list.append(c);
  }
}
refresh(); setInterval(refresh, 1500);
</script></body></html>`;
}
