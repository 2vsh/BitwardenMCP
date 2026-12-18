import { randomBytes, timingSafeEqual } from "node:crypto";
import { describeRequest, grantLabel } from "./types.js";
function safeEqual(a, b) {
    const ab = Buffer.from(a);
    const bb = Buffer.from(b);
    return ab.length === bb.length && timingSafeEqual(ab, bb);
}
/** Shared by ntfy and Telegram. Keep proposed values on the owner-controlled approval page. */
export function pushText(req, includeDetails) {
    if (includeDetails) {
        const changes = req.changes && Object.fromEntries(Object.keys(req.changes).map((field) => [field, "(value hidden)"]));
        return describeRequest({ ...req, changes });
    }
    const n = req.items.length;
    return `${req.action}: ${n} item${n === 1 ? "" : "s"}. Details are hidden in push notifications by your policy.`;
}
/**
 * Phone approvals through ntfy (https://ntfy.sh or a self-hosted server).
 *
 * The notification carries Approve / Deny action buttons. Pressing one makes the ntfy app POST a small
 * JSON body to a second "response" topic, which this server polls. No inbound connection to this machine
 * is needed, so it works for a local stdio server as well as a VPS.
 *
 * Each request gets a random one-time nonce that is only sent inside the notification, so publishing to
 * the response topic is not enough to approve: an attacker would also have to read the request topic.
 * Use long random topic names (enforced by the policy schema) or a server with access control.
 */
export class NtfyChannel {
    opts;
    name = "ntfy";
    pending = new Map();
    fetch;
    since;
    seen = new Set();
    polling = null;
    constructor(opts) {
        this.opts = opts;
        this.fetch = opts.fetch ?? globalThis.fetch;
        // Only responses published after we started count.
        this.since = String(Math.floor(Date.now() / 1000) - 1);
    }
    available() {
        return true;
    }
    get base() {
        return this.opts.server.replace(/\/+$/, "");
    }
    authHeaders() {
        return this.opts.token ? { Authorization: `Bearer ${this.opts.token}` } : {};
    }
    async request(req, timeoutMs, signal) {
        if (signal?.aborted)
            throw new Error("aborted");
        const nonce = randomBytes(16).toString("base64url");
        const grantOptions = req.grantOptions ?? [];
        const action = (label, d) => ({
            action: "http",
            label,
            url: `${this.base}/${this.opts.responseTopic}`,
            method: "POST",
            body: JSON.stringify({ r: req.id, n: nonce, d }),
            clear: true,
        });
        // ntfy shows at most 3 action buttons.
        const actions = [action("Approve", "approve"), ...(grantOptions.length ? [action(`Approve ${grantLabel(grantOptions[0])}`, `grant:${grantOptions[0]}`)] : []), action("Deny", "deny")];
        const res = await this.fetch(this.base, {
            method: "POST",
            headers: { "Content-Type": "application/json", ...this.authHeaders() },
            body: JSON.stringify({
                topic: this.opts.topic,
                title: "Bitwarden MCP approval",
                message: pushText(req, this.opts.includeDetails).slice(0, 3500),
                priority: 5,
                tags: ["closed_lock_with_key"],
                actions,
            }),
            signal,
        });
        if (!res.ok)
            throw new Error(`ntfy publish failed with HTTP ${res.status}`);
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => finish({ approved: false, via: "timeout", note: "no decision before the approval timeout" }), timeoutMs);
            const onAbort = () => {
                cleanup();
                reject(new Error("answered on another channel"));
            };
            const cleanup = () => {
                clearTimeout(timer);
                signal?.removeEventListener("abort", onAbort);
                this.pending.delete(req.id);
            };
            const finish = (r) => {
                if (!this.pending.has(req.id))
                    return;
                cleanup();
                resolve(r);
            };
            signal?.addEventListener("abort", onAbort, { once: true });
            this.pending.set(req.id, { nonce, grantOptions, finish });
            this.ensurePolling();
        });
    }
    /** Test hook. */
    pendingIds() {
        return [...this.pending.keys()];
    }
    ensurePolling() {
        if (this.polling)
            return;
        this.polling = (async () => {
            while (this.pending.size > 0) {
                try {
                    await this.pollOnce();
                }
                catch (e) {
                    this.opts.log?.(`ntfy poll failed: ${e.message}`);
                }
                if (this.pending.size > 0)
                    await new Promise((r) => setTimeout(r, this.opts.pollMs ?? 2000));
            }
        })().finally(() => {
            this.polling = null;
            if (this.pending.size > 0)
                this.ensurePolling();
        });
    }
    async pollOnce() {
        const url = `${this.base}/${this.opts.responseTopic}/json?poll=1&since=${encodeURIComponent(this.since)}`;
        const res = await this.fetch(url, { headers: this.authHeaders() });
        if (!res.ok)
            throw new Error(`HTTP ${res.status}`);
        const text = await res.text();
        for (const line of text.split("\n")) {
            if (!line.trim())
                continue;
            let msg;
            try {
                msg = JSON.parse(line);
            }
            catch {
                continue;
            }
            if (msg.event !== "message" || !msg.id || this.seen.has(msg.id))
                continue;
            this.seen.add(msg.id);
            this.since = msg.id;
            this.handleResponse(msg.message ?? "");
        }
        if (this.seen.size > 1000)
            this.seen.clear();
    }
    handleResponse(body) {
        let r;
        try {
            r = JSON.parse(body);
        }
        catch {
            return;
        }
        if (typeof r.r !== "string" || typeof r.n !== "string" || typeof r.d !== "string")
            return;
        const p = this.pending.get(r.r);
        if (!p || !safeEqual(r.n, p.nonce))
            return;
        if (r.d === "approve")
            p.finish({ approved: true, via: this.name });
        else if (r.d === "deny")
            p.finish({ approved: false, via: this.name, note: "user denied" });
        else {
            const m = /^grant:(\d+)$/.exec(r.d);
            const minutes = m ? Number(m[1]) : NaN;
            if (p.grantOptions.includes(minutes))
                p.finish({ approved: true, via: this.name, grantMinutes: minutes });
        }
    }
}
