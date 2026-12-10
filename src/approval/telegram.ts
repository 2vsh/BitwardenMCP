import { randomBytes } from "node:crypto";
import type { GrantStore } from "./grants.js";
import { pushText } from "./ntfy.js";
import { grantLabel, type ApprovalChannel, type ApprovalRequest, type ApprovalResult } from "./types.js";

export interface TelegramChannelOptions {
  token: string;
  chatId: number;
  /** Users allowed to press Approve. Defaults to [chatId]. */
  allowedUserIds?: number[];
  includeDetails: boolean;
  /** For the /grants and /revoke commands. */
  grants?: GrantStore;
  /** Long-poll timeout in seconds (Telegram getUpdates). */
  pollTimeoutSec?: number;
  apiBase?: string;
  fetch?: typeof fetch;
  log?: (msg: string) => void;
}

interface Pending {
  reqId: string;
  grantOptions: number[];
  messageId?: number;
  text: string;
  finish: (r: ApprovalResult, label: string) => void;
}

interface Update {
  update_id: number;
  callback_query?: { id: string; from: { id: number }; data?: string; message?: { message_id: number; chat: { id: number } } };
  message?: { message_id: number; from?: { id: number }; chat: { id: number }; text?: string };
}

const MAX_TEXT = 3800;

/**
 * Phone approvals through a Telegram bot you create with @BotFather.
 *
 * The bot sends you the request with inline buttons. This server long-polls getUpdates, so it needs no
 * inbound connection (works on a laptop or a VPS). A button press only counts when Telegram reports it
 * came from an allowed user id in the configured chat, so knowing the bot or the callback data is not
 * enough to approve. Messages are sent as plain text, so agent-written text can't add links or formatting.
 *
 * Commands in the chat: /grants lists active time-limited approvals, /revoke cancels all of them.
 */
export class TelegramChannel implements ApprovalChannel {
  readonly name = "telegram";
  private readonly pending = new Map<string, Pending>();
  private readonly fetch: typeof fetch;
  private readonly allowed: Set<number>;
  private offset = 0;
  private loop: Promise<void> | null = null;
  private stopping: AbortController | null = null;

  constructor(private readonly opts: TelegramChannelOptions) {
    this.fetch = opts.fetch ?? globalThis.fetch;
    this.allowed = new Set(opts.allowedUserIds ?? [opts.chatId]);
  }

  available(): boolean {
    return true;
  }

  private async call<T>(method: string, body: Record<string, unknown>, signal?: AbortSignal): Promise<T> {
    const res = await this.fetch(`${this.opts.apiBase ?? "https://api.telegram.org"}/bot${this.opts.token}/${method}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    });
    const json = (await res.json().catch(() => ({}))) as { ok?: boolean; result?: T; description?: string };
    // Never include the URL in errors: it contains the bot token.
    if (!json.ok) throw new Error(`Telegram ${method} failed: ${json.description ?? `HTTP ${res.status}`}`);
    return json.result as T;
  }

  /** Starts the update loop (for /revoke and button presses). Safe to call more than once. */
  start(): void {
    if (this.loop) return;
    const ac = new AbortController();
    this.stopping = ac;
    this.loop = (async () => {
      // Skip updates left over from before this process started.
      try {
        const old = await this.call<Update[]>("getUpdates", { offset: -1, timeout: 0 }, ac.signal);
        if (old.length) this.offset = old[old.length - 1].update_id + 1;
      } catch (e) {
        if (!ac.signal.aborted) this.opts.log?.(`telegram: ${(e as Error).message}`);
      }
      while (!ac.signal.aborted) {
        try {
          const updates = await this.call<Update[]>(
            "getUpdates",
            { offset: this.offset, timeout: this.opts.pollTimeoutSec ?? 25, allowed_updates: ["callback_query", "message"] },
            ac.signal,
          );
          for (const u of updates) {
            this.offset = Math.max(this.offset, u.update_id + 1);
            await this.handle(u).catch((e) => this.opts.log?.(`telegram: ${(e as Error).message}`));
          }
        } catch (e) {
          if (ac.signal.aborted) break;
          this.opts.log?.(`telegram: ${(e as Error).message}`);
          await new Promise((r) => setTimeout(r, 5000));
        }
      }
    })();
  }

  async stop(): Promise<void> {
    this.stopping?.abort();
    await this.loop?.catch(() => {});
    this.loop = null;
    for (const p of [...this.pending.values()]) p.finish({ approved: false, via: this.name, note: "server shutting down" }, "Server stopped, request denied");
  }

  async request(req: ApprovalRequest, timeoutMs: number, signal?: AbortSignal): Promise<ApprovalResult> {
    if (signal?.aborted) throw new Error("aborted");
    this.start();
    const key = randomBytes(9).toString("base64url");
    const grantOptions = req.grantOptions ?? [];
    const text = `🔐 Bitwarden MCP approval\n\n${pushText(req, this.opts.includeDetails)}`.slice(0, MAX_TEXT);
    const keyboard = [
      [{ text: "✅ Approve once", callback_data: `${key}:a` }],
      ...(grantOptions.length ? [grantOptions.map((m) => ({ text: `✅ Approve ${grantLabel(m)}`, callback_data: `${key}:g${m}` }))] : []),
      [{ text: "❌ Deny", callback_data: `${key}:d` }],
    ];

    let resolveP!: (r: ApprovalResult) => void;
    let rejectP!: (e: Error) => void;
    const result = new Promise<ApprovalResult>((res, rej) => {
      resolveP = res;
      rejectP = rej;
    });

    const timer = setTimeout(() => entry.finish({ approved: false, via: "timeout", note: "no decision before the approval timeout" }, "⌛ Timed out, request denied"), timeoutMs);
    const onAbort = () => {
      if (!this.pending.has(key)) return;
      done("Answered on another channel");
      rejectP(new Error("answered on another channel"));
    };
    const done = (label: string) => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      this.pending.delete(key);
      if (entry.messageId !== undefined) {
        this.call("editMessageText", { chat_id: this.opts.chatId, message_id: entry.messageId, text: `${entry.text}\n\n${label}`.slice(0, 4096) }).catch(() => {});
      }
    };
    const entry: Pending = {
      reqId: req.id,
      grantOptions,
      text,
      finish: (r, label) => {
        if (!this.pending.has(key)) return;
        done(label);
        resolveP(r);
      },
    };
    this.pending.set(key, entry);
    signal?.addEventListener("abort", onAbort, { once: true });

    try {
      const sent = await this.call<{ message_id: number }>("sendMessage", {
        chat_id: this.opts.chatId,
        text,
        reply_markup: { inline_keyboard: keyboard },
        disable_web_page_preview: true,
      });
      entry.messageId = sent.message_id;
      if (!this.pending.has(key)) done("Answered on another channel");
    } catch (e) {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      this.pending.delete(key);
      throw e;
    }
    return result;
  }

  /** Test hook. */
  pendingKeys(): string[] {
    return [...this.pending.keys()];
  }

  private async handle(u: Update): Promise<void> {
    if (u.callback_query) {
      const q = u.callback_query;
      const ok = this.allowed.has(q.from.id) && q.message?.chat.id === this.opts.chatId;
      const [key, choice] = (q.data ?? "").split(":");
      const p = this.pending.get(key ?? "");
      if (!ok) {
        await this.call("answerCallbackQuery", { callback_query_id: q.id, text: "You are not allowed to approve this." });
        return;
      }
      if (!p || (p.messageId !== undefined && q.message?.message_id !== p.messageId)) {
        await this.call("answerCallbackQuery", { callback_query_id: q.id, text: "This request is no longer pending." });
        return;
      }
      if (choice === "a") p.finish({ approved: true, via: this.name }, "✅ Approved");
      else if (choice === "d") p.finish({ approved: false, via: this.name, note: "user denied" }, "❌ Denied");
      else if (choice?.startsWith("g") && p.grantOptions.includes(Number(choice.slice(1)))) {
        const m = Number(choice.slice(1));
        p.finish({ approved: true, via: this.name, grantMinutes: m }, `✅ Approved for ${grantLabel(m)} (send /revoke to cancel)`);
      } else return;
      await this.call("answerCallbackQuery", { callback_query_id: q.id });
      return;
    }
    const m = u.message;
    if (!m?.text || m.chat.id !== this.opts.chatId || !m.from || !this.allowed.has(m.from.id)) return;
    const cmd = m.text.trim().split(/[\s@]/)[0];
    if (cmd === "/revoke") {
      const n = this.opts.grants?.revokeAll() ?? 0;
      await this.call("sendMessage", { chat_id: this.opts.chatId, text: n ? `Revoked ${n} active grant${n === 1 ? "" : "s"}.` : "No active grants." });
    } else if (cmd === "/grants") {
      const list = this.opts.grants?.active() ?? [];
      const text = list.length
        ? list.map((g) => `#${g.id}: ${g.labels.join(", ")} [${[...g.fields].join(", ")}] until ${new Date(g.expiresAt).toLocaleTimeString()}`).join("\n")
        : "No active grants.";
      await this.call("sendMessage", { chat_id: this.opts.chatId, text });
    }
  }
}
