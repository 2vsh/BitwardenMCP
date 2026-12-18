import { afterEach, describe, expect, it } from "vitest";
import { GrantStore } from "../src/approval/grants.js";
import { NtfyChannel } from "../src/approval/ntfy.js";
import { TelegramChannel } from "../src/approval/telegram.js";
import type { ApprovalRequest } from "../src/approval/types.js";
import { parsePolicy } from "../src/config.js";

const req = (id: string, grantOptions?: number[]): ApprovalRequest => ({
  id,
  action: "Get 2FA code",
  tool: "get_totp",
  agentReason: "logging in to GitHub",
  policyReasons: ['scope "dev" requires manual approval'],
  items: [{ id: "i1", name: "GitHub", scope: "dev", domains: ["github.com"] }],
  fields: ["totp"],
  createdAt: Date.now(),
  ...(grantOptions ? { grantOptions } : {}),
});

const tick = (ms = 20) => new Promise((r) => setTimeout(r, ms));

/** Minimal in-memory ntfy server. */
function fakeNtfy() {
  const topics = new Map<string, { id: string; time: number; event: string; message: string; actions?: any[] }[]>();
  let n = 0;
  const publish = (topic: string, message: string, actions?: any[]) => {
    const m = { id: `m${++n}`, time: Math.floor(Date.now() / 1000), event: "message", message, actions };
    topics.set(topic, [...(topics.get(topic) ?? []), m]);
    return m;
  };
  const f = (async (input: string | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const path = url.pathname.replace(/^\//, "");
    if (init?.method === "POST" && path === "") {
      const body = JSON.parse(String(init.body));
      publish(body.topic, body.message, body.actions);
      return new Response("{}", { status: 200 });
    }
    if (init?.method === "POST") {
      publish(path, String(init.body));
      return new Response("{}", { status: 200 });
    }
    const [topic] = path.split("/");
    const since = url.searchParams.get("since") ?? "all";
    let list = topics.get(topic) ?? [];
    const idx = list.findIndex((m) => m.id === since);
    if (idx >= 0) list = list.slice(idx + 1);
    else if (/^\d+$/.test(since)) list = list.filter((m) => m.time >= Number(since));
    return new Response(list.map((m) => JSON.stringify(m)).join("\n") + "\n", { status: 200 });
  }) as typeof fetch;
  /** Simulates the phone pressing a button on the latest notification. */
  const press = async (label: RegExp) => {
    const notes = topics.get("requests-topic-0123456789") ?? [];
    const a = notes[notes.length - 1].actions!.find((x) => label.test(x.label));
    await f(a.url, { method: a.method, body: a.body });
  };
  return { fetch: f, topics, publish, press };
}

const ntfyOpts = (f: typeof fetch) => ({
  server: "https://ntfy.example",
  topic: "requests-topic-0123456789",
  responseTopic: "responses-topic-0123456789",
  includeDetails: true,
  pollMs: 10,
  fetch: f,
});

describe("ntfy channel", () => {
  it("publishes action buttons and approves when the phone presses Approve", async () => {
    const s = fakeNtfy();
    const ch = new NtfyChannel(ntfyOpts(s.fetch));
    const p = ch.request(req("r1", [15]), 5000);
    await tick();
    const note = s.topics.get("requests-topic-0123456789")![0];
    expect(note.message).toContain("GitHub");
    expect(note.actions!.map((a) => a.label)).toEqual(["Approve", "Approve 15 min", "Deny"]);
    await s.press(/^Approve$/);
    expect(await p).toEqual({ approved: true, via: "ntfy" });
  });

  it("returns a grant when the phone picks the timed approval", async () => {
    const s = fakeNtfy();
    const p = new NtfyChannel(ntfyOpts(s.fetch)).request(req("r2", [15]), 5000);
    await tick();
    await s.press(/15 min/);
    expect(await p).toEqual({ approved: true, via: "ntfy", grantMinutes: 15 });
  });

  it("ignores forged responses without the request nonce", async () => {
    const s = fakeNtfy();
    const ch = new NtfyChannel(ntfyOpts(s.fetch));
    const p = ch.request(req("r3"), 300);
    await tick();
    s.publish("responses-topic-0123456789", JSON.stringify({ r: "r3", n: "guess", d: "approve" }));
    s.publish("responses-topic-0123456789", JSON.stringify({ r: "r3", d: "approve" }));
    s.publish("responses-topic-0123456789", "approve");
    expect(await p).toMatchObject({ approved: false, via: "timeout" });
  });

  it("does not offer grants when the request has none, and rejects a forged grant", async () => {
    const s = fakeNtfy();
    const ch = new NtfyChannel(ntfyOpts(s.fetch));
    const p = ch.request(req("r4"), 300);
    await tick();
    const note = s.topics.get("requests-topic-0123456789")![0];
    expect(note.actions!.map((a) => a.label)).toEqual(["Approve", "Deny"]);
    const nonce = JSON.parse(note.actions![0].body).n;
    s.publish("responses-topic-0123456789", JSON.stringify({ r: "r4", n: nonce, d: "grant:60" }));
    expect(await p).toMatchObject({ approved: false, via: "timeout" });
  });

  it("can hide item details", async () => {
    const s = fakeNtfy();
    const ch = new NtfyChannel({ ...ntfyOpts(s.fetch), includeDetails: false });
    const p = ch.request(req("r5"), 100);
    await tick();
    const msg = s.topics.get("requests-topic-0123456789")![0].message;
    expect(msg).not.toContain("GitHub");
    expect(msg).not.toContain("logging in");
    await p;
  });

  it("throws when publishing fails so the router can use another channel", async () => {
    const f = (async () => new Response("nope", { status: 403 })) as unknown as typeof fetch;
    await expect(new NtfyChannel(ntfyOpts(f)).request(req("r6"), 1000)).rejects.toThrow(/403/);
  });

  it("stops waiting when another channel answered", async () => {
    const s = fakeNtfy();
    const ch = new NtfyChannel(ntfyOpts(s.fetch));
    const ac = new AbortController();
    const p = ch.request(req("r7"), 5000, ac.signal);
    await tick();
    ac.abort();
    await expect(p).rejects.toThrow();
    expect(ch.pendingIds()).toEqual([]);
  });
});

/** Minimal in-memory Telegram Bot API. */
function fakeTelegram() {
  const sent: { chat_id: number; text: string; reply_markup?: any; message_id: number }[] = [];
  const edits: { message_id: number; text: string }[] = [];
  const answers: { callback_query_id: string; text?: string }[] = [];
  const queue: any[] = [];
  let updateId = 100;
  let msgId = 1;
  const f = (async (input: string | URL, init?: RequestInit) => {
    const method = String(input).split("/").pop();
    const body = JSON.parse(String(init?.body ?? "{}"));
    const ok = (result: unknown) => new Response(JSON.stringify({ ok: true, result }));
    switch (method) {
      case "sendMessage": {
        const m = { ...body, message_id: msgId++ };
        sent.push(m);
        return ok({ message_id: m.message_id });
      }
      case "editMessageText":
        edits.push(body);
        return ok(true);
      case "answerCallbackQuery":
        answers.push(body);
        return ok(true);
      case "getUpdates": {
        if (body.offset === -1) return ok([]);
        for (let i = 0; i < 10 && !queue.length && !init?.signal?.aborted; i++) await tick(5);
        if (init?.signal?.aborted) throw new Error("aborted");
        return ok(queue.splice(0));
      }
    }
    return new Response(JSON.stringify({ ok: false, description: "unknown method" }));
  }) as typeof fetch;
  const pushUpdate = (u: object) => queue.push({ update_id: updateId++, ...u });
  const press = (fromId: number, chatId: number, data: string, messageId = sent[sent.length - 1].message_id) =>
    pushUpdate({ callback_query: { id: `cq${updateId}`, from: { id: fromId }, data, message: { message_id: messageId, chat: { id: chatId } } } });
  const button = (label: RegExp) => sent[sent.length - 1].reply_markup.inline_keyboard.flat().find((b: any) => label.test(b.text)).callback_data as string;
  return { fetch: f, sent, edits, answers, press, button, pushUpdate };
}

let tg: TelegramChannel | null = null;
afterEach(async () => {
  await tg?.stop();
  tg = null;
});

const CHAT = 4242;

it("keeps proposed values out of detailed ntfy and Telegram messages and edits", async () => {
  const ntfy = fakeNtfy();
  const telegram = fakeTelegram();
  tg = new TelegramChannel({ token: "T", chatId: CHAT, includeDetails: true, fetch: telegram.fetch });
  const changes = { username: "private-user", notes: "private-note", uris: "https://github.com/private-path?token=private-token" };
  const request = { ...req("edit"), action: "Edit login", tool: "update_login", fields: undefined, changes: { ...changes } };
  const pending = [new NtfyChannel(ntfyOpts(ntfy.fetch)).request(request, 5000), tg.request(request, 5000)];
  await tick();
  await ntfy.press(/Deny/);
  telegram.press(CHAT, CHAT, telegram.button(/Deny/));
  await Promise.all(pending);
  await tick();
  for (const text of [ntfy.topics.get("requests-topic-0123456789")![0].message, telegram.sent[0].text, telegram.edits[0].text]) {
    expect(text).toContain("GitHub");
    expect(text).not.toMatch(/private-|https:/);
    for (const key of Object.keys(changes)) expect(text).toContain(key);
  }
  expect(request.changes).toEqual(changes);
});

describe("telegram channel", () => {
  it("approves when the allowed user presses Approve, and edits the message", async () => {
    const s = fakeTelegram();
    tg = new TelegramChannel({ token: "T", chatId: CHAT, includeDetails: true, fetch: s.fetch });
    const p = tg.request(req("t1", [15, 60]), 5000);
    await tick();
    expect(s.sent[0].text).toContain("GitHub");
    expect(s.sent[0].reply_markup.inline_keyboard.flat().map((b: any) => b.text)).toEqual(["✅ Approve once", "✅ Approve 15 min", "✅ Approve 1 h", "❌ Deny"]);
    s.press(CHAT, CHAT, s.button(/once/));
    expect(await p).toEqual({ approved: true, via: "telegram" });
    await tick();
    expect(s.edits[0].text).toMatch(/Approved$/);
  });

  it("returns a grant for a timed approval", async () => {
    const s = fakeTelegram();
    tg = new TelegramChannel({ token: "T", chatId: CHAT, includeDetails: true, fetch: s.fetch });
    const p = tg.request(req("t2", [15, 60]), 5000);
    await tick();
    s.press(CHAT, CHAT, s.button(/1 h/));
    expect(await p).toEqual({ approved: true, via: "telegram", grantMinutes: 60 });
  });

  it("ignores presses from other users or chats", async () => {
    const s = fakeTelegram();
    tg = new TelegramChannel({ token: "T", chatId: CHAT, includeDetails: true, fetch: s.fetch });
    const p = tg.request(req("t3"), 400);
    await tick();
    const data = s.button(/once/);
    s.press(999, CHAT, data);
    s.press(CHAT, 999, data);
    expect(await p).toMatchObject({ approved: false, via: "timeout" });
    expect(s.answers.filter((a) => /not allowed/.test(a.text ?? ""))).toHaveLength(2);
  });

  it("rejects a forged grant duration", async () => {
    const s = fakeTelegram();
    tg = new TelegramChannel({ token: "T", chatId: CHAT, includeDetails: true, fetch: s.fetch });
    const p = tg.request(req("t4", [15]), 300);
    await tick();
    const key = s.button(/once/).split(":")[0];
    s.press(CHAT, CHAT, `${key}:g9999`);
    expect(await p).toMatchObject({ approved: false, via: "timeout" });
  });

  it("denies on Deny", async () => {
    const s = fakeTelegram();
    tg = new TelegramChannel({ token: "T", chatId: CHAT, includeDetails: true, fetch: s.fetch });
    const p = tg.request(req("t5"), 5000);
    await tick();
    s.press(CHAT, CHAT, s.button(/Deny/));
    expect(await p).toMatchObject({ approved: false, via: "telegram" });
  });

  it("supports /revoke and /grants from the allowed user only", async () => {
    const s = fakeTelegram();
    const grants = new GrantStore();
    grants.add({ itemIds: ["i1"], fields: ["totp"], minutes: 15, via: "telegram", requestId: "x", labels: ["GitHub"] });
    tg = new TelegramChannel({ token: "T", chatId: CHAT, includeDetails: true, grants, fetch: s.fetch });
    tg.start();
    await tick();
    s.pushUpdate({ message: { message_id: 1, from: { id: 999 }, chat: { id: CHAT }, text: "/revoke" } });
    s.pushUpdate({ message: { message_id: 2, from: { id: CHAT }, chat: { id: CHAT }, text: "/grants" } });
    await tick(60);
    expect(grants.active()).toHaveLength(1);
    expect(s.sent.at(-1)!.text).toMatch(/GitHub \[totp\]/);
    s.pushUpdate({ message: { message_id: 3, from: { id: CHAT }, chat: { id: CHAT }, text: "/revoke" } });
    await tick(60);
    expect(grants.active()).toHaveLength(0);
    expect(s.sent.at(-1)!.text).toBe("Revoked 1 active grant.");
  });

  it("cleans up and edits the message when another channel answered", async () => {
    const s = fakeTelegram();
    tg = new TelegramChannel({ token: "T", chatId: CHAT, includeDetails: true, fetch: s.fetch });
    const ac = new AbortController();
    const p = tg.request(req("t6"), 5000, ac.signal);
    await tick();
    ac.abort();
    await expect(p).rejects.toThrow(/another channel/);
    await tick();
    expect(tg.pendingKeys()).toEqual([]);
    expect(s.edits[0].text).toMatch(/another channel/);
  });
});

describe("push config", () => {
  const base = (approval: string) => `version: 1\napproval:\n${approval}\nscopes: []\n`;

  it("requires settings for a configured push channel", () => {
    expect(() => parsePolicy(base("  push: [telegram]"))).toThrow(/approval.telegram settings are required/);
  });

  it("rejects short ntfy topics and identical topics", () => {
    expect(() => parsePolicy(base("  push: [ntfy]\n  ntfy: { topic: short, response_topic: alsoshort }"))).toThrow(/random topic name/);
    expect(() => parsePolicy(base("  push: [ntfy]\n  ntfy: { topic: aaaaaaaaaaaaaaaaaaaaaaaa, response_topic: aaaaaaaaaaaaaaaaaaaaaaaa }"))).toThrow(/must differ/);
  });

  it("accepts a full push setup and keeps secrets out of the file", () => {
    const p = parsePolicy(
      base(
        "  push: [telegram, ntfy]\n  telegram: { chat_id: 12345 }\n  ntfy: { topic: req-8f3k2j9d0s7a6q5w4e3r, response_topic: res-1z2x3c4v5b6n7m8l9k0j }\n  grants: { durations_minutes: [15, 60] }",
      ),
    );
    expect(p.approval.telegram?.bot_token_env).toBe("BWMCP_TELEGRAM_TOKEN");
    expect(p.approval.ntfy?.server).toBe("https://ntfy.sh");
    expect(() => parsePolicy(base("  telegram: { chat_id: 1, bot_token_env: '123:abc-secret' }"))).toThrow(/environment variable name/);
  });
});
