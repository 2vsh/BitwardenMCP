#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { AuditLog, verifyAuditLog } from "./audit/log.js";
import { ElicitationChannel } from "./approval/elicitation.js";
import { PasskeyAuth, PasskeyStore } from "./approval/passkeys.js";
import { hashPin } from "./approval/pin.js";
import { ApprovalRouter, type ApprovalChannel } from "./approval/types.js";
import { GrantStore } from "./approval/grants.js";
import { NtfyChannel } from "./approval/ntfy.js";
import { TelegramChannel } from "./approval/telegram.js";
import { WebChannel } from "./approval/web.js";
import { Broker } from "./broker.js";
import { expandHome, loadPolicy } from "./config.js";
import { registerTools } from "./server.js";
import { randomUUID } from "node:crypto";
import { redact } from "./redact.js";
import { makeUnlocker, readPasswordFileStrict } from "./unlock.js";
import { createVault } from "./vault/factory.js";
import { LockingVault } from "./vault/locking.js";
import { VaultSession } from "./vault/session.js";
import type { VaultBackend } from "./vault/types.js";
import { TerminalPrompter } from "./cli/prompt.js";
import { runVaultCli } from "./cli/vault.js";
import type { Policy } from "./config.js";

const VERSION = "0.1.0";
const log = (msg: string) => process.stderr.write(`[bitwarden-mcp] ${redact(msg)}\n`);

// Take the session key (if any) out of our environment right away, so no child process
// we spawn (browser opener, etc.) inherits it. The vault session holds it from here on.
const envSessionKey = process.env.BW_SESSION;
delete process.env.BW_SESSION;

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

const policyPath = arg("--policy") ?? process.env.BWMCP_POLICY ?? "~/.bitwarden-mcp/policy.yaml";

async function main() {
  const cmd = process.argv[2];

  if (cmd === "hash-pin") {
    const pin = readFileSync(0, "utf8").trim();
    if (pin.length < 6) throw new Error("use a PIN/passphrase of at least 6 characters (pipe it on stdin)");
    process.stdout.write(hashPin(pin) + "\n");
    return;
  }

  if (cmd === "vault") {
    process.exitCode = await runVaultCli(process.argv.slice(3), {
      prompt: new TerminalPrompter(),
      out: (t) => process.stdout.write(t),
      err: (t) => process.stderr.write(t),
      policyPath,
    });
    return;
  }

  if (cmd === "verify-audit") {
    const explicit = process.argv[3] && !process.argv[3].startsWith("--") ? process.argv[3] : undefined;
    const path = expandHome(explicit ?? loadPolicy(policyPath).policy.audit.path);
    const r = verifyAuditLog(path);
    process.stdout.write(r.ok ? `OK: ${r.entries} entries, hash chain intact\n` : `TAMPERED: ${r.error}\n`);
    process.exitCode = r.ok ? 0 : 1;
    return;
  }

  const { policy, warnings } = loadPolicy(policyPath);
  warnings.forEach((w) => log(`warning: ${w}`));

  const demo = process.argv.includes("--demo");
  const v = policy.vault;
  const built = createVault(policy, { demo, log });

  const grants = new GrantStore();
  const push = buildPushChannels(policy, grants);

  if (cmd === "check") {
    if (built.bw) log(`bw status: ${await built.bw.status(envSessionKey)}`);
    if (built.file) log(`file vault: ${built.file.dir} (${(await built.file.setupState()) === "ready" ? "ready" : "not created yet"})`);
    if (built.lockable && v.unlock === "password_file") {
      readPasswordFileStrict(v.password_file!);
      log(`password file OK (${v.password_file})`);
    }
    log(
      `policy OK: ${policy.scopes.length} scope(s); approval channels: ${policy.approval.channels.join(" → ")}` +
        (policy.approval.push.length ? `; phone push: ${policy.approval.push.join(", ")}` : ""),
    );
    if (built.lockable)
      log(
        `vault: ${v.backend}, unlock=${v.unlock}${v.unlock === "password_file" ? ` (approval: ${v.unlock_approval})` : ""}, ` +
          `idle lock ${v.idle_lock_minutes ? `${v.idle_lock_minutes} min` : "off (only on restart)"}, max unlock ${v.max_unlocked_minutes ? `${v.max_unlocked_minutes} min` : "none"}`,
      );
    return;
  }

  const mcp = new McpServer({ name: "bitwarden-mcp", version: VERSION }, { capabilities: { tools: {} } });
  const webCfg = policy.approval.web;
  const web = new WebChannel({
    host: webCfg.host,
    port: webCfg.port,
    openBrowser: webCfg.open_browser,
    pinHash: webCfg.pin_hash,
    log,
    publicUrl: webCfg.public_url,
    passkeys: webCfg.public_url
      ? {
          auth: new PasskeyAuth({ origin: webCfg.public_url, store: new PasskeyStore(expandHome(webCfg.passkeys.store)) }),
          perApproval: webCfg.passkeys.per_approval,
          sessionIdleMs: webCfg.passkeys.session_idle_minutes * 60_000,
          sessionMaxMs: webCfg.passkeys.session_max_hours * 3_600_000,
          enroll: process.argv.includes("--enroll-passkey"),
        }
      : undefined,
  });
  // In public mode the page is your way in from your phone, so it's always up (and prints the enrollment link if needed).
  if (webCfg.public_url) await web.start();
  const elicitation = new ElicitationChannel(mcp.server);
  const channels: ApprovalChannel[] = policy.approval.channels.map((c) => (c === "elicitation" ? elicitation : c === "web" ? web : push[c]!));
  const alsoNotify = policy.approval.push.map((c) => push[c]!);
  const router = new ApprovalRouter(channels, policy.approval.timeout_seconds * 1000, alsoNotify);
  const audit = new AuditLog(expandHome(policy.audit.path));

  let vault: VaultBackend = built.backend;
  let session: VaultSession | undefined;
  if (!built.lockable) {
    log("running in --demo mode with a fake vault");
  } else {
    const lockable = built.lockable;
    session = new VaultSession(lockable, {
      idleLockMs: v.idle_lock_minutes * 60_000,
      maxUnlockedMs: v.max_unlocked_minutes * 60_000,
      retryCooldownMs: v.retry_cooldown_seconds * 1000,
      log,
      onEvent: (e) => audit.write({ request_id: randomUUID(), tool: "vault", event: e.event, detail: e.detail }),
    });
    session.setUnlocker(
      makeUnlocker({
        mode: v.unlock,
        passwordFile: v.password_file,
        approval: v.unlock_approval,
        router,
        web,
        elicitation: policy.approval.channels.includes("elicitation") ? elicitation : undefined,
        timeoutMs: v.unlock_timeout_seconds * 1000,
        maxAttempts: v.max_password_attempts,
        openBrowser: webCfg.open_browser,
        log,
      }),
    );
    vault = new LockingVault(built.backend, session);
    if (envSessionKey && built.bw) {
      if (await built.bw.adopt(envSessionKey)) session.markUnlocked("BW_SESSION from the environment");
      else log("warning: BW_SESSION was set but the CLI doesn't accept it; the vault will be unlocked on first use instead");
    }
    if ((await lockable.setupState?.()) === "needs_setup") log(`warning: ${lockable.setupHint ?? "the vault is not set up yet"}`);
    else if (!session.isUnlocked()) log(`vault is locked; it will be unlocked on first use (${v.unlock === "prompt" ? "you'll be asked for the master password" : "from the password file"})`);
  }

  const broker = new Broker(policy, vault, router, audit, undefined, grants);
  push.telegram?.start();
  registerTools(mcp, broker, session);

  await mcp.connect(new StdioServerTransport());
  log(`ready (policy: ${expandHome(policyPath)}, audit: ${expandHome(policy.audit.path)})`);

  const shutdown = async () => {
    await session?.close();
    await Promise.race([Promise.all([web.stop(), push.telegram?.stop()]), new Promise((r) => setTimeout(r, 2000))]);
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

function secretFromEnv(name: string, what: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`${what}: environment variable ${name} is not set`);
  return v;
}

function buildPushChannels(policy: Policy, grants: GrantStore): { ntfy?: NtfyChannel; telegram?: TelegramChannel } {
  const used = new Set<string>([...policy.approval.channels, ...policy.approval.push]);
  const out: { ntfy?: NtfyChannel; telegram?: TelegramChannel } = {};
  const n = policy.approval.ntfy;
  if (used.has("ntfy") && n) {
    out.ntfy = new NtfyChannel({
      server: n.server,
      topic: n.topic,
      responseTopic: n.response_topic,
      token: n.token_env ? secretFromEnv(n.token_env, "approval.ntfy.token_env") : undefined,
      includeDetails: n.include_details,
      log,
    });
  }
  const t = policy.approval.telegram;
  if (used.has("telegram") && t) {
    out.telegram = new TelegramChannel({
      token: secretFromEnv(t.bot_token_env, "approval.telegram.bot_token_env"),
      chatId: t.chat_id,
      allowedUserIds: t.allowed_user_ids,
      includeDetails: t.include_details,
      grants,
      log,
    });
  }
  return out;
}

main().catch((e) => {
  log((e as Error).message);
  process.exit(1);
});
