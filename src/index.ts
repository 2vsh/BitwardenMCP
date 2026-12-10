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
import { BwCliBackend } from "./vault/bwCli.js";
import { createVault } from "./vault/factory.js";
import { FileVaultBackend } from "./vault/file/backend.js";
import type { VaultBackend } from "./vault/types.js";
import { TerminalPrompter } from "./cli/prompt.js";
import { runVaultCli } from "./cli/vault.js";
import type { Policy } from "./config.js";

const VERSION = "0.1.0";
const log = (msg: string) => process.stderr.write(`[bitwarden-mcp] ${msg}\n`);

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
  const vault: VaultBackend = await createVault(policy, { demo, log });

  const grants = new GrantStore();
  const push = buildPushChannels(policy, grants);

  if (cmd === "check") {
    if (vault instanceof BwCliBackend) log(`bw status: ${await vault.status()}`);
    if (vault instanceof FileVaultBackend) log(`file vault: ${vault.dir} (${(await vault.setupState()) === "ready" ? (vault.isUnlocked() ? "unlocked" : "locked") : "not created yet"})`);
    log(
      `policy OK: ${policy.scopes.length} scope(s); approval channels: ${policy.approval.channels.join(" → ")}` +
        (policy.approval.push.length ? `; phone push: ${policy.approval.push.join(", ")}` : ""),
    );
    return;
  }

  if (vault instanceof BwCliBackend) {
    const status = await vault.status().catch((e: Error) => `error (${e.message})`);
    if (status !== "unlocked") log(`warning: Bitwarden CLI status is "${status}". Unlock it and pass BW_SESSION, or requests will fail.`);
  } else if (demo) {
    log("running in --demo mode with a fake vault");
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
  const channels: ApprovalChannel[] = policy.approval.channels.map((c) =>
    c === "elicitation" ? new ElicitationChannel(mcp.server) : c === "web" ? web : push[c]!,
  );
  const alsoNotify = policy.approval.push.map((c) => push[c]!);
  const router = new ApprovalRouter(channels, policy.approval.timeout_seconds * 1000, alsoNotify);
  const audit = new AuditLog(expandHome(policy.audit.path));
  const broker = new Broker(policy, vault, router, audit, undefined, grants);
  push.telegram?.start();
  registerTools(mcp, broker);

  await mcp.connect(new StdioServerTransport());
  log(`ready (policy: ${expandHome(policyPath)}, audit: ${expandHome(policy.audit.path)})`);

  const shutdown = async () => {
    await Promise.race([Promise.all([web.stop(), push.telegram?.stop()]), new Promise((r) => setTimeout(r, 2000))]);
    if (vault instanceof FileVaultBackend) await vault.lock();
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
