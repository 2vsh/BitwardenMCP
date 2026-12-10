import { readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { resolve } from "node:path";
import { parse } from "yaml";
import { z } from "zod";
import { SECRET_FIELDS } from "./vault/types.js";

const RateLimit = z
  .object({
    max_requests: z.number().int().positive(),
    window_seconds: z.number().int().positive(),
    /** What happens once the limit is hit: escalate to a human, or refuse. */
    on_exceed: z.enum(["manual", "deny"]).default("manual"),
  })
  .strict();

const Match = z
  .object({
    /** Hostnames. "github.com" also matches subdomains; "*.example.com" matches only subdomains. */
    domains: z.array(z.string().min(1)).optional(),
    /** Folder names (exact, case-insensitive). Use "(none)" for items without a folder. */
    folders: z.array(z.string().min(1)).optional(),
    /** Item name globs, "*" wildcard, case-insensitive. */
    names: z.array(z.string().min(1)).optional(),
    item_ids: z.array(z.string().uuid()).optional(),
    organization_ids: z.array(z.string().uuid()).optional(),
    collection_ids: z.array(z.string().uuid()).optional(),
  })
  .strict()
  .refine((m) => Object.values(m).some((v) => Array.isArray(v) && v.length > 0), {
    message: "a scope's match block needs at least one non-empty criterion (no catch-all scopes)",
  });

const Scope = z
  .object({
    name: z.string().min(1),
    description: z.string().optional(),
    match: Match,
    /** Fields the agent may receive for items in this scope. */
    fields: z.array(z.enum(SECRET_FIELDS)).default(["username", "password", "totp"]),
    /** Read approval: auto = return immediately, manual = ask the human, deny = never. */
    approval: z.enum(["auto", "manual", "deny"]).default("manual"),
    max_items_per_request: z.number().int().positive().optional(),
    rate_limit: RateLimit.optional(),
    /** Whether the approver may answer reads in this scope with "approve for N minutes". */
    allow_grants: z.boolean().default(true),
    /** Write operations on items in this scope. Writes can never be auto-approved. */
    writes: z
      .object({
        create: z.enum(["manual", "deny"]).default("manual"),
        edit: z.enum(["manual", "deny"]).default("manual"),
        delete: z.enum(["manual", "deny"]).default("manual"),
      })
      .strict()
      .default({ create: "manual", edit: "manual", delete: "manual" }),
  })
  .strict();

const ChannelName = z.enum(["elicitation", "web", "ntfy", "telegram"]);

const Web = z
  .object({
    /** Non-loopback binds (e.g. 0.0.0.0 inside Docker) are only allowed together with public_url. */
    host: z.enum(["127.0.0.1", "::1", "0.0.0.0", "::"]).default("127.0.0.1"),
    port: z.number().int().min(0).max(65535).default(7391),
    open_browser: z.boolean().default(true),
    /** scrypt hash from `bitwarden-mcp hash-pin`. When set, approving on the web page requires the PIN. */
    pin_hash: z.string().optional(),
    /**
     * Public mode: the HTTPS URL a reverse proxy (e.g. Caddy) serves this page at. Turns on passkey
     * sign-in and disables the token link. The hostname becomes the passkey's RP ID, so keep it stable.
     */
    public_url: z
      .string()
      .url()
      .refine((u) => {
        const p = new URL(u);
        return (p.protocol === "https:" || p.hostname === "localhost") && (p.pathname === "/" || p.pathname === "") && !p.search && !p.hash;
      }, "public_url must be an https origin with no path, e.g. https://approve.example.com")
      .optional(),
    passkeys: z
      .object({
        /** Registered passkeys (public keys only). Keep it outside anything the agent can write. */
        store: z.string().default("~/.bitwarden-mcp/passkeys.json"),
        /** Ask for the passkey again on every approval, bound to that request. Recommended. */
        per_approval: z.boolean().default(true),
        session_idle_minutes: z.number().int().positive().max(1440).default(15),
        session_max_hours: z.number().int().positive().max(168).default(12),
      })
      .strict()
      .default({ store: "~/.bitwarden-mcp/passkeys.json", per_approval: true, session_idle_minutes: 15, session_max_hours: 12 }),
  })
  .strict()
  .refine((w) => w.public_url !== undefined || w.host === "127.0.0.1" || w.host === "::1", {
    message: "binding the approval page to a non-loopback address requires public_url (passkey mode)",
  });

const WEB_DEFAULTS = {
  host: "127.0.0.1" as const,
  port: 7391,
  open_browser: true,
  passkeys: { store: "~/.bitwarden-mcp/passkeys.json", per_approval: true, session_idle_minutes: 15, session_max_hours: 12 },
};

/** Env var names only: secrets themselves never go in the policy file. */
const EnvName = z.string().regex(/^[A-Z_][A-Z0-9_]*$/, "must be an environment variable name");

const Ntfy = z
  .object({
    server: z.string().url().default("https://ntfy.sh"),
    /**
     * Topic the approval notifications are published to. On a public server anyone who knows the
     * topic name can read it, so use a long random name (at least 20 characters).
     */
    topic: z.string().regex(/^[-_A-Za-z0-9]{20,64}$/, "use a random topic name of 20-64 letters, digits, - or _"),
    /** Topic the phone's Approve/Deny buttons post back to. Must differ from `topic`. */
    response_topic: z.string().regex(/^[-_A-Za-z0-9]{20,64}$/, "use a random topic name of 20-64 letters, digits, - or _"),
    /** Env var holding an ntfy access token (tk_...), for servers with access control. */
    token_env: EnvName.optional(),
    /** Send item names and the agent's reason in the notification. false sends only the action and item count. */
    include_details: z.boolean().default(true),
  })
  .strict()
  .refine((n) => n.topic !== n.response_topic, { message: "topic and response_topic must differ", path: ["response_topic"] });

const Telegram = z
  .object({
    /** Env var holding the bot token from @BotFather. */
    bot_token_env: EnvName.default("BWMCP_TELEGRAM_TOKEN"),
    /** Chat the bot sends approval requests to (your private chat with the bot). */
    chat_id: z.number().int(),
    /** Telegram user ids allowed to press Approve. Defaults to chat_id (a private chat's id is the user's id). */
    allowed_user_ids: z.array(z.number().int()).min(1).optional(),
    include_details: z.boolean().default(true),
  })
  .strict();

export const PolicySchema = z
  .object({
    version: z.literal(1),
    approval: z
      .object({
        /** Ordered list of channels to try. The first one available for the connected client is used. */
        channels: z.array(ChannelName).min(1).default(["elicitation", "web"]),
        /** Phone push channels asked at the same time as the primary channel; the first answer wins. */
        push: z.array(z.enum(["ntfy", "telegram"])).default([]),
        timeout_seconds: z.number().int().positive().max(3600).default(120),
        web: Web.default(WEB_DEFAULTS),
        ntfy: Ntfy.optional(),
        telegram: Telegram.optional(),
        /**
         * "Approve for N minutes": durations the approver can pick for read requests.
         * A grant covers later reads of the same items and fields (or fewer) until it expires.
         * Never applies to writes, re-prompt items or rate-limit escalations. [] turns grants off.
         */
        grants: z
          .object({ durations_minutes: z.array(z.number().int().positive().max(480)).max(3).default([15]) })
          .strict()
          .default({ durations_minutes: [15] }),
      })
      .strict()
      .superRefine((a, ctx) => {
        for (const name of ["ntfy", "telegram"] as const) {
          if ((a.channels.includes(name) || a.push.includes(name)) && !a[name]) {
            ctx.addIssue({ code: "custom", path: [name], message: `approval.${name} settings are required when "${name}" is used` });
          }
        }
      })
      .default({
        channels: ["elicitation", "web"],
        push: [],
        timeout_seconds: 120,
        web: WEB_DEFAULTS,
        grants: { durations_minutes: [15] },
      }),
    audit: z
      .object({ path: z.string().default("~/.bitwarden-mcp/audit.jsonl") })
      .strict()
      .default({ path: "~/.bitwarden-mcp/audit.jsonl" }),
    limits: z
      .object({
        /** Requests for more items than this need manual approval, even in auto scopes. */
        max_items_per_request: z.number().int().positive().default(1),
        /** Requests for more items than this are refused outright. */
        hard_max_items_per_request: z.number().int().positive().default(5),
        rate_limit: RateLimit.optional(),
        /** Items flagged "master password re-prompt" in Bitwarden. */
        reprompt_items: z.enum(["manual", "deny"]).default("manual"),
      })
      .strict()
      .default({ max_items_per_request: 1, hard_max_items_per_request: 5, reprompt_items: "manual" }),
    search: z
      .object({
        max_results: z.number().int().positive().max(100).default(10),
        expose_usernames: z.boolean().default(false),
      })
      .strict()
      .default({ max_results: 10, expose_usernames: false }),
    vault: z
      .object({
        /** bitwarden = the official `bw` CLI; file = encrypted file vault (see `bitwarden-mcp vault --help`). */
        backend: z.enum(["bitwarden", "file"]).default("bitwarden"),
        file: z
          .object({ path: z.string().default("~/.bitwarden-mcp/vault") })
          .strict()
          .default({ path: "~/.bitwarden-mcp/vault" }),
        /**
         * Optional file holding the unlock password, so the server can unlock without you.
         * "credential:NAME" reads $CREDENTIALS_DIRECTORY/NAME (systemd LoadCredential/LoadCredentialEncrypted).
         * Anyone who can read this file and the vault can decrypt it: see README "Unlocking without prompts".
         */
        password_file: z.string().optional(),
        /**
         * Where the master password comes from when the vault needs unlocking.
         *  - prompt: you type it into the unlock page (never stored anywhere)
         *  - password_file: read from vault.password_file at unlock time
         * Defaults to password_file when one is set, otherwise prompt.
         */
        unlock: z.enum(["prompt", "password_file"]).optional(),
        /**
         * Whether unlocking with password_file needs your approval first. "auto" makes re-unlock invisible:
         * scopes still decide what the agent gets, since unlocking releases nothing by itself.
         */
        unlock_approval: z.enum(["auto", "manual"]).default("auto"),
        /** Lock after this many minutes without vault use. 0 = never idle-lock (only on restart or max lifetime). */
        idle_lock_minutes: z.number().min(0).max(10_080).default(60),
        /** Hard cap on how long one unlock lasts. 0 = no cap. */
        max_unlocked_minutes: z.number().min(0).max(43_200).default(0),
        /** How long the unlock page waits for the master password. */
        unlock_timeout_seconds: z.number().int().positive().max(3600).default(300),
        /** Wrong master passwords allowed per unlock request before it is refused. */
        max_password_attempts: z.number().int().min(1).max(20).default(5),
        /** After a failed, denied or timed-out unlock, refuse new unlock attempts for this long (stops prompt spam). */
        retry_cooldown_seconds: z.number().int().min(0).max(3600).default(60),
        /** Bitwarden CLI data directory (BITWARDENCLI_APPDATA_DIR). Defaults to the CLI's own. */
        bw_appdata_dir: z.string().optional(),
      })
      .strict()
      .refine((v) => v.unlock !== "password_file" || !!v.password_file, { message: "vault.password_file is required when vault.unlock is password_file" })
      .transform((v) => ({ ...v, unlock: v.unlock ?? (v.password_file ? ("password_file" as const) : ("prompt" as const)) }))
      .default({
        backend: "bitwarden",
        file: { path: "~/.bitwarden-mcp/vault" },
        unlock: "prompt",
        unlock_approval: "auto",
        idle_lock_minutes: 60,
        max_unlocked_minutes: 0,
        unlock_timeout_seconds: 300,
        max_password_attempts: 5,
        retry_cooldown_seconds: 60,
      }),
    scopes: z.array(Scope).default([]),
  })
  .strict();

export type Policy = z.infer<typeof PolicySchema>;
export type ScopeConfig = Policy["scopes"][number];
export type RateLimitConfig = z.infer<typeof RateLimit>;
export type NtfyConfig = z.infer<typeof Ntfy>;
export type TelegramConfig = z.infer<typeof Telegram>;

export function expandHome(p: string): string {
  return p.startsWith("~/") ? resolve(homedir(), p.slice(2)) : resolve(p);
}

export function parsePolicy(text: string): Policy {
  const parsed = PolicySchema.safeParse(parse(text));
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `  - ${i.path.join(".") || "(root)"}: ${i.message}`).join("\n");
    throw new Error(`Invalid policy file:\n${issues}`);
  }
  const names = new Set<string>();
  for (const s of parsed.data.scopes) {
    if (names.has(s.name)) throw new Error(`Invalid policy file: duplicate scope name "${s.name}"`);
    names.add(s.name);
  }
  return parsed.data;
}

/** Loads the policy once at startup. The server never reloads or writes it, so an agent can't widen its own scopes mid-session. */
export function loadPolicy(path: string): { policy: Policy; warnings: string[] } {
  const full = expandHome(path);
  const warnings: string[] = [];
  if (process.platform !== "win32") {
    const mode = statSync(full).mode;
    if (mode & 0o022) warnings.push(`policy file ${full} is writable by group/others; restrict it with chmod 600`);
  }
  return { policy: parsePolicy(readFileSync(full, "utf8")), warnings };
}

/** Resolves vault.password_file, including the systemd "credential:NAME" form. */
export function resolvePasswordFile(p: string): string {
  if (p.startsWith("credential:")) {
    const dir = process.env.CREDENTIALS_DIRECTORY;
    if (!dir) throw new Error(`${p}: CREDENTIALS_DIRECTORY is not set (use LoadCredential= in the systemd unit)`);
    const name = p.slice("credential:".length);
    if (!/^[A-Za-z0-9._-]+$/.test(name)) throw new Error(`${p}: invalid credential name`);
    return resolve(dir, name);
  }
  return expandHome(p);
}

/** Reads a password file (first line), warning if it is readable by group/others. */
export function readPasswordFile(p: string, warn?: (msg: string) => void): string {
  const full = resolvePasswordFile(p);
  if (process.platform !== "win32" && statSync(full).mode & 0o077) warn?.(`password file ${full} is accessible by group/others; chmod 600 it`);
  const pw = readFileSync(full, "utf8").split(/\r?\n/)[0];
  if (!pw) throw new Error(`password file ${full} is empty`);
  return pw;
}
