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

export const PolicySchema = z
  .object({
    version: z.literal(1),
    approval: z
      .object({
        /** Ordered list of channels to try. The first one available for the connected client is used. */
        channels: z.array(z.enum(["elicitation", "web"])).min(1).default(["elicitation", "web"]),
        timeout_seconds: z.number().int().positive().max(3600).default(120),
        web: z
          .object({
            host: z.literal("127.0.0.1").default("127.0.0.1"),
            port: z.number().int().min(0).max(65535).default(7391),
            open_browser: z.boolean().default(true),
            /** scrypt hash from `bitwarden-mcp hash-pin`. When set, approving on the web page requires the PIN. */
            pin_hash: z.string().optional(),
          })
          .strict()
          .default({ host: "127.0.0.1", port: 7391, open_browser: true }),
      })
      .strict()
      .default({ channels: ["elicitation", "web"], timeout_seconds: 120, web: { host: "127.0.0.1", port: 7391, open_browser: true } }),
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
      })
      .strict()
      .default({ backend: "bitwarden", file: { path: "~/.bitwarden-mcp/vault" } }),
    scopes: z.array(Scope).default([]),
  })
  .strict();

export type Policy = z.infer<typeof PolicySchema>;
export type ScopeConfig = Policy["scopes"][number];
export type RateLimitConfig = z.infer<typeof RateLimit>;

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
