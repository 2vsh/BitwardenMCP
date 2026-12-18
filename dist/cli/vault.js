import { readFileSync } from "node:fs";
import { expandHome, loadPolicy, readPasswordFile } from "../config.js";
import { parseBitwardenExport, selectLogins } from "../vault/file/bitwardenExport.js";
import { FileVaultStore } from "../vault/file/store.js";
import { hostnameOf, UUID_RE } from "../vault/types.js";
export const VAULT_USAGE = `Encrypted file vault: store only the logins you choose, one encrypted file each.

Usage: bitwarden-mcp vault <command> [options]

  init                         Create a new vault (asks for a vault password)
  import <export.json>         Import logins from an unencrypted Bitwarden JSON export
      --folder NAME            ...from this folder (repeatable; "(none)" = no folder)
      --name GLOB              ...whose name matches (repeatable, * wildcard)
      --domain HOST            ...for this site, incl. subdomains (repeatable)
      --all                    ...everything
      --dry-run                Show what would be imported, change nothing
  list                         List stored logins (names, sites, ids; never secrets)
  add --name NAME [--uri URL]... [--username U] [--folder F] [--totp]
                               Add a login; password (and TOTP secret) are asked for
  remove <id | exact name>     Move a login to the vault's trash  (--purge deletes it)
  passwd                       Change the vault password (re-encrypts everything)

Common options:
  --dir PATH                   Vault directory (default: vault.file.path from the policy,
                               else ~/.bitwarden-mcp/vault)
  --password-file PATH         Read the vault password from a file instead of asking
  --kdf-memory-mib N           (init) Argon2id memory, default 64

Selectors in import are combined with OR. Re-importing updates logins already imported
from the same Bitwarden item instead of duplicating them. Run import on your own computer
and copy the vault directory to the server, so the plaintext export never touches it.`;
const BOOL_FLAGS = new Set(["--all", "--dry-run", "--purge", "--totp", "--help"]);
function parseArgs(argv) {
    const positional = [];
    const flags = new Map();
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        if (a.startsWith("--")) {
            const [k, inline] = a.split(/=(.*)/s, 2);
            const v = BOOL_FLAGS.has(k) ? "true" : (inline ?? argv[++i]);
            if (v === undefined)
                throw new Error(`${k} needs a value`);
            flags.set(k, [...(flags.get(k) ?? []), v]);
        }
        else
            positional.push(a);
    }
    return { positional, flags };
}
const one = (a, k) => a.flags.get(k)?.at(-1);
const many = (a, k) => a.flags.get(k) ?? [];
function vaultDir(a, policyPath) {
    const explicit = one(a, "--dir");
    if (explicit)
        return expandHome(explicit);
    if (policyPath) {
        try {
            return expandHome(loadPolicy(policyPath).policy.vault.file.path);
        }
        catch {
            /* no policy yet: fall through */
        }
    }
    return expandHome("~/.bitwarden-mcp/vault");
}
async function askPassword(a, io, label = "Vault password: ") {
    const f = one(a, "--password-file");
    return f ? readPasswordFile(f, io.err) : io.prompt.ask(label, { hidden: true });
}
async function openVault(a, io) {
    const store = new FileVaultStore(vaultDir(a, io.policyPath));
    if (!store.exists())
        throw new Error(`no vault at ${store.dir}; run \`bitwarden-mcp vault init\` first`);
    const s = await store.unlock(await askPassword(a, io));
    if (!s)
        throw new Error("wrong vault password");
    return s;
}
async function newPassword(a, io, label) {
    const f = one(a, "--new-password-file") ?? (label === "init" ? one(a, "--password-file") : undefined);
    const pw = f ? readPasswordFile(f, io.err) : await io.prompt.ask("New vault password: ", { hidden: true });
    if (pw.length < 12)
        throw new Error("use a vault password of at least 12 characters (a passphrase of 4+ random words is ideal)");
    if (!f) {
        const again = await io.prompt.ask("Repeat it: ", { hidden: true });
        if (again !== pw)
            throw new Error("passwords don't match");
    }
    return pw;
}
const describe = (name, uris, folder) => {
    const hosts = [...new Set(uris.map(hostnameOf).filter(Boolean))];
    return `${name}${hosts.length ? ` (${hosts.join(", ")})` : ""}${folder ? ` [${folder}]` : ""}`;
};
export async function runVaultCli(argv, io) {
    const a = parseArgs(argv);
    const cmd = a.positional[0];
    if (!cmd || a.flags.has("--help") || cmd === "help") {
        io.out(VAULT_USAGE + "\n");
        return cmd ? 0 : 1;
    }
    if (cmd === "init") {
        const store = new FileVaultStore(vaultDir(a, io.policyPath));
        if (store.exists())
            throw new Error(`a vault already exists in ${store.dir}`);
        const pw = await newPassword(a, io, "init");
        const mib = Number(one(a, "--kdf-memory-mib") ?? 64);
        if (!Number.isInteger(mib) || mib < 19 || mib > 4096)
            throw new Error("--kdf-memory-mib must be an integer between 19 and 4096");
        const s = await store.create(pw, { m: mib * 1024 });
        s.wipe();
        io.out(`Created an empty vault in ${store.dir}\nNext: bitwarden-mcp vault import <bitwarden-export.json> --domain example.com\n`);
        return 0;
    }
    if (cmd === "import") {
        const file = a.positional[1];
        if (!file)
            throw new Error("usage: bitwarden-mcp vault import <export.json> [--folder F] [--name GLOB] [--domain HOST] [--all]");
        const { logins, skipped } = parseBitwardenExport(readFileSync(expandHome(file), "utf8"));
        const sel = { folders: many(a, "--folder"), names: many(a, "--name"), domains: many(a, "--domain"), all: a.flags.has("--all") };
        if (!sel.all && !sel.folders.length && !sel.names.length && !sel.domains.length) {
            io.out(`The export has ${logins.length} login(s). Pick which to import with --domain, --name or --folder (or --all):\n`);
            for (const l of logins)
                io.out(`  ${describe(l.name, l.uris, l.folder)}\n`);
            return 1;
        }
        const chosen = selectLogins(logins, sel);
        if (!chosen.length) {
            io.out("Nothing matched those selectors.\n");
            return 1;
        }
        if (a.flags.has("--dry-run")) {
            io.out(`Would import ${chosen.length} of ${logins.length} login(s):\n`);
            for (const l of chosen)
                io.out(`  ${describe(l.name, l.uris, l.folder)}${l.totp ? " +2FA" : ""}\n`);
            return 0;
        }
        const s = await openVault(a, io);
        try {
            const bySource = new Map();
            for (const id of s.listIds()) {
                const m = s.readMeta(id);
                if (m?.sourceId)
                    bySource.set(m.sourceId, id);
            }
            let added = 0;
            let updated = 0;
            for (const l of chosen) {
                const existing = l.sourceId ? bySource.get(l.sourceId) : undefined;
                s.write(existing ?? null, { name: l.name, folder: l.folder, uris: l.uris, username: l.username, reprompt: l.reprompt, ...(l.sourceId ? { sourceId: l.sourceId } : {}) }, { password: l.password, notes: l.notes, totp: l.totp });
                if (existing)
                    updated++;
                else
                    added++;
                io.out(`  ${existing ? "updated" : "added  "} ${describe(l.name, l.uris, l.folder)}${l.totp ? " +2FA" : ""}\n`);
            }
            io.out(`Imported ${added} new and ${updated} updated login(s)${skipped ? `; ignored ${skipped} non-login item(s)` : ""}.\n`);
            io.err("Reminder: securely delete the plaintext export file now.\n");
        }
        finally {
            s.wipe();
        }
        return 0;
    }
    if (cmd === "list") {
        const s = await openVault(a, io);
        try {
            const rows = s
                .listIds()
                .map((id) => ({ id, m: s.readMeta(id) }))
                .filter((r) => r.m)
                .sort((x, y) => x.m.name.localeCompare(y.m.name));
            for (const { id, m } of rows)
                io.out(`${id}  ${describe(m.name, m.uris, m.folder)}${m.hasTotp ? " +2FA" : ""}\n`);
            io.out(`${rows.length} login(s)\n`);
        }
        finally {
            s.wipe();
        }
        return 0;
    }
    if (cmd === "add") {
        const name = one(a, "--name");
        if (!name)
            throw new Error("--name is required");
        const s = await openVault(a, io);
        try {
            const password = await io.prompt.ask(`Password for ${name} (blank for none): `, { hidden: true });
            const totp = a.flags.has("--totp") ? await io.prompt.ask("TOTP secret or otpauth:// URI: ", { hidden: true }) : "";
            const id = s.write(null, { name, folder: one(a, "--folder") ?? null, uris: many(a, "--uri"), username: one(a, "--username") ?? null, reprompt: false }, { password: password || null, notes: null, totp: totp || null });
            io.out(`Added ${id}  ${name}\n`);
        }
        finally {
            s.wipe();
        }
        return 0;
    }
    if (cmd === "remove") {
        const target = a.positional.slice(1).join(" ");
        if (!target)
            throw new Error("usage: bitwarden-mcp vault remove <id | exact name> [--purge]");
        const s = await openVault(a, io);
        try {
            let ids;
            if (UUID_RE.test(target))
                ids = s.has(target) ? [target.toLowerCase()] : [];
            else
                ids = s.listIds().filter((id) => s.readMeta(id)?.name.toLowerCase() === target.toLowerCase());
            if (!ids.length)
                throw new Error(`no login with id or name "${target}"`);
            if (ids.length > 1)
                throw new Error(`${ids.length} logins are named "${target}"; remove by id (see \`vault list\`)`);
            const purge = a.flags.has("--purge");
            if (purge)
                s.purge(ids[0]);
            else
                s.trash(ids[0]);
            io.out(`${purge ? "Deleted" : "Moved to trash"}: ${ids[0]}\n`);
        }
        finally {
            s.wipe();
        }
        return 0;
    }
    if (cmd === "passwd") {
        const s = await openVault(a, io);
        try {
            await s.changePassword(await newPassword(a, io, "passwd"));
            io.out("Vault password changed. Update any password_file that holds the old one.\n");
        }
        finally {
            s.wipe();
        }
        return 0;
    }
    throw new Error(`unknown vault command "${cmd}" (try: bitwarden-mcp vault --help)`);
}
