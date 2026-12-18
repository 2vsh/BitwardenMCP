import { execFile } from "node:child_process";
import { secrets } from "../redact.js";
import { generateTotp } from "./totp.js";
import { UUID_RE, VaultLockedError, } from "./types.js";
export class BwCliError extends Error {
}
/** The CLI reported the vault as locked or logged out. Safe to show. */
export class BwLockedError extends VaultLockedError {
}
/**
 * Environment for a `bw` child process. Starts from our own environment minus anything
 * vault-related, so a BW_SESSION or password that was in our environment at startup can't
 * leak into a command that shouldn't have it.
 */
export function bwEnv(opts) {
    const env = { ...process.env };
    delete env.BW_SESSION;
    delete env.BW_PASSWORD;
    delete env.BWMCP_MASTER_PASSWORD;
    if (opts.appDataDir)
        env.BITWARDENCLI_APPDATA_DIR = opts.appDataDir;
    for (const [k, v] of Object.entries(opts.env ?? {}))
        if (v !== undefined)
            env[k] = v;
    return env;
}
/**
 * Runs `bw` with execFile (no shell). Errors never include stdout/stderr, which can hold secrets;
 * only a coarse hint derived from stderr is kept.
 */
export function runBw(args, opts = {}) {
    return new Promise((resolve, reject) => {
        const child = execFile(opts.binary ?? "bw", [...args, "--nointeraction"], { env: bwEnv(opts), timeout: opts.timeoutMs ?? 30_000, maxBuffer: 64 * 1024 * 1024 }, (err, stdout, stderr) => {
            if (err) {
                const what = `bw ${args[0]}${args[1] && !args[1].startsWith("-") && args[0] !== "unlock" ? ` ${args[1]}` : ""}`;
                const se = String(stderr);
                if (/not logged in|you are not logged in/i.test(se))
                    reject(new BwLockedError(`${what} failed: the Bitwarden CLI is not logged in (run \`bw login\` once on this machine)`));
                else if (/vault is locked|locked/i.test(se))
                    reject(new BwLockedError(`${what} failed: vault is locked`));
                else if (/invalid master password|decryption operation failed/i.test(se))
                    reject(new BwCliError(`${what} failed: invalid master password`));
                else
                    reject(new BwCliError(`${what} failed: exit code ${err.code ?? "unknown"}`));
                return;
            }
            resolve(stdout);
        });
        child.stdin?.end(opts.input ?? "");
    });
}
/**
 * Talks to the vault through the official Bitwarden CLI. Arguments are passed
 * with execFile (no shell), ids are validated as UUIDs so an agent can never
 * smuggle a search term or flag into `bw get`, and raw CLI output is never
 * included in error messages because it may contain secrets.
 */
export class BwCliBackend {
    binary;
    session;
    appDataDir;
    timeoutMs;
    folderCache = null;
    constructor(opts = {}) {
        this.binary = opts.binary ?? "bw";
        const s = opts.session;
        this.session = typeof s === "function" ? s : () => s;
        this.appDataDir = opts.appDataDir;
        this.timeoutMs = opts.timeoutMs ?? 30_000;
    }
    run(args, input) {
        return runBw(args, { binary: this.binary, appDataDir: this.appDataDir, timeoutMs: this.timeoutMs, env: { BW_SESSION: this.session() }, input });
    }
    async runJson(args, input) {
        const out = await this.run(args, input);
        try {
            return JSON.parse(out);
        }
        catch {
            throw new BwCliError(`bw ${args[0]} returned non-JSON output`);
        }
    }
    async status() {
        const s = await this.runJson(["status"]);
        return s.status;
    }
    async listFolders() {
        const folders = await this.folderMap();
        return [...folders].map(([id, name]) => ({ id, name }));
    }
    async folderMap() {
        if (this.folderCache && Date.now() - this.folderCache.at < 60_000)
            return this.folderCache.folders;
        const list = await this.runJson(["list", "folders"]);
        const folders = new Map();
        for (const f of list)
            if (f.id)
                folders.set(f.id, f.name);
        this.folderCache = { at: Date.now(), folders };
        return folders;
    }
    async toSummary(item) {
        const folders = await this.folderMap();
        return {
            id: item.id,
            name: item.name,
            folderId: item.folderId,
            folderName: item.folderId ? (folders.get(item.folderId) ?? null) : null,
            organizationId: item.organizationId,
            collectionIds: item.collectionIds ?? [],
            uris: (item.login?.uris ?? []).map((u) => u.uri).filter((u) => !!u),
            hasTotp: !!item.login?.totp,
            hasPassword: !!item.login?.password,
            reprompt: item.reprompt === 1,
            username: item.login?.username ?? null,
        };
    }
    async search(opts) {
        const args = ["list", "items"];
        if (opts.query)
            args.push("--search", opts.query);
        if (opts.url)
            args.push("--url", opts.url);
        const items = await this.runJson(args);
        // Secrets are dropped here and never leave this method.
        return Promise.all(items.filter((i) => i.type === 1).map((i) => this.toSummary(i)));
    }
    async rawItem(id) {
        if (!UUID_RE.test(id))
            return null;
        try {
            const item = await this.runJson(["get", "item", id]);
            return item.type === 1 ? item : null;
        }
        catch (e) {
            if (e instanceof BwCliError)
                return null;
            throw e;
        }
    }
    async getSummary(id) {
        const item = await this.rawItem(id);
        return item ? this.toSummary(item) : null;
    }
    async getItem(id) {
        const item = await this.rawItem(id);
        if (!item)
            return null;
        // Recheck folder membership after approval, including folder renames.
        this.folderCache = null;
        return {
            ...(await this.toSummary(item)),
            password: item.login?.password ?? null,
            notes: item.notes ?? null,
            totpSeed: item.login?.totp ?? null,
        };
    }
    async getTotp(id) {
        const item = await this.rawItem(id);
        const seed = item?.login?.totp;
        return seed ? generateTotp(seed) : null;
    }
    static encode(obj) {
        return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
    }
    async create(n) {
        const item = {
            type: 1,
            name: n.name,
            notes: n.notes ?? null,
            folderId: n.folderId ?? null,
            organizationId: null,
            favorite: false,
            reprompt: 0,
            fields: [],
            login: {
                username: n.username ?? null,
                password: n.password ?? null,
                totp: n.totp ?? null,
                uris: (n.uris ?? []).map((uri) => ({ uri, match: null })),
            },
        };
        // The encoded item holds the password and TOTP seed: send it on stdin, never in argv,
        // which any local user can read with `ps` or /proc/<pid>/cmdline.
        const created = await this.runJson(["create", "item"], BwCliBackend.encode(item));
        return this.toSummary(created);
    }
    async update(id, patch) {
        const item = await this.rawItem(id);
        if (!item)
            throw new BwCliError("item not found");
        const login = { ...(item.login ?? { username: null, password: null, totp: null, uris: [] }) };
        if (patch.username !== undefined)
            login.username = patch.username;
        if (patch.password !== undefined)
            login.password = patch.password;
        if (patch.totp !== undefined)
            login.totp = patch.totp;
        if (patch.uris !== undefined)
            login.uris = patch.uris.map((uri) => ({ uri, match: null }));
        const next = {
            ...item,
            name: patch.name ?? item.name,
            notes: patch.notes !== undefined ? patch.notes : item.notes,
            folderId: patch.folderId !== undefined ? patch.folderId : item.folderId,
            login,
        };
        const updated = await this.runJson(["edit", "item", id], BwCliBackend.encode(next));
        return this.toSummary(updated);
    }
    async delete(id) {
        if (!UUID_RE.test(id))
            throw new BwCliError("invalid item id");
        await this.run(["delete", "item", id]);
    }
}
/**
 * Holds the Bitwarden session key for this process.
 *
 *  - The key lives only in this object's memory and in the env of `bw` child processes.
 *    It is never written to disk, logged, or put in our own process.env.
 *  - The master password reaches `bw unlock` only through that one child's env (never argv,
 *    which other users can read with `ps`) and is not kept afterwards.
 */
export class BwCliLock {
    bw;
    log;
    key;
    setupHint = "the Bitwarden CLI on the server is not logged in; the owner must run `bw login` once (or `bw login --apikey`)";
    constructor(bw = {}, log) {
        this.bw = bw;
        this.log = log;
    }
    sessionKey() {
        return this.key;
    }
    isUnlocked() {
        return !!this.key;
    }
    run(args, env) {
        return runBw(args, { ...this.bw, env });
    }
    async status(key = this.key) {
        const out = await this.run(["status"], { BW_SESSION: key });
        try {
            return JSON.parse(out).status;
        }
        catch {
            throw new BwCliError("bw status returned non-JSON output");
        }
    }
    async setupState() {
        const s = await this.status(undefined).catch(() => "unknown");
        return s === "unauthenticated" ? "needs_setup" : "ready";
    }
    /** Use a session key handed to us at startup (BW_SESSION), if the CLI confirms it works. */
    async adopt(key) {
        const s = await this.status(key).catch(() => "");
        if (s !== "unlocked")
            return false;
        this.key = key;
        secrets.add(key);
        return true;
    }
    async unlock(password) {
        if (this.key)
            return true;
        if (!password)
            return false;
        secrets.add(password);
        try {
            const out = await this.run(["unlock", "--passwordenv", "BWMCP_MASTER_PASSWORD", "--raw"], { BWMCP_MASTER_PASSWORD: password });
            const key = out.trim();
            if (!key)
                return false;
            this.key = key;
            secrets.add(key);
            // Best effort: pick up changes made in other Bitwarden apps since the last sync.
            await this.run(["sync"], { BW_SESSION: key }).catch(() => this.log?.("warning: bw sync failed after unlock"));
            return true;
        }
        catch (e) {
            if (e instanceof BwCliError && /invalid master password/i.test(e.message))
                return false;
            throw e;
        }
        finally {
            secrets.delete(password);
        }
    }
    async lock() {
        const key = this.key;
        this.key = undefined;
        if (!key)
            return;
        secrets.delete(key);
        await this.run(["lock"], { BW_SESSION: key }).catch(() => undefined);
    }
}
