import { execFile } from "node:child_process";
import { generateTotp } from "./totp.js";
import {
  UUID_RE,
  type ItemSummary,
  type LoginItem,
  type LoginPatch,
  type NewLogin,
  type TotpCode,
  type VaultBackend,
} from "./types.js";

/** Shape of the subset of Bitwarden CLI item JSON we use. */
interface BwItem {
  id: string;
  type: number;
  name: string;
  notes: string | null;
  folderId: string | null;
  organizationId: string | null;
  collectionIds?: string[];
  reprompt?: number;
  login?: {
    username: string | null;
    password: string | null;
    totp: string | null;
    uris?: { uri: string | null; match: number | null }[] | null;
  } | null;
  [key: string]: unknown;
}

export interface BwCliOptions {
  /** Path to the `bw` binary. */
  binary?: string;
  /** Unlocked session key (from `bw unlock --raw`). Falls back to BW_SESSION. */
  session?: string;
  timeoutMs?: number;
}

export class BwCliError extends Error {}

/**
 * Talks to the vault through the official Bitwarden CLI. Arguments are passed
 * with execFile (no shell), ids are validated as UUIDs so an agent can never
 * smuggle a search term or flag into `bw get`, and raw CLI output is never
 * included in error messages because it may contain secrets.
 */
export class BwCliBackend implements VaultBackend {
  private readonly binary: string;
  private readonly session: string | undefined;
  private readonly timeoutMs: number;
  private folderCache: { at: number; folders: Map<string, string> } | null = null;

  constructor(opts: BwCliOptions = {}) {
    this.binary = opts.binary ?? "bw";
    this.session = opts.session ?? process.env.BW_SESSION;
    this.timeoutMs = opts.timeoutMs ?? 30_000;
  }

  private run(args: string[], input?: string): Promise<string> {
    const env = { ...process.env };
    if (this.session) env.BW_SESSION = this.session;
    return new Promise((resolve, reject) => {
      const child = execFile(
        this.binary,
        [...args, "--nointeraction"],
        { env, timeout: this.timeoutMs, maxBuffer: 64 * 1024 * 1024 },
        (err, stdout, stderr) => {
          if (err) {
            const hint = /not logged in|locked/i.test(String(stderr))
              ? "vault is locked or not logged in (run `bw unlock` and set BW_SESSION)"
              : `exit code ${(err as NodeJS.ErrnoException).code ?? "unknown"}`;
            reject(new BwCliError(`bw ${args[0]} ${args[1] ?? ""} failed: ${hint}`));
            return;
          }
          resolve(stdout);
        },
      );
      if (input !== undefined) child.stdin?.end(input);
    });
  }

  private async runJson<T>(args: string[]): Promise<T> {
    const out = await this.run(args);
    try {
      return JSON.parse(out) as T;
    } catch {
      throw new BwCliError(`bw ${args[0]} returned non-JSON output`);
    }
  }

  async status(): Promise<string> {
    const s = await this.runJson<{ status: string }>(["status"]);
    return s.status;
  }

  async listFolders(): Promise<{ id: string; name: string }[]> {
    const folders = await this.folderMap();
    return [...folders].map(([id, name]) => ({ id, name }));
  }

  private async folderMap(): Promise<Map<string, string>> {
    if (this.folderCache && Date.now() - this.folderCache.at < 60_000) return this.folderCache.folders;
    const list = await this.runJson<{ id: string | null; name: string }[]>(["list", "folders"]);
    const folders = new Map<string, string>();
    for (const f of list) if (f.id) folders.set(f.id, f.name);
    this.folderCache = { at: Date.now(), folders };
    return folders;
  }

  private async toSummary(item: BwItem): Promise<ItemSummary> {
    const folders = await this.folderMap();
    return {
      id: item.id,
      name: item.name,
      folderId: item.folderId,
      folderName: item.folderId ? (folders.get(item.folderId) ?? null) : null,
      organizationId: item.organizationId,
      collectionIds: item.collectionIds ?? [],
      uris: (item.login?.uris ?? []).map((u) => u.uri).filter((u): u is string => !!u),
      hasTotp: !!item.login?.totp,
      hasPassword: !!item.login?.password,
      reprompt: item.reprompt === 1,
      username: item.login?.username ?? null,
    };
  }

  async search(opts: { query?: string; url?: string }): Promise<ItemSummary[]> {
    const args = ["list", "items"];
    if (opts.query) args.push("--search", opts.query);
    if (opts.url) args.push("--url", opts.url);
    const items = await this.runJson<BwItem[]>(args);
    // Secrets are dropped here and never leave this method.
    return Promise.all(items.filter((i) => i.type === 1).map((i) => this.toSummary(i)));
  }

  private async rawItem(id: string): Promise<BwItem | null> {
    if (!UUID_RE.test(id)) return null;
    try {
      const item = await this.runJson<BwItem>(["get", "item", id]);
      return item.type === 1 ? item : null;
    } catch (e) {
      if (e instanceof BwCliError) return null;
      throw e;
    }
  }

  async getSummary(id: string): Promise<ItemSummary | null> {
    const item = await this.rawItem(id);
    return item ? this.toSummary(item) : null;
  }

  async getItem(id: string): Promise<LoginItem | null> {
    const item = await this.rawItem(id);
    if (!item) return null;
    return {
      ...(await this.toSummary(item)),
      password: item.login?.password ?? null,
      notes: item.notes ?? null,
      totpSeed: item.login?.totp ?? null,
    };
  }

  async getTotp(id: string): Promise<TotpCode | null> {
    const item = await this.rawItem(id);
    const seed = item?.login?.totp;
    if (!seed) return null;
    try {
      return generateTotp(seed);
    } catch {
      // Non-standard seeds (e.g. steam://) are delegated to the CLI.
      const code = (await this.run(["get", "totp", id])).trim();
      return { code, expiresIn: 30 - (Math.floor(Date.now() / 1000) % 30) };
    }
  }

  private static encode(obj: unknown): string {
    return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
  }

  async create(n: NewLogin): Promise<ItemSummary> {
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
    const created = await this.runJson<BwItem>(["create", "item", BwCliBackend.encode(item)]);
    return this.toSummary(created);
  }

  async update(id: string, patch: LoginPatch): Promise<ItemSummary> {
    const item = await this.rawItem(id);
    if (!item) throw new BwCliError("item not found");
    const login = { ...(item.login ?? { username: null, password: null, totp: null, uris: [] }) };
    if (patch.username !== undefined) login.username = patch.username;
    if (patch.password !== undefined) login.password = patch.password;
    if (patch.totp !== undefined) login.totp = patch.totp;
    if (patch.uris !== undefined) login.uris = patch.uris.map((uri) => ({ uri, match: null }));
    const next: BwItem = {
      ...item,
      name: patch.name ?? item.name,
      notes: patch.notes !== undefined ? patch.notes : item.notes,
      folderId: patch.folderId !== undefined ? patch.folderId : item.folderId,
      login,
    };
    const updated = await this.runJson<BwItem>(["edit", "item", id, BwCliBackend.encode(next)]);
    return this.toSummary(updated);
  }

  async delete(id: string): Promise<void> {
    if (!UUID_RE.test(id)) throw new BwCliError("invalid item id");
    await this.run(["delete", "item", id]);
  }
}
