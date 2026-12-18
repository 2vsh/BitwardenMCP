import { createHash } from "node:crypto";
import { generateTotp } from "../totp.js";
import {
  hostnameOf,
  UUID_RE,
  VaultLockedError,
  type ItemSummary,
  type Lockable,
  type LoginItem,
  type LoginPatch,
  type NewLogin,
  type TotpCode,
  type VaultBackend,
} from "../types.js";
import { FileVaultStore, type StoredMeta, type UnlockedStore } from "./store.js";

/** Stable UUID-shaped id for a folder name, so policy can keep matching folders by name. */
export function folderIdFor(name: string): string {
  const h = createHash("sha256").update(`folder:${name.toLowerCase()}`).digest("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

/**
 * VaultBackend over an encrypted directory of login files (see store.ts).
 *
 * While locked, every call throws VaultLockedError. Unlocking derives the key with Argon2id and
 * keeps it in memory; lock() zeroes it. Metadata is decrypted for search, secrets only when an
 * approved request asks for them, and the TOTP seed never leaves this class: only codes do.
 */
export class FileVaultBackend implements VaultBackend, Lockable {
  private readonly fs: FileVaultStore;
  private store: UnlockedStore | null = null;

  constructor(readonly dir: string) {
    this.fs = new FileVaultStore(dir);
  }

  get setupHint(): string {
    return `there is no file vault at ${this.dir} yet; the owner must create one with \`bitwarden-mcp vault init\``;
  }

  async setupState(): Promise<"ready" | "needs_setup"> {
    return this.fs.exists() ? "ready" : "needs_setup";
  }

  async unlock(password: string): Promise<boolean> {
    if (!this.fs.exists()) throw new Error(`no file vault at ${this.dir}; create one with \`bitwarden-mcp vault init\``);
    const s = await this.fs.unlock(password);
    if (!s) return false;
    this.store?.wipe();
    this.store = s;
    return true;
  }

  async lock(): Promise<void> {
    this.store?.wipe();
    this.store = null;
  }

  isUnlocked(): boolean {
    return this.store !== null;
  }

  private get s(): UnlockedStore {
    if (!this.store) throw new VaultLockedError();
    return this.store;
  }

  private summary(id: string, m: StoredMeta): ItemSummary {
    return {
      id,
      name: m.name,
      folderId: m.folder ? folderIdFor(m.folder) : null,
      folderName: m.folder,
      organizationId: null,
      collectionIds: [],
      uris: [...m.uris],
      hasTotp: m.hasTotp,
      hasPassword: m.hasPassword,
      reprompt: m.reprompt,
      username: m.username,
    };
  }

  /** Summaries of all readable items. A file that fails to decrypt (tampered or foreign) is skipped. */
  private all(): ItemSummary[] {
    const s = this.s;
    const out: ItemSummary[] = [];
    for (const id of s.listIds()) {
      try {
        const m = s.readMeta(id);
        if (m) out.push(this.summary(id, m));
      } catch {
        /* skip unreadable item */
      }
    }
    return out.sort((a, b) => a.name.localeCompare(b.name));
  }

  async search(opts: { query?: string; url?: string }): Promise<ItemSummary[]> {
    const q = opts.query?.toLowerCase();
    const host = opts.url ? hostnameOf(opts.url) : null;
    return this.all()
      .filter((i) => !q || i.name.toLowerCase().includes(q) || i.uris.some((u) => u.toLowerCase().includes(q)) || (i.username ?? "").toLowerCase().includes(q))
      .filter((i) => !host || i.uris.some((u) => hostnameOf(u) === host));
  }

  async getSummary(id: string): Promise<ItemSummary | null> {
    if (!UUID_RE.test(id)) return null;
    const m = this.s.readMeta(id);
    return m ? this.summary(id.toLowerCase(), m) : null;
  }

  async getItem(id: string): Promise<LoginItem | null> {
    if (!UUID_RE.test(id)) return null;
    const snapshot = this.s.readSnapshot(id);
    if (!snapshot) return null;
    const { meta, secret } = snapshot;
    return { ...this.summary(id.toLowerCase(), meta), password: secret.password, notes: secret.notes, totpSeed: secret.totp };
  }

  async getTotp(id: string): Promise<TotpCode | null> {
    if (!UUID_RE.test(id)) return null;
    const sec = this.s.readSecret(id);
    return sec?.totp ? generateTotp(sec.totp) : null;
  }

  async listFolders(): Promise<{ id: string; name: string }[]> {
    const names = new Map<string, string>();
    for (const i of this.all()) if (i.folderName) names.set(i.folderName.toLowerCase(), i.folderName);
    return [...names.values()].sort().map((name) => ({ id: folderIdFor(name), name }));
  }

  private async folderName(folderId: string | null | undefined): Promise<string | null> {
    if (!folderId) return null;
    const f = (await this.listFolders()).find((x) => x.id === folderId.toLowerCase());
    if (!f) throw new Error("unknown folder id (the file vault creates folders by name when importing)");
    return f.name;
  }

  async create(item: NewLogin): Promise<ItemSummary> {
    const folder = await this.folderName(item.folderId);
    const id = this.s.write(
      null,
      { name: item.name, folder, uris: item.uris ?? [], username: item.username ?? null, reprompt: false },
      { password: item.password ?? null, notes: item.notes ?? null, totp: item.totp ?? null },
    );
    return (await this.getSummary(id))!;
  }

  async update(id: string, patch: LoginPatch): Promise<ItemSummary> {
    if (!UUID_RE.test(id)) throw new Error("invalid item id");
    const meta = this.s.readMeta(id);
    const sec = this.s.readSecret(id);
    if (!meta || !sec) throw new Error("item not found");
    const folder = patch.folderId !== undefined ? await this.folderName(patch.folderId) : meta.folder;
    this.s.write(
      id,
      {
        name: patch.name ?? meta.name,
        folder,
        uris: patch.uris ?? meta.uris,
        username: patch.username !== undefined ? patch.username : meta.username,
        reprompt: meta.reprompt,
        ...(meta.sourceId ? { sourceId: meta.sourceId } : {}),
      },
      {
        password: patch.password !== undefined ? patch.password : sec.password,
        notes: patch.notes !== undefined ? patch.notes : sec.notes,
        totp: patch.totp !== undefined ? patch.totp : sec.totp,
      },
    );
    return (await this.getSummary(id))!;
  }

  async delete(id: string): Promise<void> {
    if (!UUID_RE.test(id) || !this.s.has(id)) throw new Error("item not found");
    this.s.trash(id);
  }
}
