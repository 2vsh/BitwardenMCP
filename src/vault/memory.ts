import { randomUUID } from "node:crypto";
import { generateTotp } from "./totp.js";
import { hostnameOf, type ItemSummary, type LoginItem, type LoginPatch, type NewLogin, type TotpCode, type VaultBackend } from "./types.js";

/** In-memory vault used by tests and `--demo` mode. */
export class MemoryBackend implements VaultBackend {
  readonly items = new Map<string, LoginItem>();
  readonly folders = new Map<string, string>();

  constructor(seed: { folders?: Record<string, string>; items?: Array<Partial<LoginItem> & { name: string }> } = {}) {
    for (const [id, name] of Object.entries(seed.folders ?? {})) this.folders.set(id, name);
    for (const i of seed.items ?? []) this.put(i);
  }

  put(i: Partial<LoginItem> & { name: string }): LoginItem {
    const id = i.id ?? randomUUID();
    const item: LoginItem = {
      id,
      name: i.name,
      folderId: i.folderId ?? null,
      folderName: i.folderId ? (this.folders.get(i.folderId) ?? null) : null,
      organizationId: i.organizationId ?? null,
      collectionIds: i.collectionIds ?? [],
      uris: i.uris ?? [],
      username: i.username ?? null,
      password: i.password ?? null,
      notes: i.notes ?? null,
      totpSeed: i.totpSeed ?? null,
      hasTotp: !!i.totpSeed,
      hasPassword: !!i.password,
      reprompt: i.reprompt ?? false,
    };
    this.items.set(id, item);
    return item;
  }

  private summary(i: LoginItem): ItemSummary {
    const { password: _p, notes: _n, totpSeed: _t, ...rest } = i;
    return { ...rest };
  }

  async search(opts: { query?: string; url?: string }): Promise<ItemSummary[]> {
    const q = opts.query?.toLowerCase();
    const host = opts.url ? hostnameOf(opts.url) : null;
    return [...this.items.values()]
      .filter((i) => !q || i.name.toLowerCase().includes(q) || i.uris.some((u) => u.toLowerCase().includes(q)) || (i.username ?? "").toLowerCase().includes(q))
      .filter((i) => !host || i.uris.some((u) => hostnameOf(u) === host))
      .map((i) => this.summary(i));
  }

  async getSummary(id: string) {
    const i = this.items.get(id);
    return i ? this.summary(i) : null;
  }

  async getItem(id: string) {
    const i = this.items.get(id);
    return i ? { ...i } : null;
  }

  async getTotp(id: string): Promise<TotpCode | null> {
    const seed = this.items.get(id)?.totpSeed;
    return seed ? generateTotp(seed) : null;
  }

  async listFolders() {
    return [...this.folders].map(([id, name]) => ({ id, name }));
  }

  async create(n: NewLogin) {
    return this.summary(
      this.put({ name: n.name, username: n.username, password: n.password, uris: n.uris, notes: n.notes, totpSeed: n.totp, folderId: n.folderId }),
    );
  }

  async update(id: string, patch: LoginPatch) {
    const cur = this.items.get(id);
    if (!cur) throw new Error("item not found");
    return this.summary(
      this.put({
        ...cur,
        name: patch.name ?? cur.name,
        username: patch.username ?? cur.username,
        password: patch.password ?? cur.password,
        uris: patch.uris ?? cur.uris,
        notes: patch.notes ?? cur.notes,
        totpSeed: patch.totp ?? cur.totpSeed,
        folderId: patch.folderId !== undefined ? patch.folderId : cur.folderId,
      }),
    );
  }

  async delete(id: string) {
    this.items.delete(id);
  }
}
