import { callContext } from "../context.js";
import type { VaultSession } from "./session.js";
import type { ItemSummary, LoginItem, LoginPatch, NewLogin, TotpCode, VaultBackend } from "./types.js";

/**
 * Wraps a backend so every call first makes sure the vault is unlocked (asking for the
 * master password or an approval if needed) and counts as activity for the idle timer.
 */
export class LockingVault implements VaultBackend {
  constructor(
    private readonly inner: VaultBackend,
    private readonly session: VaultSession,
  ) {}

  private use<T>(fn: () => Promise<T>): Promise<T> {
    const ctx = callContext.getStore();
    return this.session.use(fn, { tool: ctx?.tool, agentReason: ctx?.agentReason });
  }

  search(opts: { query?: string; url?: string }): Promise<ItemSummary[]> {
    return this.use(() => this.inner.search(opts));
  }
  getSummary(id: string): Promise<ItemSummary | null> {
    return this.use(() => this.inner.getSummary(id));
  }
  getItem(id: string): Promise<LoginItem | null> {
    return this.use(() => this.inner.getItem(id));
  }
  getTotp(id: string): Promise<TotpCode | null> {
    return this.use(() => this.inner.getTotp(id));
  }
  listFolders(): Promise<{ id: string; name: string }[]> {
    return this.use(() => this.inner.listFolders());
  }
  create(item: NewLogin): Promise<ItemSummary> {
    return this.use(() => this.inner.create(item));
  }
  update(id: string, patch: LoginPatch): Promise<ItemSummary> {
    return this.use(() => this.inner.update(id, patch));
  }
  delete(id: string): Promise<void> {
    return this.use(() => this.inner.delete(id));
  }
}
