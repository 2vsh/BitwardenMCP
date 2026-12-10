/**
 * Vault abstraction. Everything above this layer works with these types only,
 * so the policy engine and MCP server never see raw Bitwarden JSON.
 */

/** Secret-bearing fields an agent may be granted. The TOTP *seed* is never exposed; "totp" means the current code. */
export const SECRET_FIELDS = ["username", "password", "totp", "uris", "notes"] as const;
export type SecretField = (typeof SECRET_FIELDS)[number];

/** Non-secret metadata, safe to use for policy matching and search results. */
export interface ItemSummary {
  id: string;
  name: string;
  folderId: string | null;
  folderName: string | null;
  organizationId: string | null;
  collectionIds: string[];
  /** Full URIs stored on the login. Used for matching; only hostnames are shown in search results. */
  uris: string[];
  hasTotp: boolean;
  hasPassword: boolean;
  /** Bitwarden "master password re-prompt" flag. The owner marked this item as extra sensitive. */
  reprompt: boolean;
  /** Present only so policy can opt in to exposing it in search; never returned unless allowed. */
  username: string | null;
}

/** A full login item including secrets. Only constructed after a request is approved. */
export interface LoginItem extends ItemSummary {
  password: string | null;
  notes: string | null;
  /** Raw TOTP seed / otpauth URI. Internal use only, never returned to an agent. */
  totpSeed: string | null;
}

export interface TotpCode {
  code: string;
  /** Seconds until the code rotates. */
  expiresIn: number;
}

export interface NewLogin {
  name: string;
  username?: string;
  password?: string;
  uris?: string[];
  notes?: string;
  totp?: string;
  folderId?: string | null;
}

export type LoginPatch = Partial<NewLogin>;

export interface VaultBackend {
  /** Search login items. Implementations return summaries only. */
  search(opts: { query?: string; url?: string }): Promise<ItemSummary[]>;
  getSummary(id: string): Promise<ItemSummary | null>;
  getItem(id: string): Promise<LoginItem | null>;
  getTotp(id: string): Promise<TotpCode | null>;
  listFolders(): Promise<{ id: string; name: string }[]>;
  create(item: NewLogin): Promise<ItemSummary>;
  update(id: string, patch: LoginPatch): Promise<ItemSummary>;
  /** Moves the item to trash (recoverable). */
  delete(id: string): Promise<void>;
}

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function hostnameOf(uri: string): string | null {
  try {
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(uri) ? uri : `https://${uri}`;
    const host = new URL(withScheme).hostname.toLowerCase();
    return host || null;
  } catch {
    return null;
  }
}

/**
 * A backend whose secrets are only reachable after an unlock (e.g. the encrypted file vault).
 * The backend owns no timers: VaultSession (src/vault/session.ts) decides when to unlock and lock.
 */
export interface Lockable {
  /** true = unlocked, false = wrong password. Throws on anything else (missing vault, I/O error). */
  unlock(password: string): Promise<boolean>;
  /** Wipes keys from memory. */
  lock(): Promise<void>;
  isUnlocked(): boolean;
  /** "needs_setup" when there is nothing to unlock yet (e.g. vault directory not initialized). */
  setupState?(): Promise<"ready" | "needs_setup">;
  /** Message to show when setupState() is "needs_setup". */
  readonly setupHint?: string;
}

/** Thrown by a Lockable backend when it is asked for data while locked. Safe to show the agent. */
export class VaultLockedError extends Error {
  constructor(message = "the vault is locked; ask the user to unlock it") {
    super(message);
  }
}
