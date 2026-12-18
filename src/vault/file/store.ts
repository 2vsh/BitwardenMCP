import { randomBytes, randomUUID } from "node:crypto";
import { chmodSync, copyFileSync, cpSync, existsSync, lstatSync, rmdirSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { UUID_RE } from "../types.js";
import { checkKdfParams, DecryptError, deriveKey, newKdfParams, openJson, sealJson, type Box, type KdfParams } from "./crypto.js";

/**
 * On-disk layout of an encrypted file vault:
 *
 *   <dir>/vault.json         header: KDF parameters + an encrypted check value (no secrets)
 *   <dir>/items/<uuid>.json  one file per login: encrypted metadata box + encrypted secrets box
 *   <dir>/trash/<uuid>.json  deleted logins (still encrypted), so a delete is recoverable
 *
 * File names are random UUIDs, so even the names of the sites you stored are encrypted.
 * What an attacker with the files learns: how many logins there are and when they changed.
 */

export const FORMAT = "bitwarden-mcp-file-vault";
const VERSION = 1;
const CHECK_PLAINTEXT = "bitwarden-mcp file vault key check";

interface Header {
  format: typeof FORMAT;
  version: number;
  vault_id: string;
  kdf: KdfParams;
  check: Box;
}

interface ItemFile {
  version: number;
  id: string;
  meta: Box;
  secret: Box;
}

/** Non-secret-ish fields, decrypted when the vault unlocks so search works without touching secrets. */
export interface StoredMeta {
  name: string;
  folder: string | null;
  uris: string[];
  username: string | null;
  reprompt: boolean;
  hasPassword: boolean;
  hasTotp: boolean;
  /** Id of the Bitwarden item this was imported from, so re-imports update instead of duplicating. */
  sourceId?: string;
  updatedAt: string;
}

/** Fields decrypted only when a request has been approved. */
export interface StoredSecret {
  password: string | null;
  notes: string | null;
  totp: string | null;
}

type InputMeta = Omit<StoredMeta, "updatedAt" | "hasPassword" | "hasTotp">;

const aad = (vaultId: string, kind: string, id = "") => `${FORMAT}:v${VERSION}:${vaultId}:${kind}:${id}`;

function writeAtomic(path: string, data: string) {
  const tmp = `${path}.${randomBytes(6).toString("hex")}.tmp`;
  writeFileSync(tmp, data, { mode: 0o600, flag: "wx" });
  renameSync(tmp, path);
}

// Sibling survives the two directory renames. Never steal a potentially live
// lock based on its age (a slow KDF or a suspended process can resume).
function acquire(dir: string): () => void {
  const lock = resolve(dir) + ".lock";
  mkdirSync(dirname(lock), { recursive: true, mode: 0o700 });
  try {
    mkdirSync(lock, { mode: 0o700 });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "EEXIST") throw new Error("vault busy, retry after the active writer finishes");
    throw e;
  }
  return () => rmdirSync(lock);
}

export class FileVaultStore {
  constructor(readonly dir: string) { this.dir = resolve(dir); }

  get headerPath() {
    return join(this.dir, "vault.json");
  }

  exists(): boolean {
    return existsSync(this.headerPath);
  }

  private readHeader(): Header {
    const h = JSON.parse(readFileSync(this.headerPath, "utf8")) as Header;
    if (h.format !== FORMAT) throw new Error(`${this.headerPath} is not a ${FORMAT} header`);
    if (h.version !== VERSION) throw new Error(`unsupported file vault version ${h.version}`);
    if (typeof h.vault_id !== "string" || !UUID_RE.test(h.vault_id)) throw new Error("vault header has an invalid vault_id");
    checkKdfParams(h.kdf);
    return h;
  }

  /** Creates a new, empty vault. Fails if one already exists in the directory. */
  async create(password: string, kdf: Partial<Pick<KdfParams, "t" | "m" | "p">> = {}): Promise<UnlockedStore> {
    const release = acquire(this.dir);
    try {
      if (this.exists()) throw new Error(`a vault already exists in ${this.dir}`);
      const params = newKdfParams(kdf);
      checkKdfParams(params);
      mkdirSync(join(this.dir, "items"), { recursive: true, mode: 0o700 });
      mkdirSync(join(this.dir, "trash"), { recursive: true, mode: 0o700 });
      if (process.platform !== "win32") chmodSync(this.dir, 0o700);
      const vaultId = randomUUID();
      const key = await deriveKey(password, params);
      const header: Header = { format: FORMAT, version: VERSION, vault_id: vaultId, kdf: params, check: sealJson(key, CHECK_PLAINTEXT, aad(vaultId, "check")) };
      writeAtomic(this.headerPath, JSON.stringify(header, null, 2) + "\n");
      return new UnlockedStore(this.dir, vaultId, key, params);
    } finally {
      release();
    }
  }

  /** Derives the key and verifies it. Returns null for a wrong password. */
  async unlock(password: string): Promise<UnlockedStore | null> {
    const h = this.readHeader();
    const key = await deriveKey(password, h.kdf);
    try {
      if (openJson<string>(key, h.check, aad(h.vault_id, "check")) !== CHECK_PLAINTEXT) throw new DecryptError("bad check");
    } catch (e) {
      key.fill(0);
      if (e instanceof DecryptError) return null;
      throw e;
    }
    return new UnlockedStore(this.dir, h.vault_id, key, h.kdf);
  }
}

/** A vault with its key in memory. Call wipe() to zero the key. */
export class UnlockedStore {
  private metaCache = new Map<string, { mtimeMs: number; size: number; meta: StoredMeta }>();
  private wiped = false;

  constructor(
    readonly dir: string,
    readonly vaultId: string,
    private key: Buffer,
    private kdf: KdfParams,
  ) {}

  private get k(): Buffer {
    if (this.wiped) throw new Error("vault is locked");
    return this.key;
  }

  private acquireWriter(): () => void {
    const release = acquire(this.dir);
    try {
      if (lstatSync(this.dir).isSymbolicLink()) throw new Error("configure the real vault directory, not a symlink");
      const h = JSON.parse(readFileSync(join(this.dir, "vault.json"), "utf8")) as Header;
      if (h.vault_id !== this.vaultId || h.kdf.salt !== this.kdf.salt ||
          openJson<string>(this.k, h.check, aad(this.vaultId, "check")) !== CHECK_PLAINTEXT) {
        this.wipe();
        throw new Error("vault changed, unlock again before writing");
      }
      return release;
    } catch (e) {
      release();
      throw e;
    }
  }

  private mutate<T>(action: () => T): T {
    const release = this.acquireWriter();
    try {
      return action();
    } finally {
      release();
    }
  }

  private itemPath(id: string, where: "items" | "trash" = "items") {
    if (!UUID_RE.test(id)) throw new Error("invalid item id");
    return join(this.dir, where, `${id.toLowerCase()}.json`);
  }

  private readItemFile(id: string): ItemFile {
    const f = JSON.parse(readFileSync(this.itemPath(id), "utf8")) as ItemFile;
    if (f.version !== VERSION || f.id !== id.toLowerCase()) throw new Error(`item file ${id} is malformed`);
    return f;
  }

  listIds(): string[] {
    let names: string[];
    try {
      names = readdirSync(join(this.dir, "items"));
    } catch {
      return [];
    }
    const ids = names.filter((n) => n.endsWith(".json")).map((n) => n.slice(0, -5)).filter((id) => UUID_RE.test(id));
    const live = new Set(ids);
    for (const id of this.metaCache.keys()) if (!live.has(id)) this.metaCache.delete(id);
    return ids;
  }

  has(id: string): boolean {
    return UUID_RE.test(id) && existsSync(this.itemPath(id));
  }

  /** Decrypts an item's metadata, cached by file mtime so CLI edits made while the server runs are picked up. */
  readMeta(id: string): StoredMeta | null {
    id = id.toLowerCase();
    let st;
    try {
      st = statSync(this.itemPath(id));
    } catch {
      this.metaCache.delete(id);
      return null;
    }
    const cached = this.metaCache.get(id);
    if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) return cached.meta;
    const meta = openJson<StoredMeta>(this.k, this.readItemFile(id).meta, aad(this.vaultId, "meta", id));
    this.metaCache.set(id, { mtimeMs: st.mtimeMs, size: st.size, meta });
    return meta;
  }

  /** Keep authorization metadata and secrets from the same revision even during an external edit. */
  readSnapshot(id: string): { meta: StoredMeta; secret: StoredSecret } | null {
    id = id.toLowerCase();
    if (!this.has(id)) return null;
    const file = this.readItemFile(id);
    return {
      meta: openJson<StoredMeta>(this.k, file.meta, aad(this.vaultId, "meta", id)),
      secret: openJson<StoredSecret>(this.k, file.secret, aad(this.vaultId, "secret", id)),
    };
  }

  readSecret(id: string): StoredSecret | null {
    id = id.toLowerCase();
    if (!existsSync(this.itemPath(id))) return null;
    return openJson<StoredSecret>(this.k, this.readItemFile(id).secret, aad(this.vaultId, "secret", id));
  }

  write(id: string | null, meta: InputMeta, secret: StoredSecret): string {
    return this.mutate(() => this.writeLocked(id, meta, secret));
  }

  update(id: string, edit: (meta: StoredMeta, secret: StoredSecret) => [InputMeta, StoredSecret]): void {
    this.mutate(() => {
      const current = this.readSnapshot(id);
      if (!current) throw new Error("item not found");
      this.writeLocked(id, ...edit(current.meta, current.secret));
    });
  }

  private writeLocked(id: string | null, meta: InputMeta, secret: StoredSecret): string {
    const itemId = (id ?? randomUUID()).toLowerCase();
    const full: StoredMeta = { ...meta, hasPassword: !!secret.password, hasTotp: !!secret.totp, updatedAt: new Date().toISOString() };
    const file: ItemFile = {
      version: VERSION,
      id: itemId,
      meta: sealJson(this.k, full, aad(this.vaultId, "meta", itemId)),
      secret: sealJson(this.k, secret, aad(this.vaultId, "secret", itemId)),
    };
    writeAtomic(this.itemPath(itemId), JSON.stringify(file) + "\n");
    this.metaCache.delete(itemId);
    return itemId;
  }

  /** Moves an item to trash/. It stays encrypted and can be restored by moving the file back. */
  trash(id: string): void {
    this.mutate(() => renameSync(this.itemPath(id), this.itemPath(id, "trash")));
    this.metaCache.delete(id.toLowerCase());
  }

  /** Permanently deletes an item file (CLI `remove --purge`). */
  purge(id: string): void {
    this.mutate(() => {
      const path = this.itemPath(id);
      // A purge must also remove the previous encrypted copy.
      rmSync(join(this.dir, "rotation-backup", "items", id.toLowerCase() + ".json"), { force: true });
      unlinkSync(path);
    });
    this.metaCache.delete(id.toLowerCase());
  }

  /**
   * Re-encrypts every item and the header under a new password (new salt, new key).
   * Builds the new vault in a sibling directory and swaps it in with renames, so a crash
   * part-way leaves either the old vault or the new one, never a mix.
   */
  async changePassword(newPassword: string, kdf: Partial<Pick<KdfParams, "t" | "m" | "p">> = {}): Promise<void> {
    const release = this.acquireWriter();
    try {
      await this.rotateLocked(newPassword, kdf);
    } finally {
      release();
    }
  }

  private async rotateLocked(newPassword: string, kdf: Partial<Pick<KdfParams, "t" | "m" | "p">>): Promise<void> {
    const params = newKdfParams({ t: this.kdf.t, m: this.kdf.m, p: this.kdf.p, ...kdf });
    checkKdfParams(params);
    const newKey = await deriveKey(newPassword, params);
    const suffix = randomBytes(4).toString("hex");
    const staging = `${this.dir}.rekey-${suffix}`;
    const old = `${this.dir}.old-${suffix}`;
    try {
      for (const where of ["items", "trash"] as const) {
        mkdirSync(join(staging, where), { recursive: true, mode: 0o700 });
        // Both directories are required. A failed listing must abort before the original vault is replaced.
        const names = readdirSync(join(this.dir, where));
        for (const n of names.filter((x) => x.endsWith(".json"))) {
          const id = n.slice(0, -5);
          if (!UUID_RE.test(id)) continue;
          const f = JSON.parse(readFileSync(join(this.dir, where, n), "utf8")) as ItemFile;
          const meta = openJson<StoredMeta>(this.k, f.meta, aad(this.vaultId, "meta", id));
          const secret = openJson<StoredSecret>(this.k, f.secret, aad(this.vaultId, "secret", id));
          const nf: ItemFile = { version: VERSION, id, meta: sealJson(newKey, meta, aad(this.vaultId, "meta", id)), secret: sealJson(newKey, secret, aad(this.vaultId, "secret", id)) };
          writeAtomic(join(staging, where, n), JSON.stringify(nf) + "\n");
        }
      }
      const header: Header = { format: FORMAT, version: VERSION, vault_id: this.vaultId, kdf: params, check: sealJson(newKey, CHECK_PLAINTEXT, aad(this.vaultId, "check")) };
      writeAtomic(join(staging, "vault.json"), JSON.stringify(header, null, 2) + "\n");
      if (process.platform !== "win32") chmodSync(staging, 0o700);
      // One recovery snapshot, always encrypted with the NEW key. The next
      // rotation replaces it rather than retaining data under obsolete keys.
      const backup = join(staging, "rotation-backup");
      mkdirSync(backup, { mode: 0o700 });
      copyFileSync(join(staging, "vault.json"), join(backup, "vault.json"));
      for (const where of ["items", "trash"]) {
        cpSync(join(staging, where), join(backup, where), { recursive: true });
      }
      renameSync(this.dir, old);
      try {
        renameSync(staging, this.dir);
      } catch (e) {
        // Put the old vault back rather than leave nothing at the configured path.
        renameSync(old, this.dir);
        throw e;
      }
    } catch (e) {
      newKey.fill(0);
      rmSync(staging, { recursive: true, force: true });
      throw e;
    }
    this.key.fill(0);
    this.key = newKey;
    this.kdf = params;
    this.metaCache.clear();
    rmSync(old, { recursive: true, force: true });
  }

  wipe(): void {
    if (this.wiped) return;
    this.key.fill(0);
    this.metaCache.clear();
    this.wiped = true;
  }
}
