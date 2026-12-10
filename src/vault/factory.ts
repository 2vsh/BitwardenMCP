import { expandHome, type Policy } from "../config.js";
import { demoVault } from "../demo.js";
import { BwCliBackend, BwCliLock } from "./bwCli.js";
import { FileVaultBackend } from "./file/backend.js";
import type { Lockable, VaultBackend } from "./types.js";

export interface BuiltVault {
  /** The raw backend. Wrap it in LockingVault when `lockable` is set. */
  backend: VaultBackend;
  /** What VaultSession unlocks and locks. null for the demo vault, which has no lock. */
  lockable: Lockable | null;
  /** Set for the Bitwarden backend (status checks, adopting BW_SESSION). */
  bw?: BwCliLock;
  /** Set for the file backend. */
  file?: FileVaultBackend;
}

/** Builds the configured vault backend. Nothing is unlocked here: VaultSession unlocks on demand. */
export function createVault(policy: Policy, opts: { demo?: boolean; log: (msg: string) => void }): BuiltVault {
  if (opts.demo) return { backend: demoVault(), lockable: null };
  if (policy.vault.backend === "bitwarden") {
    const bwOpts = {
      binary: process.env.BW_BINARY,
      appDataDir: policy.vault.bw_appdata_dir ? expandHome(policy.vault.bw_appdata_dir) : undefined,
    };
    const bw = new BwCliLock(bwOpts, opts.log);
    return { backend: new BwCliBackend({ ...bwOpts, session: () => bw.sessionKey() }), lockable: bw, bw };
  }
  const file = new FileVaultBackend(expandHome(policy.vault.file.path));
  return { backend: file, lockable: file, file };
}
