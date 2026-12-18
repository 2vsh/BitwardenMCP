import { expandHome } from "../config.js";
import { demoVault } from "../demo.js";
import { BwCliBackend, BwCliLock } from "./bwCli.js";
import { FileVaultBackend } from "./file/backend.js";
/** Builds the configured vault backend. Nothing is unlocked here: VaultSession unlocks on demand. */
export function createVault(policy, opts) {
    if (opts.demo)
        return { backend: demoVault(), lockable: null };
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
