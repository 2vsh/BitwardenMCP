import { expandHome, readPasswordFile, type Policy } from "../config.js";
import { demoVault } from "../demo.js";
import { BwCliBackend } from "./bwCli.js";
import { FileVaultBackend } from "./file/backend.js";
import type { VaultBackend } from "./types.js";

/** Builds the configured vault backend. */
export async function createVault(policy: Policy, opts: { demo?: boolean; log: (msg: string) => void }): Promise<VaultBackend> {
  if (opts.demo) return demoVault();
  if (policy.vault.backend === "bitwarden") return new BwCliBackend({ binary: process.env.BW_BINARY });

  const vault = new FileVaultBackend(expandHome(policy.vault.file.path));
  if ((await vault.setupState()) === "needs_setup") {
    opts.log(`warning: no file vault at ${vault.dir}; create one with \`bitwarden-mcp vault init\``);
    return vault;
  }
  if (policy.vault.password_file) {
    const ok = await vault.unlock(readPasswordFile(policy.vault.password_file, (w) => opts.log(`warning: ${w}`)));
    if (!ok) throw new Error("vault.password_file does not contain the file vault's password");
    opts.log("file vault unlocked from password_file");
  } else {
    opts.log("file vault is locked; requests will fail until it is unlocked (set vault.password_file to unlock at startup)");
  }
  return vault;
}
