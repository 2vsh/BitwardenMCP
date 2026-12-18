import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, renameSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApprovalRouter, StaticChannel } from "../src/approval/types.js";
import { AuditLog } from "../src/audit/log.js";
import { Broker } from "../src/broker.js";
import { ScriptedPrompter } from "../src/cli/prompt.js";
import { runVaultCli } from "../src/cli/vault.js";
import { parsePolicy } from "../src/config.js";
import { open, seal, deriveKey, newKdfParams } from "../src/vault/file/crypto.js";
import { FileVaultBackend, folderIdFor } from "../src/vault/file/backend.js";
import { parseBitwardenExport, selectLogins } from "../src/vault/file/bitwardenExport.js";
import { FileVaultStore } from "../src/vault/file/store.js";
import { generateTotp } from "../src/vault/totp.js";
import { VaultLockedError } from "../src/vault/types.js";
import { examplePolicyText } from "./helpers.js";

const FAST = { t: 2, m: 19 * 1024, p: 1 };
const PW = "correct horse battery staple";
const tmp = () => mkdtempSync(join(tmpdir(), "bwmcp-fv-"));

const exportJson = {
  encrypted: false,
  folders: [
    { id: "f1", name: "Dev" },
    { id: "f2", name: "Finance" },
  ],
  items: [
    { id: "b1", type: 1, name: "GitHub", folderId: "f1", reprompt: 0, notes: null, login: { username: "me@x.com", password: "gh-pw", totp: "JBSWY3DPEHPK3PXP", uris: [{ uri: "https://github.com/login" }] } },
    { id: "b2", type: 1, name: "eBay", folderId: null, reprompt: 0, notes: "seller acct", login: { username: "seller", password: "ebay-pw", totp: null, uris: [{ uri: "https://www.ebay.com" }] } },
    { id: "b3", type: 1, name: "Chase", folderId: "f2", reprompt: 1, notes: null, login: { username: "me", password: "bank-pw", totp: null, uris: [{ uri: "https://chase.com" }] } },
    { id: "b4", type: 2, name: "A secure note", notes: "secret note" },
    { id: "b5", type: 3, name: "Visa", card: {} },
  ],
};

describe("file vault crypto", () => {
  it("round-trips and rejects tampering or a different context", async () => {
    const key = await deriveKey(PW, newKdfParams(FAST));
    const box = seal(key, Buffer.from("hello"), "ctx-a");
    expect(open(key, box, "ctx-a").toString()).toBe("hello");
    expect(() => open(key, box, "ctx-b")).toThrow(/decryption failed/);
    const c = Buffer.from(box.c, "base64");
    c[0] ^= 1;
    expect(() => open(key, { ...box, c: c.toString("base64") }, "ctx-a")).toThrow(/decryption failed/);
  });
});

describe("FileVaultStore", () => {
  let dir: string;
  beforeEach(() => {
    dir = join(tmp(), "vault");
  });

  it("creates, unlocks, and rejects a wrong password", async () => {
    const st = new FileVaultStore(dir);
    expect(st.exists()).toBe(false);
    (await st.create(PW, FAST)).wipe();
    expect(st.exists()).toBe(true);
    expect(await st.unlock("wrong password!!")).toBeNull();
    expect(await st.unlock(PW)).not.toBeNull();
    await expect(st.create(PW, FAST)).rejects.toThrow(/already exists/);
  });

  it("stores nothing readable on disk", async () => {
    const s = await new FileVaultStore(dir).create(PW, FAST);
    s.write(null, { name: "eBay", folder: "Shopping", uris: ["https://ebay.com"], username: "seller", reprompt: false }, { password: "hunter2-ebay", notes: "n", totp: "JBSWY3DPEHPK3PXP" });
    const files = [join(dir, "vault.json"), ...readdirSync(join(dir, "items")).map((f) => join(dir, "items", f))];
    for (const f of files) {
      const raw = readFileSync(f, "utf8");
      for (const secret of ["eBay", "ebay.com", "Shopping", "seller", "hunter2-ebay", "JBSWY3DPEHPK3PXP", PW]) expect(raw).not.toContain(secret);
    }
  });

  it("detects a file swapped between items", async () => {
    const s = await new FileVaultStore(dir).create(PW, FAST);
    const a = s.write(null, { name: "A", folder: null, uris: [], username: null, reprompt: false }, { password: "a", notes: null, totp: null });
    const b = s.write(null, { name: "B", folder: null, uris: [], username: null, reprompt: false }, { password: "b", notes: null, totp: null });
    const fa = JSON.parse(readFileSync(join(dir, "items", `${a}.json`), "utf8"));
    const fb = JSON.parse(readFileSync(join(dir, "items", `${b}.json`), "utf8"));
    writeFileSync(join(dir, "items", `${a}.json`), JSON.stringify({ ...fa, secret: fb.secret }));
    expect(() => s.readSecret(a)).toThrow(/decryption failed/);
  });

  it("refuses a header whose KDF was weakened", async () => {
    (await new FileVaultStore(dir).create(PW, FAST)).wipe();
    const h = JSON.parse(readFileSync(join(dir, "vault.json"), "utf8"));
    h.kdf.m = 1024;
    writeFileSync(join(dir, "vault.json"), JSON.stringify(h));
    await expect(new FileVaultStore(dir).unlock(PW)).rejects.toThrow(/below the minimum/);
  });

  it("refuses a header with non-integer or inconsistent KDF parameters", async () => {
    (await new FileVaultStore(dir).create(PW, FAST)).wipe();
    const orig = readFileSync(join(dir, "vault.json"), "utf8");
    for (const patch of [{ t: "3" }, { t: 2.5 }, { m: 19 * 1024 + 0.5 }, { p: 64, m: 19 * 1024 * 0 + 256 }]) {
      const h = JSON.parse(orig);
      Object.assign(h.kdf, patch);
      writeFileSync(join(dir, "vault.json"), JSON.stringify(h));
      await expect(new FileVaultStore(dir).unlock(PW)).rejects.toThrow(/KDF|minimum/);
    }
  });

  it.each(["items", "trash"])("preserves the original vault when %s cannot be listed during rotation", async (where) => {
    const store = new FileVaultStore(dir);
    const s = await store.create(PW, FAST);
    const id = s.write(null, { name: "A", folder: null, uris: [], username: null, reprompt: false }, { password: "original", notes: null, totp: null });
    const backup = join(dir, "temporarily-unavailable");
    renameSync(join(dir, where), backup);
    await expect(s.changePassword("a brand new passphrase", FAST)).rejects.toThrow(/ENOENT/);
    renameSync(backup, join(dir, where));
    expect(readdirSync(join(dir, ".."))).toEqual(["vault"]);
    expect((await store.unlock(PW))?.readSecret(id)?.password).toBe("original");
  });

  it("excludes a second process during rotation and refuses stale keys afterwards", async () => {
    const store = new FileVaultStore(dir);
    const s = await store.create(PW, FAST);
    const stale = (await store.unlock(PW))!;
    const meta = { name: "synthetic", folder: null, uris: [], username: null, reprompt: false };
    const secret = { password: "test-only", notes: null, totp: null };
    const id = s.write(null, meta, secret);
    // Rotation holds the sibling lock even while Argon2 yields. Block this
    // event loop until an independent process attempts a competing mutation.
    const rotating = s.changePassword("brand new password", FAST);
    const child = `
      import { createServer } from "vite";
      import assert from "node:assert/strict";
      const server = await createServer({ configFile: false, server: { middlewareMode: true, hmr: false, watch: null } });
      try {
        const { FileVaultStore } = await server.ssrLoadModule("/src/vault/file/store.ts");
        const writer = await new FileVaultStore(process.argv[1] + "/").unlock(process.argv[2]);
        assert.throws(() => writer.trash(process.argv[3]), /vault busy/);
      } finally {
        await server.close();
      }
    `;
    execFileSync(process.execPath, ["--input-type=module", "-e", child, dir, PW, id], { timeout: 15000 });
    await rotating;
    expect(() => stale.write(id, meta, secret)).toThrow(/unlock again/);
    expect(() => stale.purge(id)).toThrow();
    await expect(stale.changePassword(PW, FAST)).rejects.toThrow();
    const backup = new FileVaultStore(join(dir, "rotation-backup"));
    expect(await backup.unlock(PW)).toBeNull();
    expect((await backup.unlock("brand new password"))!.readSecret(id)).toEqual(secret);
    expect((await store.unlock("brand new password"))!.readSecret(id)).toEqual(secret);
    s.purge(id);
    expect((await backup.unlock("brand new password"))!.readSecret(id)).toBeNull();
  });

  it("changes the password and re-encrypts everything", async () => {
    const s = await new FileVaultStore(dir).create(PW, FAST);
    const id = s.write(null, { name: "A", folder: null, uris: [], username: null, reprompt: false }, { password: "a-pw", notes: null, totp: null });
    s.trash(s.write(null, { name: "T", folder: null, uris: [], username: null, reprompt: false }, { password: "t", notes: null, totp: null }));
    await s.changePassword("a brand new passphrase", FAST);
    expect(await new FileVaultStore(dir).unlock(PW)).toBeNull();
    const s2 = (await new FileVaultStore(dir).unlock("a brand new passphrase"))!;
    expect(s2.readSecret(id)?.password).toBe("a-pw");
    expect(readdirSync(join(dir, "trash"))).toHaveLength(1);
    expect(readdirSync(join(dir, ".."))).toEqual(["vault"]);
  });
});

describe("FileVaultBackend", () => {
  let dir: string;
  let ids: { gh: string; ebay: string };
  beforeEach(async () => {
    dir = join(tmp(), "vault");
    const s = await new FileVaultStore(dir).create(PW, FAST);
    ids = {
      gh: s.write(null, { name: "GitHub", folder: "Dev", uris: ["https://github.com/login"], username: "me", reprompt: false }, { password: "gh-pw", notes: null, totp: "JBSWY3DPEHPK3PXP" }),
      ebay: s.write(null, { name: "eBay", folder: null, uris: ["https://www.ebay.com"], username: "seller", reprompt: false }, { password: "ebay-pw", notes: "n", totp: null }),
    };
    s.wipe();
  });

  it("refuses everything while locked and unlocks with the right password only", async () => {
    const v = new FileVaultBackend(dir);
    expect(await v.setupState()).toBe("ready");
    expect(v.isUnlocked()).toBe(false);
    await expect(v.search({ query: "git" })).rejects.toBeInstanceOf(VaultLockedError);
    await expect(v.getItem(ids.gh)).rejects.toBeInstanceOf(VaultLockedError);
    expect(await v.unlock("nope nope nope")).toBe(false);
    expect(await v.unlock(PW)).toBe(true);
    expect((await v.search({ query: "git" })).map((i) => i.name)).toEqual(["GitHub"]);
    await v.lock();
    await expect(v.getTotp(ids.gh)).rejects.toBeInstanceOf(VaultLockedError);
  });

  it("reports needs_setup for a missing vault", async () => {
    const v = new FileVaultBackend(join(tmp(), "none"));
    expect(await v.setupState()).toBe("needs_setup");
    await expect(v.unlock(PW)).rejects.toThrow(/vault init/);
  });

  it("serves summaries, secrets and TOTP codes but never the seed in summaries", async () => {
    const v = new FileVaultBackend(dir);
    await v.unlock(PW);
    const s = (await v.search({ url: "github.com" }))[0];
    expect(s).toMatchObject({ id: ids.gh, folderName: "Dev", folderId: folderIdFor("Dev"), hasTotp: true });
    expect(JSON.stringify(s)).not.toContain("JBSWY3DPEHPK3PXP");
    expect(JSON.stringify(s)).not.toContain("gh-pw");
    expect((await v.getItem(ids.gh))?.password).toBe("gh-pw");
    expect((await v.getTotp(ids.gh))?.code).toBe(generateTotp("JBSWY3DPEHPK3PXP").code);
    expect(await v.getTotp(ids.ebay)).toBeNull();
    expect(await v.listFolders()).toEqual([{ id: folderIdFor("Dev"), name: "Dev" }]);
  });

  it("creates, updates and trashes items", async () => {
    const v = new FileVaultBackend(dir);
    await v.unlock(PW);
    const c = await v.create({ name: "Vercel", uris: ["https://vercel.com"], password: "v", folderId: folderIdFor("Dev") });
    expect(c.folderName).toBe("Dev");
    const u = await v.update(c.id, { password: "v2", name: "Vercel prod" });
    expect(u.name).toBe("Vercel prod");
    expect((await v.getItem(c.id))?.password).toBe("v2");
    await v.delete(c.id);
    expect(await v.getSummary(c.id)).toBeNull();
    expect(existsSync(join(dir, "trash", `${c.id}.json`))).toBe(true);
  });

  it("picks up items added on disk while running and skips tampered files", async () => {
    const v = new FileVaultBackend(dir);
    await v.unlock(PW);
    const s = (await new FileVaultStore(dir).unlock(PW))!;
    s.write(null, { name: "Added later", folder: null, uris: [], username: null, reprompt: false }, { password: "x", notes: null, totp: null });
    s.wipe();
    writeFileSync(join(dir, "items", "00000000-0000-4000-8000-000000000000.json"), JSON.stringify({ version: 1, id: "00000000-0000-4000-8000-000000000000", meta: { n: "AAAAAAAAAAAAAAAA", c: "AAAAAAAAAAAAAAAAAAAAAAAA" }, secret: { n: "", c: "" } }));
    expect((await v.search({ query: "a" })).map((i) => i.name)).toContain("Added later");
  });

  it("works behind the broker and policy", async () => {
    const v = new FileVaultBackend(dir);
    await v.unlock(PW);
    const broker = new Broker(parsePolicy(examplePolicyText), v, new ApprovalRouter([new StaticChannel(false)], 1000), new AuditLog(null));
    const r = await broker.search({ domain: "github.com" });
    expect(r.results.map((x) => x.id)).toEqual([ids.gh]);
    expect((await broker.search({ query: "ebay" })).results).toHaveLength(0); // no scope matches eBay: invisible
  });
});

describe("Bitwarden export import", () => {
  it("parses logins only and rejects encrypted exports", () => {
    const { logins, skipped } = parseBitwardenExport(JSON.stringify(exportJson));
    expect(logins.map((l) => l.name)).toEqual(["GitHub", "eBay", "Chase"]);
    expect(skipped).toBe(2);
    expect(logins[0]).toMatchObject({ folder: "Dev", totp: "JBSWY3DPEHPK3PXP", sourceId: "b1" });
    expect(logins[2].reprompt).toBe(true);
    expect(() => parseBitwardenExport(JSON.stringify({ encrypted: true, data: "x" }))).toThrow(/encrypted/);
    expect(() => parseBitwardenExport("name,uri\n")).toThrow(/JSON/);
  });

  it("selects by domain, name or folder (OR)", () => {
    const { logins } = parseBitwardenExport(JSON.stringify(exportJson));
    const names = (sel: Parameters<typeof selectLogins>[1]) => selectLogins(logins, sel).map((l) => l.name);
    expect(names({ domains: ["ebay.com"] })).toEqual(["eBay"]);
    expect(names({ names: ["git*"], folders: ["Finance"] })).toEqual(["GitHub", "Chase"]);
    expect(names({ folders: ["(none)"] })).toEqual(["eBay"]);
    expect(names({ all: true })).toHaveLength(3);
  });
});

describe("vault CLI", () => {
  it("init → import → re-import → list → remove → passwd", async () => {
    const root = tmp();
    const dir = join(root, "vault");
    const pwFile = join(root, "pw");
    writeFileSync(pwFile, PW + "\n", { mode: 0o600 });
    const exportFile = join(root, "export.json");
    writeFileSync(exportFile, JSON.stringify(exportJson));
    let out = "";
    const io = (answers: string[] = []) => ({ prompt: new ScriptedPrompter(answers), out: (s: string) => (out += s), err: () => {} });

    await expect(runVaultCli(["init", "--dir", dir, "--kdf-memory-mib", "19"], io(["short", "short"]))).rejects.toThrow(/at least 12/);
    await expect(runVaultCli(["init", "--dir", dir, "--kdf-memory-mib", "19"], io([PW, PW + "x"]))).rejects.toThrow(/match/);
    expect(await runVaultCli(["init", "--dir", dir, "--kdf-memory-mib", "19"], io([PW, PW]))).toBe(0);

    out = "";
    expect(await runVaultCli(["import", exportFile, "--dir", dir, "--password-file", pwFile], io())).toBe(1);
    expect(out).toContain("eBay (www.ebay.com)");

    out = "";
    expect(await runVaultCli(["import", exportFile, "--dir", dir, "--domain", "ebay.com", "--name", "GitHub", "--dry-run"], io())).toBe(0);
    expect(new FileVaultStore(dir).exists()).toBe(true);
    expect(readdirSync(join(dir, "items"))).toHaveLength(0);

    expect(await runVaultCli(["import", exportFile, "--dir", dir, "--domain", "ebay.com", "--name", "GitHub"], io([PW]))).toBe(0);
    expect(readdirSync(join(dir, "items"))).toHaveLength(2);
    out = "";
    expect(await runVaultCli(["import", exportFile, "--dir", dir, "--domain", "ebay.com"], io([PW]))).toBe(0);
    expect(out).toContain("0 new and 1 updated");
    expect(readdirSync(join(dir, "items"))).toHaveLength(2);
    await expect(runVaultCli(["list", "--dir", dir], io(["bad password"]))).rejects.toThrow(/wrong vault password/);

    out = "";
    await runVaultCli(["add", "--dir", dir, "--name", "Etsy", "--uri", "https://etsy.com", "--username", "shop", "--totp"], io([PW, "etsy-pw", "JBSWY3DPEHPK3PXP"]));
    await runVaultCli(["list", "--dir", dir, "--password-file", pwFile], io());
    expect(out).toMatch(/Etsy \(etsy\.com\) \+2FA/);
    expect(out).toContain("3 login(s)");
    expect(out).not.toContain("etsy-pw");

    await runVaultCli(["remove", "eBay", "--dir", dir], io([PW]));
    expect(readdirSync(join(dir, "items"))).toHaveLength(2);
    expect(readdirSync(join(dir, "trash"))).toHaveLength(1);

    await runVaultCli(["passwd", "--dir", dir], io([PW, "another long password", "another long password"]));
    const v = new FileVaultBackend(dir);
    expect(await v.unlock(PW)).toBe(false);
    expect(await v.unlock("another long password")).toBe(true);
    const etsy = (await v.search({ query: "etsy" }))[0];
    expect((await v.getItem(etsy.id))?.password).toBe("etsy-pw");
    expect((await v.getTotp(etsy.id))?.code).toMatch(/^\d{6}$/);
  });
});

describe("file vault under VaultSession (on-demand unlock + idle lock)", () => {
  it("unlocks from the password file on first use and locks again when idle", async () => {
    const { VaultSession } = await import("../src/vault/session.js");
    const { LockingVault } = await import("../src/vault/locking.js");
    const { makeUnlocker } = await import("../src/unlock.js");
    const { WebChannel } = await import("../src/approval/web.js");
    const { chmodSync } = await import("node:fs");
    const dir = join(tmp(), "vault");
    (await new FileVaultStore(dir).create(PW, FAST)).wipe();
    const fv = new FileVaultBackend(dir);
    const pwFile = join(tmp(), "pw");
    writeFileSync(pwFile, PW + "\n");
    chmodSync(pwFile, 0o600);
    const session = new VaultSession(fv, { idleLockMs: 200, maxUnlockedMs: 0, retryCooldownMs: 0 });
    const web = new WebChannel({ host: "127.0.0.1", port: 0, openBrowser: false });
    session.setUnlocker(makeUnlocker({ mode: "password_file", passwordFile: pwFile, approval: "auto", router: new ApprovalRouter([], 1000), web, timeoutMs: 1000, maxAttempts: 3, openBrowser: false }));
    const vault = new LockingVault(fv, session);
    expect(fv.isUnlocked()).toBe(false);
    const created = await vault.create({ name: "eBay", username: "seller", password: "ebay-pw", uris: ["https://ebay.com"] });
    expect(fv.isUnlocked()).toBe(true);
    // Poll instead of a fixed sleep: on a slow 1-vCPU box the unlock itself can outlast a fixed wait.
    await vi.waitFor(() => expect(fv.isUnlocked()).toBe(false), { timeout: 10_000, interval: 50 });
    expect((await vault.getItem(created.id))?.password).toBe("ebay-pw");
    expect(fv.isUnlocked()).toBe(true);
    await session.close();
    await web.stop();
  });
});
