import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { verifyAuditLog } from "../src/audit/log.js";
import { DeniedError } from "../src/broker.js";
import { IDS, setup } from "./helpers.js";

describe("broker", () => {
  it("search only shows in-scope items and never secrets", async () => {
    const { broker } = setup();
    const r = await broker.search({ query: "e" });
    const names = r.results.map((x) => x.name).sort();
    expect(names).toEqual(["GitHub", "Staging admin", "Vercel"]);
    expect(JSON.stringify(r)).not.toMatch(/demo-.*-pw|JBSWY3DPEHPK3PXP|dev@example.com/);
  });

  it("requires a search term", async () => {
    await expect(setup().broker.search({})).rejects.toBeInstanceOf(DeniedError);
  });

  it("returns only the requested fields for an auto-approved request", async () => {
    const { broker, channel } = setup();
    const r = await broker.requestCredentials({ item_ids: [IDS.github], fields: ["password"], reason: "log in to GitHub" });
    expect(r.approved_by).toBe("policy");
    expect(r.items).toEqual([{ id: IDS.github, name: "GitHub", password: "demo-github-pw" }]);
    expect(channel.seen).toHaveLength(0);
  });

  it("asks a human for bulk requests and honours a denial", async () => {
    const { broker, channel } = setup({ approve: false });
    await expect(
      broker.requestCredentials({ item_ids: [IDS.github, IDS.vercel], fields: ["password"], reason: "deploy" }),
    ).rejects.toThrow(/did not approve/);
    expect(channel.seen[0].policyReasons.join()).toMatch(/bulk/);
  });

  it("releases bulk requests after approval", async () => {
    const { broker } = setup({ approve: true });
    const r = await broker.requestCredentials({ item_ids: [IDS.github, IDS.vercel], fields: ["username"], reason: "deploy" });
    expect(r.approved_by).toBe("static");
    expect(r.items).toHaveLength(2);
  });

  it("treats out-of-scope and nonexistent ids identically", async () => {
    const { broker } = setup();
    const a = broker.requestCredentials({ item_ids: [IDS.chase], fields: ["password"], reason: "x".repeat(5) });
    const b = broker.requestCredentials({ item_ids: ["a0000000-0000-4000-8000-0000000000ff"], fields: ["password"], reason: "xxxxx" });
    const [ea, eb] = await Promise.allSettled([a, b]);
    const msg = (r: PromiseSettledResult<unknown>) => ((r as PromiseRejectedResult).reason as Error).message.replace(/item \S+/, "item X");
    expect(msg(ea)).toBe(msg(eb));
  });

  it("gives the current TOTP code but never the seed", async () => {
    const { broker } = setup();
    const r = await broker.getTotp({ item_id: IDS.github, reason: "2FA prompt" });
    expect(r.code).toMatch(/^\d{6}$/);
    expect(JSON.stringify(r)).not.toContain("JBSWY3DPEHPK3PXP");
    const creds = await broker.requestCredentials({ item_ids: [IDS.github], fields: ["totp"], reason: "2FA prompt" });
    expect(JSON.stringify(creds)).not.toContain("JBSWY3DPEHPK3PXP");
  });

  it("creates only with approval and redacts the password in the approval prompt", async () => {
    const { broker, channel, vault } = setup({ approve: true });
    const r = await broker.createLogin({ name: "Netlify", password: "s3cret-value", uris: ["https://github.com"], folder: "Dev", reason: "new account" });
    expect(vault.items.get(r.id)?.password).toBe("s3cret-value");
    expect(channel.seen[0].changes?.password).toMatch(/new password, 12 chars/);
    expect(JSON.stringify(channel.seen)).not.toContain("s3cret-value");
  });

  it("refuses to create items outside every scope", async () => {
    const { broker, channel } = setup({ approve: true });
    await expect(broker.createLogin({ name: "Random", uris: ["https://example.org"], reason: "new account" })).rejects.toThrow(/not fall inside/);
    expect(channel.seen).toHaveLength(0);
  });

  it("refuses edits that would move an item out of scope", async () => {
    const { broker } = setup({ approve: true });
    await expect(
      broker.updateLogin({ item_id: IDS.staging, changes: { name: "Prod admin" }, reason: "rename it" }),
    ).rejects.toThrow(/leave the allowed scopes/);
  });

  it("honours per-scope delete: deny", async () => {
    const { broker, vault } = setup({ approve: true });
    await expect(broker.deleteLogin({ item_id: IDS.github, reason: "cleanup" })).rejects.toThrow(/does not allow delete/);
    expect(vault.items.has(IDS.github)).toBe(true);
  });

  it("writes a hash-chained audit log without secrets", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bwmcp-"));
    const path = join(dir, "audit.jsonl");
    const { broker } = setup({ auditPath: path });
    await broker.requestCredentials({ item_ids: [IDS.github], fields: ["password", "totp"], reason: "log in" });
    await broker.createLogin({ name: "New", password: "another-secret", folder: "Dev", uris: ["https://vercel.com"], reason: "create" });
    const text = readFileSync(path, "utf8");
    expect(text).not.toMatch(/demo-github-pw|another-secret|JBSWY3DPEHPK3PXP/);
    expect(verifyAuditLog(path).ok).toBe(true);
    const lines = text.trim().split("\n");
    const tampered = JSON.parse(lines[1]);
    tampered.outcome = "deny";
    lines[1] = JSON.stringify(tampered);
    writeFileSync(path, lines.join("\n") + "\n");
    expect(verifyAuditLog(path)).toMatchObject({ ok: false });
  });
});
