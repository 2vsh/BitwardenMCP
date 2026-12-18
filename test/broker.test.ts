import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { verifyAuditLog } from "../src/audit/log.js";
import { DeniedError } from "../src/broker.js";
import { examplePolicyText, IDS, setup } from "./helpers.js";

describe("broker", () => {
  it("search only shows in-scope items and never secrets", async () => {
    const { broker } = setup();
    const r = await broker.search({ query: "e" });
    const names = r.results.map((x) => x.name).sort();
    // GitHub's name and URL have no "e"; only its hidden username does, so it must not match.
    expect(names).toEqual(["Staging admin", "Vercel"]);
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

  it.each(["password", "totp"] as const)("refuses a stale %s approval and discards its timed grant", async (field) => {
    const { broker, vault, channel } = setup({ policyText: examplePolicyText.replaceAll("approval: auto", "approval: manual") });
    channel.request = async () => {
      await vault.update(IDS.github, { uris: ["https://chase.com"] });
      return { approved: true, via: "static", grantMinutes: 15 };
    };
    const read = field === "password"
      ? broker.requestCredentials({ item_ids: [IDS.github], fields: [field], reason: "login" })
      : broker.getTotp({ item_id: IDS.github, reason: "login" });
    await expect(read).rejects.toThrow(/changed or disappeared/);
    expect(broker.grants.active()).toEqual([]);
  });

  it("generates codes from the checked snapshot without fetching the item again", async () => {
    const { broker, vault } = setup();
    vault.getTotp = async () => { throw new Error("unexpected second lookup"); };
    await expect(broker.getTotp({ item_id: IDS.github, reason: "login" })).resolves.toHaveProperty("code");
    const r = await broker.requestCredentials({ item_ids: [IDS.github], fields: ["totp"], reason: "login" });
    expect(r.items[0]).toHaveProperty("totp.code");
  });

  it("returns Steam Guard codes through both tools from the approved snapshot only", async () => {
    const { broker, vault } = setup();
    const seed = "steam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ";
    await vault.update(IDS.github, { totp: seed });
    vault.getTotp = async () => { throw new Error("unexpected second lookup"); };
    const single = await broker.getTotp({ item_id: IDS.github, reason: "login" });
    const batch = await broker.requestCredentials({ item_ids: [IDS.github], fields: ["totp"], reason: "login" });
    const format = /^[23456789BCDFGHJKMNPQRTVWXY]{5}$/;
    expect(single.code).toMatch(format);
    expect(batch.items[0].totp).toMatchObject({ code: expect.stringMatching(format) });
    expect(JSON.stringify([single, batch])).not.toContain(seed.slice(8));
  });

  it("refuses unsupported seeds without delegating to a second vault lookup", async () => {
    const { broker, vault } = setup();
    await vault.update(IDS.github, { totp: "unknown://JBSWY3DPEHPK3PXP" });
    vault.getTotp = async () => ({ code: "wrong", expiresIn: 10 });
    await expect(broker.getTotp({ item_id: IDS.github, reason: "login" })).rejects.toThrow("could not generate a TOTP code");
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
    await broker.search({ query: "PRIVATE query", domain: "private-domain.invalid" });
    await broker.requestCredentials({ item_ids: [IDS.github], fields: ["password", "totp"], reason: "PRIVATE reason" });
    await broker.createLogin({ name: "PRIVATE login", password: "another-secret", folder: "Dev", uris: ["https://vercel.com"], reason: "create" });
    const text = readFileSync(path, "utf8");
    expect(text).not.toMatch(/demo-github-pw|another-secret|JBSWY3DPEHPK3PXP|PRIVATE|private-domain/);
    expect(verifyAuditLog(path).ok).toBe(true);
    const lines = text.trim().split("\n");
    const tampered = JSON.parse(lines[1]);
    tampered.outcome = "deny";
    lines[1] = JSON.stringify(tampered);
    writeFileSync(path, lines.join("\n") + "\n");
    expect(verifyAuditLog(path)).toMatchObject({ ok: false });
  });

  describe("audit fixes", () => {
    it("search can't be used as an oracle on hidden usernames", async () => {
      const { broker } = setup();
      expect((await broker.search({ query: "dev@example" })).results).toEqual([]);
      expect((await broker.search({ query: "admin" })).results.map((r) => r.name)).toEqual(["Staging admin"]);
      const exposed = setup({ policyText: examplePolicyText.replace("expose_usernames: false", "expose_usernames: true") });
      expect((await exposed.broker.search({ query: "dev@example" })).results.map((r) => r.name).sort()).toEqual(["GitHub", "Vercel"]);
    });

    it("parallel auto requests can't race past a rate limit", async () => {
      const text = examplePolicyText.replace("rate_limit: { max_requests: 10, window_seconds: 3600, on_exceed: manual }", "rate_limit: { max_requests: 2, window_seconds: 3600, on_exceed: deny }");
      const { broker } = setup({ policyText: text });
      const results = await Promise.allSettled(
        Array.from({ length: 6 }, () => broker.requestCredentials({ item_ids: [IDS.github], fields: ["password"], reason: "log in" })),
      );
      expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(2);
    });

    it("denied requests don't use up the rate limit", async () => {
      const text = examplePolicyText.replace("rate_limit: { max_requests: 10, window_seconds: 3600, on_exceed: manual }", "rate_limit: { max_requests: 2, window_seconds: 3600, on_exceed: deny }");
      const { broker } = setup({ policyText: text, approve: false });
      await expect(broker.requestCredentials({ item_ids: [IDS.github, IDS.vercel], fields: ["password"], reason: "bulk" })).rejects.toThrow(/did not approve/);
      await expect(broker.requestCredentials({ item_ids: [IDS.github], fields: ["password"], reason: "log in" })).resolves.toMatchObject({ approved_by: "policy" });
      await expect(broker.requestCredentials({ item_ids: [IDS.vercel], fields: ["password"], reason: "log in" })).resolves.toMatchObject({ approved_by: "policy" });
    });

    it("create/edit can't probe for hidden folder names", async () => {
      const { broker, channel } = setup();
      const a = broker.createLogin({ name: "Staging x", folder: "Finance", reason: "new account" });
      const b = broker.createLogin({ name: "Staging x", folder: "NoSuchFolder", reason: "new account" });
      const [ea, eb] = await Promise.allSettled([a, b]);
      const msg = (r: PromiseSettledResult<unknown>) => ((r as PromiseRejectedResult).reason as Error).message.replace(/\(request .*\)$/, "").replace(/"(Finance|NoSuchFolder)"/, "X");
      expect(ea.status).toBe("rejected");
      expect(msg(ea)).toBe(msg(eb));
      expect(msg(ea)).not.toMatch(/does not exist/);
      await expect(broker.updateLogin({ item_id: IDS.staging, changes: { folder: "Finance" }, reason: "move it" })).rejects.toThrow(/named in list_scopes/);
      expect(channel.seen).toHaveLength(0);
    });

    it("refuses edits that move an item into a looser scope", async () => {
      const { broker, channel } = setup();
      // Staging admin (manual) is in the Dev folder; adding a github.com URL would make it match dev-tools (auto).
      await expect(
        broker.updateLogin({ item_id: IDS.staging, changes: { uris: ["https://staging.example.com/admin", "https://github.com"] }, reason: "add url" }),
      ).rejects.toThrow(/less restricted scope "dev-tools"/);
      expect(channel.seen).toHaveLength(0);
    });

    it("shows the approver when an edit moves an item into a stricter scope", async () => {
      const { broker, channel } = setup();
      await broker.updateLogin({ item_id: IDS.github, changes: { name: "Staging GitHub", uris: ["https://staging.example.com"] }, reason: "repurpose" });
      expect(channel.seen[0].policyReasons.join()).toMatch(/from scope "dev-tools" to scope "staging"/);
    });

    it("get_totp doesn't reveal whether a login has TOTP when its scope doesn't allow TOTP", async () => {
      const { broker } = setup();
      await expect(broker.getTotp({ item_id: IDS.staging, reason: "2FA prompt" })).rejects.toThrow(/does not allow field/);
    });
  });
});
