import { describe, expect, it } from "vitest";
import { parsePolicy } from "../src/config.js";
import { domainMatches } from "../src/policy/match.js";
import { PolicyEngine } from "../src/policy/engine.js";
import { RateLimiter } from "../src/policy/rateLimiter.js";
import { examplePolicyText, IDS, setup } from "./helpers.js";

async function summaries(ids: string[]) {
  const { vault } = setup();
  return Promise.all(ids.map(async (id) => (await vault.getSummary(id))!));
}

describe("config", () => {
  it("parses the example policy", () => {
    expect(parsePolicy(examplePolicyText).scopes.map((s) => s.name)).toEqual(["finance-blocked", "dev-tools", "staging"]);
  });
  it("rejects catch-all scopes", () => {
    expect(() => parsePolicy("version: 1\nscopes:\n  - name: all\n    match: {}\n")).toThrow(/at least one/);
  });
  it("rejects auto-approved writes", () => {
    expect(() =>
      parsePolicy("version: 1\nscopes:\n  - name: x\n    match: {folders: [Dev]}\n    writes: {create: auto}\n"),
    ).toThrow(/writes.create/);
  });
  it("rejects unknown keys", () => {
    expect(() => parsePolicy("version: 1\nsecret_backdoor: true\n")).toThrow();
  });
});

describe("domain matching", () => {
  it.each([
    ["github.com", "github.com", true],
    ["github.com", "api.github.com", true],
    ["github.com", "evilgithub.com", false],
    ["*.vercel.app", "x.vercel.app", true],
    ["*.vercel.app", "vercel.app", false],
    ["bank.com", "bank.com.", true],
    ["bank.com.", "www.bank.com", true],
    ["BANK.com", "Bank.COM", true],
    ["bücher.de", "xn--bcher-kva.de", true],
    ["*.bücher.de", "shop.xn--bcher-kva.de", true],
    ["bank.com:8443", "bank.com", true],
    ["https://bank.com/login", "bank.com", true],
    ["*.", "anything.com", false],
  ])("%s vs %s", (p, h, want) => expect(domainMatches(p, h)).toBe(want));
});

describe("read decisions", () => {
  const engine = () => new PolicyEngine(parsePolicy(examplePolicyText));

  it("auto-approves a single in-scope item", async () => {
    const d = engine().evaluateRead(await summaries([IDS.github]), ["username", "password"]);
    expect(d.outcome).toBe("allow");
    expect(d.scopes[IDS.github]).toBe("dev-tools");
  });

  it("escalates bulk requests to manual approval", async () => {
    const d = engine().evaluateRead(await summaries([IDS.github, IDS.vercel]), ["password"]);
    expect(d.outcome).toBe("manual");
    expect(d.reasons.join()).toMatch(/bulk/);
  });

  it("refuses requests over the hard limit", async () => {
    const items = await summaries([IDS.github, IDS.vercel, IDS.staging]);
    const many = [...items, ...items].map((s, i) => ({ ...s, id: `${s.id.slice(0, -1)}${i}` }));
    expect(engine().evaluateRead(many, ["password"]).outcome).toBe("deny");
  });

  it("denies fields the scope does not grant", async () => {
    const d = engine().evaluateRead(await summaries([IDS.staging]), ["totp"]);
    expect(d.outcome).toBe("deny");
  });

  it("denies deny-scoped items with a not-found style message", async () => {
    const d = engine().evaluateRead(await summaries([IDS.chase]), ["password"]);
    expect(d.outcome).toBe("deny");
    expect(d.reasons[0]).toMatch(/not found or not in any allowed scope/);
  });

  it("escalates once the scope rate limit is hit", async () => {
    let t = 0;
    const e = new PolicyEngine(parsePolicy(examplePolicyText), new RateLimiter(() => t));
    const gh = await summaries([IDS.github]);
    for (let i = 0; i < 10; i++) {
      expect(e.evaluateRead(gh, ["password"]).outcome).toBe("allow");
      e.recordRelease(gh);
    }
    expect(e.evaluateRead(gh, ["password"]).outcome).toBe("manual");
    t = 3601_000;
    expect(e.evaluateRead(gh, ["password"]).outcome).toBe("allow");
  });

  it("requires approval for master-password re-prompt items", async () => {
    const p = parsePolicy("version: 1\nscopes:\n  - name: bank\n    match: {folders: [Finance]}\n    approval: auto\n");
    const d = new PolicyEngine(p).evaluateRead(await summaries([IDS.chase]), ["password"]);
    expect(d.outcome).toBe("manual");
    expect(d.reasons.join()).toMatch(/re-prompt/);
  });
});

describe("write decisions", () => {
  it("never auto-approves writes, even in auto scopes", async () => {
    const e = new PolicyEngine(parsePolicy(examplePolicyText));
    const [gh] = await summaries([IDS.github]);
    expect(e.evaluateWrite("edit", gh).outcome).toBe("manual");
    expect(e.evaluateWrite("create", gh).outcome).toBe("manual");
    expect(e.evaluateWrite("delete", gh).outcome).toBe("deny"); // dev-tools sets delete: deny
  });
});
