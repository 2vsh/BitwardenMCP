import { describe, expect, it } from "vitest";
import { GrantStore } from "../src/approval/grants.js";
import { ApprovalRouter, type ApprovalChannel, type ApprovalRequest, type ApprovalResult } from "../src/approval/types.js";
import { AuditLog } from "../src/audit/log.js";
import { Broker } from "../src/broker.js";
import { parsePolicy } from "../src/config.js";
import { demoVault } from "../src/demo.js";
import { policyForIdentity } from "../src/remote/identity.js";
import { IDS } from "./helpers.js";

const POLICY = (extra = "") => `
version: 1
approval:
  grants: { durations_minutes: [15, 60] }
limits:
  max_items_per_request: 1
  hard_max_items_per_request: 5
  reprompt_items: manual
scopes:
  - name: dev-2fa
    match: { folders: [Dev] }
    fields: [username, password, totp]
    approval: manual
${extra}
  - name: bank
    match: { folders: [Finance] }
    fields: [username, password]
    approval: manual
`;

/** Answers every request with a fixed result and records what it was asked. */
class Scripted implements ApprovalChannel {
  readonly seen: ApprovalRequest[] = [];
  constructor(
    private answer: Partial<ApprovalResult> & { approved: boolean },
    readonly name = "phone",
  ) {}
  available() {
    return true;
  }
  async request(req: ApprovalRequest): Promise<ApprovalResult> {
    this.seen.push(req);
    return { via: this.name, ...this.answer };
  }
}

function setup(answer: Partial<ApprovalResult> & { approved: boolean }, policyText = POLICY(), now?: () => number) {
  const channel = new Scripted(answer);
  const grants = new GrantStore(now);
  const broker = new Broker(parsePolicy(policyText), demoVault(), new ApprovalRouter([channel], 1000), new AuditLog(null), undefined, grants);
  return { broker, channel, grants };
}

describe("approve-for-N-minutes grants", () => {
  it.each(["auto", "manual"])("requires fresh approval for force_manual identities in %s scopes", async (mode) => {
    const base = parsePolicy(POLICY().replace("approval: manual", `approval: ${mode}`));
    const policy = policyForIdentity(base, { name: "restricted", force_manual: true, allow_writes: false });
    const channel = new Scripted({ approved: true, grantMinutes: 15 });
    const grants = new GrantStore().forOwner("restricted");
    grants.add({ itemIds: [IDS.github], fields: ["totp"], minutes: 15, via: "phone", requestId: "old" });
    const broker = new Broker(policy, demoVault(), new ApprovalRouter([channel], 1000), new AuditLog(null), undefined, grants);

    await broker.getTotp({ item_id: IDS.github, reason: "2FA" });
    await broker.requestCredentials({ item_ids: [IDS.github], fields: ["password"], reason: "login" });
    expect(channel.seen).toHaveLength(2);
    expect(channel.seen.every((r) => r.grantOptions === undefined)).toBe(true);
    expect(grants.active().map((g) => g.requestId)).toEqual(["old"]);
    expect(base.approval.grants.durations_minutes).toEqual([15, 60]);
  });

  it("lets repeated 2FA lookups through without prompting again", async () => {
    const { broker, channel } = setup({ approved: true, grantMinutes: 15 });
    const first = await broker.getTotp({ item_id: IDS.github, reason: "2FA prompt" });
    expect(first.approved_by).toBe("phone");
    expect(channel.seen[0].grantOptions).toEqual([15, 60]);

    const second = await broker.getTotp({ item_id: IDS.github, reason: "2FA prompt again" });
    expect(second.approved_by).toBe("grant:phone");
    expect(second.code).toMatch(/^\d{6}$/);
    // request_credentials for the same field is covered too.
    const third = await broker.requestCredentials({ item_ids: [IDS.github], fields: ["totp"], reason: "2FA" });
    expect(third.approved_by).toBe("grant:phone");
    expect(channel.seen).toHaveLength(1);
  });

  it("does not cover other fields or other items", async () => {
    const { broker, channel } = setup({ approved: true, grantMinutes: 15 });
    await broker.getTotp({ item_id: IDS.github, reason: "2FA prompt" });
    await broker.requestCredentials({ item_ids: [IDS.github], fields: ["password"], reason: "log in" });
    await broker.getTotp({ item_id: IDS.github, reason: "2FA prompt" }).catch(() => {});
    await broker.requestCredentials({ item_ids: [IDS.vercel], fields: ["password"], reason: "log in" });
    // totp grant, then a password prompt (which also created a password grant), then vercel prompt.
    expect(channel.seen.map((r) => `${r.items[0].name}:${r.fields?.join(",")}`)).toEqual(["GitHub:totp", "GitHub:password", "Vercel:password"]);
  });

  it("covers a subset of the granted items, not a superset", async () => {
    const { broker, channel } = setup({ approved: true, grantMinutes: 60 });
    await broker.requestCredentials({ item_ids: [IDS.github, IDS.vercel], fields: ["username", "password"], reason: "deploy" });
    const one = await broker.requestCredentials({ item_ids: [IDS.vercel], fields: ["password"], reason: "deploy" });
    expect(one.approved_by).toBe("grant:phone");
    await broker.requestCredentials({ item_ids: [IDS.github, IDS.vercel, IDS.staging], fields: ["password"], reason: "deploy" });
    expect(channel.seen).toHaveLength(2);
  });

  it("expires", async () => {
    let t = 1_000_000;
    const { broker, channel } = setup({ approved: true, grantMinutes: 15 }, POLICY(), () => t);
    await broker.getTotp({ item_id: IDS.github, reason: "2FA" });
    t += 14 * 60_000;
    await broker.getTotp({ item_id: IDS.github, reason: "2FA" });
    expect(channel.seen).toHaveLength(1);
    t += 2 * 60_000;
    await broker.getTotp({ item_id: IDS.github, reason: "2FA" });
    expect(channel.seen).toHaveLength(2);
  });

  it("is never offered or honoured for writes", async () => {
    const { broker, channel, grants } = setup({ approved: true, grantMinutes: 15 });
    await broker.updateLogin({ item_id: IDS.github, changes: { notes: "x" }, reason: "edit" });
    expect(channel.seen[0].grantOptions).toBeUndefined();
    expect(grants.active()).toHaveLength(0);
  });

  it("is never offered for re-prompt items", async () => {
    const { broker, channel, grants } = setup({ approved: true, grantMinutes: 15 });
    await broker.requestCredentials({ item_ids: [IDS.chase], fields: ["password"], reason: "pay bill" });
    expect(channel.seen[0].grantOptions).toBeUndefined();
    expect(grants.active()).toHaveLength(0);
  });

  it("does not bypass rate-limit escalations", async () => {
    const policy = POLICY().replace("approval: manual\n\n", "approval: manual\n    rate_limit: { max_requests: 1, window_seconds: 3600, on_exceed: manual }\n\n");
    expect(policy).toContain("rate_limit");
    const { broker, channel } = setup({ approved: true, grantMinutes: 15 }, policy);
    await broker.getTotp({ item_id: IDS.github, reason: "2FA" });
    await broker.getTotp({ item_id: IDS.github, reason: "2FA" });
    expect(channel.seen).toHaveLength(2);
    expect(channel.seen[1].grantOptions).toBeUndefined();
    expect(channel.seen[1].policyReasons.join()).toMatch(/rate limit/);
  });

  it("ignores a grant duration the request did not offer", async () => {
    const { broker, grants } = setup({ approved: true, grantMinutes: 9999 });
    const r = await broker.getTotp({ item_id: IDS.github, reason: "2FA" });
    expect(r.approved_by).toBe("phone");
    expect(grants.active()).toHaveLength(0);
  });

  it("can be turned off globally and per scope", async () => {
    const off = setup({ approved: true, grantMinutes: 15 }, POLICY().replace("[15, 60]", "[]"));
    await off.broker.getTotp({ item_id: IDS.github, reason: "2FA" });
    expect(off.channel.seen[0].grantOptions).toBeUndefined();

    const scopeOff = setup({ approved: true, grantMinutes: 15 }, POLICY().replace("approval: manual\n\n", "approval: manual\n    allow_grants: false\n\n"));
    await scopeOff.broker.getTotp({ item_id: IDS.github, reason: "2FA" });
    expect(scopeOff.channel.seen[0].grantOptions).toBeUndefined();
  });

  it("revokeAll clears grants", async () => {
    const { broker, channel, grants } = setup({ approved: true, grantMinutes: 15 });
    await broker.getTotp({ item_id: IDS.github, reason: "2FA" });
    expect(grants.revokeAll()).toBe(1);
    await broker.getTotp({ item_id: IDS.github, reason: "2FA" });
    expect(channel.seen).toHaveLength(2);
  });
});

describe("approval router with push channels", () => {
  const req: ApprovalRequest = { id: "r", action: "Read login", tool: "get_totp", agentReason: "x", policyReasons: [], items: [], createdAt: 0 };

  /** Never answers until aborted. */
  class Hanging implements ApprovalChannel {
    aborted = false;
    constructor(readonly name: string) {}
    available() {
      return true;
    }
    request(_r: ApprovalRequest, _t: number, signal?: AbortSignal): Promise<ApprovalResult> {
      return new Promise((_res, rej) =>
        signal?.addEventListener("abort", () => {
          this.aborted = true;
          rej(new Error("aborted"));
        }),
      );
    }
  }
  class Failing implements ApprovalChannel {
    constructor(readonly name: string) {}
    available() {
      return true;
    }
    async request(): Promise<ApprovalResult> {
      throw new Error("boom");
    }
  }

  it("asks the phone at the same time and takes the first answer", async () => {
    const primary = new Hanging("elicitation");
    const router = new ApprovalRouter([primary], 1000, [new Scripted({ approved: true })]);
    expect(await router.request(req)).toEqual({ approved: true, via: "phone" });
    expect(primary.aborted).toBe(true);
  });

  it("keeps waiting for the phone when the primary channel errors", async () => {
    const phone = new Scripted({ approved: false, note: "user denied" });
    const router = new ApprovalRouter([new Failing("web")], 1000, [phone]);
    expect(await router.request(req)).toMatchObject({ approved: false, via: "phone" });
  });

  it("falls through to the next primary channel on error", async () => {
    const router = new ApprovalRouter([new Failing("elicitation"), new Scripted({ approved: true }, "web")], 1000);
    expect(await router.request(req)).toMatchObject({ approved: true, via: "web" });
  });

  it("denies when every channel errors", async () => {
    const router = new ApprovalRouter([new Failing("web")], 1000, [new Failing("telegram")]);
    const r = await router.request(req);
    expect(r.approved).toBe(false);
    expect(r.note).toMatch(/web: boom.*telegram: boom/);
  });

  it("drops a grant from a denial", async () => {
    const router = new ApprovalRouter([new Scripted({ approved: false, grantMinutes: 15 })], 1000);
    expect(await router.request({ ...req, grantOptions: [15] })).toEqual({ approved: false, via: "phone" });
  });
});
