import { ApprovalRouter, StaticChannel } from "../src/approval/types.js";
import { AuditLog } from "../src/audit/log.js";
import { Broker } from "../src/broker.js";
import { parsePolicy } from "../src/config.js";
import { demoVault } from "../src/demo.js";
import { readFileSync } from "node:fs";

export const IDS = {
  github: "a0000000-0000-4000-8000-000000000001",
  vercel: "a0000000-0000-4000-8000-000000000002",
  staging: "a0000000-0000-4000-8000-000000000003",
  chase: "a0000000-0000-4000-8000-000000000004",
};

export const examplePolicyText = readFileSync(new URL("../examples/policy.yaml", import.meta.url), "utf8");

export function setup(opts: { approve?: boolean; policyText?: string; auditPath?: string | null } = {}) {
  const policy = parsePolicy(opts.policyText ?? examplePolicyText);
  const vault = demoVault();
  const channel = new StaticChannel(opts.approve ?? true);
  const audit = new AuditLog(opts.auditPath ?? null);
  const broker = new Broker(policy, vault, new ApprovalRouter([channel], 1000), audit);
  return { policy, vault, channel, broker, audit };
}
