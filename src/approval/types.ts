export interface ApprovalRequest {
  id: string;
  /** e.g. "Read credentials", "Delete login" */
  action: string;
  tool: string;
  /** Why the agent says it needs this. Untrusted text: always display it as plain text. */
  agentReason: string;
  /** Why policy escalated this to a human. */
  policyReasons: string[];
  items: { id: string; name: string; scope: string; domains: string[] }[];
  fields?: string[];
  /** For writes: field -> display value. Secret values are redacted before they get here. */
  changes?: Record<string, string>;
  createdAt: number;
}

export interface ApprovalResult {
  approved: boolean;
  /** Which channel decided (e.g. "elicitation", "web", "timeout"). */
  via: string;
  note?: string;
}

export interface ApprovalChannel {
  readonly name: string;
  /** Whether this channel can be used right now (e.g. the client supports elicitation). */
  available(): boolean;
  /** Must resolve to approved=false on timeout, cancel, or any error: never fail open. */
  request(req: ApprovalRequest, timeoutMs: number): Promise<ApprovalResult>;
}

export class UnsupportedChannelError extends Error {}

/** Tries channels in configured order; if one turns out to be unsupported at call time, falls through to the next. */
export class ApprovalRouter {
  constructor(
    private readonly channels: ApprovalChannel[],
    private readonly timeoutMs: number,
  ) {}

  async request(req: ApprovalRequest): Promise<ApprovalResult> {
    for (const ch of this.channels) {
      if (!ch.available()) continue;
      try {
        return await ch.request(req, this.timeoutMs);
      } catch (e) {
        if (e instanceof UnsupportedChannelError) continue;
        return { approved: false, via: ch.name, note: `approval channel error: ${(e as Error).message}` };
      }
    }
    return { approved: false, via: "none", note: "no approval channel is available, so the request was denied" };
  }
}

/** Fixed answer; for tests and for running with approvals disabled entirely. */
export class StaticChannel implements ApprovalChannel {
  readonly seen: ApprovalRequest[] = [];
  constructor(
    private readonly approve: boolean,
    readonly name = "static",
  ) {}
  available() {
    return true;
  }
  async request(req: ApprovalRequest): Promise<ApprovalResult> {
    this.seen.push(req);
    return { approved: this.approve, via: this.name };
  }
}

export function describeRequest(req: ApprovalRequest): string {
  const lines = [`${req.action} requested by the agent.`, ""];
  for (const i of req.items) lines.push(`• ${i.name}${i.domains.length ? ` (${i.domains.join(", ")})` : ""} [scope: ${i.scope}]`);
  if (req.fields?.length) lines.push("", `Fields: ${req.fields.join(", ")}`);
  if (req.changes && Object.keys(req.changes).length) {
    lines.push("", "Changes:");
    for (const [k, v] of Object.entries(req.changes)) lines.push(`  ${k}: ${v}`);
  }
  lines.push("", `Agent's reason: "${req.agentReason}"`, `Why approval is needed: ${req.policyReasons.join("; ")}`);
  return lines.join("\n");
}
