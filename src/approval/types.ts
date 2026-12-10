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
  /**
   * Durations (minutes) the approver may pick for a time-limited grant instead of a one-off approval.
   * Only set for read requests the policy considers grantable; channels must not offer grants otherwise.
   */
  grantOptions?: number[];
}

export interface ApprovalResult {
  approved: boolean;
  /** Which channel decided (e.g. "elicitation", "web", "timeout"). */
  via: string;
  note?: string;
  /** Set when the approver chose "approve for N minutes". Only honoured if N is one of req.grantOptions. */
  grantMinutes?: number;
}

export interface ApprovalChannel {
  readonly name: string;
  /** Whether this channel can be used right now (e.g. the client supports elicitation). */
  available(): boolean;
  /**
   * Must resolve to approved=false on timeout or an explicit denial, and must never fail open.
   * Throw on transport errors: the router then waits for another channel or denies.
   * `signal` aborts when another channel already decided; the channel should clean up and may resolve or reject.
   */
  request(req: ApprovalRequest, timeoutMs: number, signal?: AbortSignal): Promise<ApprovalResult>;
}

export class UnsupportedChannelError extends Error {}

/**
 * Routes an approval request to the human.
 *
 *  - `channels` are tried in configured order: the first available one is used; if it turns out to be
 *    unsupported at call time (or errors), the next one is tried.
 *  - `alsoNotify` channels (phone push) are asked at the same time as the primary channel.
 *
 * The first channel to come back with a decision wins and the others are aborted.
 * Errors never approve: if every channel errors, the request is denied.
 */
export class ApprovalRouter {
  constructor(
    private readonly channels: ApprovalChannel[],
    private readonly timeoutMs: number,
    private readonly alsoNotify: ApprovalChannel[] = [],
  ) {}

  async request(req: ApprovalRequest): Promise<ApprovalResult> {
    const ac = new AbortController();
    const errors: string[] = [];

    const primary = async (): Promise<ApprovalResult> => {
      for (const ch of this.channels) {
        if (ac.signal.aborted) break;
        if (!ch.available()) continue;
        try {
          return await ch.request(req, this.timeoutMs, ac.signal);
        } catch (e) {
          if (!(e instanceof UnsupportedChannelError)) errors.push(`${ch.name}: ${(e as Error).message}`);
        }
      }
      throw new NoDecision();
    };
    const one = async (ch: ApprovalChannel): Promise<ApprovalResult> => {
      try {
        return await ch.request(req, this.timeoutMs, ac.signal);
      } catch (e) {
        if (!(e instanceof UnsupportedChannelError)) errors.push(`${ch.name}: ${(e as Error).message}`);
        throw new NoDecision();
      }
    };

    const attempts = [primary(), ...this.alsoNotify.filter((c) => c.available() && !this.channels.includes(c)).map(one)];
    try {
      const result = await Promise.any(attempts);
      return sanitize(result, req);
    } catch {
      const note = errors.length ? `approval channel error: ${errors.join("; ")}` : "no approval channel is available, so the request was denied";
      return { approved: false, via: errors.length ? "error" : "none", note };
    } finally {
      ac.abort();
      // Losing channels resolve or reject after abort; their results are ignored.
      for (const a of attempts) a.catch(() => {});
    }
  }
}

class NoDecision extends Error {}

/** Never trust a channel to enforce grant rules: drop a grant the request didn't offer. */
function sanitize(r: ApprovalResult, req: ApprovalRequest): ApprovalResult {
  if (r.grantMinutes === undefined) return r;
  const { grantMinutes, ...rest } = r;
  if (r.approved && req.grantOptions?.includes(grantMinutes)) return r;
  return rest;
}

/** Labels like "15 min" / "2 h" for grant buttons. */
export function grantLabel(minutes: number): string {
  return minutes % 60 === 0 ? `${minutes / 60} h` : `${minutes} min`;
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
