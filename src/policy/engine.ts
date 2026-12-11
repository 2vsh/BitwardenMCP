import type { Policy, RateLimitConfig, ScopeConfig } from "../config.js";
import type { ItemSummary, SecretField } from "../vault/types.js";
import { findScope } from "./match.js";
import { RateLimiter } from "./rateLimiter.js";

export type Outcome = "allow" | "manual" | "deny";
export type WriteOp = "create" | "edit" | "delete";

export interface Decision {
  outcome: Outcome;
  /** Human-readable reasons, shown to the approver and recorded in the audit log. */
  reasons: string[];
  /** Scope that governs each item, by item id. */
  scopes: Record<string, string>;
  /**
   * True when a human may answer this with a time-limited grant, and when an existing grant may cover it.
   * Only reads can be grantable, and never when re-prompt items or rate limits caused the escalation.
   */
  grantable?: boolean;
}

const rank: Record<Outcome, number> = { allow: 0, manual: 1, deny: 2 };
function stricter(a: Outcome, b: Outcome): Outcome {
  return rank[a] >= rank[b] ? a : b;
}

export class PolicyEngine {
  readonly limiter: RateLimiter;
  constructor(
    readonly policy: Policy,
    limiter?: RateLimiter,
  ) {
    this.limiter = limiter ?? new RateLimiter();
  }

  scopeFor(item: ItemSummary): ScopeConfig | null {
    return findScope(this.policy, item);
  }

  /** Items an agent is allowed to know exist (matched by a non-deny scope). */
  isVisible(item: ItemSummary): boolean {
    const s = this.scopeFor(item);
    return !!s && s.approval !== "deny";
  }

  private checkRate(key: string, cfg: RateLimitConfig | undefined, n: number, label: string, acc: { outcome: Outcome; reasons: string[]; grantable: boolean }) {
    if (!cfg) return;
    const used = this.limiter.count(key, cfg.window_seconds);
    if (used + n > cfg.max_requests) {
      acc.grantable = false;
      acc.outcome = stricter(acc.outcome, cfg.on_exceed);
      acc.reasons.push(`${label} rate limit reached (${used}/${cfg.max_requests} in ${cfg.window_seconds}s)`);
    }
  }

  /** Decide on a request to read secret fields from one or more items. */
  evaluateRead(items: ItemSummary[], fields: SecretField[]): Decision {
    const acc = { outcome: "allow" as Outcome, reasons: [] as string[], grantable: true };
    const scopes: Record<string, string> = {};
    const limits = this.policy.limits;

    if (items.length === 0) return { outcome: "deny", reasons: ["no items requested"], scopes };
    if (fields.length === 0) return { outcome: "deny", reasons: ["no fields requested"], scopes };

    if (items.length > limits.hard_max_items_per_request) {
      return {
        outcome: "deny",
        reasons: [`requested ${items.length} items; hard limit is ${limits.hard_max_items_per_request} per request`],
        scopes,
      };
    }

    const perScopeCounts = new Map<ScopeConfig, number>();
    for (const item of items) {
      const scope = this.scopeFor(item);
      if (!scope || scope.approval === "deny") {
        // Same message whether the item doesn't exist or is out of scope, so agents can't probe the vault.
        return { outcome: "deny", reasons: [`item ${item.id} not found or not in any allowed scope`], scopes };
      }
      scopes[item.id] = scope.name;
      perScopeCounts.set(scope, (perScopeCounts.get(scope) ?? 0) + 1);

      const disallowed = fields.filter((f) => !scope.fields.includes(f));
      if (disallowed.length) {
        return {
          outcome: "deny",
          reasons: [`scope "${scope.name}" does not allow field(s): ${disallowed.join(", ")} (allowed: ${scope.fields.join(", ")})`],
          scopes,
        };
      }
      if (scope.allow_grants === false) acc.grantable = false;
      if (scope.approval === "manual") {
        acc.outcome = stricter(acc.outcome, "manual");
        acc.reasons.push(`scope "${scope.name}" requires manual approval`);
      }
      if (item.reprompt) {
        acc.grantable = false;
        acc.outcome = stricter(acc.outcome, limits.reprompt_items);
        acc.reasons.push(`"${item.name}" is marked master-password re-prompt in Bitwarden`);
      }
    }

    // Bulk rule: asking for more than needed escalates to a human.
    if (items.length > limits.max_items_per_request) {
      acc.outcome = stricter(acc.outcome, "manual");
      acc.reasons.push(`bulk request: ${items.length} items (auto-approve limit is ${limits.max_items_per_request})`);
    }
    for (const [scope, n] of perScopeCounts) {
      if (scope.max_items_per_request !== undefined && n > scope.max_items_per_request) {
        acc.outcome = stricter(acc.outcome, "manual");
        acc.reasons.push(`bulk request: ${n} items from scope "${scope.name}" (limit ${scope.max_items_per_request})`);
      }
      this.checkRate(`scope:${scope.name}`, scope.rate_limit, n, `scope "${scope.name}"`, acc);
    }
    this.checkRate("global", limits.rate_limit, items.length, "global", acc);

    if (acc.outcome === "allow") acc.reasons.push("auto-approved by policy");
    return { outcome: acc.outcome, reasons: acc.reasons, scopes, grantable: acc.outcome === "manual" && acc.grantable };
  }

  /** Writes are never auto-approved: the best possible outcome is "manual". */
  evaluateWrite(op: WriteOp, item: ItemSummary): Decision {
    const scope = this.scopeFor(item);
    if (!scope || scope.approval === "deny") {
      return {
        outcome: "deny",
        reasons: [
          op === "create"
            ? "the new item would not fall inside any allowed scope (check its folder/domain)"
            : `item ${item.id} not found or not in any allowed scope`,
        ],
        scopes: {},
      };
    }
    const setting = scope.writes[op];
    const reasons = [`${op} operations always require manual approval`];
    if (setting === "deny") return { outcome: "deny", reasons: [`scope "${scope.name}" does not allow ${op}`], scopes: { [item.id]: scope.name } };
    return { outcome: "manual", reasons, scopes: { [item.id]: scope.name } };
  }

  /**
   * Counts a read against the rate limits right away and returns a function that takes it back.
   * Call it in the same tick as evaluateRead (no await in between) and undo it if nothing is released:
   * counting only after release let parallel requests all pass the check before any of them was counted.
   */
  reserve(items: ItemSummary[]): () => void {
    const entries: [string, number][] = [["global", items.length]];
    const byScope = new Map<string, number>();
    for (const i of items) {
      const s = this.scopeFor(i);
      if (s) byScope.set(s.name, (byScope.get(s.name) ?? 0) + 1);
    }
    for (const [name, n] of byScope) entries.push([`scope:${name}`, n]);
    const recorded = entries.map(([key, n]) => ({ key, n, t: this.limiter.record(key, n) }));
    let undone = false;
    return () => {
      if (undone) return;
      undone = true;
      for (const r of recorded) this.limiter.unrecord(r.key, r.n, r.t);
    };
  }

  /** Counts a release against the rate limits (same as reserve, without the undo). */
  recordRelease(items: ItemSummary[]): void {
    this.reserve(items);
  }
}
