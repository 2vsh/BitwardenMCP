import { randomUUID } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import type { AuditSink } from "./audit/log.js";
import { GrantStore } from "./approval/grants.js";
import type { ApprovalRequest, ApprovalRouter } from "./approval/types.js";
import type { Policy, ScopeConfig } from "./config.js";
import { PolicyEngine, type Decision, type WriteOp } from "./policy/engine.js";
import { generateTotp } from "./vault/totp.js";
import { hostnameOf, UUID_RE, type ItemSummary, type LoginPatch, type NewLogin, type SecretField, type VaultBackend } from "./vault/types.js";

/** Thrown when a request is refused. The message is safe to show the agent. */
export class DeniedError extends Error {
  constructor(
    message: string,
    readonly requestId: string,
  ) {
    super(message);
  }
}

const approvalRank = { auto: 0, manual: 1, deny: 2 } as const;
/** True when scope a gives an agent anything scope b does not: easier reads, more fields, or timed grants. */
function looserThan(a: ScopeConfig, b: ScopeConfig): boolean {
  return approvalRank[a.approval] < approvalRank[b.approval] || a.fields.some((f) => !b.fields.includes(f)) || (a.allow_grants && !b.allow_grants);
}

const domainsOf = (i: ItemSummary) => [...new Set(i.uris.map(hostnameOf).filter((h): h is string => !!h))];

/**
 * The broker is the only component that touches both the vault and the agent.
 * Every operation follows the same path: resolve items → policy decision → (human approval) → vault → audit.
 */
export class Broker {
  readonly engine: PolicyEngine;
  /** Time-limited approvals; in memory only. */
  readonly grants: GrantStore;

  constructor(
    readonly policy: Policy,
    private readonly vault: VaultBackend,
    private readonly approvals: ApprovalRouter,
    private readonly audit: AuditSink,
    engine?: PolicyEngine,
    grants?: GrantStore,
  ) {
    this.engine = engine ?? new PolicyEngine(policy);
    this.grants = grants ?? new GrantStore();
  }

  /** What the agent is allowed to do, without revealing any vault contents. */
  describeScopes() {
    return {
      scopes: this.policy.scopes
        .filter((s) => s.approval !== "deny")
        .map((s) => ({
          name: s.name,
          description: s.description,
          domains: s.match.domains,
          folders: s.match.folders,
          fields: s.fields,
          approval: s.approval,
          max_items_per_request: s.max_items_per_request ?? this.policy.limits.max_items_per_request,
          writes: s.writes,
        })),
      limits: {
        auto_approve_max_items_per_request: this.policy.limits.max_items_per_request,
        hard_max_items_per_request: this.policy.limits.hard_max_items_per_request,
      },
      notes: [
        "Request only the items and fields you need for the current task. Asking for more triggers manual approval.",
        "create, edit and delete always need the user's manual approval.",
        ...(this.policy.approval.grants.durations_minutes.length
          ? ["When the user approves a read for a period of time, repeating the same request for the same items and fields within that period does not prompt them again."]
          : []),
      ],
    };
  }

  async search(args: { query?: string; domain?: string }) {
    const requestId = randomUUID();
    if (!args.query && !args.domain) throw new DeniedError("provide a query or a domain to search for", requestId);
    const domain = args.domain ? hostnameOf(args.domain) : null;
    if (args.domain && !domain) throw new DeniedError("provide a valid domain or URL", requestId);
    // Use text search only to narrow candidates. Backend URL matching can depend on private
    // paths or query parameters. Both filters must match metadata shown in the results.
    const raw = await this.vault.search({ query: args.query ?? domain ?? undefined });
    const q = args.query?.toLowerCase();
    const shownMatch = (i: ItemSummary) => {
      const hosts = domainsOf(i);
      if (domain && !hosts.some((h) => h === domain || h.endsWith(`.${domain}`))) return false;
      return !q ||
        i.name.toLowerCase().includes(q) ||
        hosts.some((h) => h.includes(q)) ||
        (this.policy.search.expose_usernames && (i.username ?? "").toLowerCase().includes(q));
    };
    const visible = raw.filter((i) => this.engine.isVisible(i) && shownMatch(i));
    const max = this.policy.search.max_results;
    const results = visible.slice(0, max).map((i) => {
      const scope = this.engine.scopeFor(i)!;
      return {
        id: i.id,
        name: i.name,
        domains: domainsOf(i),
        scope: scope.name,
        approval: scope.approval,
        available_fields: scope.fields.filter((f) => (f === "totp" ? i.hasTotp : f === "password" ? i.hasPassword : true)),
        ...(this.policy.search.expose_usernames ? { username: i.username } : {}),
      };
    });
    this.audit.write({
      request_id: requestId,
      tool: "search_logins",
      event: "released",
      detail: `query=${JSON.stringify(args.query ?? null)} domain=${JSON.stringify(domain)} results=${results.length}`,
    });
    return { results, truncated: visible.length > max };
  }

  private async resolveItems(ids: string[], requestId: string, tool: string): Promise<ItemSummary[]> {
    const unique = [...new Set(ids.map((i) => i.toLowerCase()))];
    const items: ItemSummary[] = [];
    for (const id of unique) {
      const s = UUID_RE.test(id) ? await this.vault.getSummary(id) : null;
      if (!s || !this.engine.isVisible(s)) {
        this.audit.write({ request_id: requestId, tool, event: "denied", reasons: [`unknown or out-of-scope item ${id}`] });
        throw new DeniedError(`item ${id} not found or not in any allowed scope`, requestId);
      }
      items.push(s);
    }
    return items;
  }

  private async gate(
    requestId: string,
    tool: string,
    action: string,
    items: ItemSummary[],
    decision: Decision,
    agentReason: string,
    extra: { fields?: string[]; changes?: Record<string, string> } = {},
  ): Promise<{ via: string; commitGrant?: () => void }> {
    const auditItems = items.map((i) => ({ id: i.id, name: i.name, scope: decision.scopes[i.id] }));
    this.audit.write({
      request_id: requestId,
      tool,
      event: "decided",
      items: auditItems,
      fields: extra.fields,
      outcome: decision.outcome,
      reasons: decision.reasons,
      agent_reason: agentReason,
    });
    if (decision.outcome === "deny") {
      throw new DeniedError(`denied by policy: ${decision.reasons.join("; ")}`, requestId);
    }
    if (decision.outcome === "allow") return { via: "policy" };

    const grantsOn = !!decision.grantable && !!extra.fields?.length && this.policy.approval.grants.durations_minutes.length > 0;
    if (grantsOn) {
      const g = this.grants.find(
        items.map((i) => i.id),
        extra.fields!,
      );
      if (g) {
        this.audit.write({
          request_id: requestId,
          tool,
          event: "approved",
          approver: "grant",
          detail: `covered by grant #${g.id} (approved via ${g.via} in request ${g.requestId}, expires ${new Date(g.expiresAt).toISOString()})`,
        });
        return { via: `grant:${g.via}` };
      }
    }

    const req: ApprovalRequest = {
      id: requestId,
      action,
      tool,
      agentReason,
      policyReasons: decision.reasons,
      items: items.map((i) => ({ id: i.id, name: i.name, scope: decision.scopes[i.id] ?? "?", domains: domainsOf(i) })),
      fields: extra.fields,
      changes: extra.changes,
      createdAt: Date.now(),
      ...(grantsOn ? { grantOptions: [...this.policy.approval.grants.durations_minutes] } : {}),
    };
    const result = await this.approvals.request(req);
    const grantMinutes = result.approved && grantsOn && result.grantMinutes !== undefined && req.grantOptions!.includes(result.grantMinutes) ? result.grantMinutes : undefined;
    this.audit.write({
      request_id: requestId,
      tool,
      event: result.approved ? "approved" : "denied",
      approver: result.via,
      detail: grantMinutes !== undefined ? `approved for ${grantMinutes} minutes for the same items and fields` : result.note,
    });
    if (!result.approved) throw new DeniedError(`the user did not approve this request (${result.note ?? result.via})`, requestId);
    if (grantMinutes === undefined) return { via: result.via };
    // A failed or stale read must never leave a reusable approval behind.
    return {
      via: result.via,
      commitGrant: () => this.grants.add({
        itemIds: items.map((i) => i.id),
        fields: extra.fields!,
        minutes: grantMinutes,
        via: result.via,
        requestId,
        labels: items.map((i) => i.name),
      }),
    };
  }

  private async approvedItem(expected: ItemSummary, requestId: string, tool: string) {
    const full = await this.vault.getItem(expected.id);
    // All policy inputs and human-visible metadata must still match. Running evaluateRead
    // again would double-count the rate reservation already made for this request.
    if (full) {
      const { password, notes, totpSeed, ...current } = full;
      if (isDeepStrictEqual(current, expected)) return full;
    }
    const reason = "login changed or disappeared during approval; request it again";
    this.audit.write({ request_id: requestId, tool, event: "denied", reasons: [reason] });
    throw new DeniedError(reason, requestId);
  }

  private approvedCode(seed: string, requestId: string) {
    // Looking up the ID again could generate a code from a different revision.
    try {
      return generateTotp(seed);
    } catch {
      throw new DeniedError("could not generate a TOTP code", requestId);
    }
  }

  async requestCredentials(args: { item_ids: string[]; fields: SecretField[]; reason: string }) {
    const requestId = randomUUID();
    const tool = "request_credentials";
    this.audit.write({ request_id: requestId, tool, event: "requested", fields: args.fields, agent_reason: args.reason, detail: `item_ids=${args.item_ids.join(",")}` });
    const items = await this.resolveItems(args.item_ids, requestId, tool);
    const fields = [...new Set(args.fields)];
    const decision = this.engine.evaluateRead(items, fields);
    const undo = decision.outcome === "deny" ? () => {} : this.engine.reserve(items);
    try {
      return await this.releaseCredentials(requestId, tool, items, fields, decision, args.reason);
    } catch (e) {
      undo();
      throw e;
    }
  }

  private async releaseCredentials(requestId: string, tool: string, items: ItemSummary[], fields: SecretField[], decision: Decision, reason: string) {
    const { via, commitGrant } = await this.gate(requestId, tool, items.length > 1 ? `Read ${items.length} logins` : "Read login", items, decision, reason, { fields });

    const out = [];
    for (const s of items) {
      const full = await this.approvedItem(s, requestId, tool);
      const entry: Record<string, unknown> = { id: full.id, name: full.name };
      for (const f of fields) {
        if (f === "username") entry.username = full.username;
        else if (f === "password") entry.password = full.password;
        else if (f === "uris") entry.uris = full.uris;
        else if (f === "notes") entry.notes = full.notes;
        else if (f === "totp") entry.totp = full.totpSeed ? this.approvedCode(full.totpSeed, requestId) : null;
      }
      out.push(entry);
    }
    this.audit.write({ request_id: requestId, tool, event: "released", items: items.map((i) => ({ id: i.id, name: i.name })), fields, approver: via });
    commitGrant?.();
    return { request_id: requestId, approved_by: via, items: out };
  }

  async getTotp(args: { item_id: string; reason: string }) {
    const requestId = randomUUID();
    const tool = "get_totp";
    this.audit.write({ request_id: requestId, tool, event: "requested", fields: ["totp"], agent_reason: args.reason, detail: `item_id=${args.item_id}` });
    const [item] = await this.resolveItems([args.item_id], requestId, tool);
    const decision = this.engine.evaluateRead([item], ["totp"]);
    // Check the policy first, so a scope that doesn't allow TOTP doesn't reveal whether the login has one.
    if (decision.outcome === "deny") await this.gate(requestId, tool, "Get 2FA code", [item], decision, args.reason, { fields: ["totp"] });
    if (!item.hasTotp) throw new DeniedError("this login has no TOTP configured", requestId);
    const undo = this.engine.reserve([item]);
    try {
      return await this.releaseTotp(requestId, tool, item, decision, args.reason);
    } catch (e) {
      undo();
      throw e;
    }
  }

  private async releaseTotp(requestId: string, tool: string, item: ItemSummary, decision: Decision, reason: string) {
    const { via, commitGrant } = await this.gate(requestId, tool, "Get 2FA code", [item], decision, reason, { fields: ["totp"] });
    const full = await this.approvedItem(item, requestId, tool);
    const code = full.totpSeed ? this.approvedCode(full.totpSeed, requestId) : null;
    if (!code) throw new DeniedError("could not generate a TOTP code", requestId);
    this.audit.write({ request_id: requestId, tool, event: "released", items: [{ id: item.id, name: item.name }], fields: ["totp"], approver: via });
    commitGrant?.();
    return { request_id: requestId, approved_by: via, id: item.id, name: item.name, code: code.code, expires_in_seconds: code.expiresIn };
  }

  /** Folder names the agent already knows from list_scopes: the only folders it may put a login in. */
  private usableFolders(): string[] {
    const names = new Map<string, string>();
    for (const s of this.policy.scopes) {
      if (s.approval === "deny") continue;
      for (const f of s.match.folders ?? []) if (f.toLowerCase() !== "(none)") names.set(f.toLowerCase(), f);
    }
    return [...names.values()];
  }

  /**
   * Agents may only name folders that list_scopes shows. Looking up any other name would tell them
   * whether a hidden folder (say "Banking") exists.
   */
  private async folderIdByName(name: string | undefined | null, requestId: string): Promise<string | null | undefined> {
    if (name === undefined) return undefined;
    if (name === null || name === "" || name === "(none)") return null;
    const usable = this.usableFolders();
    if (!usable.some((f) => f.toLowerCase() === name.toLowerCase())) {
      throw new DeniedError(`folder must be one named in list_scopes (${usable.map((f) => JSON.stringify(f)).join(", ") || "none"}) or null for no folder`, requestId);
    }
    const f = (await this.vault.listFolders()).find((x) => x.name.toLowerCase() === name.toLowerCase());
    if (!f) throw new DeniedError(`folder "${name}" does not exist in the vault`, requestId);
    return f.id;
  }

  private static redact(n: Partial<NewLogin> & { folder?: string | null }): Record<string, string> {
    const c: Record<string, string> = {};
    if (n.name !== undefined) c.name = n.name;
    if (n.username !== undefined) c.username = n.username;
    if (n.password !== undefined) c.password = `(new password, ${n.password.length} chars)`;
    if (n.uris !== undefined) c.uris = n.uris.join(", ");
    if (n.totp !== undefined) c.totp = "(new TOTP secret)";
    if (n.notes !== undefined) c.notes = n.notes;
    if (n.folder !== undefined) c.folder = n.folder ?? "(none)";
    return c;
  }

  private async write(op: WriteOp, tool: string, action: string, target: ItemSummary, after: ItemSummary | null, reason: string, changes: Record<string, string>, requestId: string) {
    let decision = this.engine.evaluateWrite(op, target);
    if (after && decision.outcome !== "deny") {
      // An edit must keep the item inside an allowed scope (no moving items out of the agent's reach, or into it).
      const afterDecision = this.engine.evaluateWrite(op, after);
      const before = this.engine.scopeFor(target)!;
      const next = this.engine.scopeFor(after);
      if (afterDecision.outcome === "deny") {
        decision = { ...afterDecision, reasons: ["after this change the item would leave the allowed scopes", ...afterDecision.reasons] };
      } else if (next && next !== before) {
        // Moving an item into a looser scope (say adding an auto-scope URL to a manual-scope login) would let one
        // easy-to-miss approval turn every later read of it automatic. Only the owner should do that, in Bitwarden.
        if (looserThan(next, before)) {
          decision = {
            outcome: "deny",
            reasons: [`this change would move the item from scope "${before.name}" to the less restricted scope "${next.name}"; the owner must do that in Bitwarden`],
            scopes: decision.scopes,
          };
        } else {
          decision = { ...decision, reasons: [...decision.reasons, `this change moves the item from scope "${before.name}" to scope "${next.name}"`] };
        }
      }
    }
    return (await this.gate(requestId, tool, action, [target], decision, reason, { changes })).via;
  }

  async createLogin(args: Omit<NewLogin, "folderId"> & { folder?: string | null; reason: string }) {
    const requestId = randomUUID();
    const tool = "create_login";
    this.audit.write({ request_id: requestId, tool, event: "requested", agent_reason: args.reason, detail: `name=${JSON.stringify(args.name)}` });
    const folderId = await this.folderIdByName(args.folder, requestId);
    const draft: ItemSummary = {
      id: "(new)",
      name: args.name,
      folderId: folderId ?? null,
      folderName: folderId ? (args.folder ?? null) : null,
      organizationId: null,
      collectionIds: [],
      uris: args.uris ?? [],
      hasTotp: !!args.totp,
      hasPassword: !!args.password,
      reprompt: false,
      username: args.username ?? null,
    };
    const via = await this.write("create", tool, "Create login", draft, null, args.reason, Broker.redact(args), requestId);
    const created = await this.vault.create({ ...args, folderId: folderId ?? null });
    this.audit.write({ request_id: requestId, tool, event: "released", items: [{ id: created.id, name: created.name }], approver: via });
    return { request_id: requestId, approved_by: via, id: created.id, name: created.name };
  }

  async updateLogin(args: { item_id: string; changes: LoginPatch & { folder?: string | null }; reason: string }) {
    const requestId = randomUUID();
    const tool = "update_login";
    this.audit.write({ request_id: requestId, tool, event: "requested", agent_reason: args.reason, detail: `item_id=${args.item_id} fields=${Object.keys(args.changes).join(",")}` });
    const [item] = await this.resolveItems([args.item_id], requestId, tool);
    const { folder, folderId: _ignored, ...rest } = args.changes;
    const patch: LoginPatch = { ...rest };
    const newFolderId = await this.folderIdByName(folder, requestId);
    if (newFolderId !== undefined) patch.folderId = newFolderId;
    if (Object.keys(patch).length === 0) throw new DeniedError("no changes given", requestId);
    const after: ItemSummary = {
      ...item,
      name: patch.name ?? item.name,
      uris: patch.uris ?? item.uris,
      folderId: patch.folderId !== undefined ? patch.folderId : item.folderId,
      folderName: patch.folderId !== undefined ? (patch.folderId ? (folder ?? null) : null) : item.folderName,
    };
    const via = await this.write("edit", tool, "Edit login", item, after, args.reason, Broker.redact({ ...rest, folder }), requestId);
    const updated = await this.vault.update(item.id, patch);
    this.audit.write({ request_id: requestId, tool, event: "released", items: [{ id: updated.id, name: updated.name }], approver: via });
    return { request_id: requestId, approved_by: via, id: updated.id, name: updated.name };
  }

  async deleteLogin(args: { item_id: string; reason: string }) {
    const requestId = randomUUID();
    const tool = "delete_login";
    this.audit.write({ request_id: requestId, tool, event: "requested", agent_reason: args.reason, detail: `item_id=${args.item_id}` });
    const [item] = await this.resolveItems([args.item_id], requestId, tool);
    const via = await this.write("delete", tool, "Delete login (moves to trash)", item, null, args.reason, {}, requestId);
    await this.vault.delete(item.id);
    this.audit.write({ request_id: requestId, tool, event: "released", items: [{ id: item.id, name: item.name }], approver: via });
    return { request_id: requestId, approved_by: via, deleted: item.id, note: "moved to Bitwarden trash; restorable for 30 days" };
  }
}
