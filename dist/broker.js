import { randomUUID } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { GrantStore } from "./approval/grants.js";
import { PolicyEngine } from "./policy/engine.js";
import { generateTotp } from "./vault/totp.js";
import { hostnameOf, UUID_RE } from "./vault/types.js";
/** Thrown when a request is refused. The message is safe to show the agent. */
export class DeniedError extends Error {
    requestId;
    constructor(message, requestId) {
        super(message);
        this.requestId = requestId;
    }
}
const approvalRank = { auto: 0, manual: 1, deny: 2 };
/** True when scope a gives an agent anything scope b does not: easier reads, more fields, or timed grants. */
function looserThan(a, b) {
    return approvalRank[a.approval] < approvalRank[b.approval] || a.fields.some((f) => !b.fields.includes(f)) || (a.allow_grants && !b.allow_grants);
}
const domainsOf = (i) => [...new Set(i.uris.map(hostnameOf).filter((h) => !!h))];
/**
 * The broker is the only component that touches both the vault and the agent.
 * Every operation follows the same path: resolve items → policy decision → (human approval) → vault → audit.
 */
export class Broker {
    policy;
    vault;
    approvals;
    audit;
    engine;
    /** Time-limited approvals; in memory only. */
    grants;
    constructor(policy, vault, approvals, audit, engine, grants) {
        this.policy = policy;
        this.vault = vault;
        this.approvals = approvals;
        this.audit = audit;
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
    async search(args) {
        const requestId = randomUUID();
        if (!args.query && !args.domain)
            throw new DeniedError("provide a query or a domain to search for", requestId);
        const domain = args.domain ? hostnameOf(args.domain) : null;
        if (args.domain && !domain)
            throw new DeniedError("provide a valid domain or URL", requestId);
        // Use text search only to narrow candidates. Backend URL matching can depend on private
        // paths or query parameters. Both filters must match metadata shown in the results.
        const raw = await this.vault.search({ query: args.query ?? domain ?? undefined });
        const q = args.query?.toLowerCase();
        const shownMatch = (i) => {
            const hosts = domainsOf(i);
            if (domain && !hosts.some((h) => h === domain || h.endsWith(`.${domain}`)))
                return false;
            return !q ||
                i.name.toLowerCase().includes(q) ||
                hosts.some((h) => h.includes(q)) ||
                (this.policy.search.expose_usernames && (i.username ?? "").toLowerCase().includes(q));
        };
        const visible = raw.filter((i) => this.engine.isVisible(i) && shownMatch(i));
        const max = this.policy.search.max_results;
        const results = visible.slice(0, max).map((i) => {
            const scope = this.engine.scopeFor(i);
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
            result_count: results.length,
        });
        return { results, truncated: visible.length > max };
    }
    async resolveItems(ids, requestId, tool) {
        const unique = [...new Set(ids.map((i) => i.toLowerCase()))];
        const items = [];
        for (const id of unique) {
            const s = UUID_RE.test(id) ? await this.vault.getSummary(id) : null;
            if (!s || !this.engine.isVisible(s)) {
                this.audit.write({ request_id: requestId, tool, event: "denied" });
                throw new DeniedError(`item ${id} not found or not in any allowed scope`, requestId);
            }
            items.push(s);
        }
        return items;
    }
    async gate(requestId, tool, action, items, decision, agentReason, extra = {}) {
        const auditItems = items.map((i) => ({ id: i.id, scope: decision.scopes[i.id] }));
        this.audit.write({
            request_id: requestId,
            tool,
            event: "decided",
            items: auditItems,
            fields: extra.fields,
            outcome: decision.outcome,
        });
        if (decision.outcome === "deny") {
            throw new DeniedError(`denied by policy: ${decision.reasons.join("; ")}`, requestId);
        }
        if (decision.outcome === "allow")
            return { via: "policy" };
        const grantsOn = !!decision.grantable && !!extra.fields?.length && this.policy.approval.grants.durations_minutes.length > 0;
        if (grantsOn) {
            const g = this.grants.find(items.map((i) => i.id), extra.fields);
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
        const req = {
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
        const grantMinutes = result.approved && grantsOn && result.grantMinutes !== undefined && req.grantOptions.includes(result.grantMinutes) ? result.grantMinutes : undefined;
        this.audit.write({
            request_id: requestId,
            tool,
            event: result.approved ? "approved" : "denied",
            approver: result.via,
            detail: grantMinutes !== undefined ? `approved for ${grantMinutes} minutes for the same items and fields` : undefined,
        });
        if (!result.approved)
            throw new DeniedError(`the user did not approve this request (${result.note ?? result.via})`, requestId);
        if (grantMinutes === undefined)
            return { via: result.via };
        // A failed or stale read must never leave a reusable approval behind.
        return {
            via: result.via,
            commitGrant: () => this.grants.add({
                itemIds: items.map((i) => i.id),
                fields: extra.fields,
                minutes: grantMinutes,
                via: result.via,
                requestId,
                labels: items.map((i) => i.name),
            }),
        };
    }
    async approvedItem(expected, requestId, tool) {
        const full = await this.vault.getItem(expected.id);
        // All policy inputs and human-visible metadata must still match. Running evaluateRead
        // again would double-count the rate reservation already made for this request.
        if (full) {
            const { password, notes, totpSeed, ...current } = full;
            if (isDeepStrictEqual(current, expected))
                return full;
        }
        const reason = "login changed or disappeared during approval; request it again";
        this.audit.write({ request_id: requestId, tool, event: "denied", reasons: [reason] });
        throw new DeniedError(reason, requestId);
    }
    approvedCode(seed, requestId) {
        // Looking up the ID again could generate a code from a different revision.
        try {
            return generateTotp(seed);
        }
        catch {
            throw new DeniedError("could not generate a TOTP code", requestId);
        }
    }
    async requestCredentials(args) {
        const requestId = randomUUID();
        const tool = "request_credentials";
        this.audit.write({ request_id: requestId, tool, event: "requested", fields: args.fields });
        const items = await this.resolveItems(args.item_ids, requestId, tool);
        const fields = [...new Set(args.fields)];
        const decision = this.engine.evaluateRead(items, fields);
        const undo = decision.outcome === "deny" ? () => { } : this.engine.reserve(items);
        try {
            return await this.releaseCredentials(requestId, tool, items, fields, decision, args.reason);
        }
        catch (e) {
            undo();
            throw e;
        }
    }
    async releaseCredentials(requestId, tool, items, fields, decision, reason) {
        const { via, commitGrant } = await this.gate(requestId, tool, items.length > 1 ? `Read ${items.length} logins` : "Read login", items, decision, reason, { fields });
        const out = [];
        for (const s of items) {
            const full = await this.approvedItem(s, requestId, tool);
            const entry = { id: full.id, name: full.name };
            for (const f of fields) {
                if (f === "username")
                    entry.username = full.username;
                else if (f === "password")
                    entry.password = full.password;
                else if (f === "uris")
                    entry.uris = full.uris;
                else if (f === "notes")
                    entry.notes = full.notes;
                else if (f === "totp")
                    entry.totp = full.totpSeed ? this.approvedCode(full.totpSeed, requestId) : null;
            }
            out.push(entry);
        }
        this.audit.write({ request_id: requestId, tool, event: "released", items: items.map((i) => ({ id: i.id })), fields, approver: via });
        commitGrant?.();
        return { request_id: requestId, approved_by: via, items: out };
    }
    async getTotp(args) {
        const requestId = randomUUID();
        const tool = "get_totp";
        this.audit.write({ request_id: requestId, tool, event: "requested", fields: ["totp"] });
        const [item] = await this.resolveItems([args.item_id], requestId, tool);
        const decision = this.engine.evaluateRead([item], ["totp"]);
        // Check the policy first, so a scope that doesn't allow TOTP doesn't reveal whether the login has one.
        if (decision.outcome === "deny")
            await this.gate(requestId, tool, "Get 2FA code", [item], decision, args.reason, { fields: ["totp"] });
        if (!item.hasTotp)
            throw new DeniedError("this login has no TOTP configured", requestId);
        const undo = this.engine.reserve([item]);
        try {
            return await this.releaseTotp(requestId, tool, item, decision, args.reason);
        }
        catch (e) {
            undo();
            throw e;
        }
    }
    async releaseTotp(requestId, tool, item, decision, reason) {
        const { via, commitGrant } = await this.gate(requestId, tool, "Get 2FA code", [item], decision, reason, { fields: ["totp"] });
        const full = await this.approvedItem(item, requestId, tool);
        const code = full.totpSeed ? this.approvedCode(full.totpSeed, requestId) : null;
        if (!code)
            throw new DeniedError("could not generate a TOTP code", requestId);
        this.audit.write({ request_id: requestId, tool, event: "released", items: [{ id: item.id }], fields: ["totp"], approver: via });
        commitGrant?.();
        return { request_id: requestId, approved_by: via, id: item.id, name: item.name, code: code.code, expires_in_seconds: code.expiresIn };
    }
    /** Folder names the agent already knows from list_scopes: the only folders it may put a login in. */
    usableFolders() {
        const names = new Map();
        for (const s of this.policy.scopes) {
            if (s.approval === "deny")
                continue;
            for (const f of s.match.folders ?? [])
                if (f.toLowerCase() !== "(none)")
                    names.set(f.toLowerCase(), f);
        }
        return [...names.values()];
    }
    /**
     * Agents may only name folders that list_scopes shows. Looking up any other name would tell them
     * whether a hidden folder (say "Banking") exists.
     */
    async folderIdByName(name, requestId) {
        if (name === undefined)
            return undefined;
        if (name === null || name === "" || name === "(none)")
            return null;
        const usable = this.usableFolders();
        if (!usable.some((f) => f.toLowerCase() === name.toLowerCase())) {
            throw new DeniedError(`folder must be one named in list_scopes (${usable.map((f) => JSON.stringify(f)).join(", ") || "none"}) or null for no folder`, requestId);
        }
        const f = (await this.vault.listFolders()).find((x) => x.name.toLowerCase() === name.toLowerCase());
        if (!f)
            throw new DeniedError(`folder "${name}" does not exist in the vault`, requestId);
        return f.id;
    }
    static redact(n) {
        const c = {};
        if (n.name !== undefined)
            c.name = n.name;
        if (n.username !== undefined)
            c.username = n.username;
        if (n.password !== undefined)
            c.password = `(new password, ${n.password.length} chars)`;
        if (n.uris !== undefined)
            c.uris = n.uris.join(", ");
        if (n.totp !== undefined)
            c.totp = "(new TOTP secret)";
        if (n.notes !== undefined)
            c.notes = n.notes;
        if (n.folder !== undefined)
            c.folder = n.folder ?? "(none)";
        return c;
    }
    async write(op, tool, action, target, after, reason, changes, requestId) {
        let decision = this.engine.evaluateWrite(op, target);
        if (after && decision.outcome !== "deny") {
            // An edit must keep the item inside an allowed scope (no moving items out of the agent's reach, or into it).
            const afterDecision = this.engine.evaluateWrite(op, after);
            const before = this.engine.scopeFor(target);
            const next = this.engine.scopeFor(after);
            if (afterDecision.outcome === "deny") {
                decision = { ...afterDecision, reasons: ["after this change the item would leave the allowed scopes", ...afterDecision.reasons] };
            }
            else if (next && next !== before) {
                // Moving an item into a looser scope (say adding an auto-scope URL to a manual-scope login) would let one
                // easy-to-miss approval turn every later read of it automatic. Only the owner should do that, in Bitwarden.
                if (looserThan(next, before)) {
                    decision = {
                        outcome: "deny",
                        reasons: [`this change would move the item from scope "${before.name}" to the less restricted scope "${next.name}"; the owner must do that in Bitwarden`],
                        scopes: decision.scopes,
                    };
                }
                else {
                    decision = { ...decision, reasons: [...decision.reasons, `this change moves the item from scope "${before.name}" to scope "${next.name}"`] };
                }
            }
        }
        return (await this.gate(requestId, tool, action, [target], decision, reason, { changes })).via;
    }
    async createLogin(args) {
        const requestId = randomUUID();
        const tool = "create_login";
        this.audit.write({ request_id: requestId, tool, event: "requested" });
        const folderId = await this.folderIdByName(args.folder, requestId);
        const draft = {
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
        this.audit.write({ request_id: requestId, tool, event: "released", items: [{ id: created.id }], approver: via });
        return { request_id: requestId, approved_by: via, id: created.id, name: created.name };
    }
    async updateLogin(args) {
        const requestId = randomUUID();
        const tool = "update_login";
        this.audit.write({ request_id: requestId, tool, event: "requested" });
        const [item] = await this.resolveItems([args.item_id], requestId, tool);
        const { folder, folderId: _ignored, ...rest } = args.changes;
        const patch = { ...rest };
        const newFolderId = await this.folderIdByName(folder, requestId);
        if (newFolderId !== undefined)
            patch.folderId = newFolderId;
        if (Object.keys(patch).length === 0)
            throw new DeniedError("no changes given", requestId);
        const after = {
            ...item,
            name: patch.name ?? item.name,
            uris: patch.uris ?? item.uris,
            folderId: patch.folderId !== undefined ? patch.folderId : item.folderId,
            folderName: patch.folderId !== undefined ? (patch.folderId ? (folder ?? null) : null) : item.folderName,
        };
        const via = await this.write("edit", tool, "Edit login", item, after, args.reason, Broker.redact({ ...rest, folder }), requestId);
        const updated = await this.vault.update(item.id, patch);
        this.audit.write({ request_id: requestId, tool, event: "released", items: [{ id: updated.id }], approver: via });
        return { request_id: requestId, approved_by: via, id: updated.id, name: updated.name };
    }
    async deleteLogin(args) {
        const requestId = randomUUID();
        const tool = "delete_login";
        this.audit.write({ request_id: requestId, tool, event: "requested" });
        const [item] = await this.resolveItems([args.item_id], requestId, tool);
        const via = await this.write("delete", tool, "Delete login (moves to trash)", item, null, args.reason, {}, requestId);
        await this.vault.delete(item.id);
        this.audit.write({ request_id: requestId, tool, event: "released", items: [{ id: item.id }], approver: via });
        return { request_id: requestId, approved_by: via, deleted: item.id, note: "moved to Bitwarden trash; restorable for 30 days" };
    }
}
