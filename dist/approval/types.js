export class UnsupportedChannelError extends Error {
}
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
    channels;
    timeoutMs;
    alsoNotify;
    constructor(channels, timeoutMs, alsoNotify = []) {
        this.channels = channels;
        this.timeoutMs = timeoutMs;
        this.alsoNotify = alsoNotify;
    }
    async request(original) {
        // Every channel shows the human the same cleaned-up text (see displaySafe).
        const req = displaySafeRequest(original);
        const ac = new AbortController();
        const errors = [];
        const primary = async () => {
            for (const ch of this.channels) {
                if (ac.signal.aborted)
                    break;
                if (!ch.available())
                    continue;
                try {
                    return await ch.request(req, this.timeoutMs, ac.signal);
                }
                catch (e) {
                    if (!(e instanceof UnsupportedChannelError))
                        errors.push(`${ch.name}: ${e.message}`);
                }
            }
            throw new NoDecision();
        };
        const one = async (ch) => {
            try {
                return await ch.request(req, this.timeoutMs, ac.signal);
            }
            catch (e) {
                if (!(e instanceof UnsupportedChannelError))
                    errors.push(`${ch.name}: ${e.message}`);
                throw new NoDecision();
            }
        };
        const attempts = [primary(), ...this.alsoNotify.filter((c) => c.available() && !this.channels.includes(c)).map(one)];
        try {
            const result = await Promise.any(attempts);
            return sanitize(result, req);
        }
        catch {
            const note = errors.length ? `approval channel error: ${errors.join("; ")}` : "no approval channel is available, so the request was denied";
            return { approved: false, via: errors.length ? "error" : "none", note };
        }
        finally {
            ac.abort();
            // Losing channels resolve or reject after abort; their results are ignored.
            for (const a of attempts)
                a.catch(() => { });
        }
    }
}
class NoDecision extends Error {
}
/** Never trust a channel to enforce grant rules: drop a grant the request didn't offer. */
function sanitize(r, req) {
    if (r.grantMinutes === undefined)
        return r;
    const { grantMinutes, ...rest } = r;
    if (r.approved && req.grantOptions?.includes(grantMinutes))
        return r;
    return rest;
}
/** Longest agent reason shown to the approver; the full text is still in the audit log. */
export const MAX_REASON_CHARS = 500;
const MAX_LABEL_CHARS = 200;
/**
 * Text the agent (or an item it created) controls, made safe to put in front of the approver:
 * line breaks, control and invisible formatting characters (including bidi overrides that can make
 * "evil.com" read as "moc.live") become single spaces, and long text is cut.
 * Without this, an agent could end its reason with blank lines and a fake "Why approval is needed:" line,
 * or push the real details off screen.
 */
export function displaySafe(text, max = MAX_LABEL_CHARS) {
    const t = String(text ?? "")
        .replace(/[\s\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, " ")
        .trim();
    const chars = [...t];
    return chars.length > max ? `${chars.slice(0, max - 1).join("")}…` : t;
}
/** A copy of the request with every human-facing string passed through displaySafe. Ids are untouched. */
export function displaySafeRequest(req) {
    return {
        ...req,
        action: displaySafe(req.action),
        agentReason: displaySafe(req.agentReason, MAX_REASON_CHARS),
        policyReasons: req.policyReasons.map((r) => displaySafe(r)),
        items: req.items.map((i) => ({ ...i, name: displaySafe(i.name), scope: displaySafe(i.scope), domains: i.domains.map((d) => displaySafe(d)) })),
        ...(req.fields ? { fields: req.fields.map((f) => displaySafe(f)) } : {}),
        ...(req.changes ? { changes: Object.fromEntries(Object.entries(req.changes).map(([k, v]) => [displaySafe(k), displaySafe(v)])) } : {}),
    };
}
/** Labels like "15 min" / "2 h" for grant buttons. */
export function grantLabel(minutes) {
    return minutes % 60 === 0 ? `${minutes / 60} h` : `${minutes} min`;
}
/** Fixed answer; for tests and for running with approvals disabled entirely. */
export class StaticChannel {
    approve;
    name;
    seen = [];
    constructor(approve, name = "static") {
        this.approve = approve;
        this.name = name;
    }
    available() {
        return true;
    }
    async request(req) {
        this.seen.push(req);
        return { approved: this.approve, via: this.name };
    }
}
export function describeRequest(req) {
    const lines = [`${req.action} requested by the agent.`, ""];
    for (const i of req.items)
        lines.push(`• ${i.name}${i.domains.length ? ` (${i.domains.join(", ")})` : ""} [scope: ${i.scope}]`);
    if (req.fields?.length)
        lines.push("", `Fields: ${req.fields.join(", ")}`);
    if (req.changes && Object.keys(req.changes).length) {
        lines.push("", "Changes:");
        for (const [k, v] of Object.entries(req.changes))
            lines.push(`  ${k}: ${v}`);
    }
    lines.push("", `Agent's reason: "${req.agentReason}"`, `Why approval is needed: ${req.policyReasons.join("; ")}`);
    return lines.join("\n");
}
