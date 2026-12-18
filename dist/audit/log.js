import { createHash } from "node:crypto";
import { appendFileSync, chmodSync, existsSync, mkdirSync, readFileSync, renameSync, statSync } from "node:fs";
import { dirname } from "node:path";
/** Stamps every event with the remote caller's identity before it reaches the log. */
export function withActor(sink, actor) {
    return { write: (e) => sink.write({ ...e, actor }) };
}
const GENESIS = "0".repeat(64);
function hashRecord(r) {
    return createHash("sha256").update(JSON.stringify(r)).digest("hex");
}
// Explicit projection keeps free text, including caller-controlled client names,
// item names, reasons, error messages and approval notes, out of persisted records.
function metadata(e) {
    return {
        request_id: e.request_id,
        tool: e.tool,
        event: e.event,
        actor: e.actor && { identity: e.actor.identity, client_id: e.actor.client_id },
        fields: e.fields?.filter((f) => ["username", "password", "totp", "notes", "uri", "uris"].includes(f)),
        outcome: e.outcome,
        approver: e.approver,
        result_count: e.result_count,
        items: e.items?.map(({ id, scope }) => ({ id, scope })),
    };
}
/**
 * Rotating JSONL audit log. Each line carries the hash of the previous line,
 * so deleting or editing a past entry breaks the chain (`bitwarden-mcp verify-audit`).
 * Each generation is independently verifiable. Use a separate path per writer.
 */
export class AuditLog {
    path;
    maxBytes;
    seq = 0;
    prev = GENESIS;
    /** Set when the file doesn't end in a newline (a write was cut off), so the next entry starts on its own line. */
    needsNewline = false;
    /** Set when the existing file failed verification at startup; recorded in the log by the first write. */
    startupProblem = null;
    constructor(path, warn, maxBytes = 4 * 1024 * 1024) {
        this.path = path;
        this.maxBytes = maxBytes;
        if (!path)
            return;
        mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
        if (!existsSync(path))
            return;
        // appendFileSync's mode only applies when it creates the file; tighten one created by something else.
        if (process.platform !== "win32" && statSync(path).mode & 0o077)
            chmodSync(path, 0o600);
        const text = readFileSync(path, "utf8");
        this.needsNewline = text.length > 0 && !text.endsWith("\n");
        // Continue from the last entry that parses, so a torn final line can't stop the server starting.
        const lines = text.split("\n").filter(Boolean);
        for (let i = lines.length - 1; i >= 0; i--) {
            try {
                const rec = JSON.parse(lines[i]);
                if (typeof rec.seq === "number" && typeof rec.hash === "string") {
                    this.seq = rec.seq;
                    this.prev = rec.hash;
                    break;
                }
            }
            catch {
                /* keep looking */
            }
        }
        const v = verifyAuditLog(path);
        if (!v.ok) {
            this.startupProblem = `existing audit log failed verification at startup: ${v.error}`;
            warn?.(`${path}: ${this.startupProblem}. New entries continue after its last readable entry; investigate before trusting it.`);
        }
    }
    write(e) {
        if (this.startupProblem) {
            const problem = this.startupProblem;
            this.startupProblem = null;
            this.write({ request_id: "audit", tool: "audit", event: "error", detail: problem });
        }
        // Rotate before the next append. At most one record can cross the threshold.
        if (this.path && existsSync(this.path) && statSync(this.path).size >= this.maxBytes) {
            renameSync(this.path, this.path + ".previous");
            this.seq = 0;
            this.prev = GENESIS;
            this.needsNewline = false;
        }
        const base = { seq: this.seq + 1, ts: new Date().toISOString(), ...metadata(e), prev: this.prev };
        const rec = { ...base, hash: hashRecord(base) };
        if (this.path) {
            appendFileSync(this.path, (this.needsNewline ? "\n" : "") + JSON.stringify(rec) + "\n", { mode: 0o600 });
            this.needsNewline = false;
        }
        this.seq = rec.seq;
        this.prev = rec.hash;
        return rec;
    }
}
/**
 * Checks the hash chain. Note what a chain alone can't show: entries cut off the END of the file, or a
 * whole file rewritten by someone who recomputes every hash. Compare `last` with a copy you keep
 * elsewhere (it is printed by `verify-audit`) to catch those.
 */
export function verifyAuditLog(path) {
    const lines = readFileSync(path, "utf8").split("\n").filter(Boolean);
    let prev = GENESIS;
    for (let i = 0; i < lines.length; i++) {
        let rec;
        try {
            rec = JSON.parse(lines[i]);
        }
        catch {
            return { ok: false, entries: i, error: `line ${i + 1}: not valid JSON` };
        }
        const { hash, ...rest } = rec;
        if (rec.seq !== i + 1)
            return { ok: false, entries: i, error: `line ${i + 1}: sequence number ${String(rec.seq)} out of order` };
        if (rec.prev !== prev)
            return { ok: false, entries: i, error: `line ${i + 1}: chain broken (prev hash mismatch)` };
        if (hashRecord(rest) !== hash)
            return { ok: false, entries: i, error: `line ${i + 1}: entry was modified` };
        prev = hash;
    }
    const lastRec = lines.length ? JSON.parse(lines[lines.length - 1]) : null;
    return { ok: true, entries: lines.length, ...(lastRec ? { last: { seq: lastRec.seq, hash: lastRec.hash } } : {}) };
}
