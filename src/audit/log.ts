import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";

export interface AuditEvent {
  request_id: string;
  tool: string;
  event: "requested" | "decided" | "approved" | "denied" | "released" | "error" | "unlocked" | "locked" | "unlock_failed";
  items?: { id: string; name: string; scope?: string }[];
  fields?: string[];
  outcome?: string;
  reasons?: string[];
  agent_reason?: string;
  approver?: string;
  detail?: string;
  /** Who made the request, in remote mode: the identity chosen at consent and the OAuth client. */
  actor?: { identity: string; client_id: string; client_name?: string };
}

/** Anything the broker can write audit events to. */
export interface AuditSink {
  write(e: AuditEvent): unknown;
}

/** Stamps every event with the remote caller's identity before it reaches the log. */
export function withActor(sink: AuditSink, actor: NonNullable<AuditEvent["actor"]>): AuditSink {
  return { write: (e) => sink.write({ ...e, actor }) };
}

export interface AuditRecord extends AuditEvent {
  seq: number;
  ts: string;
  prev: string;
  hash: string;
}

const GENESIS = "0".repeat(64);

function hashRecord(r: Omit<AuditRecord, "hash">): string {
  return createHash("sha256").update(JSON.stringify(r)).digest("hex");
}

/**
 * Append-only JSONL audit log. Each line carries the hash of the previous line,
 * so deleting or editing a past entry breaks the chain (`bitwarden-mcp verify-audit`).
 * Secrets are never written here; callers pass ids, names, field names and reasons only.
 */
export class AuditLog implements AuditSink {
  private seq = 0;
  private prev = GENESIS;

  constructor(private readonly path: string | null) {
    if (!path) return;
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    if (existsSync(path)) {
      const lines = readFileSync(path, "utf8").trim().split("\n").filter(Boolean);
      const last = lines.at(-1);
      if (last) {
        const rec = JSON.parse(last) as AuditRecord;
        this.seq = rec.seq;
        this.prev = rec.hash;
      }
    }
  }

  write(e: AuditEvent): AuditRecord {
    const base = { seq: this.seq + 1, ts: new Date().toISOString(), ...e, prev: this.prev };
    const rec: AuditRecord = { ...base, hash: hashRecord(base) };
    if (this.path) appendFileSync(this.path, JSON.stringify(rec) + "\n", { mode: 0o600 });
    this.seq = rec.seq;
    this.prev = rec.hash;
    return rec;
  }
}

export function verifyAuditLog(path: string): { ok: boolean; entries: number; error?: string } {
  const lines = readFileSync(path, "utf8").split("\n").filter(Boolean);
  let prev = GENESIS;
  for (let i = 0; i < lines.length; i++) {
    let rec: AuditRecord;
    try {
      rec = JSON.parse(lines[i]);
    } catch {
      return { ok: false, entries: i, error: `line ${i + 1}: not valid JSON` };
    }
    const { hash, ...rest } = rec;
    if (rec.prev !== prev) return { ok: false, entries: i, error: `line ${i + 1}: chain broken (prev hash mismatch)` };
    if (hashRecord(rest) !== hash) return { ok: false, entries: i, error: `line ${i + 1}: entry was modified` };
    prev = hash;
  }
  return { ok: true, entries: lines.length };
}
