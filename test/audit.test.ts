import { appendFileSync, mkdtempSync, readFileSync, statSync, chmodSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AuditLog, verifyAuditLog } from "../src/audit/log.js";

const tmpLog = () => join(mkdtempSync(join(tmpdir(), "bwmcp-audit-")), "audit.jsonl");
const ev = (n: number) => ({ request_id: `r${n}`, tool: "search_logins", event: "requested" as const });

describe("audit log", () => {
  it("chains entries across restarts and reports the last hash", () => {
    const p = tmpLog();
    new AuditLog(p).write(ev(1));
    const a2 = new AuditLog(p);
    const rec = a2.write(ev(2));
    const v = verifyAuditLog(p);
    expect(v).toMatchObject({ ok: true, entries: 2, last: { seq: 2, hash: rec.hash } });
  });

  it("detects an edited, deleted or reordered entry", () => {
    const p = tmpLog();
    const log = new AuditLog(p);
    for (let i = 1; i <= 3; i++) log.write(ev(i));
    const lines = readFileSync(p, "utf8").trim().split("\n");
    writeFileSync(p, [lines[0], lines[2]].join("\n") + "\n");
    expect(verifyAuditLog(p).ok).toBe(false);
    writeFileSync(p, lines.map((l, i) => (i === 1 ? l.replace("r2", "rX") : l)).join("\n") + "\n");
    expect(verifyAuditLog(p)).toMatchObject({ ok: false, error: expect.stringMatching(/modified/) });
  });

  it("starts after a torn last line instead of crashing, and records the problem in the log", () => {
    const p = tmpLog();
    const log = new AuditLog(p);
    log.write(ev(1));
    log.write(ev(2));
    appendFileSync(p, '{"seq":3,"ts":"2026-'); // crash mid-write
    const warnings: string[] = [];
    const next = new AuditLog(p, (w) => warnings.push(w));
    expect(warnings.join()).toMatch(/failed verification/);
    next.write(ev(4));
    const lines = readFileSync(p, "utf8").trim().split("\n");
    expect(lines).toHaveLength(5); // the torn line stays on its own line, followed by two whole entries
    const problem = JSON.parse(lines[3]);
    expect(problem).toMatchObject({ seq: 3, event: "error", tool: "audit" });
    expect(JSON.parse(lines[4])).toMatchObject({ seq: 4, request_id: "r4", prev: problem.hash });
  });

  it("warns at startup when the existing log was tampered with", () => {
    const p = tmpLog();
    const log = new AuditLog(p);
    log.write(ev(1));
    log.write(ev(2));
    writeFileSync(p, readFileSync(p, "utf8").replace("r1", "zz"));
    const warnings: string[] = [];
    new AuditLog(p, (w) => warnings.push(w));
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toMatch(/line 1: entry was modified/);
  });

  it.skipIf(process.platform === "win32")("tightens an existing log file that others can read", () => {
    const p = tmpLog();
    new AuditLog(p).write(ev(1));
    chmodSync(p, 0o644);
    new AuditLog(p);
    expect(statSync(p).mode & 0o777).toBe(0o600);
  });
});

describe("audit privacy and retention", () => {
  it("persists structured metadata only", () => {
    const path = tmpLog();
    new AuditLog(path).write({
      ...ev(1), detail: "PRIVATE detail", reasons: ["PRIVATE reason"],
      actor: { identity: "owner", client_id: "app", client_name: "PRIVATE client" },
      items: [{ id: "123", name: "PRIVATE login" }], fields: ["password", "PRIVATE field"],
    });
    const text = readFileSync(path, "utf8");
    expect(text).not.toContain("PRIVATE");
    expect(JSON.parse(text)).toMatchObject({ actor: { client_id: "app" }, items: [{ id: "123" }], fields: ["password"] });
    expect(verifyAuditLog(path).ok).toBe(true);
  });

  it("keeps only one previous generation and restarts the hash chain", () => {
    const path = tmpLog();
    const log = new AuditLog(path, undefined, 1);
    log.write(ev(1));
    log.write(ev(2));
    new AuditLog(path, undefined, 1).write(ev(3));
    for (const [file, id] of [[path, "r3"], [path + ".previous", "r2"]]) {
      expect(verifyAuditLog(file)).toMatchObject({ ok: true, entries: 1 });
      expect(JSON.parse(readFileSync(file, "utf8")).request_id).toBe(id);
    }
  });
});
