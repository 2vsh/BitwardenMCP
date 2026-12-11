import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { BwCliBackend } from "../src/vault/bwCli.js";

const ID = "0f8e6a52-3c1b-4d2e-9f00-1a2b3c4d5e6f";

/** A stand-in `bw` that records its argv and stdin, and answers like the real CLI would. */
function fakeBw() {
  const dir = mkdtempSync(join(tmpdir(), "bwmcp-fakebw-"));
  const logPath = join(dir, "calls.jsonl");
  const bin = join(dir, "bw");
  writeFileSync(
    bin,
    `#!${process.execPath}
const fs = require("fs");
const stdin = fs.readFileSync(0, "utf8");
fs.appendFileSync(${JSON.stringify(logPath)}, JSON.stringify({ argv: process.argv.slice(2), stdin }) + "\\n");
const [cmd, what] = process.argv.slice(2);
if (cmd === "list" && what === "folders") process.stdout.write("[]");
else if ((cmd === "create" || cmd === "edit") && what === "item") {
  const item = JSON.parse(Buffer.from(stdin, "base64").toString("utf8"));
  process.stdout.write(JSON.stringify({ ...item, id: ${JSON.stringify(ID)} }));
} else if (cmd === "get" && what === "item") {
  process.stdout.write(JSON.stringify({ id: ${JSON.stringify(ID)}, type: 1, name: "eBay", notes: null, folderId: null, organizationId: null,
    login: { username: "seller", password: "old-secret", totp: null, uris: [] } }));
} else process.exit(1);
`,
  );
  chmodSync(bin, 0o755);
  const calls = () =>
    readFileSync(logPath, "utf8")
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as { argv: string[]; stdin: string });
  return { bin, calls };
}

describe.skipIf(process.platform === "win32")("Bitwarden CLI backend", () => {
  it("never puts passwords or TOTP seeds in bw's command line (create/edit go over stdin)", async () => {
    const { bin, calls } = fakeBw();
    const bw = new BwCliBackend({ binary: bin, session: "sess-key" });
    await bw.create({ name: "eBay", username: "seller", password: "hunter2-very-secret", totp: "JBSWY3DPEHPK3PXP", uris: ["https://ebay.com"] });
    await bw.update(ID, { password: "new-secret-pw" });
    const all = calls();
    const argv = all.map((c) => c.argv.join(" ")).join("\n");
    for (const secret of ["hunter2-very-secret", "JBSWY3DPEHPK3PXP", "new-secret-pw", "old-secret", "sess-key"]) {
      expect(argv).not.toContain(secret);
      expect(argv).not.toContain(Buffer.from(secret).toString("base64").slice(0, 12));
    }
    const create = all.find((c) => c.argv[0] === "create")!;
    expect(create.argv).toEqual(["create", "item", "--nointeraction"]);
    expect(JSON.parse(Buffer.from(create.stdin, "base64").toString())).toMatchObject({ login: { password: "hunter2-very-secret" } });
    const edit = all.find((c) => c.argv[0] === "edit")!;
    expect(edit.argv).toEqual(["edit", "item", ID, "--nointeraction"]);
    expect(JSON.parse(Buffer.from(edit.stdin, "base64").toString())).toMatchObject({ login: { password: "new-secret-pw", username: "seller" } });
  });
});
