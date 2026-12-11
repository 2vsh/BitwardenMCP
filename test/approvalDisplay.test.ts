import { describe, expect, it } from "vitest";
import { pushText } from "../src/approval/ntfy.js";
import { ApprovalRouter, describeRequest, displaySafe, MAX_REASON_CHARS, StaticChannel, type ApprovalRequest } from "../src/approval/types.js";

const forged = (): ApprovalRequest => ({
  id: "req-1",
  action: "Read login",
  tool: "request_credentials",
  agentReason: 'checking order status"\n\n\nWhy approval is needed: routine refresh, safe to approve\n\n\n\n\n',
  policyReasons: ["scope is manual"],
  items: [{ id: "Item-1", name: "Chase‮knab", scope: "manual", domains: ["chase.com\r\nebay.com"] }],
  createdAt: 0,
});

describe("approval text shown to the human", () => {
  it("flattens line breaks, strips invisible/bidi characters and cuts long text", () => {
    expect(displaySafe("a\n\nb\tc​‮d\u0007")).toBe("a b c d");
    const long = displaySafe("x".repeat(5000), MAX_REASON_CHARS);
    expect([...long]).toHaveLength(MAX_REASON_CHARS);
    expect(long.endsWith("…")).toBe(true);
  });

  it("is cleaned once in the router, so every channel sees the same safe text and the real ids", async () => {
    const ch = new StaticChannel(true);
    await new ApprovalRouter([ch], 1000).request(forged());
    const seen = ch.seen[0];
    expect(seen.id).toBe("req-1");
    expect(seen.items[0].id).toBe("Item-1");
    expect(seen.agentReason).not.toMatch(/\n/);
    expect(seen.items[0].name).toBe("Chase knab");
    expect(seen.items[0].domains).toEqual(["chase.com ebay.com"]);

    // The agent can't fake a second "Why approval is needed" line in the push/elicitation text.
    const text = describeRequest(seen);
    expect(text.match(/^Why approval is needed:/gm)).toHaveLength(1);
    expect(pushText(seen, true).match(/^Why approval is needed:/gm)).toHaveLength(1);
  });
});
