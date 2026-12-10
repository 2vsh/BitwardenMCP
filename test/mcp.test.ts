import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";
import { ElicitationChannel } from "../src/approval/elicitation.js";
import { ApprovalRouter, StaticChannel } from "../src/approval/types.js";
import { AuditLog } from "../src/audit/log.js";
import { Broker } from "../src/broker.js";
import { parsePolicy } from "../src/config.js";
import { demoVault } from "../src/demo.js";
import { registerTools } from "../src/server.js";
import { examplePolicyText, IDS } from "./helpers.js";

async function connect(opts: { elicitation: boolean; answer?: "approve" | "deny" }) {
  const mcp = new McpServer({ name: "t", version: "0" });
  const fallback = new StaticChannel(false, "fallback");
  const router = new ApprovalRouter([new ElicitationChannel(mcp.server), fallback], 2000);
  registerTools(mcp, new Broker(parsePolicy(examplePolicyText), demoVault(), router, new AuditLog(null)));
  const client = new Client({ name: "c", version: "0" }, { capabilities: opts.elicitation ? { elicitation: { form: {} } } : {} });
  const prompts: string[] = [];
  if (opts.elicitation) {
    client.setRequestHandler(ElicitRequestSchema, async (r) => {
      prompts.push((r.params as { message: string }).message);
      return { action: "accept", content: { decision: opts.answer ?? "deny" } };
    });
  }
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([mcp.connect(a), client.connect(b)]);
  return { client, prompts, fallback };
}

const text = (r: unknown) => ((r as { content: { text: string }[] }).content[0].text);

describe("MCP server", () => {
  it("lists the expected tools", async () => {
    const { client } = await connect({ elicitation: false });
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual(
      ["create_login", "delete_login", "get_totp", "list_scopes", "request_credentials", "search_logins", "update_login"],
    );
  });

  it("asks the user in-chat (elicitation) for manual requests", async () => {
    const { client, prompts } = await connect({ elicitation: true, answer: "approve" });
    const r = await client.callTool({ name: "request_credentials", arguments: { item_ids: [IDS.staging], fields: ["password"], reason: "check staging" } });
    expect(r.isError).toBeFalsy();
    expect(JSON.parse(text(r)).items[0].password).toBe("demo-staging-pw");
    expect(prompts[0]).toMatch(/Staging admin/);
    expect(prompts[0]).not.toMatch(/demo-staging-pw/);
  });

  it("denies when the user declines in-chat", async () => {
    const { client } = await connect({ elicitation: true, answer: "deny" });
    const r = await client.callTool({ name: "request_credentials", arguments: { item_ids: [IDS.staging], fields: ["password"], reason: "check staging" } });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(/did not approve/);
  });

  it("falls back to the next channel when the client lacks elicitation", async () => {
    const { client, fallback } = await connect({ elicitation: false });
    const r = await client.callTool({ name: "request_credentials", arguments: { item_ids: [IDS.staging], fields: ["password"], reason: "check staging" } });
    expect(r.isError).toBe(true);
    expect(fallback.seen).toHaveLength(1);
  });

  it("auto-approved reads need no prompt", async () => {
    const { client, prompts } = await connect({ elicitation: true });
    const r = await client.callTool({ name: "get_totp", arguments: { item_id: IDS.github, reason: "2FA prompt" } });
    expect(JSON.parse(text(r)).code).toMatch(/^\d{6}$/);
    expect(prompts).toHaveLength(0);
  });
});
