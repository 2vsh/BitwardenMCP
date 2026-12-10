import type { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { describeRequest, grantLabel, UnsupportedChannelError, type ApprovalChannel, type ApprovalRequest, type ApprovalResult } from "./types.js";

/**
 * Asks the human through the MCP client's own UI (MCP "elicitation"). The form is
 * rendered by the client app, not by the model, so the agent cannot answer it.
 * Only an explicit "approve" choice counts; decline, cancel, timeout and errors all deny.
 */
export class ElicitationChannel implements ApprovalChannel {
  readonly name = "elicitation";
  constructor(private readonly server: Server) {}

  available(): boolean {
    return !!this.server.getClientCapabilities()?.elicitation;
  }

  async request(req: ApprovalRequest, timeoutMs: number, signal?: AbortSignal): Promise<ApprovalResult> {
    const grants = req.grantOptions ?? [];
    const values = ["deny", "approve", ...grants.map((m) => `approve_${m}m`)];
    const names = ["Deny", "Approve once", ...grants.map((m) => `Approve for ${grantLabel(m)}`)];
    let res;
    try {
      res = await this.server.elicitInput(
        {
          mode: "form",
          message: `🔐 Bitwarden MCP approval\n\n${describeRequest(req)}`,
          requestedSchema: {
            type: "object",
            properties: {
              decision: {
                type: "string",
                title: "Decision",
                enum: values,
                enumNames: names,
              },
            },
            required: ["decision"],
          },
        },
        { timeout: timeoutMs, signal },
      );
    } catch (e) {
      const msg = (e as Error).message ?? "";
      // Client advertised elicitation but rejected the method: let the router fall back.
      if (/method not found|not supported|-32601/i.test(msg)) throw new UnsupportedChannelError(msg);
      if (/timed? ?out/i.test(msg)) return { approved: false, via: "timeout", note: "approval timed out" };
      // Other failures (including being aborted because another channel answered) are not decisions.
      throw new Error(`elicitation failed: ${msg}`);
    }
    const d = res.action === "accept" ? res.content?.decision : undefined;
    if (d === "approve") return { approved: true, via: this.name };
    const g = typeof d === "string" ? /^approve_(\d+)m$/.exec(d) : null;
    if (g && grants.includes(Number(g[1]))) return { approved: true, via: this.name, grantMinutes: Number(g[1]) };
    return { approved: false, via: this.name, note: `user ${res.action === "accept" ? "denied" : res.action}` };
  }
}
