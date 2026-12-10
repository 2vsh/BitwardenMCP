import type { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { describeRequest, UnsupportedChannelError, type ApprovalChannel, type ApprovalRequest, type ApprovalResult } from "./types.js";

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

  async request(req: ApprovalRequest, timeoutMs: number): Promise<ApprovalResult> {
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
                enum: ["deny", "approve"],
                enumNames: ["Deny", "Approve"],
              },
            },
            required: ["decision"],
          },
        },
        { timeout: timeoutMs },
      );
    } catch (e) {
      const msg = (e as Error).message ?? "";
      // Client advertised elicitation but rejected the method: let the router fall back.
      if (/method not found|not supported|-32601/i.test(msg)) throw new UnsupportedChannelError(msg);
      return { approved: false, via: this.name, note: /timed? ?out/i.test(msg) ? "approval timed out" : `elicitation failed: ${msg}` };
    }
    const approved = res.action === "accept" && res.content?.decision === "approve";
    return { approved, via: this.name, note: approved ? undefined : `user ${res.action === "accept" ? "denied" : res.action}` };
  }
}
