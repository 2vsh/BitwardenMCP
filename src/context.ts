import { AsyncLocalStorage } from "node:async_hooks";

/** The tool call being served, so deep layers (e.g. vault unlock prompts) can say what triggered them. */
export interface CallContext {
  tool: string;
  agentReason?: string;
}

export const callContext = new AsyncLocalStorage<CallContext>();
