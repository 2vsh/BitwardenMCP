import { randomUUID } from "node:crypto";
import { readPasswordFile } from "./config.js";
/**
 * Reads the master password at unlock time (never cached). Unlike startup config warnings,
 * a password file other users can read is refused outright.
 */
export function readPasswordFileStrict(spec) {
    return readPasswordFile(spec, (w) => {
        throw new Error(w);
    });
}
function describe(ctx) {
    const why = [`the vault is locked because ${ctx.lockedBecause}`];
    if (ctx.tool)
        why.push(`the agent called ${ctx.tool}`);
    return why;
}
export function makeUnlocker(o) {
    if (o.mode === "password_file") {
        if (!o.passwordFile)
            throw new Error("vault.password_file is required for password_file unlock");
        const file = o.passwordFile;
        return async (ctx, tryPassword) => {
            if (o.approval === "manual") {
                const r = await o.router.request({
                    id: randomUUID(),
                    action: "Unlock vault",
                    tool: ctx.tool ?? "vault",
                    agentReason: ctx.agentReason ?? "(no reason given)",
                    policyReasons: [...describe(ctx), "vault.unlock_approval is manual"],
                    items: [],
                    createdAt: Date.now(),
                });
                if (!r.approved)
                    throw new Error(`unlock was denied (${r.note ?? r.via})`);
            }
            let ok;
            try {
                ok = await tryPassword(readPasswordFileStrict(file));
            }
            catch (e) {
                o.log?.(`unlock with password file failed: ${e.message}`);
                throw new Error("unlocking with the configured password file failed; check the server log");
            }
            if (!ok) {
                o.log?.("the password file holds the wrong master password");
                throw new Error("the configured password file holds the wrong master password");
            }
        };
    }
    return async (ctx, tryPassword) => {
        const id = randomUUID();
        await o.web.start(); // the URL (port) is only known once the page is listening
        const viaClient = !!o.elicitation?.supportsUrl();
        const page = o.web.requestUnlock({ id, lockedBecause: ctx.lockedBecause, tool: ctx.tool, agentReason: ctx.agentReason, createdAt: Date.now() }, { timeoutMs: o.timeoutMs, maxAttempts: o.maxAttempts, openBrowser: viaClient ? false : o.openBrowser }, tryPassword);
        if (viaClient) {
            // B: ask the MCP client to open the unlock page. If it can't, fall back to A (browser/log).
            const r = await o.elicitation.openUrl(`🔐 Bitwarden MCP: the vault is locked (${ctx.lockedBecause}). Open the local unlock page and enter your master password there. It is never sent to the agent.`, o.web.url, id, o.timeoutMs);
            if (r === "declined")
                o.web.cancelUnlock(id, "unlock was declined by the user");
            else if (r === "failed") {
                o.log?.("the client could not open the unlock page; falling back to the browser");
                if (o.openBrowser)
                    o.web.openInBrowser();
            }
        }
        try {
            await page;
        }
        finally {
            if (viaClient)
                await o.elicitation.complete(id);
        }
    };
}
