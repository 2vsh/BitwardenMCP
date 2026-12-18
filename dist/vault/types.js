/**
 * Vault abstraction. Everything above this layer works with these types only,
 * so the policy engine and MCP server never see raw Bitwarden JSON.
 */
/** Secret-bearing fields an agent may be granted. The TOTP *seed* is never exposed; "totp" means the current code. */
export const SECRET_FIELDS = ["username", "password", "totp", "uris", "notes"];
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export function hostnameOf(uri) {
    try {
        const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(uri) ? uri : `https://${uri}`;
        const host = new URL(withScheme).hostname.toLowerCase();
        return host || null;
    }
    catch {
        return null;
    }
}
/** Thrown by a Lockable backend when it is asked for data while locked. Safe to show the agent. */
export class VaultLockedError extends Error {
    constructor(message = "the vault is locked; ask the user to unlock it") {
        super(message);
    }
}
