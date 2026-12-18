import type { IdentityConfig, Policy } from "../config.js";

const esc = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

const STYLE = `
body{font:15px/1.5 system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem;color:#1a1a1a}
h1{font-size:1.3rem}.box{border:1px solid #ccc;border-radius:8px;padding:1rem;margin:1rem 0}
.host{font:600 1.1rem ui-monospace,monospace;background:#fff3cd;padding:.1rem .3rem;border-radius:4px}
.warn{color:#8a5300}.err{color:#b00020;font-weight:600}label{display:block;margin:.6rem 0 .2rem;font-weight:600}
input,select{font:inherit;width:100%;padding:.4rem;box-sizing:border-box}
.row{display:flex;gap:.6rem;margin-top:1rem}button{font:inherit;padding:.5rem 1rem;flex:1}
.small{color:#555;font-size:.85rem}`;

export function renderMessagePage(title: string, message: string): string {
  return `<!doctype html><html><head><meta charset="utf-8"><title>${esc(title)}</title></head><body><h1>${esc(title)}</h1><p>${esc(message)}</p></body></html>`;
}

export function renderConsentPage(o: {
  nonce: string;
  pendingId: string;
  clientName: string;
  clientId: string;
  redirectUri: string;
  identities: IdentityConfig[];
  policyForConsent: (name: string) => Policy;
  accessSeconds: number;
  refreshDays?: number;
  error?: string;
}): string {
  const u = new URL(o.redirectUri);
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
  // This page is public. Keep scope names, match criteria and item identifiers private.
  const permissions = o.identities.map((i) => {
    const policy = o.policyForConsent(i.name);
    const rows = policy.scopes.flatMap((s) => {
      const writes = Object.entries(s.writes).filter(([, v]) => v === "manual").map(([k]) => k);
      if (s.approval === "deny" && !writes.length) return [];
      const timed = s.approval === "manual" && s.allow_grants && policy.approval.grants.durations_minutes.length > 0;
      const read = s.approval === "deny" ? "denied" : esc(s.fields.join(", ")) + " (" + s.approval + (timed ? ", timed approvals available" : "") + ")";
      return [`<li>Reads — ${read}. Writes — ${writes.length ? esc(writes.join(", ")) + " (manual)" : "denied"}.</li>`];
    });
    return `<strong>${esc(i.name)}</strong>${rows.length ? "<ul>" + rows.join("") + "</ul>" : "<p>No vault permissions.</p>"}`;
  }).join("");
  const options = o.identities
    .map((i) => `<option value="${esc(i.name)}">${esc(i.name)}${i.description ? ` — ${esc(i.description)}` : ""}</option>`)
    .join("");
  return `<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approve connection · Bitwarden MCP</title><style nonce="${o.nonce}">${STYLE}</style></head>
<body>
<h1>Connect an app to your Bitwarden MCP?</h1>
<p>This is an independent, self-hosted MCP server. It is unaffiliated with Bitwarden.</p>
<p class="warn">Use only this server’s owner passphrase. Never enter your Bitwarden master password here.</p>
<div class="box">
  <div>App (self-reported name): <strong>${esc(o.clientName)}</strong></div>
  <div class="small">Client id: ${esc(o.clientId)}</div>
  <p>After you approve, access is sent to <span class="host">${esc(u.host)}</span></p>
  ${
    loopback
      ? `<p class="warn">This is a local address. Only approve if you just started this connection yourself from an app on your own computer (for example Claude Code).</p>`
      : `<p class="small">Check that this address belongs to the app where you started the connection.</p>`
  }
</div>
<p>Access tokens last up to ${o.accessSeconds} seconds. ${o.refreshDays ? `The app can renew access without another sign-in for up to ${o.refreshDays} days (offline_access).` : "No automatic renewal."}</p>
<p>Permissions by identity, one row per allowed policy scope</p>
${permissions}
${o.error ? `<p class="err">${esc(o.error)}</p>` : ""}
<form method="post" action="/oauth/consent" autocomplete="off">
  <input type="hidden" name="pending" value="${esc(o.pendingId)}">
  <label for="identity">Act as identity</label>
  <select id="identity" name="identity">${options}</select>
  <label for="passphrase">Owner passphrase</label>
  <input id="passphrase" name="passphrase" type="password" autocomplete="current-password">
  <div class="row">
    <button type="submit" name="decision" value="deny">Deny</button>
    <button type="submit" name="decision" value="approve">Approve</button>
  </div>
</form>
<p class="small">Didn't start this? Click Deny. Nobody can connect without your passphrase.</p>
</body></html>`;
}
