import type { IdentityConfig } from "../config.js";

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
  error?: string;
}): string {
  const u = new URL(o.redirectUri);
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
  const options = o.identities
    .map((i) => `<option value="${esc(i.name)}">${esc(i.name)}${i.description ? ` — ${esc(i.description)}` : ""}</option>`)
    .join("");
  return `<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approve connection · Bitwarden MCP</title><style nonce="${o.nonce}">${STYLE}</style></head>
<body>
<h1>🔐 Connect an app to your Bitwarden MCP?</h1>
<div class="box">
  <div>App (self-reported name): <strong>${esc(o.clientName)}</strong></div>
  <div class="small">Client id: ${esc(o.clientId)}</div>
  <p>After you approve, access is sent to <span class="host">${esc(u.host)}</span></p>
  ${
    loopback
      ? `<p class="warn">This is a local address. Only approve if you just started this connection yourself from an app on your own computer (for example Claude Code).</p>`
      : `<p class="small">For Claude on the web, desktop or mobile this should be <strong>claude.ai</strong>.</p>`
  }
</div>
<p>The app will be able to request logins and 2FA codes, limited by your policy and the identity you pick below. Requests that need approval will still ask you.</p>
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
