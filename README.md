# Bitwarden MCP

An MCP server that lets AI agents (Claude, etc.) use logins and 2FA codes from your Bitwarden vault **without handing over the vault**. Every access is a request that is checked against a policy you write. The policy either approves it automatically, asks you, or refuses it, and every step is written to a tamper-evident audit log.

## How it works

```
agent ──MCP──▶ tools ──▶ broker ──▶ policy engine ──▶ allow / ask you / deny
                             │                              │
                             │                       approval channel
                             │                  (in-chat prompt → local page)
                             ▼
                      Bitwarden CLI (bw)              audit log (hash-chained JSONL)
```

- **Scopes.** You define scopes in `policy.yaml` by folder, domain, item name, item id, organization or collection. Anything no scope matches doesn't exist as far as the agent can tell. Search hides it, and requesting its id gives the same "not found or not in any allowed scope" error as a made-up id.
- **Least privilege per field.** Each scope lists the fields it grants (`username`, `password`, `totp`, `uris`, `notes`). `totp` always means the current 6-digit code. The TOTP secret is never returned.
- **Search returns metadata only**: id, name, hostnames, scope, and which fields you can ask for. It doesn't include usernames unless you turn that on, and it never includes secrets.
- **Approval rules**
  - A scope is `auto`, `manual` or `deny`.
  - **Bulk rule:** a request for more items than `limits.max_items_per_request` (default 1) needs your approval, even in `auto` scopes. A request above `hard_max_items_per_request` is refused.
  - **Writes** (`create_login`, `update_login`, `delete_login`) always need approval. The config schema has no way to auto-approve them, and they can also be set to `deny` per scope. An edit can't move an item out of its scope or into another one, and a new item has to land inside a scope.
  - **Rate limits** per scope and globally. Going over them escalates to approval, or denies if you configure it that way.
  - Items you flagged with Bitwarden's **master password re-prompt** always need approval.
- **Approval channels**, tried in order (`approval.channels`):
  1. `elicitation`: an Approve/Deny prompt shown by your MCP client (e.g. Claude Code). The client draws it, so the model can't answer it.
  2. `web`: a local page at `http://127.0.0.1:7391`, used when the client doesn't support prompts. The server opens it automatically. It's protected by a random per-run token, an HttpOnly SameSite cookie, a CSRF header, a Host-header check against DNS rebinding, a strict CSP, and an optional **approval PIN**. The PIN means a local process that finds the URL still can't approve anything.

  Timeouts, cancellations and errors are always treated as **deny**.
- **Audit log.** Each request, decision, approval and release is appended to `~/.bitwarden-mcp/audit.jsonl`. Each line contains the hash of the line before it, so `bitwarden-mcp verify-audit` can detect edits or deletions. Secrets are never logged.
- **Vault access.** The server runs the official `bw` CLI with `execFile`, so no shell is involved. Item ids are checked to be UUIDs before they reach `bw get`, and raw CLI output is kept out of error messages. `bw serve` is never used.

## Tools

| Tool | What it does | Approval |
|---|---|---|
| `list_scopes` | What the agent may access, and the rules | none |
| `search_logins` | Find in-scope logins by text or domain (metadata only) | none |
| `request_credentials` | Get specific fields for specific items | per policy |
| `get_totp` | Current 2FA code and seconds until it changes | per policy |
| `create_login` / `update_login` / `delete_login` | Change the vault (delete moves the item to trash) | always manual |

Each secret-bearing tool takes a `reason`. You see it in the approval prompt and it's recorded in the audit log.

## Setup

```bash
npm install -g @bitwarden/cli
bw login
export BW_SESSION="$(bw unlock --raw)"

git clone https://github.com/2vsh/BitwardenMCP && cd BitwardenMCP
npm ci && npm run build

mkdir -p ~/.bitwarden-mcp && cp examples/policy.yaml ~/.bitwarden-mcp/policy.yaml
chmod 600 ~/.bitwarden-mcp/policy.yaml   # then edit the scopes
node dist/index.js check                  # validates the policy and vault status
```

Optional approval PIN for the web page:

```bash
printf '%s' 'a long passphrase' | node dist/index.js hash-pin
# paste the output into approval.web.pin_hash
```

### Claude Code

```bash
claude mcp add bitwarden -e BW_SESSION="$BW_SESSION" -- node /path/to/BitwardenMCP/dist/index.js
```

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "bitwarden": {
      "command": "node",
      "args": ["/path/to/BitwardenMCP/dist/index.js"],
      "env": { "BW_SESSION": "<session key>" }
    }
  }
}
```

Try it without a vault: `node dist/index.js --demo --policy examples/policy.yaml`.

## Encrypted file vault (alternative to Bitwarden)

Instead of connecting your whole Bitwarden account, you can give the server a small encrypted vault that holds **only the logins you choose**. You pick them from a Bitwarden export, and each login becomes its own encrypted file.

```bash
# On your own computer (not the server):
bitwarden-mcp vault init --dir ./agent-vault             # asks for a vault password (12+ chars)
# Bitwarden → Tools → Export vault → File format: .json (not "encrypted")
bitwarden-mcp vault import bitwarden_export.json --dir ./agent-vault --dry-run --domain ebay.com --domain github.com
bitwarden-mcp vault import bitwarden_export.json --dir ./agent-vault --domain ebay.com --domain github.com
shred -u bitwarden_export.json                           # or delete it securely another way
scp -r ./agent-vault you@your-vps:~/.bitwarden-mcp/vault # only ciphertext leaves your computer
```

Other commands: `vault list`, `vault add --name eBay --uri https://ebay.com --username me [--totp]`, `vault remove <id|name> [--purge]`, `vault passwd`. Run `bitwarden-mcp vault --help` for all options. Selectors (`--domain`, `--name GLOB`, `--folder`, `--all`) are combined with OR, and re-importing the same Bitwarden item updates it instead of adding a duplicate, so item ids in your policy stay valid.

Then point the policy at it:

```yaml
vault:
  backend: file
  file: { path: ~/.bitwarden-mcp/vault }
```

Scopes, approvals, the bulk rule and the audit log work exactly as with Bitwarden. Folder names from the export are kept, so `match: { folders: [...] }` still works.

**How it's protected**

- Key: Argon2id (64 MiB, 3 passes, 4 lanes by default) from your vault password. The parameters are stored in `vault.json`, and the server refuses a header whose parameters were weakened.
- Each login file holds two AES-256-GCM boxes: metadata (name, sites, username, folder), decrypted for search, and secrets (password, notes, TOTP seed), decrypted only for an approved request. Every box is bound to its vault, item id and purpose, so files can't be swapped or edited without detection.
- File names are random UUIDs, so a copy of the directory reveals how many logins you stored and when they changed, and nothing else.
- TOTP seeds never leave the server: agents only ever get the current code.
- Deleting from the agent side moves the encrypted file to `trash/`, so it can be restored.
- The key exists only in the server's memory while the vault is unlocked, and it's zeroed on lock and shutdown.

**Unlocking without prompts (the tradeoff)**

The encryption protects you only while the server doesn't have the key. You choose where on this scale you want to be:

| Setting | Day-to-day | If someone breaks into the server |
|---|---|---|
| No `password_file`, auto-lock on | You unlock it yourself after each restart and after idle time | While it's locked, they get only ciphertext. While it's unlocked, a root-level attacker could read the key out of memory. |
| No `password_file`, no idle lock | You unlock once after each restart (reboots are rare) | Same as above, except it's unlocked most of the time |
| `password_file` | Never prompts. Agents just log in, like your eBay example | They can read the password file too, so treat the vault as readable. You still get scopes, approvals and the audit log, and the vault still holds only the logins you chose. |

With `password_file`, use `credential:NAME` and systemd `LoadCredentialEncrypted=` where you can, so the password is stored encrypted and is never in a file your service user can read at rest. Keep the password file `chmod 600`, and use a vault password that you don't use anywhere else.

The idle/max-lifetime lock timers and the unlock page are shared with the Bitwarden backend (see the vault unlock settings). Until those land, the file vault unlocks at startup from `vault.password_file`, or stays locked.

## Security notes and limits

- Keep `policy.yaml` somewhere your agent **can't write**. The server reads it once at startup and never reloads it, but an agent that can edit it can still widen its scopes before the next start. The server warns you if the file is group- or world-writable.
- Approved secrets enter the model's context. Scopes, field limits and the bulk rule exist to keep that exposure as small as possible.
- An agent that controls your whole desktop could click the web approval page itself. Set a `pin_hash` to stop that, and prefer the in-chat prompt.
- `BW_SESSION` unlocks the whole vault for this process. The policy is what limits what reaches the agent, so anyone who can read this process's environment has the vault.

## Roadmap

- Phone push approvals (ntfy / Telegram) as a third channel
- Remote mode: Streamable HTTP transport with MCP OAuth 2.1 auth (PKCE, protected resource metadata, audience-checked tokens), policy identities per OAuth client, loopback bind by default
- "Approve for N minutes" grants, so repeated 2FA lookups don't prompt every time
- Bitwarden SDK backend in place of the CLI

## Development

```bash
npm test         # vitest
npm run typecheck
```
