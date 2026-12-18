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
- **Least privilege per field.** Each scope lists the fields it grants (`username`, `password`, `totp`, `uris`, `notes`). `totp` returns only the current code. The server generates it from the same login it checked, using a Base32 seed, an `otpauth://` URI or a Bitwarden `steam://` key. Steam Guard codes have five characters and rotate every 30 seconds. Both `get_totp` and `request_credentials` support them without a second vault lookup.
- **Search returns metadata only**: id, name, hostnames, scope, and which fields you can ask for. Text searches match names and hostnames. Usernames are searchable and visible only when you enable `search.expose_usernames`. URL paths and query strings are excluded.
- **Approval rules**
  - A scope is `auto`, `manual` or `deny`. Before releasing credentials or codes, the broker checks the login metadata again. If it changed during approval, request access again.
  - **Bulk rule:** a request for more items than `limits.max_items_per_request` (default 1) needs your approval, even in `auto` scopes. A request above `hard_max_items_per_request` is refused.
  - **Writes** (`create_login`, `update_login`, `delete_login`) always need approval. The config schema has no way to auto-approve them, and they can also be set to `deny` per scope. An edit can't move an item out of the allowed scopes or into a less restricted one (say, adding an auto-scope URL to a manual-scope login), and a new item has to land inside a scope. Agents can only put items in folders that `list_scopes` names, so they can't probe for folders you haven't exposed.
  - **Rate limits** per scope and globally. Going over them escalates to approval, or denies if you configure it that way.
  - Items you flagged with Bitwarden's **master password re-prompt** always need approval.
- **Approval channels**, tried in order (`approval.channels`):
  1. `elicitation` shows an Approve/Deny prompt in a local stdio client such as Claude Code. Only enable this channel for a client you trust to ask you before it approves.
  2. `web`: a local page at `http://127.0.0.1:7391`, used when the client doesn't support prompts. The server opens it automatically. It's protected by a random per-run token, an HttpOnly SameSite cookie, a CSRF header, a Host-header check against DNS rebinding, a strict CSP, and an optional **approval PIN**. The PIN means a local process that finds the URL still can't approve anything. In **public mode** the same page is served over HTTPS behind a reverse proxy and you sign in, and approve, with a **passkey** (see [Approving from your phone](#approving-from-your-phone-public-mode-with-passkeys)).

  3. `ntfy` / `telegram`: **phone push**. List them under `approval.push` to have every approval also sent to your phone at the same time as the channel above; the first answer wins and the other prompt is withdrawn. Both work without any inbound connection to your machine. See [Phone approvals](#phone-approvals).

  Timeouts, cancellations and errors are always treated as **deny**.
- **"Approve for N minutes".** For read requests, the prompt also offers timed approvals (`approval.grants.durations_minutes`, default 15 min). A grant covers later reads of the same items and fields, or fewer, until it expires, so a login flow that needs several 2FA codes prompts you once. Grants never cover writes, items with master password re-prompt, or requests that hit a rate limit, and they live in memory only, so restarting the server revokes them. A scope can opt out with `allow_grants: false`.
- **Audit log.** Each request, decision, approval and release is appended to `~/.bitwarden-mcp/audit.jsonl`. Each line contains the hash of the line before it, so `bitwarden-mcp verify-audit` can detect edits or deletions. A hash chain can't show entries cut off the end of the file (or a file rewritten wholesale), so `verify-audit` prints the last entry's hash: note it somewhere else now and then and compare. The server also checks the chain when it starts, and records a failure in the log. The log keeps structured metadata such as request IDs, item IDs, scopes, field names, identity and client ID. New entries omit search terms, domains, login names, client display names, agent reasons and free-form notes. Existing entries remain unchanged until rotation. Each writer needs its own path. After reaching 4 MiB, the next write moves the file to the reserved suffix `.previous`, replacing the older generation, and starts a new hash chain. Verify each generation separately. Rotation limits size, not age.
- **Locking.** The server starts locked and unlocks only when a request needs the vault. It locks again after `vault.idle_lock_minutes` without use (default 60, `0` = only on restart) and optionally after `vault.max_unlocked_minutes`. See [Unlocking and auto-lock](#unlocking-and-auto-lock).
- **Vault access.** The server runs the official `bw` CLI with `execFile`, so no shell is involved. Item ids are checked to be UUIDs before they reach `bw get`, and raw CLI output is kept out of error messages. `bw serve` is never used.

## Tools

| Tool | What it does | Approval |
|---|---|---|
| `list_scopes` | What the agent may access, and the rules | none |
| `search_logins` | Find in-scope logins by text or domain (metadata only) | none |
| `request_credentials` | Get specific fields for specific items | per policy |
| `get_totp` | Current 2FA code and seconds until it changes | per policy |
| `create_login` / `update_login` / `delete_login` | Change the vault (delete moves the item to trash) | always manual |
| `vault_status` | Whether the vault is unlocked, and when it will auto-lock | none |
| `lock_vault` | Lock the vault now | none |

Each secret-bearing tool takes a `reason`. You see it in the approval prompt. The audit log omits it.

## Setup

```bash
npm install -g @bitwarden/cli
bw login            # once per machine; the server unlocks on demand after that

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
claude mcp add bitwarden -- node /path/to/BitwardenMCP/dist/index.js
```

(Passing `BW_SESSION` still works: the server adopts it at startup, removes it from its own environment, and auto-locks it like any other unlock.)

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "bitwarden": {
      "command": "node",
      "args": ["/path/to/BitwardenMCP/dist/index.js"]
    }
  }
}
```

### Try it without a vault

```bash
node dist/index.js --demo --policy examples/policy.yaml
```

### Approving from your phone (public mode with passkeys)

When the server runs on a VPS, or your MCP client can't show approval prompts (e.g. claude.ai on mobile), put the approval page behind HTTPS and sign in with a **passkey** instead of the per-run token link.

1. Point a DNS name at the server, e.g. `approve.example.com`, and run a TLS reverse proxy in front of the page. With Caddy (see `examples/Caddyfile`):

   ```
   approve.example.com {
       reverse_proxy 127.0.0.1:7391
   }
   ```

2. Set the public URL in `policy.yaml`. Its hostname becomes the passkey's relying party ID, so pick one you'll keep: changing it means enrolling again.

   ```yaml
   approval:
     channels: [elicitation, web]
     web:
       port: 7391
       public_url: https://approve.example.com
       passkeys:
         store: ~/.bitwarden-mcp/passkeys.json
         per_approval: true          # Face ID / fingerprint for every approval, not just sign-in
         session_idle_minutes: 15
         session_max_hours: 12
   ```

3. Start the server. With no passkey registered yet, it prints a **one-time enrollment link** to its log (stderr) only. Open it on your phone and tap *Create passkey*. The link stops working once a passkey is registered, or 30 minutes after the server started (restart for a new one).
4. From then on, open `https://approve.example.com`, sign in with the passkey, and approve or deny. With `per_approval: true` (the default), each approval asks for the passkey again, and that assertion is bound to that one request, so a stolen session cookie can't approve anything.

To add a passkey on another device, either use *Add another passkey* within 5 minutes of signing in, or restart with `--enroll-passkey` for a fresh one-time link. To remove one, delete its entry from `passkeys.json` and restart.

What public mode enforces: the `Host` and `Origin` headers must match `public_url` (so the page only works through your proxy), the token link is disabled, passkeys require user verification, challenges are single-use and expire in 2 minutes, sign-in locks for 15 minutes after 10 failures, cookies are `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`, sessions live in memory (a restart signs you out), and responses send HSTS. Keep the page bound to `127.0.0.1` (the default) when the proxy is on the same host; `0.0.0.0` is only accepted together with `public_url`, for proxies in another container.

## Unlocking and auto-lock

The vault is locked when the server starts and unlocks the first time a request needs it. Unlocking gives the agent nothing by itself: every item still goes through your scopes, so an `auto` scope (say, eBay) works with no prompt while `manual` and `deny` scopes stay gated.

| `vault.unlock` | Where the master password comes from | Good for |
|---|---|---|
| `prompt` (default) | You type it into the unlock page. If your MCP client supports URL prompts it opens the page for you; otherwise the server opens your browser and prints the link. In [public mode](#approving-from-your-phone-public-mode-with-passkeys) that's your passkey-protected page, so it works from your phone. The password goes from that page straight to the vault (`bw unlock`) and is never stored or shown to the agent. | Your own computer, or a server you reach in public mode |
| `password_file` | Read from a `chmod 600` file, or an encrypted systemd credential with `credential:NAME`, only at the moment of unlocking. With `unlock_approval: auto` re-unlocking is invisible; with `manual` you approve each unlock (in-chat, on the page, or by phone push). | A headless server or VPS |

Auto-lock:

- `idle_lock_minutes` (default 60): locks after that long with no vault use. `0` means it only locks when the server restarts.
- `max_unlocked_minutes` (default 0, off): a hard cap on one unlock, even when busy.
- Locking runs `bw lock` and drops the session key from memory, so the old key stops working (the file vault wipes its key).
- After a refused, failed or timed-out unlock, the server won't prompt again for `retry_cooldown_seconds`, so a looping agent can't spam you.

How secrets are handled:

- The session key lives only in the server's memory and in the environment of the `bw` processes it starts. It is never written to disk or logs. A `BW_SESSION` passed at startup is removed from the server's own environment straight away.
- The master password reaches `bw unlock` through that one process's environment (`--passwordenv`), never its command line, which other users can see in `ps`.
- Everything the server logs is scrubbed of the live session key, and `bw` output is never included in errors.

For a VPS, see [`examples/bitwarden-mcp.service`](examples/bitwarden-mcp.service): a systemd unit for remote mode with an encrypted credential for the master password, no core dumps and a read-only filesystem.

## Phone approvals

### Telegram (recommended)

1. Message [@BotFather](https://t.me/BotFather), send `/newbot`, and copy the token.
2. Open a chat with your new bot and press **Start**. Get your numeric user id from [@userinfobot](https://t.me/userinfobot).
3. In `policy.yaml`:
   ```yaml
   approval:
     channels: [elicitation, web]
     push: [telegram]
     telegram: { chat_id: 123456789 }
   ```
4. Start the server with `BWMCP_TELEGRAM_TOKEN=<token>` in its environment.

Requests arrive as messages with **Approve once / Approve 15 min / Deny** buttons. A press only counts if Telegram says it came from an allowed user (`allowed_user_ids`, default your `chat_id`) in that chat. Send `/grants` to list active timed approvals and `/revoke` to cancel them all. The server long-polls Telegram, so don't point a webhook at the same bot.

### ntfy

1. Install the ntfy app and subscribe to a topic with a long random name, e.g. `bwmcp-req-$(openssl rand -hex 12)`.
2. Pick a second random topic for the responses. You don't need to subscribe to it.
3. In `policy.yaml`:
   ```yaml
   approval:
     push: [ntfy]
     ntfy: { topic: bwmcp-req-..., response_topic: bwmcp-res-... }
   ```

Notifications carry **Approve / Approve 15 min / Deny** buttons. A press posts back to the response topic, which the server polls, with a one-time random value that only appears in that notification. On the public ntfy.sh server anyone who knows the request topic name can read it, so keep it secret, or self-host ntfy with access control and set `token_env`. Set `include_details: false` to keep item names and the agent's reason off the push server.

## Remote mode (claude.ai web, mobile and remote agents)

`bitwarden-mcp serve-http` serves MCP over **Streamable HTTP** at `/mcp`, protected by a built-in **OAuth 2.1** authorization server. Use it when the agent can't start a local process, for example Claude on the web or phone, which connects from Anthropic's cloud.

How access is granted:

1. Claude registers itself (dynamic client registration). Registering grants nothing.
2. Your browser opens the server's **consent page**. It shows the app's name and, in large type, the host the access will be sent to (`claude.ai` for the hosted apps). You pick which **identity** the connection acts as and enter your **owner passphrase**.
3. Claude gets an access token bound to this server's `/mcp` URL, with no automatic renewal by default. For renewal, register both `authorization_code` and `refresh_token` and request `bitwarden offline_access` at authorization and in any registration scope. The consent page shows the renewal limit. Existing clients registered for `bitwarden` alone must re-register to enable renewal. Every tool call still goes through the policy and approvals as usual, now limited to that identity's scopes.

**Identities** (`remote.identities`) map each OAuth connection to a slice of your policy: a list of scope names, `force_manual` (every credential or TOTP read needs fresh approval, with timed grants disabled) and `allow_writes`. Scopes an identity can't use act as `deny` for it, in place, so an item can't fall through to a later scope. Rate limits are kept per identity. Timed approvals apply only to the OAuth grant that received them. Omitting the entire identities list now gives the default owner no scopes. For each named identity, specify an explicit scope list (use `scopes: []` to start with no access). Omitting the scope list on a named identity allows all scopes. Reconnect after upgrading or changing the policy. Previously issued grants are invalidated on startup. The audit log records the identity and OAuth client on every entry.

**Remote approvals** require an independent channel. The server skips `elicitation` because the remote client controls its replies. Configure `web`, `telegram` or `ntfy` under `approval.channels`. You can also use `approval.push` to ask your phone in parallel. If no independent channel responds, the server denies the request. For a VPS, see [passkey setup](#approving-from-your-phone-public-mode-with-passkeys) and the second site in `examples/Caddyfile`.

Hardening built in:

- Won't start without a `remote:` section, a public HTTPS origin and an owner passphrase hash. Binds `127.0.0.1` by default. Put a TLS proxy in front ([`examples/Caddyfile`](examples/Caddyfile)).
- PKCE S256 required. Auth codes are single-use, live 60 seconds, and a wrong PKCE verifier burns the code.
- Tokens are opaque random strings, stored only as SHA-256 hashes, and checked against this server's resource URL (RFC 8707 audience). Tokens requested for another resource are refused.
- Refresh tokens rotate on every use. Presenting an old one again revokes the whole connection.
- Redirect URIs must be on `allowed_redirect_uris` (default: `https://claude.ai/api/mcp/auth_callback` and Claude Code's loopback callback).
- Consent page: strict CSP, no framing, same-origin posts only, Deny is the default button. 5 wrong passphrases in 15 minutes lock approvals for 15 minutes.
- MCP sessions are tied to the connection that opened them. Another valid token can't use the session id. Idle sessions close after 30 minutes.
- Host header is checked against `public_url` (DNS rebinding). Optional `allowed_client_ips` (e.g. Anthropic's `160.79.104.0/21` plus your own IPs).
- OAuth state (`~/.bitwarden-mcp/oauth-state.json`) is written with mode 600 and never holds a token in plaintext.

Setup on a VPS:

```bash
printf '%s' 'a long owner passphrase' | node dist/index.js hash-passphrase   # paste into remote.owner_passphrase_hash
# add the remote: section to policy.yaml (see examples/policy.yaml), then
node dist/index.js serve-http                                               # or use examples/bitwarden-mcp.service
```

On a VPS, set `vault.unlock: password_file` with an encrypted systemd credential (the example unit shows how) so the server can unlock and re-unlock without you. With `vault.unlock: prompt`, the unlock form appears on your passkey-protected approval page, and the server prints its link.

Then in Claude: **Settings → Connectors → Add custom connector**, URL `https://<your host>/mcp`. Claude Code: `claude mcp add --transport http bitwarden https://<your host>/mcp`.

Cut off every connection: `node dist/index.js revoke-grants` (add `--clients` to also forget registered clients). A running server picks this up on the next request.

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

Use the same real vault path for every process. Writers take a sibling `<vault>.lock` directory and fail fast on contention. Retry after the writer finishes. After a crash, stop all writers before inspecting any `.old-*` or `.rekey-*` siblings and restoring a missing vault from a verified copy. Remove the empty lock directory only when no writer remains. Restart unlocked clients after changing the password.

Each successful password rotation stores one encrypted snapshot under `<vault>/rotation-backup` using the **new** password. The next rotation replaces it. Purging an item removes its active copy from this snapshot too. To recover, stop all writers, copy the snapshot to a fresh private directory, and verify with `vault list --dir <copy>` before switching paths. Keep separate encrypted off-host backups for disk failure.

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

The file vault uses the same [unlocking and auto-lock](#unlocking-and-auto-lock) settings as the Bitwarden backend: it unlocks on first use (from the unlock page or `vault.password_file`) and locks after `idle_lock_minutes`.

## Security notes and limits

- Keep `policy.yaml` somewhere your agent **can't write**. The server reads it once at startup and never reloads it, but an agent that can edit it can still widen its scopes before the next start. The server warns you if the file is group- or world-writable.
- Approved secrets enter the model's context. Scopes, field limits and the bulk rule exist to keep that exposure as small as possible.
- An agent that controls your whole desktop could click the web approval page itself. Set a `pin_hash` to stop that, prefer the in-chat prompt, or use public mode with `per_approval` passkeys, which need your biometric or device PIN for each approval.
- In public mode, `passkeys.json` holds only public keys, but anyone who can write it can add their own passkey. Keep it with `policy.yaml`, outside anything the agent can write.
- Detailed phone notifications can include item names, hostnames, scope names and the agent’s reason. Keep sensitive information out of those fields. The server hides proposed usernames, full URLs, notes, passwords and TOTP seeds in push messages. Set `include_details: false` for a minimal notification.
- In remote mode the server holds an unlocked vault on a machine on the internet. Use a dedicated Unix user, the systemd hardening in `examples/bitwarden-mcp.service`, SSH keys only, and a firewall that exposes only 443 (and 80 for certificates).
- While unlocked, the server process holds a key to the whole vault. The policy is what limits what reaches the agent, so anyone who can read this process's memory (root, or your user on a machine without ptrace protection) has the vault. Auto-lock shortens that window.
- With `password_file`, anyone who can read that file has your master password. Prefer an encrypted systemd credential, and never put the file anywhere the agent can read.

## Roadmap

- Bitwarden SDK backend in place of the CLI

## Development

```bash
npm test                 # unit tests (vitest)
npm run typecheck
npm run test:integration # real bw CLI + Vaultwarden, see test/integration/README.md
```
