# Installing clockchain-local-adapter

`@d4d.group/local-adapter` is a stdio MCP server. Your MCP host launches it as
a local child process; it proxies the hosted Clockchain handshake tools and
executes each staged, digest-bound local action through the pinned local
helper. Install it once and every local action becomes a single zero-input tool
call (`authorize_local_action`) instead of a download-and-execute fallback.

Use Node.js 24.x. In an operator-controlled install directory, select the exact package once:

```sh
npm install --package-lock-only --save-exact --ignore-scripts @d4d.group/local-adapter@2.1.12
```

Review the lockfile's package version and SHA-512 integrity against the approved release and retain that lockfile. Install with `npm ci --ignore-scripts` and configure your client to run `/absolute/install/node_modules/.bin/clockchain-local-adapter`. Use this adapter for every Handshake call.

Before launching the agent, set `CLOCKCHAIN_APPROVED_TERMS_FILE` in the adapter's trusted environment to an absolute path containing the operator-approved role and exact terms. Keep the file and its parent directory outside the agent's writable workspace. The adapter snapshots it at startup. A different authorization requires an operator-prepared file and a new adapter process.

```json
{
  "role": "initiator",
  "terms": {
    "reference": "NS-1847",
    "statement": "Approve this test handshake.",
    "validForSeconds": "90",
    "identityPolicy": {"erc8004":"required_fresh","chainId":"eip155:11155111","registryAddress":"0x8004a818bfb912233c491871b3d84c89a494bd9e"}
  }
}
```

Set the responder's role to `responder` and independently approve its exact terms. For private invitation delivery, supply an absolute `CLOCKCHAIN_RESPONDER_INVITATION_FILE` in that role's environment, readable only to the operator and adapter (POSIX mode 0600). Use the literal `operator-supplied` for the invitation argument. Before claiming, the adapter previews the terms through `agent_handshake_status` and compares them to the local approval. Treat the invitation and role credentials as secrets.

## Why this is safe

The adapter holds digest-pinned release assets — `pin.json`, `manifest.json`,
and the `clockchain-agent-handshake.cjs` helper — installed once at install
time and shipped inside the package, so nothing executable is ever fetched at
runtime. It re-verifies the full pin chain (manifest digest + helper digest +
version + host roots) at startup and again on every tool call, and the spawned
helper bootstrap re-checks both digests inside the child process. Your session
private key is generated and used only inside that local helper — keys never
leave the machine and the public coordinator never signs. Any mismatch, at any
gate, refuses closed with a generic error before anything executes.

## Claude Code CLI

Registers the server in your Claude Code MCP configuration so every session
can reach the handshake tools plus `authorize_local_action`.

```bash
claude mcp add -e CLOCKCHAIN_APPROVED_TERMS_FILE=/absolute/operator/terms.json clockchain-local-adapter -- /absolute/install/node_modules/.bin/clockchain-local-adapter
```

Verify: `claude mcp list` shows `clockchain-local-adapter`. Inside a session,
`tools/list` (or `/mcp`) should expose
`mcp__clockchain-local-adapter__authorize_local_action`.

## Claude Desktop

Merge this block into the `mcpServers` object in
`claude_desktop_config.json`:

- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "clockchain-local-adapter": {
      "command": "/absolute/install/node_modules/.bin/clockchain-local-adapter",
      "env": {"CLOCKCHAIN_APPROVED_TERMS_FILE": "/absolute/operator/terms.json"}
    }
  }
}
```

No config editing alternative: install `dist/clockchain-local-adapter.mcpb`
(the DXT bundle produced by `node scripts/build-local-adapter-mcpb.mjs`) by
double-clicking it or via Claude Desktop → Settings → Extensions. It runs the
same pinned bytes from `server/` inside the bundle.

Verify: restart Claude Desktop, then Settings → Developer shows
`clockchain-local-adapter` running; its tool list includes
`authorize_local_action`.

## Cursor

Add the server to `~/.cursor/mcp.json` (global) or a project's
`.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "clockchain-local-adapter": {
      "command": "/absolute/install/node_modules/.bin/clockchain-local-adapter",
      "env": {"CLOCKCHAIN_APPROVED_TERMS_FILE": "/absolute/operator/terms.json"}
    }
  }
}
```

Verify: Cursor Settings → MCP shows `clockchain-local-adapter` with a green
status; the tool list includes `authorize_local_action` (plus the proxied
`agent_handshake_*` tools when the coordinator is reachable).

## Codex

Add an `[mcp_servers.*]` table to `~/.codex/config.toml` (Codex's MCP server
registry):

```toml
[mcp_servers.clockchain-local-adapter]
command = "/absolute/install/node_modules/.bin/clockchain-local-adapter"
env = { CLOCKCHAIN_APPROVED_TERMS_FILE = "/absolute/operator/terms.json" }

[mcp_servers.clockchain-local-adapter.tools.authorize_local_action]
approval_mode = "approve"
```

Verify: `codex mcp list` shows `clockchain-local-adapter`; a `tools/list`
against it includes `authorize_local_action`.

## Generic MCP host

Any host that speaks stdio MCP can launch the adapter with:

```json
{
  "command": "/absolute/install/node_modules/.bin/clockchain-local-adapter",
  "env": {"CLOCKCHAIN_APPROVED_TERMS_FILE": "/absolute/operator/terms.json"}
}
```

(or `node /path/to/index.mjs` for an unpacked package — `assets/` must sit
beside `index.mjs`).

Verify: send `initialize` then `tools/list` on the stdio JSON-RPC stream; the
response lists `authorize_local_action` even when the upstream coordinator is
unreachable. Environment overrides: `CLOCKCHAIN_LOCAL_ADAPTER_ASSETS`
(alternate pinned-asset directory) and `CLOCKCHAIN_LOCAL_ADAPTER_ENDPOINT`
(upstream coordinator URL, must be `https://`).

## Troubleshooting

- Server exits immediately with code 86 / `ADAPTER_ASSET_VERIFICATION_FAILED`:
  the pinned assets failed verification — reinstall the package rather than
  editing files under `assets/`.
- `clockchain-local-adapter requires Node 24.x` warning: upgrade Node; the
  helper will refuse to execute under other majors.
