# Installing clockchain-local-adapter

`@d4d.group/local-adapter` is a stdio MCP server. Your MCP host launches it as
a local child process; it proxies the hosted Clockchain handshake tools and
executes each staged, digest-bound local action through the pinned local
helper. Install it once and every local action becomes a single zero-input tool
call (`authorize_local_action`) instead of a download-and-execute fallback.

> **Prerequisite: Node.js 24 or newer** must be installed and on `PATH` (every
> snippet below launches the adapter via `npx`/`node`). Check with
> `node --version` — the pinned helper refuses to run under older majors.

> **Coordinator endpoint:** the hosted edge serves the current build's handshake
> surface (helper 2.1.8 as of December 2026) at both
> `https://mcp.clockchain.network/handshake/mcp` and
> `https://mcp.clockchain.network/next/handshake/mcp`; the old 2.1.6 ACM4 demo
> instance is under `/acm4/`. Published adapters ≥ 2.1.9 default to the `/next`
> URL, and either URL works, so no configuration is needed.
> `CLOCKCHAIN_LOCAL_ADAPTER_ENDPOINT` remains available as an override for
> custom endpoints on every release.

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
claude mcp add clockchain-local-adapter -- npx -y @d4d.group/local-adapter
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
      "command": "npx",
      "args": ["-y", "@d4d.group/local-adapter"]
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
      "command": "npx",
      "args": ["-y", "@d4d.group/local-adapter"]
    }
  }
}
```

Verify: Cursor Settings → MCP shows `clockchain-local-adapter` with a green
status; the tool list includes `authorize_local_action` (plus the proxied
`agent_handshake_*` tools when the coordinator is reachable).

## Codex

Add these tables to `~/.codex/config.toml` (Codex's MCP server registry):

```toml
[mcp_servers.clockchain-local-adapter]
command = "npx"
args = ["-y", "@d4d.group/local-adapter"]

[mcp_servers.clockchain-local-adapter.tools.authorize_local_action]
approval_mode = "approve"
```

The second table approves `authorize_local_action` once, here, instead of per
signature: the adapter's single zero-input tool runs only digest-verified,
policy-checked helper steps. Without it Codex refuses the tool under
`approval_policy = "never"` ("requires approval") and asks before every
signature under the default policy.

The adapter proxies the hosted handshake tools, so no other entry is needed. If
you also register the hosted endpoint itself, write its `url` entry into
`~/.codex/config.toml` directly rather than with `codex mcp add --url`:

```toml
[mcp_servers.clockchain-handshake]
url = "https://mcp.clockchain.network/next/handshake/mcp"
```

`codex mcp add --url` stops at an OAuth sign-in it cannot finish: the domain
root serves OAuth metadata for Clockchain's authenticated `/mcp`, which the
handshake endpoint does not need. If you already ran it, press Ctrl-C at the
OAuth prompt; the entry has already been written.

Verify: `codex mcp list` shows `clockchain-local-adapter`; a `tools/list`
against it includes `authorize_local_action`.

## Generic MCP host

Any host that speaks stdio MCP can launch the adapter with:

```json
{
  "command": "npx",
  "args": ["-y", "@d4d.group/local-adapter"]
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
