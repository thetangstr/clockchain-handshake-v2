# clockchain-local-adapter

The pre-installed local half of the Clockchain agent handshake.

The hosted coordinator (`https://mcp.clockchain.network/next/handshake/mcp`, a
stateless streamable-HTTP MCP endpoint, no auth) issues `localAction` objects
inside tool responses. Each `localAction` carries helper steps — init, policy,
inspect, register, sign, verify-certificate — that must execute **locally**:
the session private key never leaves the machine and the server never signs.

The portable fallback asks the agent to download the pinned helper `.cjs` and
run a multi-KB `node --eval '<bootstrap>' …` command. Safety-conscious agent
runtimes correctly refuse runtime download-and-execute even though the bytes
are digest-pinned. The adapter removes that path: install it once, and every
local action becomes a single zero-input MCP tool call.

## Install

Use Node.js 24.x. In an operator-controlled install directory, select the exact package once:

```sh
npm install --package-lock-only --save-exact --ignore-scripts @d4d.group/local-adapter@2.1.11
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

From a checkout (or any unpacked copy of the package):

```bash
node <path>/index.mjs          # bundled package layout: assets/ beside index.mjs
node bin/clockchain-local-adapter.mjs   # repo layout
```

Requires Node 24.x (the pinned helper refuses under any other major — see
the prerequisite above). The asset directory can be overridden with
`CLOCKCHAIN_LOCAL_ADAPTER_ASSETS` (a directory containing `pin.json`,
`manifest.json`, and `clockchain-agent-handshake.cjs`), the upstream
endpoint with `CLOCKCHAIN_LOCAL_ADAPTER_ENDPOINT` (used by tests), and the
Node executable that runs the pinned helper with
`CLOCKCHAIN_LOCAL_ADAPTER_NODE` (defaults to `process.execPath`; needed
only for single-file compiled builds, where `process.execPath` is the
adapter binary itself).

## Upgrading

Pin the replacement version and review its integrity before updating the locked installation. Restart the adapter with the operator's approved terms.

## Single-file binaries (experimental)

`npm run local-adapter:bin:build` (or
`node scripts/build-local-adapter-binaries.mjs [target …]`) compiles the
verified npm bundle into a standalone executable via `bun build --compile`
into `dist/bin-local-adapter/`, alongside a shared `assets/` directory that
must ship beside the binary — the adapter resolves `assets/` relative to
its own executable path (and `CLOCKCHAIN_LOCAL_ADAPTER_ASSETS` still wins).
Proxying and staging work fully; `authorize_local_action` still requires a
real Node >=24 for the pinned helper spawn, pointed at via
`CLOCKCHAIN_LOCAL_ADAPTER_NODE`.

## What it does

- **Proxies** `initialize`, `tools/list`, and `tools/call` to the hosted
  coordinator over streamable HTTP (plain JSON or SSE `event: message` frames).
  Upstream `result`/`error` payloads pass through verbatim; `tools/list` gets
  one extra tool appended.
- **Stages** each `helperStep`/`helperSteps` it observes in proxied tool
  responses, after validating: exact key set, the fixed `approvalTool`
  literal, `sha256(shellCommand)` and byte length, the verified prefix
  (`VERIFIED_HELPER_BOOTSTRAP` + the pinned `manifestDigest`), the strict
  `<op> --state-dir "${TMPDIR%/}/.clockchain/handshakes/<uuid>/<role>"` suffix
  grammar, operation/role/sessionId agreement between the fields and the
  suffix, the payload-required/payload-forbidden rule per operation, and the
  payload binds (local policy validation; signing-request and
  certificate-verification schema, `helperVersion`, role, sessionId, and the
  `externalBusinessActionPerformed === false` flag). Anything else fails
  closed with a generic refusal.
- **Executes** one staged step per `authorize_local_action` call: re-reads and
  re-verifies the pinned asset bytes at call time, creates the role state
  directory under the resolved `TMPDIR` with mode `0700`, spawns
  `node --input-type=commonjs --eval '<bootstrap>' <manifestDigest>
  <abs manifest> <abs helper> <op> --state-dir <abs dir>
  [--payload-base64url <enc>]` with a 120s bound, and returns the helper's
  validated `clockchain.agent-handshake-cli-result/v1` line. On helper
  failure only the stderr error code crosses the boundary.

## Trust model

- The private key is generated and used only inside the local helper; the
  coordinator never receives it and never signs.
- Integrity is a SHA-256 pin chain enforced twice: at startup
  (`pin.json` → manifest bytes → helper bytes, all under the exact release
  schema with canonical-byte equality) and again inside the spawned child by
  the verified bootstrap. A mismatch anywhere exits `86` /
  `ADAPTER_ASSET_VERIFICATION_FAILED` before serving or executing.
- The staged queue is FIFO, capped at 64 entries, and drops entries older than
  20 minutes at execution time. `authorize_local_action` takes zero arguments —
  no command, path, digest, or payload ever crosses the model boundary.
- Every refusal is the same generic
  `Clockchain local adapter refused the action.`; the adapter never reports
  which check failed. The single exception is a structurally valid step
  pinned to a different release digest, which gets the upgrade-directed
  refusal described in Upgrading — still fail-closed, but actionable.

## Why not the shellCommand fallback

The `shellCommand` text remains in responses for compatibility clients, but
with the adapter installed the model should never transcribe it: the staged
step it executes is the same digest-bound command, validated locally, with the
payload bytes taken from the validated envelope — not from model output.
