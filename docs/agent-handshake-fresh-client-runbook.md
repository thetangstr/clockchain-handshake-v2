# Fresh Codex + Claude Code Handshake Canary

The canary runs the production handshake in two fresh client workspaces and checks both agents’ local certificate proofs against the relay. By default each client also receives an empty home and an API key. An optional mode uses the installed clients’ existing logins.

## Public endpoint

Both clients connect to the same dedicated eight-tool endpoint:

`https://mcp.clockchain.network/handshake/mcp`

The canary supplies both MCP entries at launch. Codex receives per-invocation TOML configuration through `--config`; Claude receives `--strict-mcp-config --mcp-config`. Neither client needs a saved MCP registration. This avoids the unrelated OAuth sign-in offered by `codex mcp add --url` on this domain.

The endpoint instructions provide the pinned helper manifest URL, the SHA-256 of the exact manifest bytes, supported operations, and protocol loop. For today's Apple-device path, the fresh client needs Node.js 24. Before either model starts, the harness fetches `manifest.json` and `clockchain-agent-handshake.cjs` from the pinned release prefix over HTTPS, verifies the manifest bytes against the agreed digest, verifies the helper bytes against the digest inside that verified manifest, and writes both files into each role's disposable workspace; a fetch or digest failure aborts the run before any client launches. The harness also installs a per-role adapter in each workspace: when a model-visible `localAction` carries a helper step, the harness retains a signed bound-action record privately and the model calls only the fixed zero-input MCP tool `authorize_local_action` exposed by a per-role `clockchain-local-adapter` stdio server configured alongside `clockchain-handshake`. The recorder stages each signed action privately and exposes at most one pending envelope at a time; the server discovers that action internally, re-verifies the retained envelope, manifest, and helper digests, creates the role state directory under the workspace `TMPDIR`, runs the exact verified helper command, and returns only the validated helper result; each staged action authorizes exactly one execution and the next queued action becomes pending only after the previous completion is accepted. Claude receives no Bash grant of any form — real CLI preflight evidence proved that even an exact `Bash(command)` grant permits `;`/`&&`/`|` suffixes — and cannot invoke the helper directly. The local helper creates the role key, commits the exact local policy, registers a fresh ERC-8004 identity when the Initiator requires it, signs only policy-approved bytes, and verifies the final host certificate. The MCP server never receives a private key.

## Preflight

The canary remains disabled until all four values below agree with the independently published checksum-pinned helper release and the production host root:

- `CLOCKCHAIN_MCP_RELEASE_MANIFEST_DIGEST`
- `CLOCKCHAIN_RESEARCH_RELEASE_MANIFEST_DIGEST`
- `CLOCKCHAIN_MCP_HOST_ROOT_FINGERPRINTS`
- `CLOCKCHAIN_RESEARCH_HOST_ROOT_FINGERPRINTS`

Set `CLOCKCHAIN_RESEARCH_MONITOR_URL` to a session-scoped relay template — for the production relay, `http://44.249.47.220:8080/v1/sessions/{sessionId}/snapshot`. Any other value fails closed: only the session-scoped relay endpoints can provide the signed result envelope the monitor needs to bind its certificate digest to the trusted local terminal proof. The auth-protected research proxy serves only the coordinator's current session and reports the envelope-domain digest, so it is not a valid canary monitor source. The monitor polls the session snapshot, the signed result envelope, and the run history; it requires the exact session, a VERIFIED checker, a VERIFIED certificate, null failure, all three receipt anchors, a matching CERTIFIED/VERIFIED run record, and an envelope whose digest equals the snapshot certificate digest before returning `CERTIFIED` chronology and the result-object certificate digest, which must equal the digest both clients proved locally. For the default cross-client run, set both `OPENAI_API_KEY` and `ANTHROPIC_API_KEY`. The harness passes each key to its corresponding client and scans retained proof for the supplied values.

Before starting either fresh client, verify `node --version` reports Node 24. On this demo Mac, the isolated runtime is `/opt/homebrew/opt/node@24/bin/node`; launch the canary with `/opt/homebrew/opt/node@24/bin` first in `PATH`. No Apple Developer account, notarization credential, npm login, plugin, or repository checkout is required for this Apple-device demo path.

A failure at `release-agreement:manifest-digest` means the two published digests are missing, malformed or disagree. A failure at `release-agreement:host-roots` means the published root lists are invalid or disagree. Both gates run before any client launch or coordinator call.

## Run

```bash
node scripts/run-fresh-agent-handshake.mjs
```

To use existing CLI logins, set `CLOCKCHAIN_FRESH_AGENT_AUTH=cli-login`. The harness uses the standard `CODEX_HOME` and `CLAUDE_CONFIG_DIR` to locate the selected profiles, defaulting to `~/.codex` and `~/.claude`. Run this from the OS account that signed in:

```bash
CLOCKCHAIN_FRESH_AGENT_AUTH=cli-login node scripts/run-fresh-agent-handshake.mjs
```

The harness checks each CLI’s login status before starting a model and reports `client-auth:codex` or `client-auth:claude` if authentication fails. Each CLI manages its own credentials. Both roles use separate temporary workspaces, caches and signing state. Native login mode retains the existing login profiles, including CLI-managed caches, snapshots and account metadata. Codex ignores user configuration, disables the shell, apps, plugins, hooks and memories, and uses a read-only sandbox. Codex also suppresses the skills catalog and refuses a selected home containing global `AGENTS.md` or `AGENTS.override.md`, which the CLI would inject into the model prompt. Use a separately signed-in profile without those instructions. Claude uses restricted mode, disables hooks, memory and personal instruction files, and allows only the nine named MCP tools.

By default Codex is the Initiator and Claude Code is the Responder. Reverse them with:

```bash
CLOCKCHAIN_INITIATOR_CLIENT=claude CLOCKCHAIN_RESPONDER_CLIENT=codex node scripts/run-fresh-agent-handshake.mjs
```

The automated canary starts the Initiator first, reads the actual single-use Responder invitation from the structured MCP tool event in memory, and only then starts the Responder. The invitation is sent to the Responder over stdin, never a process argument, and is included in the retained-evidence secret scan. In the two-person stakeholder demonstration, the Initiator shows that same invitation and the first person copies only it into the second person's fresh client. The Initiator role capability is never copied.

## Required terminal proof

Success requires both clients to report the same session and certificate digest, distinct addresses, policies, and ERC-8004 agent ids, three receipt ids, `certificateVerified: true`, and `externalBusinessActionPerformed: false`. The relay monitor must independently reach `CERTIFIED` for that exact session, and its certificate digest — taken from the validated signed result envelope — must equal the digest both clients proved locally; relay visibility can confirm but never establish success.

The retained JSON contains only public evidence. The harness removes its disposable workspaces, helper state, local keys and transient client data on success and failure. Native login profiles stay in place.

## Known Codex boundary

In the default API-key mode, Codex `workspace-write` isolates the fresh workspace but does not promise literal per-command pattern enforcement. The helper itself therefore accepts only six fixed operations, exact base64url payloads, a descendant state directory, an immutable release URL, and digest verification. This limitation is recorded; it is not represented as a stronger sandbox guarantee.

## Known Claude boundary

The current Claude CLI disables native login access under `--bare`, and `--safe-mode` disables the required MCP servers. The canary uses `--strict-mcp-config`, `--setting-sources ""`, `--disable-slash-commands` and `--no-session-persistence`. In API-key mode the client also gets an empty home. Native login mode uses the OS home and account identity so Claude can resolve the selected profile.
