#!/usr/bin/env node

import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

import { freshAgentFailureStage, resolveFreshClientAuth, runFreshAgentHandshake } from "../src/testing/fresh-agent-client.mjs";
import { monitorSession } from "../src/testing/fresh-agent-monitor.mjs";

const execFileAsync = promisify(execFile);
const SAFE_ERROR = "Fresh agent compatibility check failed safely.\n";

function value(name) {
  const result = process.env[name];
  if (typeof result !== "string" || result.length === 0) throw new Error("invalid");
  return result;
}

function roots(name) {
  return process.env[name]?.split(",") ?? [];
}

async function configureClient({ command, env, room }) {
  const { stdout } = await execFileAsync(command.file, command.args, {
    env,
    cwd: room.workspace,
    maxBuffer: 64 * 1024,
    timeout: 30_000,
    windowsHide: true,
  });
  if (command.args[0] === "auth" && JSON.parse(stdout).loggedIn !== true) throw new Error("invalid");
}

// The monitor URL must be a session-scoped relay template such as
// <base>/v1/sessions/{sessionId}/snapshot. The auth-protected research proxy
// cannot serve anonymous canary polling, and any endpoint that cannot also
// provide the signed result envelope cannot produce a certificateDigest in
// the trusted-proof domain — so non-template URLs fail closed.
function monitor({ sessionId }) {
  return monitorSession({
    endpoint: value("CLOCKCHAIN_RESEARCH_MONITOR_URL"),
    sessionId,
  });
}

async function main() {
  const prompts = JSON.parse(await readFile(new URL("../test/fixtures/fresh-agent/prompts.json", import.meta.url), "utf8"));
  const clients = {
    initiator: process.env.CLOCKCHAIN_INITIATOR_CLIENT ?? "codex",
    responder: process.env.CLOCKCHAIN_RESPONDER_CLIENT ?? "claude",
  };
  const initiator = resolveFreshClientAuth(clients.initiator, process.env);
  const responder = resolveFreshClientAuth(clients.responder, process.env);
  const ownsParent = process.env.CLOCKCHAIN_FRESH_AGENT_PARENT === undefined;
  const parent = process.env.CLOCKCHAIN_FRESH_AGENT_PARENT ?? await mkdtemp(join(tmpdir(), "clockchain-fresh-agent-"));
  try {
    const evidence = await runFreshAgentHandshake({
      clients,
      configureClient,
      modelEnvironment: {
        initiator: initiator.credentials,
        responder: responder.credentials,
      },
      loginProfiles: { initiator: initiator.loginProfile, responder: responder.loginProfile },
      monitor,
      parent,
      prompts: { initiator: prompts.initiator, responder: prompts.responder },
      release: {
        mcp: {
          manifestDigest: process.env.CLOCKCHAIN_MCP_RELEASE_MANIFEST_DIGEST,
          hostRoots: roots("CLOCKCHAIN_MCP_HOST_ROOT_FINGERPRINTS"),
        },
        research: {
          manifestDigest: process.env.CLOCKCHAIN_RESEARCH_RELEASE_MANIFEST_DIGEST,
          hostRoots: roots("CLOCKCHAIN_RESEARCH_HOST_ROOT_FINGERPRINTS"),
        },
      },
    });
    process.stdout.write(`${JSON.stringify(evidence)}\n`);
  } finally {
    if (ownsParent) await rm(parent, { recursive: true, force: true });
  }
}

// The stage code names where the run stopped from a fixed list; errors raised here,
// before the run starts (prompts, environment), are "script-setup".
main().catch((error) => {
  process.stderr.write(SAFE_ERROR);
  process.stderr.write(`stage: ${freshAgentFailureStage(error) ?? "script-setup"}\n`);
  process.exitCode = 1;
});
