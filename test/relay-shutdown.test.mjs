// Relay shutdown. server.close() alone waits for every open connection: a long-poll
// holds its request up to 25 s and a keep-alive client holds its socket after that, so
// a SIGTERM used to take about 70 s. shutdown() answers every waiting long-poll with
// what it has, then closes the connections, forcing any left after a short grace.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { Agent, request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { createRelayServer } from "../src/relay/server.mjs";

const RELAY_BIN = new URL("../bin/relay.mjs", import.meta.url).pathname;
const SESSION_ID = "44444444-4444-4444-8444-444444444444";

async function temporaryDirectory(t) {
  const directory = await mkdtemp(join(tmpdir(), "handshake-relay-shutdown-"));
  t.after(() => rm(directory, { force: true, recursive: true }));
  return directory;
}

function keepAliveAgent(t) {
  const agent = new Agent({ keepAlive: true });
  t.after(() => agent.destroy());
  return agent;
}

function send(agent, port, method, path, body) {
  return new Promise((resolve, reject) => {
    const req = request(
      { agent, host: "127.0.0.1", port, method, path, headers: { "content-type": "application/json" } },
      (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => {
          text += chunk;
        });
        res.on("end", () => resolve({ status: res.statusCode, body: JSON.parse(text) }));
        res.on("error", reject);
      },
    );
    req.on("error", reject);
    req.end(body === undefined ? undefined : JSON.stringify(body));
  });
}

async function createSession(agent, port) {
  const created = await send(agent, port, "POST", "/v1/sessions", {
    sessionId: SESSION_ID,
    discovery: { sessionId: SESSION_ID },
  });
  assert.equal(created.status, 201, JSON.stringify(created.body));
}

const LONG_POLL = `/v1/sessions/${SESSION_ID}/messages?after=0&waitMs=25000`;

test("shutdown answers a waiting long-poll and closes a keep-alive connection promptly", async (t) => {
  const server = await createRelayServer({ stateDir: await temporaryDirectory(t) });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  t.after(() => {
    if (server.listening) server.close();
    server.closeAllConnections();
  });
  const { port } = server.address();
  const agent = keepAliveAgent(t);
  await createSession(agent, port);

  const poll = send(agent, port, "GET", LONG_POLL);
  await new Promise((resolve) => setTimeout(resolve, 100));

  const startedAt = Date.now();
  await server.shutdown();
  assert.ok(Date.now() - startedAt < 3000, `shutdown took ${Date.now() - startedAt} ms`);
  assert.equal(server.listening, false);
  assert.deepEqual(await poll, { status: 200, body: { ok: true, messages: [] } });
});

test("SIGTERM stops bin/relay.mjs within 3 s while a keep-alive client is long-polling", async (t) => {
  const stateDir = await temporaryDirectory(t);
  const child = spawn(process.execPath, [RELAY_BIN, "--port", "0", "--state", stateDir], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  t.after(() => child.kill("SIGKILL"));
  const exited = new Promise((resolve) => child.once("exit", (code, signal) => resolve({ code, signal })));
  let stdout = "";
  child.stdout.setEncoding("utf8");
  const port = await new Promise((resolve, reject) => {
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
      const match = stdout.match(/listening on http:\/\/127\.0\.0\.1:(\d+)/);
      if (match) resolve(Number(match[1]));
    });
    child.once("exit", () => reject(new Error(`relay exited before it was ready: ${stdout}`)));
  });
  const agent = keepAliveAgent(t);
  await createSession(agent, port);

  const poll = send(agent, port, "GET", LONG_POLL);
  await new Promise((resolve) => setTimeout(resolve, 100));

  const startedAt = Date.now();
  child.kill("SIGTERM");
  const outcome = await Promise.race([
    exited,
    new Promise((resolve) => setTimeout(() => resolve("still running"), 3000)),
  ]);
  assert.deepEqual(outcome, { code: 0, signal: null }, `after ${Date.now() - startedAt} ms`);
  assert.deepEqual(await poll, { status: 200, body: { ok: true, messages: [] } });
});
