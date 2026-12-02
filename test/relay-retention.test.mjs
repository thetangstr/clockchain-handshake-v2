// Session retention. The relay used to load every journal it had ever written at start
// and keep every session in memory forever; on the production box that reached Node's
// heap limit and the kernel killed it (2026-11-14, 2026-12-02). With retentionMs set,
// sessions idle longer than that are neither loaded at start nor kept in memory. Their
// journals stay on disk, and their ids can never be registered again.
import assert from "node:assert/strict";
import { access, appendFile, mkdtemp, rm, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { createRelayServer } from "../src/relay/server.mjs";

const DAY_MS = 24 * 60 * 60 * 1000;
const RETENTION_MS = 14 * DAY_MS;

async function temporaryDirectory(t) {
  const directory = await mkdtemp(join(tmpdir(), "handshake-relay-retention-"));
  t.after(() => rm(directory, { force: true, recursive: true }));
  return directory;
}

async function start(t, stateDir, options = {}) {
  const server = await createRelayServer({ stateDir, ...options });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  t.after(() => (server.listening ? new Promise((resolve) => server.close(resolve)) : undefined));
  return { server, baseUrl: `http://127.0.0.1:${server.address().port}` };
}

async function stop(server) {
  await new Promise((resolve) => server.close(resolve));
}

async function createSession(baseUrl, sessionId) {
  const response = await fetch(`${baseUrl}/v1/sessions`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ sessionId, discovery: { sessionId } }),
  });
  return { status: response.status, body: await response.json() };
}

async function discoveryStatus(baseUrl, sessionId) {
  return (await fetch(`${baseUrl}/v1/discovery/${sessionId}`)).status;
}

const OLD = "11111111-1111-4111-8111-111111111111";
const NEW = "22222222-2222-4222-8222-222222222222";
const NEWEST = "33333333-3333-4333-8333-333333333333";

async function ageJournal(stateDir, sessionId, ageMs) {
  const when = new Date(Date.now() - ageMs);
  await utimes(join(stateDir, `${sessionId}.jsonl`), when, when);
}

test("at start, journals idle longer than the retention are not loaded but stay on disk", async (t) => {
  const stateDir = await temporaryDirectory(t);
  const first = await start(t, stateDir);
  assert.equal((await createSession(first.baseUrl, OLD)).status, 201);
  assert.equal((await createSession(first.baseUrl, NEW)).status, 201);
  await stop(first.server);
  await ageJournal(stateDir, OLD, RETENTION_MS + DAY_MS);

  const second = await start(t, stateDir, { retentionMs: RETENTION_MS });
  assert.equal(await discoveryStatus(second.baseUrl, OLD), 404);
  assert.equal(await discoveryStatus(second.baseUrl, NEW), 200);
  await access(join(stateDir, `${OLD}.jsonl`));
});

test("without a retention every journal still loads, as before", async (t) => {
  const stateDir = await temporaryDirectory(t);
  const first = await start(t, stateDir);
  await createSession(first.baseUrl, OLD);
  await stop(first.server);
  await ageJournal(stateDir, OLD, 400 * DAY_MS);

  const second = await start(t, stateDir);
  assert.equal(await discoveryStatus(second.baseUrl, OLD), 200);
});

test("an id whose journal is on disk cannot be registered again, loaded or not", async (t) => {
  const stateDir = await temporaryDirectory(t);
  const first = await start(t, stateDir);
  await createSession(first.baseUrl, OLD);
  await stop(first.server);
  await ageJournal(stateDir, OLD, RETENTION_MS + DAY_MS);

  const second = await start(t, stateDir, { retentionMs: RETENTION_MS });
  const again = await createSession(second.baseUrl, OLD);
  assert.equal(again.status, 409);
  assert.equal(again.body.error, "SESSION_EXISTS");
});

test("while running, idle sessions leave memory, but the current session stays", async (t) => {
  const stateDir = await temporaryDirectory(t);
  let nowMs = Date.now();
  const relay = await start(t, stateDir, { retentionMs: RETENTION_MS, now: () => nowMs });
  await createSession(relay.baseUrl, OLD);
  await createSession(relay.baseUrl, NEWEST);

  nowMs += RETENTION_MS + DAY_MS;
  // Any request runs the sweep once it is due; this one is for a session it keeps.
  const current = await (await fetch(`${relay.baseUrl}/v1/discovery/current`)).json();
  assert.equal(current.sessionId, NEWEST);

  assert.equal(await discoveryStatus(relay.baseUrl, OLD), 404);
  assert.equal(await discoveryStatus(relay.baseUrl, NEWEST), 200);
  await access(join(stateDir, `${OLD}.jsonl`));
});

test("a session in use is not swept: reading it counts as activity", async (t) => {
  const stateDir = await temporaryDirectory(t);
  let nowMs = Date.now();
  const relay = await start(t, stateDir, { retentionMs: RETENTION_MS, now: () => nowMs });
  await createSession(relay.baseUrl, OLD);
  await createSession(relay.baseUrl, NEWEST);

  nowMs += RETENTION_MS - DAY_MS;
  assert.equal(await discoveryStatus(relay.baseUrl, OLD), 200);
  nowMs += 2 * DAY_MS;
  assert.equal(await discoveryStatus(relay.baseUrl, OLD), 200);
});

test("after a long quiet spell, a restart still loads the newest journal, so current survives", async (t) => {
  const stateDir = await temporaryDirectory(t);
  const first = await start(t, stateDir);
  await createSession(first.baseUrl, OLD);
  await createSession(first.baseUrl, NEWEST);
  await stop(first.server);
  await ageJournal(stateDir, OLD, RETENTION_MS + 2 * DAY_MS);
  await ageJournal(stateDir, NEWEST, RETENTION_MS + DAY_MS);

  const second = await start(t, stateDir, { retentionMs: RETENTION_MS });
  const current = await (await fetch(`${second.baseUrl}/v1/discovery/current`)).json();
  assert.equal(current.sessionId, NEWEST);
  assert.equal(await discoveryStatus(second.baseUrl, OLD), 404);
});

test("an empty journal left by a failed create does not block the retry", async (t) => {
  const stateDir = await temporaryDirectory(t);
  let failNext = true;
  // Like appendFile on ENOSPC/EIO: the file is created, then the write fails.
  const appendJournal = async (journalPath, line) => {
    if (failNext) {
      failNext = false;
      await writeFile(journalPath, "");
      throw Object.assign(new Error("no space left on device"), { code: "ENOSPC" });
    }
    await appendFile(journalPath, line, "utf8");
  };
  const relay = await start(t, stateDir, { retentionMs: RETENTION_MS, appendJournal });
  assert.equal((await createSession(relay.baseUrl, NEW)).status, 500);
  assert.equal((await createSession(relay.baseUrl, NEW)).status, 201);
  assert.equal(await discoveryStatus(relay.baseUrl, NEW), 200);
});

test("a session swept while running cannot be registered again", async (t) => {
  const stateDir = await temporaryDirectory(t);
  let nowMs = Date.now();
  const relay = await start(t, stateDir, { retentionMs: RETENTION_MS, now: () => nowMs });
  await createSession(relay.baseUrl, OLD);
  await createSession(relay.baseUrl, NEWEST);
  nowMs += RETENTION_MS + DAY_MS;
  assert.equal(await discoveryStatus(relay.baseUrl, OLD), 404);
  const again = await createSession(relay.baseUrl, OLD);
  assert.equal(again.status, 409);
  assert.equal(again.body.error, "SESSION_EXISTS");
});
