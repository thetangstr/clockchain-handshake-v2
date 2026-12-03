// Server-side behaviour of the rendezvous relay. These tests talk raw HTTP
// (fetch) to the relay so the server's own validation is exercised directly,
// independent of the client half's retry/signing logic (see
// test/relay-client.test.mjs for that).
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { appendFile, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { EVIDENCE_PART_LIMITS, createRelayServer } from "../src/relay/server.mjs";
import { RelayError, verifyEnvelope } from "../src/relay/client.mjs";
import { buildSnapshot } from "../src/monitor/snapshot.mjs";
import { buildAgentHandshakeSnapshot } from "../src/monitor/agent-snapshot.mjs";
import { buildAgentHandshakeV2Snapshot } from "../src/monitor/agent-snapshot-v2.mjs";
import { buildAgentHandshakeResult } from "../src/agent-handshake/result.mjs";
import { buildAgentHandshakeFixture, SESSION_ID, TERMS } from "./support/agent-handshake-fixture.mjs";

async function temporaryDirectory(t) {
  const directory = await mkdtemp(join(tmpdir(), "handshake-relay-"));
  t.after(async () => {
    await rm(directory, { force: true, recursive: true });
  });
  return directory;
}

async function listen(server) {
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return server.address().port;
}

async function startServer(t, stateDir) {
  const dir = stateDir ?? (await temporaryDirectory(t));
  const server = await createRelayServer({ stateDir: dir });
  const port = await listen(server);
  t.after(() => new Promise((resolve) => server.close(resolve)));
  return { server, baseUrl: `http://127.0.0.1:${port}`, stateDir: dir };
}

function randomBase64(byteLength) {
  return randomBytes(byteLength).toString("base64");
}

function rawEnvelope({
  sessionId,
  seq,
  role = "payer",
  kind = "status",
  body = { note: "hi" },
}) {
  return {
    sessionId,
    seq,
    role,
    kind,
    body,
    senderKey: randomBase64(32),
    sig: randomBase64(64),
  };
}

async function postJson(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  return { status: response.status, body: await response.json() };
}

async function putJson(url, body) {
  const response = await fetch(url, {
    method: "PUT",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  return { status: response.status, body: await response.json() };
}

async function getJson(url) {
  const response = await fetch(url);
  return { status: response.status, body: await response.json() };
}

test("session round trip: post then poll returns it; poll with after=N returns only newer", async (t) => {
  const { baseUrl } = await startServer(t);
  const created = await postJson(`${baseUrl}/v1/sessions`, {});
  assert.equal(created.status, 201);
  const sessionId = created.body.sessionId;

  const first = await postJson(
    `${baseUrl}/v1/sessions/${sessionId}/messages`,
    rawEnvelope({ sessionId, seq: "1" }),
  );
  assert.equal(first.status, 201);
  const second = await postJson(
    `${baseUrl}/v1/sessions/${sessionId}/messages`,
    rawEnvelope({ sessionId, seq: "2", kind: "mandate" }),
  );
  assert.equal(second.status, 201);

  const all = await getJson(
    `${baseUrl}/v1/sessions/${sessionId}/messages?after=0&waitMs=0`,
  );
  assert.equal(all.status, 200);
  assert.deepEqual(
    all.body.messages.map((m) => m.seq),
    ["1", "2"],
  );

  const onlyNewer = await getJson(
    `${baseUrl}/v1/sessions/${sessionId}/messages?after=1&waitMs=0`,
  );
  assert.equal(onlyNewer.body.messages.length, 1);
  assert.equal(onlyNewer.body.messages[0].kind, "mandate");
});

test("long-poll returns promptly when a message arrives, and returns empty at timeout", async (t) => {
  const { baseUrl } = await startServer(t);
  const created = await postJson(`${baseUrl}/v1/sessions`, {});
  const sessionId = created.body.sessionId;

  const timeoutStart = Date.now();
  const emptyPoll = await getJson(
    `${baseUrl}/v1/sessions/${sessionId}/messages?after=0&waitMs=50`,
  );
  const timeoutElapsed = Date.now() - timeoutStart;
  assert.equal(emptyPoll.body.messages.length, 0);
  assert.ok(
    timeoutElapsed >= 30,
    "an empty long-poll should not resolve before its wait elapses",
  );

  const pollStart = Date.now();
  const pollPromise = getJson(
    `${baseUrl}/v1/sessions/${sessionId}/messages?after=0&waitMs=5000`,
  );
  setTimeout(() => {
    postJson(
      `${baseUrl}/v1/sessions/${sessionId}/messages`,
      rawEnvelope({ sessionId, seq: "1" }),
    ).catch(() => {});
  }, 20);
  const arrived = await pollPromise;
  const elapsed = Date.now() - pollStart;
  assert.equal(arrived.body.messages.length, 1);
  assert.ok(
    elapsed < 2000,
    "a long-poll should return as soon as a message lands, not wait out the full budget",
  );
});

test("journal restart: prior messages are readable and seq continues after reconstruction", async (t) => {
  const dir = await temporaryDirectory(t);
  let server = await createRelayServer({ stateDir: dir });
  let port = await listen(server);
  let baseUrl = `http://127.0.0.1:${port}`;

  const created = await postJson(`${baseUrl}/v1/sessions`, {
    sessionId: "restart-session",
  });
  assert.equal(created.status, 201);
  await postJson(
    `${baseUrl}/v1/sessions/restart-session/messages`,
    rawEnvelope({ sessionId: "restart-session", seq: "1" }),
  );

  await new Promise((resolve) => server.close(resolve));

  server = await createRelayServer({ stateDir: dir });
  port = await listen(server);
  t.after(() => new Promise((resolve) => server.close(resolve)));
  baseUrl = `http://127.0.0.1:${port}`;

  const replayed = await getJson(
    `${baseUrl}/v1/sessions/restart-session/messages?after=0&waitMs=0`,
  );
  assert.equal(replayed.body.messages.length, 1);
  assert.equal(replayed.body.messages[0].seq, "1");

  const next = await postJson(
    `${baseUrl}/v1/sessions/restart-session/messages`,
    rawEnvelope({ sessionId: "restart-session", seq: "2" }),
  );
  assert.equal(next.status, 201);
  assert.equal(next.body.seq, "2");
});

// A write cut mid-line (a kill during an append) leaves the journal without its final
// newline. The next append after a restart must start a fresh line, or it is glued to
// the partial one and lost on the following replay.
test("journal restart after a cut write: the next append starts a fresh line", async (t) => {
  const dir = await temporaryDirectory(t);
  const sessionId = "partial-line-session";
  const journalPath = join(dir, `${sessionId}.jsonl`);
  let server = await createRelayServer({ stateDir: dir });
  let baseUrl = `http://127.0.0.1:${await listen(server)}`;
  assert.equal((await postJson(`${baseUrl}/v1/sessions`, { sessionId })).status, 201);
  assert.equal((await postJson(`${baseUrl}/v1/sessions/${sessionId}/messages`, rawEnvelope({ sessionId, seq: "1" }))).status, 201);
  await new Promise((resolve) => server.close(resolve));
  await appendFile(journalPath, '{"type":"message","envelope":{"sessionId":"partial-li');

  server = await createRelayServer({ stateDir: dir });
  baseUrl = `http://127.0.0.1:${await listen(server)}`;
  assert.equal((await postJson(`${baseUrl}/v1/sessions/${sessionId}/messages`, rawEnvelope({ sessionId, seq: "2" }))).status, 201);
  await new Promise((resolve) => server.close(resolve));

  server = await createRelayServer({ stateDir: dir });
  baseUrl = `http://127.0.0.1:${await listen(server)}`;
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const replayed = await getJson(`${baseUrl}/v1/sessions/${sessionId}/messages?after=0&waitMs=0`);
  assert.deepEqual(replayed.body.messages.map((envelope) => envelope.seq), ["1", "2"]);
  assert.ok((await readFile(journalPath, "utf8")).endsWith("\n"));
});

test("oversize message body is refused with a named reason", async (t) => {
  const { baseUrl } = await startServer(t);
  const created = await postJson(`${baseUrl}/v1/sessions`, {});
  const sessionId = created.body.sessionId;

  const oversized = rawEnvelope({
    sessionId,
    seq: "1",
    body: { note: "x".repeat(300_000) },
  });
  const response = await postJson(
    `${baseUrl}/v1/sessions/${sessionId}/messages`,
    oversized,
  );
  assert.equal(response.status, 413);
  assert.equal(response.body.error, "BODY_TOO_LARGE");
});

test("oversize evidence part is refused with a named reason", async (t) => {
  const { baseUrl } = await startServer(t);
  const created = await postJson(`${baseUrl}/v1/sessions`, {});
  const sessionId = created.body.sessionId;

  const oversizeMarkdown = Buffer.alloc(EVIDENCE_PART_LIMITS.markdown + 1, "a");
  const response = await putJson(
    `${baseUrl}/v1/sessions/${sessionId}/evidence/payer`,
    {
      json: Buffer.from("{}").toString("base64"),
      markdown: oversizeMarkdown.toString("base64"),
      marker: Buffer.from("{}").toString("base64"),
    },
  );
  assert.equal(response.status, 413);
  assert.equal(response.body.error, "EVIDENCE_TOO_LARGE");
});

test("a maximal VALID evidence triple is accepted", async (t) => {
  const { baseUrl } = await startServer(t);
  const created = await postJson(`${baseUrl}/v1/sessions`, {});
  const sessionId = created.body.sessionId;

  const json = Buffer.alloc(EVIDENCE_PART_LIMITS.json, "j");
  const markdown = Buffer.alloc(EVIDENCE_PART_LIMITS.markdown, "m");
  const marker = Buffer.alloc(EVIDENCE_PART_LIMITS.marker, "k");

  const putResponse = await putJson(
    `${baseUrl}/v1/sessions/${sessionId}/evidence/payer`,
    {
      json: json.toString("base64"),
      markdown: markdown.toString("base64"),
      marker: marker.toString("base64"),
    },
  );
  assert.equal(putResponse.status, 200);

  const getResponse = await getJson(
    `${baseUrl}/v1/sessions/${sessionId}/evidence/payer`,
  );
  assert.equal(getResponse.status, 200);
  assert.equal(
    Buffer.from(getResponse.body.json, "base64").byteLength,
    EVIDENCE_PART_LIMITS.json,
  );
  assert.equal(
    Buffer.from(getResponse.body.markdown, "base64").byteLength,
    EVIDENCE_PART_LIMITS.markdown,
  );
  assert.equal(
    Buffer.from(getResponse.body.marker, "base64").byteLength,
    EVIDENCE_PART_LIMITS.marker,
  );
});

test("a legacy session (created without a relay authorization) stores a message whose signature does not verify; the client's verify function refuses it", async (t) => {
  const { baseUrl } = await startServer(t);
  const created = await postJson(`${baseUrl}/v1/sessions`, {});
  const sessionId = created.body.sessionId;

  const garbage = rawEnvelope({ sessionId, seq: "1" });
  const response = await postJson(
    `${baseUrl}/v1/sessions/${sessionId}/messages`,
    garbage,
  );
  assert.equal(response.status, 201, "the relay must not validate signatures");

  assert.throws(
    () => verifyEnvelope(garbage),
    (error) => error instanceof RelayError && error.code.startsWith("ENVELOPE_"),
  );
});

test("unknown session, unknown role, and bad seq ordering fail with distinct named reasons", async (t) => {
  const { baseUrl } = await startServer(t);
  const created = await postJson(`${baseUrl}/v1/sessions`, {});
  const sessionId = created.body.sessionId;

  const unknownSession = await postJson(
    `${baseUrl}/v1/sessions/does-not-exist/messages`,
    rawEnvelope({ sessionId: "does-not-exist", seq: "1" }),
  );
  assert.equal(unknownSession.status, 404);
  assert.equal(unknownSession.body.error, "UNKNOWN_SESSION");

  const unknownRole = await getJson(
    `${baseUrl}/v1/sessions/${sessionId}/evidence/notarole`,
  );
  assert.equal(unknownRole.status, 400);
  assert.equal(unknownRole.body.error, "UNKNOWN_ROLE");

  const badSeq = await postJson(
    `${baseUrl}/v1/sessions/${sessionId}/messages`,
    rawEnvelope({ sessionId, seq: "5" }),
  );
  assert.equal(badSeq.status, 409);
  assert.equal(badSeq.body.error, "SEQ_CONFLICT");

  const codes = new Set([
    unknownSession.body.error,
    unknownRole.body.error,
    badSeq.body.error,
  ]);
  assert.equal(codes.size, 3, "each failure must carry a distinct named reason");
});

test("healthz reports paymentMoved:false and the current session count", async (t) => {
  const { baseUrl } = await startServer(t);
  const before = await getJson(`${baseUrl}/healthz`);
  assert.equal(before.body.ok, true);
  assert.equal(before.body.paymentMoved, false);
  assert.equal(before.body.sessions, 0);

  await postJson(`${baseUrl}/v1/sessions`, {});
  const after = await getJson(`${baseUrl}/healthz`);
  assert.equal(after.body.sessions, 1);
});

test("discovery: unset session returns a named reason, set discovery round-trips verbatim", async (t) => {
  const { baseUrl } = await startServer(t);
  const created = await postJson(`${baseUrl}/v1/sessions`, {});
  const noDiscoverySessionId = created.body.sessionId;

  const notSet = await getJson(`${baseUrl}/v1/discovery/${noDiscoverySessionId}`);
  assert.equal(notSet.status, 404);
  assert.equal(notSet.body.error, "DISCOVERY_NOT_SET");

  const discovery = { schema: "handshake-discovery/v2", issuedAtMs: 1 };
  const withDiscovery = await postJson(`${baseUrl}/v1/sessions`, { discovery });
  const discoverySessionId = withDiscovery.body.sessionId;

  const fetched = await getJson(`${baseUrl}/v1/discovery/${discoverySessionId}`);
  assert.equal(fetched.status, 200);
  assert.deepEqual(fetched.body, discovery);

  const unknown = await getJson(`${baseUrl}/v1/discovery/does-not-exist`);
  assert.equal(unknown.status, 404);
  assert.equal(unknown.body.error, "UNKNOWN_SESSION");
});

// One alias serves the invitation link and the projector link, so a demo hands
// out URLs that never change. Both endpoints must resolve it, and to the same
// run -- a monitor pointing at a different session than the stakeholder was sent
// would narrate the wrong handshake to an audience.
test("current: discovery and snapshot both resolve the alias, to the newest published session", async (t) => {
  const { baseUrl } = await startServer(t);

  const empty = await getJson(`${baseUrl}/v1/discovery/current`);
  assert.equal(empty.status, 404);
  assert.equal(empty.body.error, "DISCOVERY_NOT_SET");
  const emptySnapshot = await getJson(`${baseUrl}/v1/sessions/current/snapshot`);
  assert.equal(emptySnapshot.status, 404);
  assert.equal(emptySnapshot.body.error, "UNKNOWN_SESSION");

  // A session with no discovery must never win the alias, however recent.
  await postJson(`${baseUrl}/v1/sessions`, {});

  const older = { schema: "handshake-discovery/v2", issuedAtMs: 1 };
  const olderSession = await postJson(`${baseUrl}/v1/sessions`, { discovery: older });
  const newer = { schema: "handshake-discovery/v2", issuedAtMs: 2 };
  const newerSession = await postJson(`${baseUrl}/v1/sessions`, { discovery: newer });

  const resolved = await getJson(`${baseUrl}/v1/discovery/current`);
  assert.equal(resolved.status, 200);
  assert.deepEqual(resolved.body, newer, "the alias must follow the newest published session");

  const snapshot = await getJson(`${baseUrl}/v1/sessions/current/snapshot`);
  assert.equal(snapshot.status, 200);
  assert.equal(
    snapshot.body.sessionId,
    newerSession.body.sessionId,
    "the monitor must land on the same run the invitation points at",
  );
  assert.notEqual(snapshot.body.sessionId, olderSession.body.sessionId);
  assert.equal(snapshot.body.paymentMoved, false);
});

test("runs: lists published sessions newest first and never invents an outcome", async (t) => {
  const { baseUrl } = await startServer(t);

  const empty = await getJson(`${baseUrl}/v1/runs`);
  assert.equal(empty.status, 200);
  assert.deepEqual(empty.body.runs, []);
  assert.equal(empty.body.paymentMoved, false);

  // A session with no discovery is not a run anyone was invited to.
  await postJson(`${baseUrl}/v1/sessions`, {});

  const older = await postJson(`${baseUrl}/v1/sessions`, {
    discovery: { schema: "handshake-discovery/v2", issuedAtMs: 1 },
  });
  const newer = await postJson(`${baseUrl}/v1/sessions`, {
    discovery: { schema: "handshake-discovery/v2", issuedAtMs: 2 },
  });

  const listed = await getJson(`${baseUrl}/v1/runs`);
  assert.equal(listed.body.runs.length, 2, "only sessions with a discovery are runs");
  assert.deepEqual(
    listed.body.runs.map((run) => run.sessionId),
    [newer.body.sessionId, older.body.sessionId],
    "newest first",
  );
  // No snapshot has been published, so there is nothing to report but the fact
  // of the run. An outcome appearing here without a verifier would be the one
  // failure this endpoint must never have.
  assert.equal(listed.body.runs[0].outcome, null);
  assert.equal(listed.body.runs[0].stage, null);
  assert.deepEqual(listed.body.runs[0].anchors, {
    proposal: null,
    acceptance: null,
    acknowledgment: null,
  });
});

test("current follows the newest run even among sessions with no recorded start", async (t) => {
  // The failure this pins actually happened: after a restart every restored
  // session carried publishedAtMs 0, so "newest" became whichever the map
  // yielded first, and the permanent invitation link pointed at a finished run.
  const { baseUrl } = await startServer(t);

  const stale = await postJson(`${baseUrl}/v1/sessions`, {
    discovery: { schema: "handshake-discovery/v2", issuedAtMs: 1 },
  });
  const current = await postJson(`${baseUrl}/v1/sessions`, {
    discovery: { schema: "handshake-discovery/v2", issuedAtMs: 2 },
  });

  // Force both to look like sessions recovered from an older journal, then give
  // only the newer one a snapshot to date itself by. The PUT's status is
  // asserted because this exact snapshot once drifted out of schema (identities
  // joined SNAPSHOT_KEYS) and 400ed silently — leaving the test green while it
  // tested nothing.
  const put = await putJson(`${baseUrl}/v1/sessions/${current.body.sessionId}/snapshot`, {
    anchors: { acceptance: null, acknowledgment: null, proposal: null },
    currentStage: "SESSION_STARTED",
    funding: null,
    heartbeat: { payee: null, payer: null, verifier: null },
    identities: null,
    paymentMoved: false,
    reasonCode: null,
    schema: "clockchain.handshake-snapshot/v1",
    sessionId: current.body.sessionId,
    stageHistory: [{ atMs: 9_000_000, status: "SESSION_STARTED" }],
    subjectRun: "stakeholder",
    updatedAtMs: 9_000_000,
    verdict: null,
  });
  assert.equal(put.status, 200, `snapshot setup must land: ${JSON.stringify(put.body)}`);

  const resolved = await getJson(`${baseUrl}/v1/sessions/current/snapshot`);
  assert.equal(resolved.status, 200);
  assert.equal(
    resolved.body.sessionId,
    current.body.sessionId,
    "the alias must land on the run that actually started most recently",
  );
  assert.notEqual(resolved.body.sessionId, stale.body.sessionId);
});

test("a restarted relay still knows when each session opened", async (t) => {
  // publishedAtMs orders both the "current" alias and the run list. It used to
  // live only in memory, so every session recovered from the journal came back
  // at the epoch and the ordering silently collapsed.
  const stateDir = await temporaryDirectory(t);
  const first = await startServer(t, stateDir);
  const created = await postJson(`${first.baseUrl}/v1/sessions`, {
    discovery: { schema: "handshake-discovery/v2", issuedAtMs: 1 },
  });
  const before = await getJson(`${first.baseUrl}/v1/runs`);
  const startedBefore = before.body.runs[0].startedAtMs;
  assert.ok(startedBefore > 0, "a live session knows when it opened");
  await new Promise((resolve) => first.server.close(resolve));

  const second = await startServer(t, stateDir);
  const after = await getJson(`${second.baseUrl}/v1/runs`);
  assert.equal(after.body.runs.length, 1);
  assert.equal(after.body.runs[0].sessionId, created.body.sessionId);
  assert.equal(
    after.body.runs[0].startedAtMs,
    startedBefore,
    "the recovered session keeps its original start time",
  );
});

test("snapshot summarizes message and evidence bookkeeping without inventing authority", async (t) => {
  const { baseUrl } = await startServer(t);
  const created = await postJson(`${baseUrl}/v1/sessions`, {});
  const sessionId = created.body.sessionId;
  await postJson(
    `${baseUrl}/v1/sessions/${sessionId}/messages`,
    rawEnvelope({ sessionId, seq: "1", role: "payer", kind: "role_claim" }),
  );
  await putJson(`${baseUrl}/v1/sessions/${sessionId}/evidence/payer`, {
    json: Buffer.from("{}").toString("base64"),
    markdown: Buffer.from("#").toString("base64"),
    marker: Buffer.from("{}").toString("base64"),
  });

  const snapshot = await getJson(`${baseUrl}/v1/sessions/${sessionId}/snapshot`);
  assert.equal(snapshot.status, 200);
  assert.equal(snapshot.body.paymentMoved, false);
  assert.equal(snapshot.body.lastSeq, "1");
  assert.equal(snapshot.body.messageCount, 1);
  assert.deepEqual(snapshot.body.evidence, { payer: true, payee: false });
});

// --- The closing certificate endpoint -------------------------------------

import { buildSignedResult } from "../src/core/result.mjs";
import { generateKeyPairSync } from "node:crypto";

function signedResultFor(sessionId) {
  const { privateKey } = generateKeyPairSync("ed25519");
  return buildSignedResult({
    issuedAtMs: "1785802329000",
    keyId: "handshake-host",
    parties: {
      payer: { address: "0x" + "1".repeat(40), agentId: "9400", reference: "eip155:11155111:0x8004a818bfb912233c491871b3d84c89a494bd9e:9400" },
      payee: { address: "0x" + "2".repeat(40), agentId: "9401", reference: "eip155:11155111:0x8004a818bfb912233c491871b3d84c89a494bd9e:9401" },
    },
    privateKeyPem: privateKey.export({ format: "pem", type: "pkcs8" }),
    sessionDigest: "d".repeat(64),
    sessionId,
    verdict: {
      outcome: "AUTHORIZED",
      paymentMoved: false,
      transitions: [
        { blockHeight: "100", blockTimeRaw: "2026-08-04T00:00:01Z", digest: "a".repeat(64), kind: "proposal", ledgerId: "11111111-1111-4111-8111-111111111111" },
        { blockHeight: "200", blockTimeRaw: "2026-08-04T00:00:02Z", digest: "b".repeat(64), kind: "acceptance", ledgerId: "22222222-2222-4222-8222-222222222222" },
        { blockHeight: "300", blockTimeRaw: "2026-08-04T00:00:03Z", digest: "c".repeat(64), kind: "acknowledgment", ledgerId: "33333333-3333-4333-8333-333333333333" },
      ],
    },
  });
}

test("result: absent until published, then served verbatim, and it survives a restart", async (t) => {
  const dir = await temporaryDirectory(t);
  let server = await createRelayServer({ stateDir: dir });
  let port = await listen(server);
  let baseUrl = `http://127.0.0.1:${port}`;

  const created = await postJson(`${baseUrl}/v1/sessions`, {});
  const sessionId = created.body.sessionId;

  const before = await getJson(`${baseUrl}/v1/sessions/${sessionId}/result`);
  assert.equal(before.status, 404);
  assert.equal(before.body.error, "RESULT_NOT_SET");

  const envelope = signedResultFor(sessionId);
  const put = await putJson(`${baseUrl}/v1/sessions/${sessionId}/result`, envelope);
  assert.equal(put.status, 200, `PUT must land: ${JSON.stringify(put.body)}`);
  assert.equal(put.body.paymentMoved, false);

  const served = await getJson(`${baseUrl}/v1/sessions/${sessionId}/result`);
  assert.equal(served.status, 200);
  assert.deepEqual(served.body, JSON.parse(JSON.stringify(envelope)), "served byte-for-byte as published");

  // The certificate is the run's terminal artifact; losing it to a relay
  // restart would orphan every kit that comes back later to fetch it.
  await new Promise((resolve) => server.close(resolve));
  server = await createRelayServer({ stateDir: dir });
  port = await listen(server);
  t.after(() => new Promise((resolve) => server.close(resolve)));
  baseUrl = `http://127.0.0.1:${port}`;

  const replayed = await getJson(`${baseUrl}/v1/sessions/${sessionId}/result`);
  assert.equal(replayed.status, 200);
  assert.deepEqual(replayed.body, JSON.parse(JSON.stringify(envelope)));
});

test("relay accepts exact generic stakeholder snapshots and certificates", async (t) => {
  const { baseUrl } = await startServer(t);
  const fixture = await buildAgentHandshakeFixture();
  const created = await postJson(`${baseUrl}/v1/sessions`, { sessionId: SESSION_ID });
  assert.equal(created.status, 201);
  const identity = (party) => ({
    ...party,
    chainId: "11155111",
    reference: `eip155:11155111:0x8004a818bfb912233c491871b3d84c89a494bd9e:${party.agentId}`,
    registryAddress: "0x8004a818bfb912233c491871b3d84c89a494bd9e",
  });
  const snapshot = buildAgentHandshakeSnapshot({
    anchors: { acceptance: null, acknowledgment: null, proposal: null },
    currentStage: "IDENTITIES_REGISTERED",
    funding: { atMs: 1786337100000, funded: true },
    heartbeat: { checker: null, initiator: null, responder: null },
    identities: { initiator: identity(fixture.initiator), responder: identity(fixture.responder) },
    reasonCode: null,
    reference: TERMS.reference,
    sessionId: SESSION_ID,
    stageHistory: [
      { atMs: 1786337000000, status: "SESSION_STARTED" },
      { atMs: 1786337100000, status: "IDENTITIES_REGISTERED" },
    ],
    statement: TERMS.statement,
    subjectRun: "stakeholder",
    updatedAtMs: 1786337100000,
    verdict: null,
  });
  const putSnapshot = await putJson(`${baseUrl}/v1/sessions/${SESSION_ID}/snapshot`, snapshot);
  assert.equal(putSnapshot.status, 200, JSON.stringify(putSnapshot.body));

  const envelope = buildAgentHandshakeResult({
    issuedAtMs: "1786337200000",
    keyId: fixture.host.keyId,
    parties: { initiator: fixture.initiator, responder: fixture.responder },
    privateKeyPem: fixture.host.privateKeyPem,
    sessionId: SESSION_ID,
    verdict: {
      outcome: "VERIFIED",
      reference: TERMS.reference,
      sessionDigest: fixture.base.sessionDigest,
      statementDigest: fixture.base.statementDigest,
      transitions: fixture.receipts,
    },
  });
  const putResult = await putJson(`${baseUrl}/v1/sessions/${SESSION_ID}/result`, envelope);
  assert.equal(putResult.status, 200, JSON.stringify(putResult.body));
  assert.deepEqual((await getJson(`${baseUrl}/v1/sessions/${SESSION_ID}/result`)).body, JSON.parse(JSON.stringify(envelope)));
});

test("relay stores strict generic v2 snapshots without coercing them through v1", async (t) => {
  const { baseUrl } = await startServer(t);
  const created = await postJson(`${baseUrl}/v1/sessions`, {
    sessionId: SESSION_ID,
    discovery: { schema: "clockchain.agent-handshake-discovery/v2", sessionId: SESSION_ID },
  });
  assert.equal(created.status, 201);
  const snapshot = buildAgentHandshakeV2Snapshot({
    schema: "clockchain.agent-handshake-snapshot/v2",
    protocol: "clockchain.agent-handshake/v2",
    sessionId: SESSION_ID,
    repositorySha: "d".repeat(40),
    hostTrust: {
      rootKid: "root-2026-08",
      rootFingerprint: "a".repeat(64),
      sessionPublicKey: "A".repeat(43) + "=",
      sessionKeyCertificateDigest: "b".repeat(64),
    },
    timing: {
      createdAtMs: 1786337000000,
      invitationExpiresAtMs: 1786337120000,
      sessionDeadlineMs: 1786337600000,
      agreementValidForSeconds: "90",
    },
    invitation: { createdAtMs: 1786337001000, responderClaimedAtMs: null },
    terms: {
      reference: "NS-1847",
      statement: "Northstar and Harbor authorize these agents to communicate.",
      identityPolicy: {
        erc8004: "required_fresh",
        chainId: "eip155:11155111",
        registryAddress: "0x8004a818bfb912233c491871b3d84c89a494bd9e",
      },
    },
    policies: { initiator: null, responder: null },
    parties: { initiator: null, responder: null },
    statements: { proposalDigest: null, acceptanceDigest: null },
    receipts: { proposal: null, acceptance: null, acknowledgment: null },
    evidence: { initiator: null, responder: null },
    checker: { stage: "WAITING", lastSeenMs: 1786337001000 },
    certificate: null,
    freshness: {
      initiator: null,
      responder: null,
      host: { lastSeenMs: 1786337001000 },
      checker: null,
    },
    failure: null,
    externalBusinessActionPerformed: false,
  });
  const put = await putJson(
    `${baseUrl}/v1/sessions/${SESSION_ID}/snapshot`,
    snapshot,
  );
  assert.equal(put.status, 200, JSON.stringify(put.body));
  assert.deepEqual(
    (await getJson(`${baseUrl}/v1/sessions/${SESSION_ID}/snapshot`)).body,
    JSON.parse(JSON.stringify(snapshot)),
  );
  const activeRuns = await getJson(`${baseUrl}/v1/runs`);
  assert.ok(activeRuns.body.runs[0].startedAtMs >= snapshot.timing.createdAtMs);
  assert.equal(activeRuns.body.runs[0].stage, null);
  assert.equal(activeRuns.body.runs[0].outcome, null);

  const certified = {
    ...snapshot,
    checker: { stage: "VERIFIED", lastSeenMs: 1786337100000 },
    certificate: {
      digest: "9".repeat(64),
      issuedAtMs: 1786337100000,
      outcome: "VERIFIED",
    },
  };
  const putCertified = await putJson(`${baseUrl}/v1/sessions/${SESSION_ID}/snapshot`, certified);
  assert.equal(putCertified.status, 200, JSON.stringify(putCertified.body));
  const certifiedRuns = await getJson(`${baseUrl}/v1/runs`);
  assert.equal(certifiedRuns.body.runs[0].stage, "CERTIFIED");
  assert.equal(certifiedRuns.body.runs[0].outcome, "VERIFIED");
  const invalid = await putJson(
    `${baseUrl}/v1/sessions/${SESSION_ID}/snapshot`,
    { ...snapshot, roleAccess: "secret" },
  );
  assert.equal(invalid.status, 400);
  assert.equal(invalid.body.error, "MALFORMED_SNAPSHOT");
});

test("result: a malformed certificate is refused with a named reason", async (t) => {
  const { baseUrl } = await startServer(t);
  const created = await postJson(`${baseUrl}/v1/sessions`, {});
  const sessionId = created.body.sessionId;
  const envelope = signedResultFor(sessionId);

  const wrongSession = await putJson(
    `${baseUrl}/v1/sessions/${sessionId}/result`,
    { ...envelope, result: { ...envelope.result, sessionId: "99999999-9999-4999-8999-999999999999" } },
  );
  assert.equal(wrongSession.status, 400);
  assert.equal(wrongSession.body.error, "MALFORMED_RESULT");

  const moneyMoved = await putJson(
    `${baseUrl}/v1/sessions/${sessionId}/result`,
    { ...envelope, result: { ...envelope.result, paymentMoved: true } },
  );
  assert.equal(moneyMoved.status, 400);
  assert.equal(moneyMoved.body.error, "MALFORMED_RESULT");

  const garbage = await putJson(`${baseUrl}/v1/sessions/${sessionId}/result`, { hello: "world" });
  assert.equal(garbage.status, 400);

  // None of the rejects may have stored anything.
  const after = await getJson(`${baseUrl}/v1/sessions/${sessionId}/result`);
  assert.equal(after.status, 404);
});

test("public verify endpoint rejects malformed and unknown ledger ids", async (t) => {
  const { baseUrl } = await startServer(t);

  const malformed = await getJson(`${baseUrl}/v1/verify/not-a-uuid`);
  assert.equal(malformed.status, 400);
  assert.equal(malformed.body.error, "MALFORMED_LEDGER_ID");

  const unknown = await getJson(`${baseUrl}/v1/verify/00000000-0000-4000-8000-000000000000`);
  assert.equal(unknown.status, 404);
  assert.equal(unknown.body.error, "UNKNOWN_LEDGER_ID");
});

test("public verify endpoint returns the ledger's cross-party verdict for a known anchor", async (t) => {
  const { stateDir } = await startServer(t);
  const ledgerId = "00000000-0000-4000-8000-000000000001";
  const anchoredHash = "0".repeat(64);
  const fakeClient = {
    async verifyCrossParty({ ledgerId: lid, blockHeight, hash }) {
      assert.equal(lid, ledgerId);
      assert.equal(blockHeight, "3375602");
      assert.equal(hash, anchoredHash);
      return {
        onChain: {
          anchoredHash: hash,
          blockHeight,
          keyless: true,
          ledgerId: lid,
          verifiedAgainst: "on-chain block",
        },
      };
    },
  };

  const server = await createRelayServer({ stateDir, ledgerClient: fakeClient });
  const port = await listen(server);
  const url = `http://127.0.0.1:${port}`;
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const created = await postJson(`${url}/v1/sessions`, {});
  assert.equal(created.status, 201);
  const sessionId = created.body.sessionId;

  const snapshot = buildSnapshot({
    anchors: {
      proposal: null,
      acceptance: {
        blockHeight: "3375602",
        blockTime: Date.now(),
        explorerUrl: "http://relay.local/v1/blocks/3375602",
        kind: "acceptance",
        ledgerId,
        receipt: { anchoredHash, digest: anchoredHash },
        signedBy: { address: "0x1111111111111111111111111111111111111111", agentId: "1" },
        terms: {
          currency: "USD",
          expirySeconds: "600",
          predecessor: null,
          sequence: "2",
          sessionDigest: "a".repeat(64),
          value: "100",
        },
      },
      acknowledgment: null,
    },
    currentStage: "ACCEPTED",
    funding: null,
    heartbeat: {
      payer: { lastSeenMs: Date.now() },
      payee: { lastSeenMs: Date.now() },
      verifier: null,
    },
    identities: null,
    sessionId,
    stageHistory: [{ atMs: Date.now(), status: "ACCEPTED" }],
    subjectRun: "stakeholder",
    updatedAtMs: Date.now(),
    verdict: null,
  });

  const putResponse = await putJson(`${url}/v1/sessions/${sessionId}/snapshot`, snapshot);
  assert.equal(putResponse.status, 200);

  const verified = await getJson(`${url}/v1/verify/${ledgerId}`);
  assert.equal(verified.status, 200);
  assert.equal(verified.body.ok, true);
  assert.equal(verified.body.verified, true);
  assert.equal(verified.body.paymentMoved, false);
  assert.equal(verified.body.ledgerId, ledgerId);
  assert.equal(verified.body.blockHeight, "3375602");
  assert.equal(verified.body.anchoredHash, anchoredHash);
  assert.match(verified.body.source, /Verified on Clockchain by the demo relay/i);
});

test("public verify endpoint rejects success-shaped results bound to a different receipt", async (t) => {
  const cases = [
    {
      name: "ledger id",
      ledgerId: "00000000-0000-4000-8000-000000000011",
      onChain: { ledgerId: "00000000-0000-4000-8000-000000000099" },
    },
    {
      name: "block height",
      ledgerId: "00000000-0000-4000-8000-000000000012",
      onChain: { blockHeight: "3375699" },
    },
    {
      name: "anchored hash",
      ledgerId: "00000000-0000-4000-8000-000000000013",
      onChain: { anchoredHash: "f".repeat(64) },
    },
  ];

  for (const mismatch of cases) {
    await t.test(mismatch.name, async (t) => {
      const { stateDir } = await startServer(t);
      const anchoredHash = "2".repeat(64);
      const fakeClient = {
        async verifyCrossParty({ ledgerId, blockHeight, hash }) {
          return {
            onChain: {
              anchoredHash: hash,
              blockHeight,
              keyless: true,
              ledgerId,
              verifiedAgainst: "on-chain block",
              ...mismatch.onChain,
            },
          };
        },
      };

      const server = await createRelayServer({ stateDir, ledgerClient: fakeClient });
      const port = await listen(server);
      const url = `http://127.0.0.1:${port}`;
      t.after(() => new Promise((resolve) => server.close(resolve)));

      const created = await postJson(`${url}/v1/sessions`, {});
      assert.equal(created.status, 201);
      const sessionId = created.body.sessionId;

      const snapshot = buildSnapshot({
        anchors: {
          proposal: null,
          acceptance: {
            blockHeight: "3375604",
            blockTime: Date.now(),
            explorerUrl: "http://relay.local/v1/blocks/3375604",
            kind: "acceptance",
            ledgerId: mismatch.ledgerId,
            receipt: { anchoredHash, digest: anchoredHash },
            signedBy: { address: "0x1111111111111111111111111111111111111111", agentId: "1" },
            terms: {
              currency: "USD",
              expirySeconds: "600",
              predecessor: null,
              sequence: "2",
              sessionDigest: "c".repeat(64),
              value: "100",
            },
          },
          acknowledgment: null,
        },
        currentStage: "ACCEPTED",
        funding: null,
        heartbeat: {
          payer: { lastSeenMs: Date.now() },
          payee: { lastSeenMs: Date.now() },
          verifier: null,
        },
        identities: null,
        sessionId,
        stageHistory: [{ atMs: Date.now(), status: "ACCEPTED" }],
        subjectRun: "stakeholder",
        updatedAtMs: Date.now(),
        verdict: null,
      });

      const putResponse = await putJson(`${url}/v1/sessions/${sessionId}/snapshot`, snapshot);
      assert.equal(putResponse.status, 200);

      const failed = await getJson(`${url}/v1/verify/${mismatch.ledgerId}`);
      assert.equal(failed.status, 502);
      assert.equal(failed.body.error, "LEDGER_VERIFY_FAILED");
    });
  }
});

test("public verify endpoint surfaces a ledger failure as a named gateway error", async (t) => {
  const { stateDir } = await startServer(t);
  const ledgerId = "00000000-0000-4000-8000-000000000002";
  const anchoredHash = "1".repeat(64);
  const fakeClient = {
    async verifyCrossParty() {
      throw new Error("clockchain timeout");
    },
  };

  const server = await createRelayServer({ stateDir, ledgerClient: fakeClient });
  const port = await listen(server);
  const url = `http://127.0.0.1:${port}`;
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const created = await postJson(`${url}/v1/sessions`, {});
  assert.equal(created.status, 201);
  const sessionId = created.body.sessionId;

  const snapshot = buildSnapshot({
    anchors: {
      proposal: null,
      acceptance: {
        blockHeight: "3375603",
        blockTime: Date.now(),
        explorerUrl: "http://relay.local/v1/blocks/3375603",
        kind: "acceptance",
        ledgerId,
        receipt: { anchoredHash, digest: anchoredHash },
        signedBy: { address: "0x1111111111111111111111111111111111111111", agentId: "1" },
        terms: {
          currency: "USD",
          expirySeconds: "600",
          predecessor: null,
          sequence: "2",
          sessionDigest: "b".repeat(64),
          value: "100",
        },
      },
      acknowledgment: null,
    },
    currentStage: "ACCEPTED",
    funding: null,
    heartbeat: {
      payer: { lastSeenMs: Date.now() },
      payee: { lastSeenMs: Date.now() },
      verifier: null,
    },
    identities: null,
    sessionId,
    stageHistory: [{ atMs: Date.now(), status: "ACCEPTED" }],
    subjectRun: "stakeholder",
    updatedAtMs: Date.now(),
    verdict: null,
  });

  await putJson(`${url}/v1/sessions/${sessionId}/snapshot`, snapshot);
  const failed = await getJson(`${url}/v1/verify/${ledgerId}`);
  assert.equal(failed.status, 502);
  assert.equal(failed.body.error, "LEDGER_VERIFY_FAILED");
});

test("public agent endpoint resolves an identity", async (t) => {
  const { stateDir } = await startServer(t);
  const fakeClient = {
    async resolveAgent(agentId) {
      if (agentId === "42") {
        return {
          agentId: "42",
          agentURI: "https://example.test/agent/42",
          owner: "0x2222222222222222222222222222222222222222",
          status: "active",
        };
      }
      return { agentId, status: "unknown" };
    },
  };

  const server = await createRelayServer({ stateDir, ledgerClient: fakeClient });
  const port = await listen(server);
  const url = `http://127.0.0.1:${port}`;
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const resolved = await getJson(`${url}/v1/agents/42`);
  assert.equal(resolved.status, 200);
  assert.equal(resolved.body.ok, true);
  assert.equal(resolved.body.status, "active");
  assert.equal(resolved.body.owner, "0x2222222222222222222222222222222222222222");
  assert.equal(resolved.body.agentURI, "https://example.test/agent/42");

  const unknown = await getJson(`${url}/v1/agents/99`);
  assert.equal(unknown.status, 200);
  assert.equal(unknown.body.status, "unknown");

  const malformed = await getJson(`${url}/v1/agents/notanumber`);
  assert.equal(malformed.status, 400);
  assert.equal(malformed.body.error, "MALFORMED_AGENT_ID");
});
