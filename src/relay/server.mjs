// The rendezvous relay's server half.
//
// This is deliberately the dumbest component in the system: both parties
// connect OUTBOUND to it (no participant machine ever accepts an inbound
// connection -- see the P2 binding rule) and it moves bytes. For a session
// created WITHOUT a relay authorization (a legacy session) it holds zero
// authority: it validates exactly four things and nothing else -- the session
// exists, the request body is within its size bound, the envelope has the
// right shape, and per-session message sequence numbers are monotonic -- and
// never inspects, verifies, or trusts a signature.
//
// H-REQ-01: a session created WITH a relay authorization (POST /v1/sessions
// body field relayAuthorization: {schema, coordinatorKeys, hostSenderKey})
// opts in to one more check, sender binding, so the relay accepts a role label
// only from the key enrolled for that role. Role "host" messages must be
// signed by the declared host sender key. For initiator and responder, the
// first message must be a sender enrollment signed by a key in the coordinator
// key ring for that session, role and sender key (BINDING_MISMATCH otherwise);
// every later message for that role must be signed by the enrolled key
// (BINDING_MISMATCH); a second enrollment for a role is refused
// (ROLE_ALREADY_BOUND); any other role is refused (BINDING_MISMATCH). This is
// a filter, not the authority: the relay still decides nothing about a
// handshake, and every reader checks the same bindings itself
// (src/agent-handshake/v2/relay-enrollment.mjs). The relay serves only the
// messages it admitted.
//
// Storage is one append-only JSONL journal file per session. On restart the
// constructor re-reads every journal in the state directory and rebuilds the
// in-memory index from it; that is the whole persistence story, including
// evidence uploads, the discovery document, the relay authorization and the
// sender bindings (all rebuilt from journal records).
import { createServer } from "node:http";
import {
  appendFile,
  mkdir,
  readFile,
  readdir,
  stat,
} from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";

import { assertCrossPartyVerification } from "../core/clockchain.mjs";
import { PARTY_ROLES } from "../core/evidence.mjs";
import { validateSnapshot } from "../monitor/snapshot.mjs";
import {
  AGENT_HANDSHAKE_SNAPSHOT_SCHEMA,
  validateAgentHandshakeSnapshot,
} from "../monitor/agent-snapshot.mjs";
import {
  AGENT_HANDSHAKE_V2_SNAPSHOT_SCHEMA,
  validateAgentHandshakeV2Snapshot,
} from "../monitor/agent-snapshot-v2.mjs";
import { ResultError, validateResultEnvelope } from "../core/result.mjs";
import {
  AGENT_HANDSHAKE_RESULT_SCHEMA,
  validateAgentHandshakeResultEnvelope,
} from "../agent-handshake/result.mjs";
import {
  AGENT_HANDSHAKE_V2_RESULT_SCHEMA,
  validateAgentHandshakeV2ResultEnvelope,
} from "../agent-handshake/v2/result.mjs";
import {
  AGENT_HANDSHAKE_V2_SENDER_ENROLLMENT_KIND,
  isSenderEnrollmentCurrent,
  validateRelayAuthorization,
  verifySenderEnrollmentBinding,
} from "../agent-handshake/v2/relay-enrollment.mjs";
import { nonDecreasingClock } from "../agent-handshake/v2/clock.mjs";
import { verifyEnvelope } from "./client.mjs";
import { RelayError } from "./errors.mjs";

export const SESSION_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
const SEQ_PATTERN = /^(?:0|[1-9][0-9]*)$/;
const TOKEN_PATTERN = /^[!-~]{1,64}$/;
const BASE64_PATTERN = /^[A-Za-z0-9+/]*={0,2}$/;
const SENDER_KEY_BASE64_LENGTH = 44; // raw 32-byte Ed25519 public key
const SIGNATURE_BASE64_LENGTH = 88; // raw 64-byte Ed25519 signature
const ENVELOPE_KEYS = Object.freeze([
  "sessionId",
  "seq",
  "role",
  "kind",
  "body",
  "senderKey",
  "sig",
]);
const JOURNAL_SUFFIX = ".jsonl";

// Named, bounded sizes. These are relay-level design decisions, not part of
// the frozen protocol reason set -- the shared contract fixes the evidence
// per-part limits (json/markdown/marker), everything else here is a generous
// but concrete bound chosen to keep the relay from ever buffering an
// unbounded body.
export const MAX_MESSAGE_BODY_BYTES = 262_144; // 256 KiB per envelope
export const MAX_SESSION_CREATE_BYTES = 131_072; // 128 KiB (sessionId + discovery doc)
export const MAX_EVIDENCE_REQUEST_BYTES = 8 * 1024 * 1024; // coarse pre-decode guard
export const EVIDENCE_PART_LIMITS = Object.freeze({
  json: 1024 * 1024,
  markdown: 2 * 1024 * 1024,
  marker: 2048,
});
// A monitor snapshot (see src/monitor/snapshot.mjs) is a handful of small
// fields plus three anchor receipts -- same order of magnitude as one
// message envelope, so it shares that bound.
export const MAX_SNAPSHOT_BODY_BYTES = 262_144; // 256 KiB
export const MAX_RESULT_BODY_BYTES = 65_536; // 64 KiB — a certificate is small
const DEFAULT_WAIT_MS = 25_000;
const MAX_WAIT_MS = 25_000;
// How long shutdown() lets connections finish their current response before it
// closes them anyway.
const SHUTDOWN_GRACE_MS = 2_000;

// Static serving for the stakeholder audience page (see
// src/monitor/stakeholder/*). This relay is the only thing already reachable
// by an audience member, so it is the simplest place to serve a read-only
// page from -- GET only, files copied verbatim, nothing here can mutate a
// run. The URL shape mirrors the page's own relative imports:
//   GET /monitor/{sid}        -> stakeholder/index.html (any second segment
//                                 that isn't a known asset name is treated as
//                                 a session id -- the page itself is what
//                                 validates whether that session exists)
//   GET /monitor/app.mjs      -> stakeholder/app.mjs
//   GET /monitor/messages.mjs -> stakeholder/messages.mjs
//   GET /monitor/styles.css   -> stakeholder/styles.css
//   GET /snapshot.mjs         -> monitor/snapshot.mjs (app.mjs's own
//                                 "../snapshot.mjs" import, resolved from
//                                 wherever app.mjs is served)
const MONITOR_DIR = dirname(fileURLToPath(import.meta.url));
const STAKEHOLDER_DIR = join(MONITOR_DIR, "..", "monitor", "stakeholder");
const SNAPSHOT_MODULE_PATH = join(MONITOR_DIR, "..", "monitor", "snapshot.mjs");
const STAKEHOLDER_INDEX_FILE = join(STAKEHOLDER_DIR, "index.html");
const STAKEHOLDER_STATIC_FILES = Object.freeze({
  "app.mjs": {
    contentType: "text/javascript; charset=utf-8",
    file: join(STAKEHOLDER_DIR, "app.mjs"),
  },
  "messages.mjs": {
    contentType: "text/javascript; charset=utf-8",
    file: join(STAKEHOLDER_DIR, "messages.mjs"),
  },
  "styles.css": {
    contentType: "text/css; charset=utf-8",
    file: join(STAKEHOLDER_DIR, "styles.css"),
  },
});

function isPlainObject(value) {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype
  );
}

function hasExactKeys(value, expectedKeys) {
  if (!isPlainObject(value)) {
    return false;
  }
  const keys = Object.keys(value);
  return (
    keys.length === expectedKeys.length &&
    expectedKeys.every((key) => Object.hasOwn(value, key))
  );
}

function writeJson(res, status, payload) {
  const bytes = Buffer.from(JSON.stringify(payload), "utf8");
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": String(bytes.length),
  });
  res.end(bytes);
}

function parseJsonBody(buffer) {
  if (buffer.length === 0) {
    return undefined;
  }
  try {
    return JSON.parse(buffer.toString("utf8"));
  } catch {
    throw new RelayError(
      "Request body is not valid JSON.",
      "MALFORMED_REQUEST",
      { status: 400 },
    );
  }
}

// Reject oversize bodies with a named reason before reading them fully: a
// Content-Length that already exceeds the bound is known to be a rejection
// the moment headers arrive, and a streamed body that exceeds the bound
// mid-flight is known to be a rejection the moment it crosses the line.
// Either way the decision is made without ever buffering the oversize
// payload -- bytes past that point are drained and discarded, not
// retained -- but the socket itself is left alone: destroying it before the
// client has finished writing the request produces a connection reset on
// their end instead of the 413 response they are owed.
function readBoundedBody(req, maxBytes, oversizeCode) {
  return new Promise((resolve, reject) => {
    let rejection = null;

    const declared = req.headers["content-length"];
    if (declared !== undefined) {
      const declaredBytes = Number(declared);
      if (Number.isFinite(declaredBytes) && declaredBytes > maxBytes) {
        rejection = new RelayError(
          "Request body exceeds the allowed size.",
          oversizeCode,
          { status: 413 },
        );
      }
    }

    const chunks = [];
    let total = 0;

    req.on("data", (chunk) => {
      if (rejection) {
        // Already rejecting: keep draining so the client's write completes
        // normally, but stop retaining bytes we will never use.
        return;
      }
      total += chunk.length;
      if (total > maxBytes) {
        rejection = new RelayError(
          "Request body exceeds the allowed size.",
          oversizeCode,
          { status: 413 },
        );
        chunks.length = 0;
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (rejection) {
        reject(rejection);
        return;
      }
      resolve(Buffer.concat(chunks));
    });
    req.on("error", () => {
      reject(
        new RelayError("Failed to read the request body.", "BODY_READ_ERROR", {
          status: 400,
        }),
      );
    });
  });
}

function throwMalformedEnvelope() {
  throw new RelayError(
    "Envelope does not match the required shape.",
    "MALFORMED_ENVELOPE",
    { status: 400 },
  );
}

function validateEnvelopeShape(body, expectedSessionId) {
  if (!hasExactKeys(body, ENVELOPE_KEYS)) {
    throwMalformedEnvelope();
  }
  const { sessionId, seq, role, kind, body: payload, senderKey, sig } = body;
  if (sessionId !== expectedSessionId) {
    throwMalformedEnvelope();
  }
  if (typeof seq !== "string" || !SEQ_PATTERN.test(seq) || seq.length > 20) {
    throwMalformedEnvelope();
  }
  if (typeof role !== "string" || !TOKEN_PATTERN.test(role)) {
    throwMalformedEnvelope();
  }
  if (typeof kind !== "string" || !TOKEN_PATTERN.test(kind)) {
    throwMalformedEnvelope();
  }
  if (payload === undefined) {
    throwMalformedEnvelope();
  }
  if (
    typeof senderKey !== "string" ||
    senderKey.length !== SENDER_KEY_BASE64_LENGTH ||
    !BASE64_PATTERN.test(senderKey)
  ) {
    throwMalformedEnvelope();
  }
  if (
    typeof sig !== "string" ||
    sig.length !== SIGNATURE_BASE64_LENGTH ||
    !BASE64_PATTERN.test(sig)
  ) {
    throwMalformedEnvelope();
  }
  return { sessionId, seq, role, kind, body: payload, senderKey, sig };
}

function createSessionState(sessionId, journalPath, appendJournal) {
  return {
    sessionId,
    journalPath,
    appendJournal,
    messages: [],
    lastSeq: 0,
    evidence: {},
    discovery: undefined,
    publishedAtMs: 0,
    monitorSnapshot: null,
    resultEnvelope: null,
    // H-REQ-01: null for a legacy session; otherwise the validated relay
    // authorization, and the sender key each party role is bound to.
    authorization: null,
    bindings: { initiator: null, responder: null },
    waiters: new Set(),
    // Tail of this session's mutation queue; see withSessionLock.
    lock: Promise.resolve(),
    // Mutations queued or running; a session with any is never swept.
    inFlight: 0,
    // Last request that named this session (journal mtime after a restart).
    lastActivityAtMs: 0,
    // The journal ends in a partial line (a write cut mid-line); the next append
    // starts with "\n" so it is not glued to that line and lost with it.
    journalNeedsNewline: false,
  };
}

// ---------------------------------------------------------------------------
// H-REQ-01 sender binding (opted-in sessions only)
// ---------------------------------------------------------------------------

const BOUND_ROLES = Object.freeze(["initiator", "responder"]);
// A journalled authorization that no longer validates: the session stays
// opted in and admits nothing.
const UNUSABLE_AUTHORIZATION = Object.freeze({ unusable: true });

function bindingMismatch() {
  return new RelayError(
    "The sender is not bound to this role.",
    "BINDING_MISMATCH",
    { status: 403 },
  );
}

function roleAlreadyBound() {
  return new RelayError(
    "This role is already bound to a sender.",
    "ROLE_ALREADY_BOUND",
    { status: 409 },
  );
}

function readRelayAuthorization(value) {
  try {
    return validateRelayAuthorization(value);
  } catch {
    throw new RelayError(
      "Relay authorization does not match the required shape.",
      "MALFORMED_REQUEST",
      { status: 400 },
    );
  }
}

// The stateless half, run before the session lock: the envelope signature,
// the host key, and for an enrollment the coordinator's signature over this
// session, role and sender key. Returns whether the envelope is an enrollment.
function verifyAuthorizedEnvelope(session, envelope, nowMs) {
  const authorization = session.authorization;
  if (authorization === UNUSABLE_AUTHORIZATION) throw bindingMismatch();
  try {
    verifyEnvelope(envelope);
  } catch {
    throw bindingMismatch();
  }
  if (envelope.role === "host") {
    if (envelope.senderKey !== authorization.hostSenderKey) throw bindingMismatch();
    return false;
  }
  if (!BOUND_ROLES.includes(envelope.role)) throw bindingMismatch();
  if (envelope.kind !== AGENT_HANDSHAKE_V2_SENDER_ENROLLMENT_KIND) return false;
  try {
    verifySenderEnrollmentBinding(envelope.body, {
      coordinatorKeyRing: authorization.coordinatorKeys,
      expectedRole: envelope.role,
      expectedSenderKey: envelope.senderKey,
      expectedSessionId: session.sessionId,
      nowMs,
    });
  } catch {
    throw bindingMismatch();
  }
  return true;
}

// The stateful half, run under the session lock (or during replay): returns
// the binding this envelope creates, or null; throws if the session's
// bindings refuse it. Nothing is applied here -- the caller applies the
// binding only once the message is journalled.
function bindingFor(session, envelope, isEnrollment) {
  if (envelope.role === "host") return null;
  const current = session.bindings[envelope.role];
  if (isEnrollment) {
    if (current !== null) throw roleAlreadyBound();
    const other = envelope.role === "initiator" ? "responder" : "initiator";
    if (session.bindings[other] === envelope.senderKey) throw bindingMismatch();
    return { role: envelope.role, senderKey: envelope.senderKey };
  }
  if (current === null || current !== envelope.senderKey) throw bindingMismatch();
  return null;
}

// Replay: every journalled message of an opted-in session was admitted when
// it was written, so the bindings are rebuilt from the journalled enrollments
// in order. A record that does not conform to them is not served. An
// enrollment's freshness was judged at admission (H-REQ-07) and is not judged
// again against the clock at replay; a refused enrollment was never journalled.
function replayAdmits(session, envelope) {
  const authorization = session.authorization;
  if (authorization === UNUSABLE_AUTHORIZATION || typeof envelope.role !== "string") {
    return false;
  }
  if (envelope.role === "host") return envelope.senderKey === authorization.hostSenderKey;
  if (!BOUND_ROLES.includes(envelope.role)) return false;
  let binding;
  try {
    binding = bindingFor(
      session,
      envelope,
      envelope.kind === AGENT_HANDSHAKE_V2_SENDER_ENROLLMENT_KIND,
    );
  } catch {
    return false;
  }
  if (binding !== null) session.bindings[binding.role] = binding.senderKey;
  return true;
}

function applyJournalRecord(session, record) {
  if (!isPlainObject(record)) {
    return;
  }
  if (record.type === "session-created") {
    session.discovery = record.discovery ?? undefined;
    if (record.discovery !== undefined) {
      session.publishedAtMs = record.publishedAtMs ?? 0;
    }
    if (record.relayAuthorization !== undefined && record.relayAuthorization !== null) {
      try {
        session.authorization = validateRelayAuthorization(record.relayAuthorization);
      } catch {
        session.authorization = UNUSABLE_AUTHORIZATION;
      }
    }
    return;
  }
  if (record.type === "message" && isPlainObject(record.envelope)) {
    if (session.authorization !== null && !replayAdmits(session, record.envelope)) {
      return;
    }
    session.messages.push(record.envelope);
    const seqNum = Number(record.envelope.seq);
    if (Number.isSafeInteger(seqNum) && seqNum > session.lastSeq) {
      session.lastSeq = seqNum;
    }
    return;
  }
  if (
    record.type === "evidence" &&
    typeof record.role === "string" &&
    isPlainObject(record.triple)
  ) {
    try {
      session.evidence[record.role] = {
        json: Buffer.from(record.triple.json, "base64"),
        markdown: Buffer.from(record.triple.markdown, "base64"),
        marker: Buffer.from(record.triple.marker, "base64"),
      };
    } catch {
      // A malformed evidence journal record is tolerated the same way a
      // malformed line is: it is dropped rather than crashing the relay.
    }
    return;
  }
  if (record.type === "monitor-snapshot" && isPlainObject(record.snapshot)) {
    // Already validated at write time (handlePutSnapshot); replay trusts it
    // rather than re-validating, the same way "message" records above do.
    session.monitorSnapshot = record.snapshot;
    return;
  }
  if (record.type === "result" && isPlainObject(record.envelope)) {
    session.resultEnvelope = record.envelope;
  }
}

async function replayJournal(session) {
  let raw;
  try {
    raw = await readFile(session.journalPath, "utf8");
  } catch (error) {
    if (error?.code === "ENOENT") {
      return;
    }
    throw error;
  }
  for (const line of raw.split("\n")) {
    if (line.length === 0) {
      continue;
    }
    let record;
    try {
      record = JSON.parse(line);
    } catch {
      // A partial trailing line from a crash mid-write is tolerated; the
      // relay resumes from whatever complete lines exist.
      continue;
    }
    applyJournalRecord(session, record);
  }
  session.journalNeedsNewline = raw.length > 0 && !raw.endsWith("\n");
}

// A journal with content. An empty file is what a create whose first append failed
// leaves behind; it holds no session, so its id may be registered again.
async function journalExists(journalPath) {
  try {
    return (await stat(journalPath)).size > 0;
  } catch (error) {
    if (error?.code === "ENOENT") return false;
    throw error;
  }
}

async function loadExistingSessions(stateDir, sessions, appendJournal, { retentionMs, nowMs }) {
  let entries;
  try {
    entries = await readdir(stateDir, { withFileTypes: true });
  } catch (error) {
    if (error?.code === "ENOENT") {
      return;
    }
    throw error;
  }
  const journals = [];
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith(JOURNAL_SUFFIX)) {
      continue;
    }
    const sessionId = entry.name.slice(0, -JOURNAL_SUFFIX.length);
    if (!SESSION_ID_PATTERN.test(sessionId)) {
      continue;
    }
    const journalPath = join(stateDir, entry.name);
    let mtimeMs;
    try {
      ({ mtimeMs } = await stat(journalPath));
    } catch (error) {
      // Removed between readdir and stat: nothing to load.
      if (error?.code === "ENOENT") continue;
      throw error;
    }
    journals.push({ sessionId, journalPath, mtimeMs });
  }
  // Retention: a journal idle longer than retentionMs is left on disk, unread, except
  // the newest one, so "current" still answers after a quiet spell and a restart.
  const newestMtimeMs = Math.max(-Infinity, ...journals.map((journal) => journal.mtimeMs));
  for (const { sessionId, journalPath, mtimeMs } of journals) {
    if (retentionMs !== undefined && nowMs - mtimeMs > retentionMs && mtimeMs !== newestMtimeMs) {
      continue;
    }
    const session = createSessionState(sessionId, journalPath, appendJournal);
    session.lastActivityAtMs = mtimeMs;
    await replayJournal(session);
    sessions.set(sessionId, session);
  }
}

// The one place a journal line reaches disk. Injectable through
// createRelayServer({ appendJournal }) so tests can hold a write open (to pin
// down an interleaving) or make it fail (to prove state does not advance).
function defaultAppendJournal(journalPath, line) {
  return appendFile(journalPath, line, "utf8");
}

// Callers must hold the session's lock (withSessionLock), or own a session
// that is not yet in the sessions map, so appends for one journal never
// overlap and land in the order their state changes are applied.
async function appendJournalLine(session, record) {
  await session.appendJournal(
    session.journalPath,
    `${session.journalNeedsNewline ? "\n" : ""}${JSON.stringify(record)}\n`,
  );
  session.journalNeedsNewline = false;
}

// Every mutation of a session's state runs through this per-session queue:
// check, journal, then apply, with no other mutation of the same session able
// to slip in between. Without it, two requests could both pass a check before
// either had written (two concurrent POSTs with the same seq were both
// accepted, leaving a duplicate seq in the journal and in memory that every
// later client read rejected as MESSAGE_SEQ_ORDER_INVALID). A failed step
// rejects only its own caller; the queue itself never stays rejected, so one
// failed append cannot wedge the session.
//
// Request bodies are read and validated before entering the queue, so a slow
// client cannot hold the session hostage while it trickles bytes in.
function withSessionLock(session, fn) {
  session.inFlight += 1;
  const run = session.lock.then(fn);
  session.lock = run.then(
    () => undefined,
    () => undefined,
  );
  run.then(
    () => { session.inFlight -= 1; },
    () => { session.inFlight -= 1; },
  );
  return run;
}

// Retention sweep (opt-in through retentionMs). Drops sessions idle longer than the
// retention from memory, at most once per interval. Never the current session, nor
// one with a waiting long-poll or a queued mutation. Journals stay on disk, and
// handleCreateSession refuses an id whose journal exists, so a swept id cannot be
// registered again.
const MAX_SWEEP_INTERVAL_MS = 60 * 60 * 1000;

function sweepIdleSessions(relay) {
  if (relay.retentionMs === undefined) return;
  const nowMs = relay.now();
  if (nowMs - relay.lastSweepAtMs < Math.min(relay.retentionMs, MAX_SWEEP_INTERVAL_MS)) return;
  relay.lastSweepAtMs = nowMs;
  const current = newestPublishedSession(relay.sessions);
  for (const [sessionId, session] of relay.sessions) {
    if (session === current || session.waiters.size > 0 || session.inFlight > 0) continue;
    if (nowMs - session.lastActivityAtMs > relay.retentionMs) relay.sessions.delete(sessionId);
  }
}

function messagesAfter(session, afterSeq) {
  return session.messages.filter(
    (envelope) => Number(envelope.seq) > afterSeq,
  );
}

function notifyWaiters(session, newSeq) {
  for (const waiter of [...session.waiters]) {
    if (newSeq > waiter.afterSeq) {
      waiter.finish(messagesAfter(session, waiter.afterSeq));
    }
  }
}

function waitForMessages(session, afterSeq, waitMs, req) {
  const immediate = messagesAfter(session, afterSeq);
  if (immediate.length > 0 || waitMs <= 0) {
    return Promise.resolve(immediate);
  }
  return new Promise((resolve) => {
    const waiter = { afterSeq, done: false, timer: null };
    const finish = (value) => {
      if (waiter.done) {
        return;
      }
      waiter.done = true;
      clearTimeout(waiter.timer);
      session.waiters.delete(waiter);
      req.removeListener("close", onClose);
      resolve(value);
    };
    waiter.finish = finish;
    waiter.timer = setTimeout(
      () => finish(messagesAfter(session, afterSeq)),
      waitMs,
    );
    function onClose() {
      finish(messagesAfter(session, afterSeq));
    }
    req.on("close", onClose);
    session.waiters.add(waiter);
  });
}

function requireSession(sessions, sessionId) {
  const session = sessions.get(sessionId);
  if (!session) {
    throw new RelayError("Unknown session.", "UNKNOWN_SESSION", {
      status: 404,
    });
  }
  return session;
}

function requireRole(role) {
  if (!PARTY_ROLES.includes(role)) {
    throw new RelayError("Unknown evidence role.", "UNKNOWN_ROLE", {
      status: 400,
    });
  }
  return role;
}

async function handleCreateSession(
  req,
  sessions,
  pendingSessionIds,
  stateDir,
  appendJournal,
  nowMs,
) {
  const bodyBuf = await readBoundedBody(
    req,
    MAX_SESSION_CREATE_BYTES,
    "BODY_TOO_LARGE",
  );
  const body = parseJsonBody(bodyBuf);
  if (body !== undefined && !isPlainObject(body)) {
    throw new RelayError(
      "Session registration body must be a JSON object.",
      "MALFORMED_REQUEST",
      { status: 400 },
    );
  }

  let sessionId = body?.sessionId;
  if (sessionId === undefined) {
    sessionId = randomUUID();
  }
  if (typeof sessionId !== "string" || !SESSION_ID_PATTERN.test(sessionId)) {
    throw new RelayError("Invalid session id.", "MALFORMED_SESSION_ID", {
      status: 400,
    });
  }
  if (sessions.has(sessionId) || pendingSessionIds.has(sessionId)) {
    throw new RelayError("Session already exists.", "SESSION_EXISTS", {
      status: 409,
    });
  }
  const journalPath = join(stateDir, `${sessionId}${JOURNAL_SUFFIX}`);

  let discovery;
  if (body?.discovery !== undefined) {
    if (!isPlainObject(body.discovery) && !Array.isArray(body.discovery)) {
      throw new RelayError(
        "Discovery document must be a JSON object or array.",
        "MALFORMED_REQUEST",
        { status: 400 },
      );
    }
    discovery = body.discovery;
  }

  // H-REQ-01: the opt-in to sender binding. Absent means a legacy session.
  const relayAuthorization = body?.relayAuthorization === undefined
    ? null
    : readRelayAuthorization(body.relayAuthorization);

  const session = createSessionState(sessionId, journalPath, appendJournal);
  session.discovery = discovery;
  session.lastActivityAtMs = nowMs;
  session.authorization = relayAuthorization;
  session.publishedAtMs = Date.now();
  // Reserve the id before the first await so two concurrent registrations
  // for the same id cannot both pass the check above, but publish the session
  // only once its creation is journalled: until then nobody else can read or
  // write it, and if the append fails the id is released with nothing left
  // behind in memory.
  pendingSessionIds.add(sessionId);
  try {
    // A journal already on disk (a session no longer in memory: swept, or not
    // loaded at start) keeps its id: appending to it would mix two sessions.
    if (await journalExists(journalPath)) {
      throw new RelayError("Session already exists.", "SESSION_EXISTS", {
        status: 409,
      });
    }
    await appendJournalLine(session, {
      type: "session-created",
      sessionId,
      discovery: discovery ?? null,
      // Journalled because the restore path reads it back, and without it
      // every session recovered after a restart carried publishedAtMs 0 --
      // which is what "current" and the run list both order by. The alias
      // survived only because a live run always outranks a zero.
      publishedAtMs: session.publishedAtMs,
      // Present only for an opted-in session, so legacy records are unchanged;
      // replay restores the authorization and then the bindings from it.
      ...(relayAuthorization === null ? {} : { relayAuthorization }),
    });
    sessions.set(sessionId, session);
  } finally {
    pendingSessionIds.delete(sessionId);
  }

  return { sessionId, paymentMoved: false };
}

async function handlePostMessage(req, sessions, sessionId, now) {
  const session = requireSession(sessions, sessionId);
  const bodyBuf = await readBoundedBody(
    req,
    MAX_MESSAGE_BODY_BYTES,
    "BODY_TOO_LARGE",
  );
  const body = parseJsonBody(bodyBuf);
  const envelope = validateEnvelopeShape(body, sessionId);
  // H-REQ-01: signatures are checked before the lock; the binding decision,
  // which depends on what is already bound, is made under it.
  const isEnrollment = session.authorization === null
    ? false
    : verifyAuthorizedEnvelope(session, envelope, now());

  const seqNum = Number(envelope.seq);
  // The binding check, the seq check, the journal append and the in-memory
  // commit are one step under the session lock: a second POST with the same
  // seq waits here and then sees the first one's lastSeq, so it gets
  // SEQ_CONFLICT instead of being stored as a duplicate; a second enrollment
  // for a role waits here and then sees the first one's binding.
  return withSessionLock(session, async () => {
    // H-REQ-07: a request can wait here behind another one's journal write,
    // so an enrollment's freshness is judged again at admission time.
    if (isEnrollment && !isSenderEnrollmentCurrent(envelope.body.enrollment, now())) {
      throw bindingMismatch();
    }
    const binding = session.authorization === null
      ? null
      : bindingFor(session, envelope, isEnrollment);
    const expectedSeq = session.lastSeq + 1;
    if (seqNum !== expectedSeq) {
      throw new RelayError(
        "Message sequence number is out of order.",
        "SEQ_CONFLICT",
        { status: 409, detail: { expectedSeq: String(expectedSeq) } },
      );
    }

    // Journal before memory: if the append fails nothing below runs, so the
    // session neither serves nor counts a message the journal does not hold.
    await appendJournalLine(session, { type: "message", envelope });
    session.messages.push(envelope);
    session.lastSeq = seqNum;
    if (binding !== null) session.bindings[binding.role] = binding.senderKey;
    notifyWaiters(session, seqNum);

    return { seq: envelope.seq };
  });
}

async function handleGetMessages(req, sessions, sessionId, url, shuttingDown) {
  const session = requireSession(sessions, sessionId);

  const afterParam = url.searchParams.get("after") ?? "0";
  if (!SEQ_PATTERN.test(afterParam)) {
    throw new RelayError("Invalid 'after' query parameter.", "MALFORMED_QUERY", {
      status: 400,
    });
  }
  const afterSeq = Number(afterParam);

  const waitParam = url.searchParams.get("waitMs");
  let waitMs = waitParam === null ? DEFAULT_WAIT_MS : Number(waitParam);
  if (!Number.isFinite(waitMs) || waitMs < 0) {
    throw new RelayError(
      "Invalid 'waitMs' query parameter.",
      "MALFORMED_QUERY",
      { status: 400 },
    );
  }
  // A long-poll that starts while the relay shuts down answers at once.
  waitMs = shuttingDown ? 0 : Math.min(waitMs, MAX_WAIT_MS);

  const messages = await waitForMessages(session, afterSeq, waitMs, req);
  return { messages };
}

async function handlePutEvidence(req, sessions, sessionId, role) {
  const session = requireSession(sessions, sessionId);
  requireRole(role);

  const bodyBuf = await readBoundedBody(
    req,
    MAX_EVIDENCE_REQUEST_BYTES,
    "BODY_TOO_LARGE",
  );
  const body = parseJsonBody(bodyBuf);
  if (!hasExactKeys(body, ["json", "markdown", "marker"])) {
    throw new RelayError(
      "Evidence body must contain exactly json, markdown, and marker.",
      "MALFORMED_EVIDENCE",
      { status: 400 },
    );
  }

  const parts = {};
  for (const part of ["json", "markdown", "marker"]) {
    const value = body[part];
    if (typeof value !== "string" || !BASE64_PATTERN.test(value)) {
      throw new RelayError(
        `Evidence part "${part}" must be base64-encoded.`,
        "MALFORMED_EVIDENCE",
        { status: 400 },
      );
    }
    parts[part] = Buffer.from(value, "base64");
  }

  for (const part of ["json", "markdown", "marker"]) {
    if (parts[part].byteLength > EVIDENCE_PART_LIMITS[part]) {
      throw new RelayError(
        `Evidence part "${part}" exceeds the allowed size.`,
        "EVIDENCE_TOO_LARGE",
        { status: 413 },
      );
    }
  }

  // Journal before memory, under the session lock: evidence is never served
  // before it is durable, a failed append leaves the previous upload (or
  // none) in place, and concurrent uploads apply in journal order, so memory
  // always equals what a restart would replay.
  await withSessionLock(session, async () => {
    await appendJournalLine(session, {
      type: "evidence",
      role,
      triple: {
        json: parts.json.toString("base64"),
        markdown: parts.markdown.toString("base64"),
        marker: parts.marker.toString("base64"),
      },
    });
    session.evidence[role] = parts;
  });

  return { role };
}

function handleGetEvidence(sessions, sessionId, role) {
  const session = requireSession(sessions, sessionId);
  requireRole(role);
  const parts = session.evidence[role];
  if (!parts) {
    throw new RelayError(
      "Evidence has not been uploaded for this role.",
      "EVIDENCE_NOT_FOUND",
      { status: 404 },
    );
  }
  return {
    role,
    json: parts.json.toString("base64"),
    markdown: parts.markdown.toString("base64"),
    marker: parts.marker.toString("base64"),
  };
}

// "current" is a permanent alias for the newest session that has published a
// discovery document. One rule serves both the invitation link and the monitor
// link, which is the point: whatever a stakeholder was sent and whatever is on
// the projector are guaranteed to be the same run. The alias resolves only the
// first fetch -- every signed artifact still binds to the real session id, which
// the requestor reads out of the discovery document and uses from then on.
// When a session opened, tolerating sessions journalled before publishedAtMs
// was recorded: those restore as 0, and ordering every one of them equally
// makes "newest" whichever the map happens to yield first. Their snapshot still
// knows when the run began, so it is used as the fallback. Shared with the run
// list so both agree on which run is the current one.
function sessionStartedAtMs(session) {
  return (
    session.publishedAtMs ||
    session.monitorSnapshot?.timing?.createdAtMs ||
    session.monitorSnapshot?.stageHistory?.[0]?.atMs ||
    session.monitorSnapshot?.updatedAtMs ||
    0
  );
}

function newestPublishedSession(sessions) {
  let newest = null;
  let newestAtMs = -1;
  for (const candidate of sessions.values()) {
    if (candidate.discovery === undefined) continue;
    const startedAtMs = sessionStartedAtMs(candidate);
    // >= not >: Map iteration is insertion order, so a same-millisecond tie —
    // easy to hit when two sessions open back-to-back — resolves to the most
    // recently created session instead of the oldest one in the map.
    if (startedAtMs >= newestAtMs) {
      newest = candidate;
      newestAtMs = startedAtMs;
    }
  }
  return newest;
}

// GET /v1/runs -- every run this relay has held, newest first, as a flat list.
//
// Read-only bookkeeping over what is already public: session id, when it
// opened, how far it got, the three block heights, and the verdict if one was
// published. The verdict is echoed from the snapshot the operator set from the
// verifier's own return value; nothing here derives an outcome, and paymentMoved
// is a constant because there is no code path that could make it anything else.
const RUN_HISTORY_LIMIT = 50;

function handleRuns(sessions) {
  const runs = [];
  for (const session of sessions.values()) {
    if (session.discovery === undefined) continue;
    const snapshot = session.monitorSnapshot;
    const isAgentV2 = snapshot?.schema === "clockchain.agent-handshake-snapshot/v2";
    const anchors = isAgentV2 ? snapshot?.receipts ?? null : snapshot?.anchors ?? null;
    const stage = isAgentV2
      ? snapshot?.certificate !== null
        ? "CERTIFIED"
        : snapshot?.failure !== null
          ? "FAILED"
          : snapshot?.checker?.stage === "VERIFYING"
            ? "VERIFYING"
            : null
      : snapshot?.currentStage ?? null;
    const outcome = isAgentV2
      ? snapshot?.certificate?.outcome ?? null
      : snapshot?.verdict?.outcome ?? null;
    const reasonCode = isAgentV2
      ? snapshot?.failure?.reasonCode ?? null
      : snapshot?.reasonCode ?? null;
    runs.push({
      sessionId: session.sessionId,
      startedAtMs: sessionStartedAtMs(session),
      stage,
      outcome,
      reasonCode,
      anchors: {
        proposal: anchors?.proposal?.blockHeight ?? null,
        acceptance: anchors?.acceptance?.blockHeight ?? null,
        acknowledgment: anchors?.acknowledgment?.blockHeight ?? null,
      },
    });
  }
  runs.sort((a, b) => b.startedAtMs - a.startedAtMs);
  return {
    ok: true,
    paymentMoved: false,
    runs: runs.slice(0, RUN_HISTORY_LIMIT),
  };
}

function handleDiscovery(sessions, sessionId) {
  if (sessionId === "current") {
    const newest = newestPublishedSession(sessions);
    if (newest === null) {
      throw new RelayError(
        "No session is currently open.",
        "DISCOVERY_NOT_SET",
        { status: 404 },
      );
    }
    return newest.discovery;
  }
  const session = requireSession(sessions, sessionId);
  if (session.discovery === undefined) {
    throw new RelayError(
      "No discovery document has been published for this session.",
      "DISCOVERY_NOT_SET",
      { status: 404 },
    );
  }
  return session.discovery;
}

// GET /v1/blocks/{height} re-reads one Clockchain block and returns what the
// ledger itself says about it.
//
// This exists because Clockchain's own explorer is token-gated -- every path on
// mcp.clockchain.network except /health answers 401 -- so "go and check this
// block yourself" has nowhere public to point. Relaying the read is the honest
// second best: the answer is the ledger's, fetched fresh, and the page that
// shows it says plainly that it came through this server.
//
// Two limits keep this from becoming something it should not be. It serves only
// a height that already appears as an anchor in a session this relay holds, so
// the demo's token cannot be used to scrape the ledger at large; and results are
// cached, because a block is immutable once written. The relay still holds no
// authority over any handshake: this is a read.
const blockCache = new Map();

// Held for the life of the process. Minting is rate-limited per IP (10/hour) and
// that quota is also the documented fallback when the operator's own laptop runs
// dry, so this mints at most once per relay restart and reuses it. A token file
// wins if one is ever placed here.
let cachedLedgerToken = null;

async function ledgerToken(mintDemoToken) {
  if (cachedLedgerToken !== null) return cachedLedgerToken;
  try {
    const fromFile = (await readFile(join(process.cwd(), "keys/clockchain.token"), "utf8")).trim();
    if (fromFile !== "") {
      cachedLedgerToken = fromFile;
      return cachedLedgerToken;
    }
  } catch {
    // No token file on this host; mint one instead.
  }
  cachedLedgerToken = (await mintDemoToken({})).trim();
  return cachedLedgerToken;
}

function findAnchoredBlock(sessions, height) {
  for (const session of sessions.values()) {
    const anchors = session.monitorSnapshot?.anchors;
    if (!anchors) continue;
    for (const anchor of Object.values(anchors)) {
      if (anchor !== null && anchor?.blockHeight === height) return anchor;
    }
  }
  return null;
}

async function ledgerClientFor(injected) {
  if (injected !== undefined && injected !== null) {
    return injected;
  }
  const { createMcpClient, mintDemoToken } = await import("../core/clockchain.mjs");
  const token = await ledgerToken(mintDemoToken);
  return createMcpClient({ token });
}

async function handleBlock(sessions, height, injectedClient) {
  if (!/^[0-9]{1,12}$/.test(height)) {
    throw new RelayError("Block height must be a decimal integer.", "MALFORMED_HEIGHT", {
      status: 400,
    });
  }
  const cached = blockCache.get(height);
  if (cached !== undefined) return cached;

  const anchor = findAnchoredBlock(sessions, height);
  if (anchor === null) {
    throw new RelayError(
      "No run held by this relay anchored that block.",
      "UNKNOWN_BLOCK",
      { status: 404 },
    );
  }

  let block;
  try {
    const client = await ledgerClientFor(injectedClient);
    block = await client.getBlock({ height: Number(height) });
  } catch (error) {
    // Named, because "it failed" is useless at a podium. Token minting is
    // rate-limited per IP, and that is the one failure likely to be seen here.
    throw new RelayError(
      `Could not re-read that block from the ledger: ${error?.message ?? error}`,
      "LEDGER_READ_FAILED",
      { status: 502 },
    );
  }

  const body = {
    ok: true,
    paymentMoved: false,
    blockHeight: block.blockHeight,
    blockTime: block.blockTime,
    proposerAddress: block.proposerAddress,
    anchor: {
      kind: anchor.kind,
      ledgerId: anchor.ledgerId,
      digest: anchor.receipt?.digest ?? null,
    },
    source: "Read from Clockchain by the demo relay. The ledger's own endpoint requires a token.",
  };
  blockCache.set(height, body);
  return body;
}


function findAnchorByLedgerId(sessions, ledgerId) {
  for (const session of sessions.values()) {
    const anchors = session.monitorSnapshot?.anchors;
    if (!anchors) continue;
    for (const anchor of Object.values(anchors)) {
      if (anchor !== null && anchor?.ledgerId === ledgerId) return anchor;
    }
  }
  return null;
}

const LEDGER_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

async function handleVerify(sessions, ledgerId, injectedClient) {
  if (!LEDGER_ID_PATTERN.test(ledgerId)) {
    throw new RelayError("Ledger id must be a UUID.", "MALFORMED_LEDGER_ID", { status: 400 });
  }
  const cached = blockCache.get(`verify:${ledgerId}`);
  if (cached !== undefined) return cached;

  const anchor = findAnchorByLedgerId(sessions, ledgerId);
  if (anchor === null) {
    throw new RelayError(
      "No run held by this relay anchored that ledger id.",
      "UNKNOWN_LEDGER_ID",
      { status: 404 },
    );
  }

  let result;
  const expected = {
    anchoredHash: anchor.receipt?.anchoredHash ?? null,
    blockHeight: anchor.blockHeight,
    ledgerId,
  };
  try {
    const client = await ledgerClientFor(injectedClient);
    result = await client.verifyCrossParty({
      ledgerId,
      blockHeight: anchor.blockHeight,
      hash: anchor.receipt?.anchoredHash ?? null,
    });
    assertCrossPartyVerification(result, expected);
  } catch (error) {
    throw new RelayError(
      `Could not verify that receipt on the ledger: ${error?.message ?? error}`,
      "LEDGER_VERIFY_FAILED",
      { status: 502 },
    );
  }

  const body = {
    ok: true,
    paymentMoved: false,
    ledgerId,
    blockHeight: anchor.blockHeight,
    anchoredHash: expected.anchoredHash,
    verified: true,
    source: "Verified on Clockchain by the demo relay. The ledger's own endpoint requires a token.",
  };
  blockCache.set(`verify:${ledgerId}`, body);
  return body;
}

const AGENT_ID_PATTERN = /^(?:0|[1-9][0-9]*)$/;

async function handleAgent(agentId, injectedClient) {
  if (!AGENT_ID_PATTERN.test(agentId)) {
    throw new RelayError("Agent id must be a decimal integer.", "MALFORMED_AGENT_ID", { status: 400 });
  }

  let result;
  try {
    const client = await ledgerClientFor(injectedClient);
    result = await client.resolveAgent(agentId);
  } catch (error) {
    throw new RelayError(
      `Could not resolve that agent on the ledger: ${error?.message ?? error}`,
      "LEDGER_RESOLVE_FAILED",
      { status: 502 },
    );
  }

  return {
    ok: true,
    paymentMoved: false,
    agentId,
    status: result?.status ?? "unknown",
    owner: result?.owner ?? null,
    agentURI: result?.agentURI ?? null,
    source: "Resolved on Clockchain by the demo relay. The ledger's own endpoint requires a token.",
  };
}

// GET returns the published monitor snapshot verbatim once one exists (see
// src/monitor/snapshot.mjs for the shape the stakeholder page expects at
// this exact URL) -- otherwise it falls back to the relay's own bookkeeping
// summary, which predates the monitor and is kept for whatever already reads
// it. The two shapes are distinguishable by their keys; a caller doing
// validateSnapshot() on the fallback shape will simply reject it, which is
// correct: there is nothing to render yet.
function handleSnapshot(sessions, sessionId) {
  // The monitor page polls this with whatever id is in its own URL, so the
  // "current" alias has to be understood here too or the permanent projector
  // link would render an empty page.
  let session;
  if (sessionId === "current") {
    session = newestPublishedSession(sessions);
    if (session === null) {
      throw new RelayError("No session is currently open.", "UNKNOWN_SESSION", {
        status: 404,
      });
    }
  } else {
    session = requireSession(sessions, sessionId);
  }
  if (session.monitorSnapshot !== null) {
    return session.monitorSnapshot;
  }
  return {
    ok: true,
    sessionId: session.sessionId,
    paymentMoved: false,
    lastSeq: String(session.lastSeq),
    messageCount: session.messages.length,
    messages: session.messages.map((envelope) => ({
      seq: envelope.seq,
      role: envelope.role,
      kind: envelope.kind,
    })),
    evidence: {
      payer: Boolean(session.evidence.payer),
      payee: Boolean(session.evidence.payee),
    },
    discoverySet: session.discovery !== undefined,
  };
}

// PUT publishes a monitor snapshot for a session -- the operator process is
// the only expected caller. Like evidence PUT, the relay does not
// authenticate this: it is an untrusted mailbox by design (see file header),
// and a snapshot is a narration of a run, not an authority over it -- a bad
// actor publishing a false snapshot cannot move the literal verdict word
// (that only ever comes from the verifier's signed publication, rendered
// from the verdict field this endpoint merely carries) and cannot make
// paymentMoved anything but false (validateSnapshot rejects that outright).
async function handlePutSnapshot(req, sessions, sessionId) {
  const session = requireSession(sessions, sessionId);
  const bodyBuf = await readBoundedBody(
    req,
    MAX_SNAPSHOT_BODY_BYTES,
    "BODY_TOO_LARGE",
  );
  const body = parseJsonBody(bodyBuf);
  if (!isPlainObject(body) || body.sessionId !== sessionId) {
    throw new RelayError(
      "Snapshot body must be a monitor snapshot for this session.",
      "MALFORMED_SNAPSHOT",
      { status: 400 },
    );
  }
  try {
    if (body.schema === AGENT_HANDSHAKE_V2_SNAPSHOT_SCHEMA) {
      validateAgentHandshakeV2Snapshot(body);
    } else if (body.schema === AGENT_HANDSHAKE_SNAPSHOT_SCHEMA) {
      validateAgentHandshakeSnapshot(body);
    } else {
      validateSnapshot(body);
    }
  } catch {
    throw new RelayError(
      "Snapshot does not match the required shape.",
      "MALFORMED_SNAPSHOT",
      { status: 400 },
    );
  }

  // Journal before memory, under the session lock (same rule as evidence).
  await withSessionLock(session, async () => {
    await appendJournalLine(session, { type: "monitor-snapshot", snapshot: body });
    session.monitorSnapshot = body;
  });

  return { sessionId };
}

async function serveStaticFile(res, filePath, contentType) {
  let body;
  try {
    body = await readFile(filePath);
  } catch {
    throw new RelayError("Static asset not found.", "NOT_FOUND", {
      status: 404,
    });
  }
  res.writeHead(200, {
    "content-type": contentType,
    "content-length": String(body.length),
    "cache-control": "no-store",
  });
  res.end(body);
}

// The closing certificate: the host's signed handshake-result/v1, the one
// document both kits fetch at the end of a run. The relay stores and serves it
// exactly as published -- shape-checked so the board and the kits can rely on
// its structure, but never signature-checked here: the relay is an untrusted
// mailbox, and the certificate's protection is that readers verify its
// signature against the operator key the session's descriptor already named.
// Last write wins, same as the snapshot: an unauthenticated relay cannot stop
// a determined forger anyway, and a forged certificate fails the reader's key
// check, which is the control that actually holds.
async function handlePutResult(req, sessions, sessionId) {
  const session = requireSession(sessions, sessionId);
  const bodyBuf = await readBoundedBody(
    req,
    MAX_RESULT_BODY_BYTES,
    "BODY_TOO_LARGE",
  );
  const envelope = parseJsonBody(bodyBuf);
  if (!isPlainObject(envelope) || envelope?.result?.sessionId !== sessionId) {
    throw new RelayError(
      "Result body must be a signed handshake result for this session.",
      "MALFORMED_RESULT",
      { status: 400 },
    );
  }
  try {
    if (envelope?.result?.schema === AGENT_HANDSHAKE_V2_RESULT_SCHEMA) {
      validateAgentHandshakeV2ResultEnvelope(envelope);
    } else if (envelope?.result?.schema === AGENT_HANDSHAKE_RESULT_SCHEMA) {
      validateAgentHandshakeResultEnvelope(envelope);
    } else {
      validateResultEnvelope(envelope);
    }
  } catch (error) {
    if (error instanceof ResultError) {
      throw new RelayError(error.message, "MALFORMED_RESULT", { status: 400 });
    }
    throw error;
  }
  // Journal before memory, under the session lock (same rule as evidence).
  await withSessionLock(session, async () => {
    await appendJournalLine(session, { type: "result", envelope });
    session.resultEnvelope = envelope;
  });
  return { paymentMoved: false };
}

function handleGetResult(sessions, sessionId) {
  const session = requireSession(sessions, sessionId);
  if (session.resultEnvelope === null) {
    throw new RelayError(
      "No result has been published for this session.",
      "RESULT_NOT_SET",
      { status: 404 },
    );
  }
  return session.resultEnvelope;
}

async function dispatch(req, res, relay) {
  const { sessions, pendingSessionIds, stateDir, ledgerClient, appendJournal, now } = relay;
  const url = new URL(req.url, "http://relay.local");
  const segments = url.pathname.split("/").filter(Boolean);
  const method = req.method;
  sweepIdleSessions(relay);
  if (segments[0] === "v1" && (segments[1] === "sessions" || segments[1] === "discovery") && segments[2] !== undefined) {
    const named = sessions.get(segments[2]);
    if (named !== undefined) named.lastActivityAtMs = now();
  }

  if (method === "GET" && segments.length === 1 && segments[0] === "healthz") {
    writeJson(res, 200, {
      ok: true,
      paymentMoved: false,
      sessions: sessions.size,
    });
    return;
  }

  if (method === "GET" && segments.length === 1 && segments[0] === "snapshot.mjs") {
    await serveStaticFile(res, SNAPSHOT_MODULE_PATH, "text/javascript; charset=utf-8");
    return;
  }

  if (method === "GET" && segments.length === 2 && segments[0] === "monitor") {
    const asset = STAKEHOLDER_STATIC_FILES[segments[1]];
    if (asset) {
      await serveStaticFile(res, asset.file, asset.contentType);
    } else {
      // Any other second segment is treated as a session id, not a missing
      // asset -- the page itself is what decides whether that session
      // exists, by polling the snapshot endpoint after it loads.
      await serveStaticFile(res, STAKEHOLDER_INDEX_FILE, "text/html; charset=utf-8");
    }
    return;
  }

  if (segments[0] !== "v1") {
    throw new RelayError("Unknown route.", "NOT_FOUND", { status: 404 });
  }

  if (method === "POST" && segments.length === 2 && segments[1] === "sessions") {
    const result = await handleCreateSession(
      req,
      sessions,
      pendingSessionIds,
      stateDir,
      appendJournal,
      now(),
    );
    writeJson(res, 201, { ok: true, ...result });
    return;
  }

  if (method === "GET" && segments.length === 2 && segments[1] === "runs") {
    writeJson(res, 200, handleRuns(sessions));
    return;
  }

  if (method === "GET" && segments.length === 3 && segments[1] === "blocks") {
    const block = await handleBlock(sessions, segments[2], ledgerClient);
    writeJson(res, 200, block);
    return;
  }

  if (method === "GET" && segments.length === 3 && segments[1] === "verify") {
    const verify = await handleVerify(sessions, segments[2], ledgerClient);
    writeJson(res, 200, verify);
    return;
  }

  if (method === "GET" && segments.length === 3 && segments[1] === "agents") {
    const agent = await handleAgent(segments[2], ledgerClient);
    writeJson(res, 200, agent);
    return;
  }

  if (
    segments[1] === "discovery" &&
    segments.length === 3 &&
    method === "GET"
  ) {
    const discovery = handleDiscovery(sessions, segments[2]);
    writeJson(res, 200, discovery);
    return;
  }

  if (segments[1] === "sessions" && segments.length >= 3) {
    const sessionId = segments[2];

    if (method === "POST" && segments.length === 4 && segments[3] === "messages") {
      const result = await handlePostMessage(req, sessions, sessionId, now);
      writeJson(res, 201, { ok: true, ...result });
      return;
    }

    if (method === "GET" && segments.length === 4 && segments[3] === "messages") {
      const result = await handleGetMessages(req, sessions, sessionId, url, relay.shuttingDown);
      writeJson(res, 200, { ok: true, ...result });
      return;
    }

    if (segments.length === 5 && segments[3] === "evidence") {
      const role = segments[4];
      if (method === "PUT") {
        const result = await handlePutEvidence(req, sessions, sessionId, role);
        writeJson(res, 200, { ok: true, ...result });
        return;
      }
      if (method === "GET") {
        const result = handleGetEvidence(sessions, sessionId, role);
        writeJson(res, 200, { ok: true, ...result });
        return;
      }
    }

    if (method === "GET" && segments.length === 4 && segments[3] === "snapshot") {
      writeJson(res, 200, handleSnapshot(sessions, sessionId));
      return;
    }

    if (method === "PUT" && segments.length === 4 && segments[3] === "snapshot") {
      const result = await handlePutSnapshot(req, sessions, sessionId);
      writeJson(res, 200, { ok: true, ...result });
      return;
    }

    if (method === "GET" && segments.length === 4 && segments[3] === "result") {
      writeJson(res, 200, handleGetResult(sessions, sessionId));
      return;
    }

    if (method === "PUT" && segments.length === 4 && segments[3] === "result") {
      const result = await handlePutResult(req, sessions, sessionId);
      writeJson(res, 200, { ok: true, ...result });
      return;
    }
  }

  throw new RelayError("Unknown route.", "NOT_FOUND", { status: 404 });
}

/**
 * Construct the relay's http.Server. Re-reads every session journal already
 * present under `stateDir` before returning, so a fresh instance pointed at
 * an existing state directory resumes exactly where a killed instance left
 * off. Does not call `.listen()` -- the caller decides host/port (bin/relay.mjs
 * for real use, ephemeral port 0 in tests).
 *
 * `appendJournal(journalPath, line)` is the journal writer; it defaults to
 * fs.appendFile and exists as an option only so tests can hold a write open
 * or make it fail. `now()` is the clock sender enrollments are checked
 * against (H-REQ-01); it defaults to Date.now. The relay reads it through a
 * non-decreasing wrapper (H-REQ-07): a read earlier than one already made
 * counts as the later one, so a clock that goes back cannot make a stale
 * enrollment current again.
 */
export async function createRelayServer({
  stateDir,
  ledgerClient,
  appendJournal = defaultAppendJournal,
  now = Date.now,
  retentionMs,
}) {
  if (typeof stateDir !== "string" || stateDir.length === 0) {
    throw new RelayError(
      "A relay requires a state directory.",
      "CONFIG",
      { status: 500 },
    );
  }
  await mkdir(stateDir, { recursive: true });

  const sessions = new Map();
  if (typeof appendJournal !== "function") {
    throw new RelayError("appendJournal must be a function.", "CONFIG", {
      status: 500,
    });
  }
  if (typeof now !== "function") {
    throw new RelayError("now must be a function.", "CONFIG", {
      status: 500,
    });
  }
  if (retentionMs !== undefined && !(Number.isFinite(retentionMs) && retentionMs > 0)) {
    throw new RelayError("retentionMs must be a positive number.", "CONFIG", {
      status: 500,
    });
  }
  // Ids whose session-created line is being written but is not on disk yet.
  const pendingSessionIds = new Set();
  const clock = nonDecreasingClock(now);
  const startedAtMs = clock.read();
  await loadExistingSessions(stateDir, sessions, appendJournal, { retentionMs, nowMs: startedAtMs });
  const relay = {
    sessions,
    pendingSessionIds,
    stateDir,
    ledgerClient,
    appendJournal,
    now: () => clock.read(),
    retentionMs,
    lastSweepAtMs: startedAtMs,
    shuttingDown: false,
  };

  // Requests whose handler has not finished. server.close() waits for connections,
  // not handlers, so shutdown() also waits for this to empty: a handler may still be
  // appending to a journal (a create writes before its session is in the map).
  const handlers = new Set();
  const idleWaiters = [];
  const handlersSettled = () => (handlers.size === 0
    ? Promise.resolve()
    : new Promise((resolve) => idleWaiters.push(resolve)));
  const server = createServer((req, res) => {
    // During shutdown a response closes its connection, so a keep-alive client sends
    // no follow-up on a socket that is about to close.
    if (relay.shuttingDown) res.shouldKeepAlive = false;
    handlers.add(res);
    dispatch(req, res, relay).catch((error) => {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      if (error instanceof RelayError) {
        writeJson(res, error.status ?? 400, {
          ok: false,
          error: error.code,
          ...(error.detail !== undefined ? { detail: error.detail } : {}),
        });
        return;
      }
      // Never leak a stack trace to a client; an unclassified failure is
      // reported generically.
      writeJson(res, 500, { ok: false, error: "FAILED" });
    }).finally(() => {
      handlers.delete(res);
      if (handlers.size === 0) idleWaiters.splice(0).forEach((resolve) => resolve());
    });
  });

  // server.close() alone waits for every connection: a long-poll holds its request
  // up to MAX_WAIT_MS and a keep-alive client holds its socket after that. shutdown()
  // marks every unanswered response Connection: close, answers every waiting
  // long-poll with what it has, closes idle connections, and closes any still open
  // after SHUTDOWN_GRACE_MS. It resolves once the server is closed and no handler is
  // still running, so no journal append is cut off by the process exiting.
  server.shutdown = async ({ graceMs = SHUTDOWN_GRACE_MS } = {}) => {
    relay.shuttingDown = true;
    for (const res of handlers) {
      if (!res.headersSent) res.shouldKeepAlive = false;
    }
    const force = setTimeout(() => server.closeAllConnections(), graceMs);
    const closed = new Promise((resolve) => server.close(() => resolve()));
    for (const session of sessions.values()) {
      for (const waiter of [...session.waiters]) {
        waiter.finish(messagesAfter(session, waiter.afterSeq));
      }
    }
    server.closeIdleConnections();
    await closed;
    clearTimeout(force);
    await handlersSettled();
  };

  server.on("close", () => {
    for (const session of sessions.values()) {
      for (const waiter of session.waiters) {
        clearTimeout(waiter.timer);
      }
      session.waiters.clear();
    }
  });

  return server;
}
