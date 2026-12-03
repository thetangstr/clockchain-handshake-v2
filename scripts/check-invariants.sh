#!/usr/bin/env bash
# Structural invariants that a unit test cannot express, because they are claims
# about the whole tree rather than about one module's behaviour.
#
# Every check prints what it scanned, so a passing run is evidence rather than a
# silent green. Exits non-zero on any violation.
#
#   bash scripts/check-invariants.sh            # PENDING codes are informational
#   bash scripts/check-invariants.sh --strict   # PENDING codes are failures
#   ALLOW_MISSING_DONOR=1 bash scripts/check-invariants.sh
#                                               # check 7 prints SKIP instead of failing
#                                               # where the pure-port donor is absent
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

STRICT=0
[ "${1:-}" = "--strict" ] && STRICT=1
FAILURES=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; FAILURES=$((FAILURES + 1)); }
info() { printf '      %s\n' "$1"; }

printf '\n== 1. AUTHORIZED containment ==\n'
# The literal may appear only at sites that are allowlisted BY NAME with a reason.
# Anything else means a component other than the verifier can speak the verdict.
#   src/core/verdict.mjs       the emission itself and its publication validator
#   src/core/evidence.mjs      AUTHORIZING_WORD_PATTERN — a BAN pattern, not an emission
#   src/monitor/**             display maps, rendered only from the signed publication
#   test/**                    tests
UNEXPECTED=$(grep -rl 'AUTHORIZED' src bin scripts 2>/dev/null \
  | grep -v '^src/core/verdict.mjs$' \
  | grep -v '^src/core/evidence.mjs$' \
  | grep -vE '^src/monitor/(stakeholder|control-plane)/messages\.mjs$' \
  | grep -v '^scripts/check-invariants.sh$' || true)
info "scanned: src/ bin/ scripts/"
if [ -n "$UNEXPECTED" ]; then
  fail "the AUTHORIZED literal appears outside the allowlist:"
  printf '        %s\n' $UNEXPECTED
else
  pass "AUTHORIZED appears only at allowlisted sites"
fi

# Exactly one place may ASSIGN the verdict outcome.
EMISSIONS=$(grep -c 'outcome: "AUTHORIZED"' src/core/verdict.mjs 2>/dev/null || echo 0)
if [ "$EMISSIONS" = "1" ]; then
  pass "exactly one emission site (src/core/verdict.mjs)"
else
  fail "expected exactly 1 emission site, found $EMISSIONS"
fi

# And it must be gated on the signed mandate's sub-run.
if grep -q 'subjectRun !== "stakeholder"' src/core/verdict.mjs 2>/dev/null; then
  pass "the emission is gated on subjectRun from the signed mandate"
else
  fail "the subjectRun gate is missing from the emission site"
fi

printf '\n== 2. No OS credential store ==\n'
# A locked macOS keychain killed a prior live run after every protocol step had
# already succeeded, and made the demo un-runnable on a server.
KEYCHAIN=$(grep -rniE 'find-generic-password|keychain|keytar|dpapi' src bin scripts 2>/dev/null \
  | grep -v 'check-invariants.sh' || true)
info "scanned: src/ bin/ scripts/ for find-generic-password|keychain|keytar|dpapi"
if [ -n "$KEYCHAIN" ]; then
  fail "OS credential-store reference found:"
  printf '        %s\n' "$KEYCHAIN"
else
  pass "no OS credential-store reference; secrets come from 0600 files or env only"
fi

printf '\n== 3. Human-paced wait sweep ==\n'
# Catch a NEW short bound on a HUMAN-paced wait. Machine-paced bounds are
# legitimately short and are allowlisted BY NAME with the reason:
#   clockchain.mjs HTTP/rate-limit bounds  — per-request, not per-handshake-step
#   MIN_POLL_INTERVAL_MS / MAX_POLL_DURATION_MS / WRITE_RETRY_BACKOFF_MS — runner internals
#   ACK_WRITE_BUDGET_MS / MIN_USABLE_POLL_MS — in-window reservation arithmetic
#   EXPIRY_WINDOW_MS — the signed 600s protocol constant (deliberately unchanged)
#   MAX_COMPLETION_DEADLINE_MS — per-call completion poll; the 120s term inside the
#     223.5s single-write ceiling that ACK_WRITE_BUDGET_MS reserves against
#   POLL_INTERVAL_MS (src/monitor/stakeholder/app.mjs) — the audience page's own
#     snapshot-fetch cadence, machine-paced, not a step in the handshake itself
#   REQUEST_TIMEOUT_MS (src/monitor/stakeholder/app.mjs) — per-fetch abort bound
#     for that same polling loop, same class as DEFAULT_REQUEST_TIMEOUT_MS
#   DEFAULT_TIMEOUT_MS (src/relay/client.mjs) — per-HTTP-call abort bound; the
#     RETRYABLE budget that actually matters for a human-paced wait is the
#     caller-supplied retryBudgetMs passed into withRetry, not this per-attempt bound
#   DEFAULT_WAIT_MS / MAX_WAIT_MS (src/relay/server.mjs) — the relay's own
#     long-poll hold, capped at the shared-contract's 25000ms; the relay moves
#     bytes, it is not itself a step a human waits on
#   COMPLETION_SOCKET_DEADLINE_MS (src/harness/verified-release-action-recorder.mjs)
#     — the private adapter-completion roundtrip bound; machine-paced in-process
#     socket exchange between the authorization executable and the harness, not
#     a step a human or model waits on
#   ADVANCE_WAIT_CAP_MS (src/harness/checkpoint-completion.mjs) — the per-call
#     long-poll ceiling inside the trusted next-advancement loop; machine-paced
#     and bounded by the 45s advance budget below the completion deadline
#   LEGACY_INVITATION_CLAIM_WINDOW_MS (src/agent-handshake/v2/production-adapter.mjs)
#     — the spec's 120s claim window (constraint 15), used only as the upper bound of
#     the host's observation when an older coordinator does not publish claimExpiresAtMs
ALLOW='DEFAULT_REQUEST_TIMEOUT_MS|MAX_CONFIGURED_TIMEOUT_MS|MAX_RETRY_AFTER_MS|MAX_BACKOFF_DELAY_MS|MAX_TOTAL_RETRY_WAIT_MS|RATE_LIMIT_FLOOR_WAIT_MS|MIN_POLL_INTERVAL_MS|MAX_POLL_DURATION_MS|WRITE_RETRY_BACKOFF_MS|ACK_WRITE_BUDGET_MS|MIN_USABLE_POLL_MS|EXPIRY_WINDOW_MS|HUMAN_PACED_MINIMUM_MS|MAX_COMPLETION_DEADLINE_MS|COMPLETION_SOCKET_DEADLINE_MS|POLL_INTERVAL_MS|REQUEST_TIMEOUT_MS|DEFAULT_TIMEOUT_MS|DEFAULT_WAIT_MS|MAX_WAIT_MS|ADVANCE_WAIT_CAP_MS|LEGACY_INVITATION_CLAIM_WINDOW_MS'
SHORT=$(grep -rnE '^(export )?const [A-Z_]*(TIMEOUT|DEADLINE|WINDOW|WAIT|POLL|EXPIR)[A-Z_]*_MS *=' src 2>/dev/null \
  | grep -vE "$ALLOW" || true)
info "scanned: src/ for (TIMEOUT|DEADLINE|WINDOW|WAIT|POLL|EXPIR)*_MS constants"
info "allowlisted machine-paced bounds: $(printf '%s\n' "$ALLOW" | tr '|' '\n' | wc -l | tr -d ' ') names (see script comments for why)"
if [ -n "$SHORT" ]; then
  fail "unrecognised wait constant — classify it as human- or machine-paced:"
  printf '        %s\n' "$SHORT"
else
  pass "no unclassified wait constant"
fi

printf '\n== 4. Reason-code emission sites ==\n'
# Bidirectional. Forward: every frozen code must have a site, or a documented
# failure mode cannot be reported. Reverse: no code OUTSIDE the frozen set may be
# emitted, or the public vocabulary quietly grows and a stakeholder sees a reason
# nobody wrote down. The reverse direction was added after an audit found two
# unregistered codes shipping.
PENDING=0
DISPLAY_REASON_SURFACES='^src/monitor/(snapshot|control-plane/messages)\.mjs$'
for CODE in RENDEZVOUS_UNAVAILABLE EXPIRED MISSING DUPLICATE REORDERED MALFORMED \
            AMBIGUOUS_WRITE BINDING_MISMATCH ANCHOR_UNVERIFIED ROLE_ALREADY_BOUND \
            RATE_BLOCKED AMOUNT_UNRESOLVED FAILED \
            REHEARSAL_NOT_AUTHORIZABLE REHEARSAL_SUBJECT_MISMATCH; do
  EMIT_SITES=$(grep -rl "\"$CODE\"" src 2>/dev/null | grep -vE "$DISPLAY_REASON_SURFACES" || true)
  if [ -n "$EMIT_SITES" ]; then
    printf '      %-30s emitted\n' "$CODE"
  else
    case "$CODE" in
      RENDEZVOUS_UNAVAILABLE|ROLE_ALREADY_BOUND|RATE_BLOCKED)
        printf '      %-30s PENDING (M1a: relay client)\n' "$CODE"
        PENDING=$((PENDING + 1)) ;;
      *)
        fail "$CODE has no emission site and no milestone that owns it" ;;
    esac
  fi
done
# Reverse: enumerate what is actually emitted and diff against the frozen set.
FROZEN='RENDEZVOUS_UNAVAILABLE|EXPIRED|MISSING|DUPLICATE|REORDERED|MALFORMED|AMBIGUOUS_WRITE|BINDING_MISMATCH|ANCHOR_UNVERIFIED|ROLE_ALREADY_BOUND|RATE_BLOCKED|AMOUNT_UNRESOLVED|FAILED|REHEARSAL_NOT_AUTHORIZABLE|REHEARSAL_SUBJECT_MISMATCH'
# Scoped to the surfaces that speak the RUN's public vocabulary. Modules keep
# their own prefixed internal namespaces (e.g. BILATERAL_FUNDING_* in the pure-
# ported funding journal); those are not reasons a stakeholder is shown, and the
# funding module is a pure port we must not edit anyway. As src/relay, src/roles
# and src/verifier land in M1a they are added to this list.
PUBLIC_SURFACES="src/core/verdict.mjs src/core/protocol.mjs src/core/window.mjs src/core/roles-core.mjs src/core/runner.mjs"
for EXTRA in src/relay src/roles src/verifier; do
  [ -d "$EXTRA" ] && PUBLIC_SURFACES="$PUBLIC_SURFACES $EXTRA"
done
UNREGISTERED=$(grep -rhoE '(fail|terminal|reason:)\s*\(?\s*"[A-Z_]+"' $PUBLIC_SURFACES 2>/dev/null \
  | grep -oE '"[A-Z_]+"' | tr -d '"' | sort -u \
  | grep -vE "^($FROZEN)$" || true)
if [ -n "$UNREGISTERED" ]; then
  fail "a reason code is emitted that is not in the frozen public set:"
  printf '        %s\n' $UNREGISTERED
else
  pass "no unregistered reason code is emitted"
fi

if [ "$PENDING" -gt 0 ]; then
  if [ "$STRICT" = "1" ]; then
    fail "$PENDING reason code(s) still pending (--strict)"
  else
    info "$PENDING code(s) pending, each owned by a named later milestone"
  fi
else
  pass "every frozen reason code has a runtime emission site"
fi

printf '\n== 5. Single version-identity source ==\n'
# Identity lives in release.json and is written only by release-pin.mjs.
PINS=$(grep -rlE '"repositorySha"[[:space:]]*:[[:space:]]*"[0-9a-f]{40}"' src bin scripts release.json 2>/dev/null \
  | grep -v '^release.json$' || true)
info "scanned: src/ bin/ scripts/ release.json for hardcoded 40-hex shas"
if [ -n "$PINS" ]; then
  fail "a commit sha is pinned outside release.json:"
  printf '        %s\n' "$PINS"
else
  pass "release.json is the only pin source"
fi

printf '\n== 6. paymentMoved ==\n'
MOVED=$(grep -rnE '"?paymentMoved"?[[:space:]]*:[[:space:]]*true' src bin scripts 2>/dev/null || true)
info "scanned: src/ bin/ scripts/"
if [ -n "$MOVED" ]; then
  fail "paymentMoved is set true outside test fixtures:"
  printf '        %s\n' "$MOVED"
else
  pass "paymentMoved is never true in shipped code"
fi

printf '\n== 7. Pure-port byte fidelity ==\n'
# The pure ports must still differ from the donor only in import specifiers.
# The donor path is fixed here and in scripts/port-pure.mjs. Where it is absent the
# check fails, unless ALLOW_MISSING_DONOR=1 accepts that gap explicitly: then it prints
# SKIP and does not count as a failure.
if [ -d /Users/Kailor/conductor/workspaces/clockchain-handshake/riyadh-v3 ]; then
  if node scripts/port-pure.mjs --check >/tmp/port-check.txt 2>&1; then
    pass "all 15 pure modules still byte-faithful to the donor"
    info "$(tail -1 /tmp/port-check.txt)"
  else
    fail "a pure port has drifted from the donor:"
    sed 's/^/        /' /tmp/port-check.txt
  fi
elif [ "${ALLOW_MISSING_DONOR:-0}" = "1" ]; then
  printf 'SKIP  %s\n' "donor not present: byte-fidelity is UNVERIFIED on this machine (gap accepted by ALLOW_MISSING_DONOR=1)"
else
  fail "donor not present: byte-fidelity is UNVERIFIED on this machine (run where the donor exists, or set ALLOW_MISSING_DONOR=1 to accept the gap explicitly)"
fi

printf '\n'
if [ "$FAILURES" -gt 0 ]; then
  printf 'RESULT: %d check(s) FAILED\n\n' "$FAILURES"
  exit 1
fi
printf 'RESULT: all structural invariants hold\n\n'
