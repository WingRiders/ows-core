#!/usr/bin/env bash
#
# End-to-end run of OWS authorising contract calls with a key-only JubJub wallet on a live ledger-9
# network (stagenet by default). OWS signs under both schemes it knows, the harness
# (e2e/authorisations/) proves each call with that signature, and the contract's own circuit decides.
#
#   A. MIP-0013, on a contract of ours gated by it (authorisations/contracts/gated.compact)
#        A1 the owner signs set_note, and the call lands
#        A2 a token under a policy signs set_note, and the call lands
#        A3 the policy refuses: over its limit, the same call re-typed to hide the amount; OWS denies a
#           tag that no policy of the token lists: another circuit, and this one under another policy
#        A4 the circuit refuses: an argument changed after signing, a signature used twice; the same
#           signature, called as signed, lands
#        A5 OWS refuses another contract and another network, for the owner and the token alike
#
#   B. MIP-0033, on Passport's account contract
#        B1 the owner signs a grant request with a key bound to the account, and the grant is issued
#        B2 a token with a per-call limit signs a withdrawal under the grant, and it lands
#        B3 the policy refuses a withdrawal over the limit, and a grant request
#        B4 OWS refuses, for the owner too and before any policy runs: a withdrawal re-typed to hide the
#           amount, a grant operation it holds no types of, and a circuit of the account's devices
#        B5 the contract refuses what the owner signed: a withdrawal above the grant's own per-call cap, and
#           one that with B2's would pass its cumulative cap
#      The withdrawal is unshielded; a shielded one is only signed, under the owner's passphrase.
#
# Usage:  WALLET=<funded wallet> PASSPORT=<checkout> ./e2e/midnight-authorisations.sh [network]
# Env:    WALLET              OWS wallet that pays the DUST fees (about 12 DUST a run), in your own vault
#         PASS                its owner passphrase (default empty)
#         SPONSOR_URL         pay the fees there instead of with WALLET: POST /sponsor takes
#                             {"tx": "<proven, unsealed>", …} and answers {"hash": …}
#         PASSPORT            a checkout of github.com/midnightntwrk/passport at 579ac9c4 (spec_version 5)
#                             or 630e9331 (2), whose account contract part B compiles and deploys. Not
#                             copied here: it is Apache-2.0, this repository MIT. Without it part B is
#                             skipped.
#         PROOF_SERVER_URL    a ledger-9 proof server (default http://localhost:6301); for part B one
#                             that proves ZKIR 3.1, as 9.0.0-rc.8 does and rc.6 does not
#         OWS                 the ows binary (default: built from this checkout)
#         RUN_DIR             where the run keeps its OWS home, requests and signatures
#                             (default e2e/authorisations/out/<time>)
#         PARTS               which parts to run (default "A B")
#         AUTO=1              no Enter-pauses
# Needs:  bun, python3, compact (compactc 0.35.0) and the proof server. The first run of part B compiles
#         Passport's contract (12 minutes at 579ac9c4, a second at 630e9331) and makes the keys of the four
#         circuits it calls (220 MB).
#
# The wallets, policy and tokens under test live in a throwaway OWS home in RUN_DIR.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE="$SCRIPT_DIR/../ows"
HARNESS="$SCRIPT_DIR/authorisations"
CHAIN="${1:-${CHAIN:-midnight:stagenet}}"
OTHER_CHAIN="midnight:preview"; [ "$CHAIN" = "$OTHER_CHAIN" ] && OTHER_CHAIN="midnight:stagenet"
PASS="${PASS:-}"
PARTS="${PARTS:-A B}"
AUTO="${AUTO:-}"
RUN="${RUN_DIR:-$HARNESS/out/$(date +%Y%m%d-%H%M%S)}"
LIMIT=300000
export NETWORK="${CHAIN#midnight:}" PROOF_SERVER_URL="${PROOF_SERVER_URL:-http://localhost:6301}"

if [ -t 1 ]; then
  BOLD=$'\e[1m'; DIM=$'\e[2m'; RESET=$'\e[0m'; CYAN=$'\e[36m'; GREEN=$'\e[32m'; RED=$'\e[31m'; BLUE=$'\e[34m'
else
  BOLD=; DIM=; RESET=; CYAN=; GREEN=; RED=; BLUE=
fi
say()  { printf '\n%s%s%s\n' "$BOLD$BLUE" "$1" "$RESET"; }
note() { printf '%s%s%s\n' "$DIM" "$1" "$RESET"; }
PASSED=0; FAILED=0; FAILURES=()
pass() { printf '%s✓ %s%s\n' "$GREEN" "$1" "$RESET"; PASSED=$((PASSED + 1)); }
fail() { printf '%s✗ %s%s\n' "$RED" "$1" "$RESET"; FAILED=$((FAILED + 1)); FAILURES+=("$1"); }
step() {
  printf '\n%s▶ %s%s\n' "$BOLD$BLUE" "$1" "$RESET"
  printf '%s$ %s%s\n' "$CYAN" "$2" "$RESET"
  if [ -z "$AUTO" ]; then printf '%s   … press Enter to run%s' "$DIM" "$RESET"; read -r _; fi
}
part() { case " $PARTS " in *" $1 "*) return 0;; *) return 1;; esac; }
finish() {
  say "Result: $PASSED passed, $FAILED failed"
  for f in "${FAILURES[@]:-}"; do [ -n "$f" ] && printf '%s  ✗ %s%s\n' "$RED" "$f" "$RESET"; done
  note "run: $RUN"
  [ "$FAILED" = 0 ]; exit $?
}
abort() { fail "$1"; finish; }

[ -n "${SPONSOR_URL:-}${WALLET:-}" ] || { echo "Set WALLET to a funded OWS wallet, or SPONSOR_URL." >&2; exit 2; }
if part B && [ -z "${PASSPORT:-}" ]; then
  note "PASSPORT is not set: part B is skipped"; PARTS="${PARTS//B/}"
fi
[ -n "${PARTS// /}" ] || { echo "No part left to run." >&2; exit 2; }
mkdir -p "$RUN/ows-home" && RUN="$(cd "$RUN" && pwd)" || exit 1

# ── Build OWS from this checkout and the harness ──────────────────────────────────────────────
if [ -z "${OWS:-}" ]; then
  step "build ows (release) from this checkout" "cargo build --release -p ows-cli"
  cargo build --release -p ows-cli --manifest-path "$WORKSPACE/Cargo.toml" || exit 1
  OWS="${CARGO_TARGET_DIR:-$WORKSPACE/target}/release/ows"
fi
export OWS
step "install the harness and compile the contracts" "(cd e2e/authorisations && bun install && bun run compile:gated …)"
(cd "$HARNESS" && bun install --frozen-lockfile >/dev/null && bun run compile:gated >/dev/null) || exit 1
if part B; then
  # The contract with the files it includes; 630e9331 has none of those.
  SHA="$(cd "$PASSPORT/contract/contracts" &&
    cat account.compact $(ls account-bootstrap.compact account-p256.compact webauthn.compact 2>/dev/null) | shasum -a 256 | cut -d' ' -f1)"
  case "$SHA" in
    b0f78a516eeef0c489424a2c8fc20d716be2be71a157b6607ca7cb9a9907f00c) ACCOUNT_SPEC=5;;
    1064b1998a71b5ade418f136428d82721e6021d6d939ff2f12797383bb3f8d50) ACCOUNT_SPEC=2;;
    *) echo "PASSPORT is at neither 579ac9c4 nor 630e9331: its account contract is $SHA" >&2; exit 2;;
  esac
  export PASSPORT ACCOUNT_SPEC
  ACCOUNT="$HARNESS/contracts/managed/Account"
  if [ "$(cat "$ACCOUNT/source.sha256" 2>/dev/null)" != "$SHA" ]; then
    rm -rf "$ACCOUNT"
    (cd "$HARNESS" && bun run compile:account) && echo "$SHA" >"$ACCOUNT/source.sha256" || exit 1
  fi
  (cd "$HARNESS" && bun run compile:mint >/dev/null) || exit 1
fi

say "OWS authorisation e2e on $CHAIN"
note "$("$OWS" --version)   fees: ${SPONSOR_URL:-wallet ${WALLET:-}}   proof server: $PROOF_SERVER_URL   parts: $PARTS${ACCOUNT_SPEC:+   Passport account: spec_version $ACCOUNT_SPEC}"

harness() { (cd "$HARNESS" && OWS_PASSPHRASE="$PASS" bun src/cli.ts "$@"); }
# The OWS under test: its own home, so no wallet, policy or key of yours is touched.
ows() { HOME="$RUN/ows-home" "$OWS" "$@"; }

# bound_wallet <name> <contract> [scheme] → a key-only wallet bound to the contract and made for the
# scheme, MIP-0033's without one; prints its public key
bound_wallet() {
  ows wallet create --name "$1" --key jubjub --bind "$CHAIN:$2" ${3:+--scheme "$3"} >&2 || return 1
  ows wallet list --json | python3 -c '
import json,sys
print(next(w["key"]["public_key"] for w in json.load(sys.stdin) if w["name"]==sys.argv[1]))' "$1"
}
# token <wallet> <policy> → prints an agent token for it, under the policy; fails without one, since an
# empty credential is the owner's passphrase
token() {
  local made
  made="$(OWS_PASSPHRASE="" ows key create --name "$1" --wallet "$1" --policy "$2" 2>"$RUN/stderr" </dev/null |
    grep -oE 'ows_key_[A-Za-z0-9_.-]+' | head -1)"
  [ -n "$made" ] && printf '%s\n' "$made"
}
# sign <wallet> <credential> <request-file> [chain] → sets OUT; a signature also goes to <request-file>.signed
sign() {
  local rc
  OUT="$(OWS_PASSPHRASE="$2" ows sign message --wallet "$1" --chain "${4:-$CHAIN}" --json --typed-data "$3" 2>"$RUN/stderr")"
  rc=$?
  if [ $rc = 0 ]; then printf '%s\n' "$OUT" >"$3.signed"; else OUT="$(cat "$RUN/stderr")"; fi
  return $rc
}
expect_refused() {  # expect_refused <label> <fragment of OWS's error>, after a `sign` that must fail
  if ! printf '%s' "$OUT" | grep -q '"signature"' && printf '%s' "$OUT" | grep -qF "$2"; then
    pass "$1: $(printf '%s' "$OUT" | grep -m1 '^error:' | cut -c1-200)"
  else fail "$1: expected a refusal mentioning '$2': $(printf '%s' "$OUT" | tail -2 | cut -c1-300)"; fi
}
# signed_as <label> <owner|api_key> <wallet>, after a `sign` that succeeded: OWS's audit record of that
# signature names the credential it took, and under a token the key
signed_as() {
  local last details="actor=$2, "
  [ "$2" = api_key ] && details="actor=api_key, key_id=[^ ,]*, key_name=$3, "
  last="$(tail -n 1 "$RUN/ows-home/.ows/logs/audit.jsonl")"
  if printf '%s' "$last" | grep -q "\"operation\":\"sign_authorisation\".*$details.*outcome=allowed"; then
    pass "$1: the audit record says actor=$2"
  else fail "$1: the audit record does not say actor=$2: $last"; fi
}
# circuit_refuses <label> <assertion> <harness arguments…>: the call must fail in the contract's circuit,
# on that assertion and no other
circuit_refuses() {
  local label="$1" assertion="$2" said rc; shift 2
  said="$(harness "$@" 2>&1)"; rc=$?
  if [ $rc = 3 ] && printf '%s' "$said" | grep -qF "the circuit refuses the call: $assertion"; then pass "$label: $said"
  else fail "$label: expected the circuit to refuse with '$assertion' (exit $rc): $(printf '%s' "$said" | tail -2)"; fi
}

# One script for both policies. ows-e2e-listed also lists the tag of the gated contract's circuit, whose
# types OWS does not hold: without that a token signs it under no script.
policy() {  # policy <id> [rule]
  cat >"$RUN/$1.json" <<JSON
{"id":"$1","name":"$1","version":1,"created_at":"2026-12-02T00:00:00Z","action":"deny",
 "rules":[{"type":"allowed_chains","chain_ids":["$CHAIN"]}${2:+,$2}],
 "executable":"$HARNESS/policy.py","config":{"max_amount":"$LIMIT"}}
JSON
  ows policy create --file "$RUN/$1.json" >/dev/null
}
policy ows-e2e-auth || exit 1
policy ows-e2e-listed '{"type":"allowed_typed_data_domains","domains":["midnight:account:auth:v1:set_note"]}' || exit 1

# ═══ A. MIP-0013: a contract gated by an authorisation ═════════════════════════════════════════
if part A; then
  say "A. A contract of ours, gated by MIP-0013"
  step "A deploy it, bind a key-only wallet to it and register the wallet's key" \
    "ows wallet create --name gated --key jubjub --bind $CHAIN:<contract> --scheme midnight:account:auth:v1"
  GATED="$(harness gated-deploy)" || abort "A could not deploy the gated contract"
  KEY="$(bound_wallet gated "$GATED" midnight:account:auth:v1)" && harness gated-register "$GATED" "$KEY" >/dev/null || abort "A could not register the key"
  T="$(token gated ows-e2e-listed)" || abort "A no token: $(cat "$RUN/stderr")"
  note "contract $GATED   key ${KEY:0:8}…   policy: at most $LIMIT per call"

  lands() {  # lands <label> <amount> <auth_nonce after>: the call as OWS signed it
    if harness gated-call "$GATED" "$RUN/$1.json" "$RUN/$1.json.signed" >"$RUN/$1.tx" && [ "$(harness gated-state "$GATED")" = "$3 $2" ]; then
      pass "$1: set_note($2) landed, auth_nonce $3: $(cat "$RUN/$1.tx")"
    else fail "$1: expected auth_nonce and amount '$3 $2', got '$(harness gated-state "$GATED")'"; fi
  }
  authorised() {  # authorised <label> <credential> <owner|api_key> <amount>: OWS signs set_note(amount)
    harness gated-request "$GATED" "$4" >"$RUN/$1.json"
    if sign gated "$2" "$RUN/$1.json"; then signed_as "$1" "$3" gated; else fail "$1: OWS refused: $OUT"; return 1; fi
  }
  step "A1 the owner signs set_note(1000000), past the policy" "OWS_PASSPHRASE= ows sign message --wallet gated --typed-data A1.json"
  authorised A1 "" owner 1000000 && lands A1 1000000 1
  step "A2 the token signs set_note($LIMIT)" "OWS_PASSPHRASE=<token> ows sign message --wallet gated --typed-data A2.json"
  authorised A2 "$T" api_key "$LIMIT" && lands A2 "$LIMIT" 2

  step "A3 the token asks for 400000, for 400000 re-typed as args[1] = one byte of the note, and for another circuit" \
    "OWS_PASSPHRASE=<token> ows sign message --wallet gated --typed-data A3.json"
  harness gated-request "$GATED" 400000 >"$RUN/A3.json"
  sign gated "$T" "$RUN/A3.json"; expect_refused "A3 over the limit" "amount 400000, at most $LIMIT"
  harness retype "$RUN/A3.json" 1 >"$RUN/A3-retyped.json"
  sign gated "$T" "$RUN/A3-retyped.json"; expect_refused "A3 re-typed" "amount 400000, at most $LIMIT"
  sed 's/"set_note"/"register_key"/' "$RUN/A3.json" >"$RUN/A3-circuit.json"
  sign gated "$T" "$RUN/A3-circuit.json"; expect_refused "A3 another circuit" "lists its tag in allowed_typed_data_domains"
  UNLISTED="$(token gated ows-e2e-auth)" || abort "A3 no token: $(cat "$RUN/stderr")"
  harness gated-request "$GATED" 1 >"$RUN/A3-unlisted.json"
  sign gated "$UNLISTED" "$RUN/A3-unlisted.json"; expect_refused "A3 under a policy that lists no tag" "lists its tag in allowed_typed_data_domains"

  step "A4 a signed 200000 called with 200001, A2's signature again, then the 200000 as signed" "bun src/cli.ts gated-call …"
  authorised A4 "$T" api_key 200000
  circuit_refuses "A4 a changed argument" "invalid signature" gated-call "$GATED" "$RUN/A4.json" "$RUN/A4.json.signed" 200001
  circuit_refuses "A4 a used signature" "invalid signature" gated-call "$GATED" "$RUN/A2.json" "$RUN/A2.json.signed"
  lands A4 200000 3

  step "A5 another contract, and this contract on $OTHER_CHAIN" "ows sign message --wallet gated --chain $OTHER_CHAIN …"
  sed "s/$GATED/$(printf 'ab%.0s' {1..32})/" "$RUN/A4.json" >"$RUN/A5.json"
  for who in owner token; do
    [ $who = owner ] && credential="" || credential="$T"
    sign gated "$credential" "$RUN/A5.json"; expect_refused "A5 another contract, $who" "the account the wallet's key is bound to"
    sign gated "$credential" "$RUN/A4.json" "$OTHER_CHAIN"; expect_refused "A5 another network, $who" "not to an account on $OTHER_CHAIN"
  done
  [ "$(harness gated-state "$GATED")" = "3 200000" ] && pass "A the contract saw three calls" || fail "A the contract's state moved"
fi

# ═══ B. MIP-0033: a withdrawal under a grant ═══════════════════════════════════════════════════
if part B; then
  say "B. A scoped grant on Passport's account contract"
  P="$RUN/passport.json"
  step "B1 create and fund a Passport, then bind a key-only wallet to it" \
    "ows wallet create --name treasury-agent --key jubjub --bind $CHAIN:<account>"
  ACCOUNT="$(harness passport-create "$P")" || abort "B1 could not create the Passport"
  bound_wallet treasury-agent "$ACCOUNT" >/dev/null || abort "B1 could not create the grant key"
  T="$(token treasury-agent ows-e2e-auth)" || abort "B1 no token: $(cat "$RUN/stderr")"
  harness grant-draft "$P" >"$RUN/grant.json"
  step "B1 OWS completes and signs the grant request; the account's owner checks it and issues the grant" \
    "OWS_PASSPHRASE= ows sign message --wallet treasury-agent --chain $CHAIN --typed-data grant.json"
  OWS_PASSPHRASE="" ows sign message --wallet treasury-agent --chain "$CHAIN" --typed-data "$RUN/grant.json" >"$RUN/request.txt" ||
    abort "B1 OWS did not sign the grant request"
  harness grant-issue "$P" "$RUN/request.txt" >"$RUN/B1.tx" || abort "B1 the grant was not issued"
  pass "B1 the request's proof verifies and the grant is live: $(cat "$RUN/B1.tx")"

  step "B2 the token signs a withdrawal of $LIMIT" "OWS_PASSPHRASE=<token> ows sign message --wallet treasury-agent --typed-data B2.json"
  harness withdraw-request "$P" "$LIMIT" >"$RUN/B2.json"
  if ! sign treasury-agent "$T" "$RUN/B2.json"; then fail "B2: OWS refused: $OUT"
  else
    signed_as B2 api_key treasury-agent
    if harness withdraw "$P" "$RUN/B2.json" "$RUN/B2.json.signed" >"$RUN/B2.tx" && [ "$(harness passport-state "$P")" = "1 700000" ]; then
      pass "B2 $LIMIT withdrawn, grant nonce 1, 700000 left: $(cat "$RUN/B2.tx")"
    else fail "B2 expected grant nonce and balance '1 700000', got '$(harness passport-state "$P")'"; fi
  fi

  step "B3 the token asks for 400000, and for another grant" "OWS_PASSPHRASE=<token> ows sign message --wallet treasury-agent --typed-data B3.json"
  harness withdraw-request "$P" 400000 >"$RUN/B3.json"
  sign treasury-agent "$T" "$RUN/B3.json"; expect_refused "B3 over the limit" "amount 400000, at most $LIMIT"
  sign treasury-agent "$T" "$RUN/grant.json"; expect_refused "B3 a grant request" "midnight:account:grant:request:v1 is not what this token is for"

  # A policy reading the amount by its position would see one byte of the value before it, and the
  # signature would be good for the 400000.
  step "B4 the 400000 re-typed, unshielded and shielded, by the token and the owner" "ows sign message --wallet treasury-agent --typed-data B4.json"
  harness retype "$RUN/B3.json" 1 >"$RUN/B4-withdraw_unshielded.json"
  harness withdraw-request "$P" 400000 shielded >"$RUN/B4.json"
  harness retype "$RUN/B4.json" 2 >"$RUN/B4-withdraw_shielded.json"
  for operation in withdraw_unshielded withdraw_shielded; do
    sign treasury-agent "$T" "$RUN/B4-$operation.json"; expect_refused "B4 $operation, token" "expected args ["
    sign treasury-agent "" "$RUN/B4-$operation.json"; expect_refused "B4 $operation, owner" "expected args ["
  done
  if sign treasury-agent "" "$RUN/B4.json"; then pass "B4 the same shielded withdrawal in its own types is signed"
  else fail "B4 the honest shielded withdrawal: $OUT"; fi

  step "B4 the grant key asked for an operation OWS holds no types of, and for the account's own circuits" \
    "ows sign message --wallet treasury-agent --typed-data B4-unknown.json"
  sed 's/"withdraw_unshielded"/"withdraw_unshielded_ct"/' "$RUN/B3.json" >"$RUN/B4-unknown.json"
  printf '{"scheme":"midnight:account:auth:v1","account":"%s","circuit":"add_device","args":[{"type":"Bytes<32>","value":"%s"}],"witnesses":[],"authNonce":"0"}' \
    "$ACCOUNT" "$(printf '99%.0s' {1..32})" >"$RUN/B4-device.json"
  for who in owner token; do
    [ $who = owner ] && credential="" || credential="$T"
    sign treasury-agent "$credential" "$RUN/B4-unknown.json"; expect_refused "B4 withdraw_unshielded_ct, $who" "expected a grant operation OWS holds the types of"
    sign treasury-agent "$credential" "$RUN/B4-device.json"; expect_refused "B4 add_device, $who" "the one scheme the wallet's key was made for"
  done

  # The circuit opens the grant's spent commitment between the two caps, so the second refusal also
  # shows that the harness opened it with what B2 spent.
  step "B5 the owner signs 600000, then 400000, under a grant of 500000 per call and in all" "OWS_PASSPHRASE= ows sign message --wallet treasury-agent --typed-data B5.json"
  harness withdraw-request "$P" 600000 >"$RUN/B5.json"
  sign treasury-agent "" "$RUN/B5.json" || fail "B5: OWS refused: $OUT"
  circuit_refuses "B5 above the grant's per-call cap" "amount above per-call cap" withdraw "$P" "$RUN/B5.json" "$RUN/B5.json.signed"
  harness withdraw-request "$P" 400000 >"$RUN/B5-cumulative.json"
  sign treasury-agent "" "$RUN/B5-cumulative.json" || fail "B5: OWS refused: $OUT"
  circuit_refuses "B5 above the grant's cumulative cap" "cumulative cap exceeded" withdraw "$P" "$RUN/B5-cumulative.json" "$RUN/B5-cumulative.json.signed"
fi

finish
