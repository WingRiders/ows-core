#!/usr/bin/env python3
"""The agent token's policy in e2e/midnight-authorisations.sh, a test fixture: it allows set_note on the
gated contract and unshielded withdrawals under a grant, each up to config.max_amount, and nothing else."""
import json
import sys


def verdict(allow, reason):
    print(json.dumps({"allow": allow, "reason": reason}))
    sys.exit()


context = json.load(sys.stdin)
typed_data = context.get("typed_data") or {}
extra = typed_data.get("chain_extra") or {}
tag = typed_data.get("domain_name")

if tag == "midnight:account:auth:v1:set_note":
    # OWS does not know this circuit's types, so the request's typing is the caller's word. Cut what is
    # signed by the circuit's own layout: note Bytes<32>, amount Uint<64>, memo Bytes<32>.
    signed = bytes.fromhex(extra["signed_bytes"])
    if len(signed) != 72:
        verdict(False, f"set_note signs 72 bytes, not {len(signed)}")
    amount = int.from_bytes(signed[32:40], "little")
elif tag == "midnight:account:grant:auth:v1:withdraw_unshielded":
    # OWS holds this operation's types and refused any other typing: args[1] is the amount.
    if extra.get("types_checked") is not True:
        verdict(False, "the withdrawal's types are not checked")
    amount = int(extra["args"][1]["value"])
else:
    verdict(False, f"{tag} is not what this token is for")

limit = int(context["policy_config"]["max_amount"])
verdict(amount <= limit, f"amount {amount}, at most {limit} per call")
