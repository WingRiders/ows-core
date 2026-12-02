// Passport's account contract as the e2e uses it: the circuits it calls, and what its constructor
// and its grants take in one version and not in the other. The script tells the version of the
// checkout by its hash and passes its spec_version in ACCOUNT_SPEC.

import { ecMulGenerator } from "@midnight-ntwrk/compact-runtime";

import { scalar } from "./jubjub.ts";

/** Only these get keys, and only these are deployed. */
export const ACCOUNT_CIRCUITS = [
  "deposit_unshielded",
  "activate_initial_device_with_jubjub",
  "issue_grant_with_jubjub",
  "withdraw_unshielded_with_grant_jubjub",
];

const VERSIONS = {
  "2": { constructor: () => [], scope: [] },
  "5": {
    // A recovery key nobody keeps, an empty wrap and a veto window of three days; then bootstrap
    // mode 0, where the device key activates the account, and the empty network that goes with it.
    constructor: () => [ecMulGenerator(scalar()), new Uint8Array(64), 259_200n, 0n, new Uint8Array(32)],
    // No contract has to be the caller.
    scope: [{ is_some: false, value: { bytes: new Uint8Array(32) } }],
  },
};

const version = () => {
  const spec = process.env.ACCOUNT_SPEC;
  if (spec !== "2" && spec !== "5") throw new Error("ACCOUNT_SPEC is the account contract's spec_version: 2 or 5");
  return VERSIONS[spec];
};

/** The constructor's arguments after the boot commitment and the encryption key. */
export const constructorRest = () => version().constructor();

/** A grant scope's arguments after its window. */
export const scopeRest = () => version().scope;
