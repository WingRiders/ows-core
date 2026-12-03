// What the e2e does outside OWS, one command at a time. Each prints its result on stdout, the
// transactions it sends on stderr, and exits with 3 when the contract's circuit refuses the call.
//
// The gated contract (MIP-0013):
//   gated-deploy                                  print its address
//   gated-register <address> <public key>         register the OWS key
//   gated-request <address> <amount>              the set_note authorisation request, at the live auth_nonce
//   gated-call <address> <request> <signed> [n]   set_note with OWS's signature (and another amount, n)
//   gated-state <address>                         "<auth_nonce> <amount>"
//
// The Passport account (MIP-0033); <passport> is the owner's record of it, a file:
//   passport-create <passport>                    deploy, activate the owner's device, fund with a test token
//   grant-draft <passport>                        the grant request draft OWS completes and signs
//   grant-issue <passport> <OWS's output>         check the request's proof, issue the grant
//   withdraw-request <passport> <amount> [shielded]   the withdrawal's authorisation request
//   withdraw <passport> <request> <signed>        the withdrawal with OWS's signature
//   passport-state <passport>                     "<grant nonce> <balance>"
//
// Either:
//   retype <request> <position>                   the same signed bytes, cut so that args[position] is a
//                                                 Uint<8> out of the first argument

import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { ecMulGenerator } from "@midnight-ntwrk/compact-runtime";

import { ACCOUNT_CIRCUITS, constructorRest, scopeRest } from "./account.ts";
import { call, deploy, load, read, Refused } from "./chain.ts";
import { authorisingMaterial, hex, pad, point, scalar, sha256, signedRequest, signGround, unhex } from "./jubjub.ts";

const [command, ...rest] = Bun.argv.slice(2);
const json = (path: string) => JSON.parse(readFileSync(path, "utf8"));
const print = (value: unknown) => console.log(typeof value === "string" ? value : JSON.stringify(value));
const random = () => new Uint8Array(randomBytes(32));
const chain = `midnight:${process.env.NETWORK ?? "stagenet"}`;

const memoWitness = (memo: Uint8Array) => ({ memo: (context: any) => [context.privateState, memo] });
const noHeldCoin = { held_coin: () => { throw new Error("no shielded coin is spent here"); } };

// ── the Passport account's owner ─────────────────────────────────────────────────────────────────

const GRANT = { origin: "self:ows-e2e", slot: 0, perCallCap: 500_000n, cap: 500_000n, maxCoin: 500_000n };
const RECIPIENT_KIND_USER = 1n;

/** What the account's owner keeps, and shares with the grantee once the grant is issued. */
interface Passport {
  address: string;
  deviceKey: string;
  color: string;
  recipient: string;
  expiresAt: number;
  /** `spent`: what has been withdrawn under the grant. The chain keeps only a commitment to it. */
  grant?: { id: string; salt: string; spent: string };
}

const originHash = sha256(pad(32, "midnight:account:grant:origin:v1"), GRANT.origin);
const account = (p: Passport) => ({ bytes: unhex(p.address) });

async function grantRecord(p: Passport) {
  return (await read("Account", p.address)).grants.lookup(unhex(p.grant!.id));
}

async function createPassport(path: string) {
  const { pureCircuits } = await load("Account");
  const sk = scalar();
  const salt = random();
  const boot = pureCircuits.derive_boot_commitment_with_jubjub(salt, ecMulGenerator(sk));
  const address = await deploy("Account", [boot, random(), ...constructorRest()], ACCOUNT_CIRCUITS, noHeldCoin);
  await call("Account", address, "activate_initial_device_with_jubjub", [ecMulGenerator(sk), salt], noHeldCoin);
  const ref = { bytes: unhex(address) };
  const mint = await deploy("Mint", [ref, ref], ["fund"]);
  const color: Uint8Array = (await call("Mint", mint, "fund", [1_000_000n])).result;
  const passport: Passport = {
    address,
    deviceKey: sk.toString(16),
    color: hex(color),
    recipient: hex(random()),
    expiresAt: Math.floor(Date.now() / 1000) + 86_400,
  };
  writeFileSync(path, JSON.stringify(passport, null, 2), { mode: 0o600 });
  return address;
}

const grantDraft = (p: Passport) => ({
  chain,
  aud: "http://localhost",
  client_id: GRANT.origin,
  account: p.address,
  grants: [
    {
      slot: GRANT.slot,
      scope: ["midnight:account:withdraw_unshielded"],
      bounds: {
        color: p.color,
        per_call_cap: `${GRANT.perCallCap}`,
        cap: `${GRANT.cap}`,
        max_coin_value: `${GRANT.maxCoin}`,
        expires_at: p.expiresAt,
        recipient: { kind: "user", value: p.recipient },
      },
    },
  ],
});

async function issueGrant(path: string, owsOutput: string) {
  const p: Passport = json(path);
  const request = /^request\s+(\S+)$/m.exec(owsOutput)![1]!;
  const proof = JSON.parse(/^proof\s+(\{.*\})$/m.exec(owsOutput)![1]!);
  const completed = JSON.parse(Buffer.from(request, "base64url").toString());
  const publicKey = unhex(completed.grantee.pk);
  if (!signedRequest(publicKey, request, unhex(proof.key_signature))) throw new Error("the request's proof does not verify");
  const { v, grantee, iat, exp, nonce, ...draft } = completed;
  if (JSON.stringify(draft) !== JSON.stringify(grantDraft(p))) throw new Error("the request is not the draft's");

  const { pureCircuits } = await load("Account");
  const salt = random();
  const id: Uint8Array = pureCircuits.derive_grant_id_with_jubjub(account(p), point(publicKey), originHash, BigInt(GRANT.slot));
  const none = new Uint8Array(32);
  // withdraw_unshielded only, for one recipient; no read access, no caller pin, no window.
  const scope = [
    true, false, false, false, unhex(p.color), RECIPIENT_KIND_USER, unhex(p.recipient),
    GRANT.maxCoin, GRANT.perCallCap, GRANT.cap, BigInt(p.expiresAt), none, none, 0n, 0n, ...scopeRest(),
  ];
  const digest = pureCircuits.derive_grant_scope_digest(salt, ...scope);
  const sk = BigInt(`0x${p.deviceKey}`);
  const device = ecMulGenerator(sk);
  const { auth_nonce } = await read("Account", p.address);
  const signature = signGround(sk, (sigR, grind) =>
    pureCircuits.challenge_issue_grant_with_jubjub(account(p), sigR, device, id, digest, auth_nonce, grind),
  );
  const { sigR, sigS, grindNonce } = signature;
  const args = [id, ...scope, salt, device, 0n, sigR, sigS, grindNonce];
  const { hash } = await call("Account", p.address, "issue_grant_with_jubjub", args, noHeldCoin);
  writeFileSync(path, JSON.stringify({ ...p, grant: { id: hex(id), salt: hex(salt), spent: "0" } }, null, 2));
  return hash;
}

/** Values in the circuit's order and types; the shielded form names a coin nobody holds: it is only signed. */
async function withdrawRequest(p: Passport, amount: string, shielded: boolean) {
  const { issued_at, nonce } = await grantRecord(p);
  const color = { type: "Bytes<32>", value: p.color };
  const value = { type: "Uint<128>", value: amount };
  const fresh = () => ({ type: "Bytes<32>", value: hex(random()) });
  const coin = [fresh(), color, { type: "Uint<128>", value: "1000000" }, { type: "Uint<64>", value: "7" }];
  return {
    scheme: "midnight:account:grant:auth:v1",
    account: p.address,
    circuit: shielded ? "withdraw_shielded" : "withdraw_unshielded",
    grantId: p.grant!.id,
    issuedAt: `${issued_at}`,
    args: shielded
      ? [{ type: "ZswapCoinPublicKey", value: p.recipient }, color, value, { type: "Bytes<192>", value: "00".repeat(192) }, fresh()]
      : [color, value, { type: "UserAddress", value: p.recipient }],
    witnesses: shielded ? [{ type: "QualifiedShieldedCoinInfo", fields: coin }] : [],
    nonce: `${nonce}`,
  };
}

async function withdraw(path: string, request: any, signed: any) {
  const p: Passport = json(path);
  const grant = p.grant!;
  const { pk, signature } = authorisingMaterial(signed.fields);
  const [color, amount, recipient] = request.args.map((a: any) => a.value);
  const args = [
    unhex(color), BigInt(amount), { bytes: unhex(recipient) }, pk, originHash, BigInt(GRANT.slot), unhex(grant.salt),
    RECIPIENT_KIND_USER, unhex(p.recipient), GRANT.maxCoin, BigInt(grant.spent), ...signature,
  ];
  const { hash } = await call("Account", p.address, "withdraw_unshielded_with_grant_jubjub", args, noHeldCoin);
  const spent = `${BigInt(grant.spent) + BigInt(amount)}`;
  writeFileSync(path, JSON.stringify({ ...p, grant: { ...grant, spent } }, null, 2));
  return hash;
}

// ── either contract ──────────────────────────────────────────────────────────────────────────────

/** The signature covers bytes, not where one value ends: these are the same bytes, cut elsewhere. */
function retype(request: any, position: number) {
  const [{ value: first }, ...others] = request.args;
  const at = 2 * position;
  const cut = [
    ...Array.from({ length: position }, (_, i) => ({ type: "Bytes<1>", value: first.slice(2 * i, 2 * i + 2) })),
    { type: "Uint<8>", value: `${Number.parseInt(first.slice(at, at + 2), 16)}` },
    { type: `Bytes<${31 - position}>`, value: first.slice(at + 2) },
  ];
  return { ...request, args: [...cut, ...others] };
}

async function run(): Promise<unknown> {
  const [a = "", b = "", c = "", d] = rest;
  switch (command) {
    case "gated-deploy":
      return deploy("Gated", [], ["register_key", "set_note"], memoWitness(random()));
    case "gated-register":
      return (await call("Gated", a, "register_key", [point(unhex(b))], memoWitness(random()))).hash;
    case "gated-request":
      return {
        scheme: "midnight:account:auth:v1",
        account: a,
        circuit: "set_note",
        args: [{ type: "Bytes<32>", value: hex(random()) }, { type: "Uint<64>", value: b }],
        witnesses: [{ type: "Bytes<32>", value: hex(random()) }],
        authNonce: `${(await read("Gated", a)).auth_nonce}`,
      };
    case "gated-call": {
      const request = json(b);
      const [note, amount] = request.args;
      const { pk, signature } = authorisingMaterial(json(c).fields);
      const args = [unhex(note.value), BigInt(d ?? amount.value), pk, ...signature];
      return (await call("Gated", a, "set_note", args, memoWitness(unhex(request.witnesses[0].value)))).hash;
    }
    case "gated-state": {
      const { auth_nonce, amount } = await read("Gated", a);
      return `${auth_nonce} ${amount}`;
    }
    case "passport-create":
      return createPassport(a);
    case "grant-draft":
      return grantDraft(json(a));
    case "grant-issue":
      return issueGrant(a, readFileSync(b, "utf8"));
    case "withdraw-request":
      return withdrawRequest(json(a), b, c === "shielded");
    case "withdraw":
      return withdraw(a, json(b), json(c));
    case "passport-state": {
      const p: Passport = json(a);
      const balance = (await read("Account", p.address)).unshielded_balances.lookup(unhex(p.color));
      return `${(await grantRecord(p)).nonce} ${balance}`;
    }
    case "retype":
      return retype(json(a), Number(b));
    default:
      throw new Error(`unknown command ${command}; see the top of src/cli.ts`);
  }
}

try {
  print(await run());
  process.exit(0);
} catch (error) {
  console.error(error instanceof Refused ? `the circuit refuses the call: ${error.message}` : error);
  process.exit(error instanceof Refused ? 3 : 1);
}
