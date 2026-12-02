// Schnorr over JubJub as MIP-0013 and MIP-0033 use it, on the contract runtime's own curve: the
// account owner's device signature, and the checks on what OWS signed and returned.

import { createHash, randomBytes } from "node:crypto";
import { ecAdd, ecMul, ecMulGenerator, type JubjubPoint } from "@midnight-ntwrk/compact-runtime";

/** The order of JubJub's prime-order subgroup. */
const ORDER = 0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7n;

export const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
export const unhex = (text: string) => new Uint8Array(Buffer.from(text.replace(/^0x/, ""), "hex"));
export const sha256 = (...parts: (Uint8Array | string)[]) =>
  new Uint8Array(parts.reduce((hash, part) => hash.update(part), createHash("sha256")).digest());
export const pad = (length: number, tag: string) => new Uint8Array(Buffer.alloc(length).fill(tag, 0, tag.length));

const littleEndian = (bytes: Uint8Array) => BigInt(`0x${hex(bytes.slice().reverse())}`);

/** The wire form of a public key: x ‖ y, each 32 bytes little-endian (MIP-0033 §3.4). */
export const point = (wire: Uint8Array): JubjubPoint => ({
  x: littleEndian(wire.slice(0, 32)),
  y: littleEndian(wire.slice(32, 64)),
});

const holds = (s: bigint, r: JubjubPoint, pk: JubjubPoint, c: bigint) => {
  const [left, right] = [ecMulGenerator(s), ecAdd(r, ecMul(pk, c))];
  return left.x === right.x && left.y === right.y;
};

export interface Authorisation {
  sigR: JubjubPoint;
  sigS: bigint;
  grindNonce: bigint;
}

/** Sign in-circuit (MIP-0013 §5.2, §5.3): grind the challenge below the order, s = r + c·sk. */
export function signGround(sk: bigint, challenge: (sigR: JubjubPoint, grind: bigint) => Uint8Array): Authorisation {
  const r = scalar();
  const sigR = ecMulGenerator(r);
  for (let grindNonce = 0n; ; grindNonce++) {
    const c = littleEndian(challenge(sigR, grindNonce));
    if (c < ORDER) return { sigR, sigS: (r + c * sk) % ORDER, grindNonce };
  }
}

export const scalar = () => littleEndian(randomBytes(64)) % ORDER;

/** Whether `proof` (R ‖ s, 96 bytes) is `pk`'s signature over a grant request's text (§3.4, §9.2). */
export function signedRequest(pk: Uint8Array, request: string, proof: Uint8Array): boolean {
  const digest = sha256(pad(64, "midnight:account:grant:request:v1"), request);
  const c = littleEndian(sha256(proof.slice(0, 64), pk, digest)) % ORDER;
  return holds(littleEndian(proof.slice(64)), point(proof), point(pk), c);
}

/** The authorising material from the `fields` `ows sign message --json` returns, as a circuit takes it. */
export function authorisingMaterial(fields: { pk: string; sigR: string; sigS: string; grindNonce: number }) {
  const bigEndian = (xy: string): JubjubPoint => ({ x: BigInt(`0x${xy.slice(0, 64)}`), y: BigInt(`0x${xy.slice(64)}`) });
  return {
    pk: bigEndian(fields.pk),
    signature: [bigEndian(fields.sigR), BigInt(`0x${fields.sigS}`), BigInt(fields.grindNonce)] as const,
  };
}
