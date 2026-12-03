// The contracts on a live network: deploy one, prove and submit a call, read a ledger. A fee is paid
// by SPONSOR_URL when it is set, else by the OWS wallet WALLET.

import { resolve } from "node:path";
import { createConstructorContext, verifierKeyHashOf } from "@midnight-ntwrk/compact-runtime";
import { CompiledContract } from "@midnight-ntwrk/compact-js";
import { createUnprovenCallTxFromInitialStates } from "@midnight-ntwrk/midnight-js-contracts";
import { httpClientProofProvider } from "@midnight-ntwrk/midnight-js-http-client-proof-provider";
import { indexerPublicDataProvider } from "@midnight-ntwrk/midnight-js-indexer-public-data-provider";
import { setNetworkId } from "@midnight-ntwrk/midnight-js-network-id";
import { NodeZkConfigProvider, nodeZkConfigRegistry } from "@midnight-ntwrk/midnight-js-node-zk-config-provider";
import * as ledger from "@midnightntwrk/ledger-v9";

import { hex } from "./jubjub.ts";

const { NETWORK = "stagenet", PROOF_SERVER_URL = "http://localhost:6301", SPONSOR_URL, WALLET, OWS = "ows" } = process.env;
const INDEXER = process.env.INDEXER_URL ?? `https://indexer.${NETWORK}.shielded.tools/api/v4/graphql`;
const MANAGED = resolve(import.meta.dir, "../contracts/managed");

/** The compiled contracts; Account and Mint exist only with a Passport checkout (see the script). */
export type Name = "Gated" | "Account" | "Mint";
export const load = (name: Name) => import(`${MANAGED}/${name}/contract/index.js`);

setNetworkId(NETWORK as never);
const publicData = indexerPublicDataProvider(INDEXER, `${INDEXER.replace(/^http/, "ws")}/ws`);
const zkConfig = (name: Name) => new NodeZkConfigProvider<string>(resolve(MANAGED, name));

async function prove(unproven: unknown): Promise<string> {
  // A call tree needs the keys of every contract in it.
  const proof = httpClientProofProvider(PROOF_SERVER_URL, (await nodeZkConfigRegistry(MANAGED)) as never);
  const proven = await proof.proveTx({ version: "v9", tx: unproven } as never);
  if (proven.version !== "v9") throw new Error(`the proof provider answered with a ${proven.version} transaction`);
  return hex(proven.tx.serialize());
}

async function compiled(name: Name, witnesses: Record<string, unknown>) {
  return CompiledContract.make(name, (await load(name)).Contract).pipe(
    CompiledContract.withWitnesses(witnesses as never),
    CompiledContract.withCompiledFileAssets(resolve(MANAGED, name)),
  ) as any;
}

// No call here makes a shielded output, so no real Zswap keys are needed.
function zswapKeys() {
  const keys = ledger.ZswapSecretKeys.fromSeed(crypto.getRandomValues(new Uint8Array(32)));
  return { coin: keys.coinPublicKey, encryption: keys.encryptionPublicKey };
}

/** Deploy `name`, with the verifier keys of `circuits` only: all of Passport's do not fit one block. */
export async function deploy(name: Name, args: unknown[], circuits: string[], witnesses = {}): Promise<string> {
  const contract = new (await load(name)).Contract(witnesses);
  const { currentContractState } = await contract.initialState(createConstructorContext(undefined, zswapKeys().coin), ...args);
  // Nobody is the maintenance authority, so the keys stay as they are.
  const state = new ledger.ContractState();
  state.data = ledger.ContractState.deserialize(currentContractState.serialize()).data;
  for (const circuit of circuits) {
    const operation = new ledger.ContractOperation();
    operation.verifierKey = await zkConfig(name).getVerifierKey(circuit);
    state.setOperation(circuit, operation);
  }
  const deployed = new ledger.ContractDeploy(state);
  const intent = ledger.Intent.new(new Date(Date.now() + 30 * 60_000)).addDeploy(deployed);
  await submit(`deploy ${name}`, await prove(ledger.Transaction.fromParts(NETWORK, undefined, undefined, intent)));
  return deployed.address;
}

/** The one contract called by another here, Account by Mint. Its module holds no hash of a key made after it. */
async function callee() {
  const key = await zkConfig("Account").getVerifierKey("deposit_unshielded");
  return { ...(await load("Account")), expectedVk: { deposit_unshielded: verifierKeyHashOf(key) } };
}

/** A circuit that refuses its call: nothing was proved or submitted. */
export class Refused extends Error {}

/** Run `circuit` against the contract's current state, prove the call, submit it and wait for it. */
export async function call(name: Name, address: string, circuit: string, args: unknown[], witnesses = {}) {
  // One block for the contract and, in a call tree, its callees.
  const blockHash = (await publicData.queryBlock())!.hash;
  const states = await publicData.queryZSwapAndContractState(address, { type: "blockHash", blockHash });
  if (!states) throw new Error(`no contract at ${address}`);
  const [initialZswapChainState, initialContractState, ledgerParameters] = states;
  const keys = zswapKeys();
  const built = await createUnprovenCallTxFromInitialStates(
    zkConfig(name),
    {
      compiledContract: await compiled(name, witnesses),
      contractAddress: address,
      circuitId: circuit,
      args,
      coinPublicKey: keys.coin,
      initialContractState,
      initialZswapChainState,
      ledgerParameters,
    } as never,
    keys.encryption,
    { publicDataProvider: publicData, blockHash, moduleProvider: { resolve: () => callee } } as never,
  ).catch((error) => {
    const message = String(error instanceof Error ? error.message : error);
    const assertion = /failed assert: ([^\n]+)/.exec(message)?.[1];
    if (assertion) throw new Refused(assertion);
    // Over another preimage the hash may not even fit the field the circuit casts it to, so the
    // signature is refused before its own assertion.
    if (/exceeds maximum value \d+ of Field type/.test(message)) throw new Refused("invalid signature (its challenge fits no field element)");
    throw error;
  });
  return { hash: await submit(`${name}.${circuit}`, await prove(built.private.unprovenTx)), result: built.private.result as any };
}

/** The contract's public state. */
export async function read(name: Name, address: string): Promise<any> {
  const state = await publicData.queryContractState(address);
  if (!state) throw new Error(`no contract at ${address}`);
  return (await load(name)).ledger(state.data);
}

async function submit(label: string, tx: string): Promise<string> {
  const hash = (SPONSOR_URL ? await sponsored(label, tx) : await paidByWallet(tx)).replace(/^0x/, "");
  const query = `query ($hash: HexEncoded!) {
    transactions(offset: { hash: $hash }) { ... on RegularTransaction { transactionResult { status } } }
  }`;
  for (const deadline = Date.now() + 5 * 60_000; Date.now() < deadline; await Bun.sleep(4_000)) {
    // The transaction is paid for: a poll that gets no answer is not the end of the run.
    const body: any = await post(INDEXER, { query, variables: { hash } }).catch(() => ({}));
    const status = body.data?.transactions?.[0]?.transactionResult?.status;
    if (status && status !== "SUCCESS") throw new Error(`${label}: ${hash} landed as ${status}`);
    if (status) {
      console.error(`  ${label}: ${hash}`);
      return hash;
    }
  }
  throw new Error(`${label}: the indexer does not show ${hash}`);
}

async function post(url: string, body: unknown): Promise<any> {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    timeout: false,
  } as never);
  return response.json();
}

// A sponsor takes a proven, unsealed transaction, pays its DUST fee and submits it. `for` only tags
// its log.
async function sponsored(label: string, tx: string): Promise<string> {
  const answer = await post(`${SPONSOR_URL}/sponsor`, { tx, for: "maintenance", label });
  if (!answer.hash) throw new Error(`the sponsor refused ${label}: ${answer.error}`);
  return answer.hash;
}

async function paidByWallet(tx: string): Promise<string> {
  const request = JSON.stringify({ method: "balanceUnsealedTransaction", tx, options: { payFees: true } });
  const args = ["sign", "send-tx", "--wallet", WALLET!, "--chain", `midnight:${NETWORK}`, "--json", "--tx", request];
  const proc = Bun.spawn([OWS, ...args], { stdin: "ignore", stdout: "pipe", stderr: "inherit" });
  const [stdout, code] = await Promise.all([new Response(proc.stdout).text(), proc.exited]);
  if (code !== 0) throw new Error(`ows sign send-tx exited with ${code}`);
  return JSON.parse(stdout).tx_hash;
}
