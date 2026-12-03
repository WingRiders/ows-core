// The keys of the account contract's circuits the e2e calls (`bun run compile:account`, after compactc
// with --skip-zk). All of the contract's would take 15 GB at spec_version 5. compactc's own zkir-v3
// makes them, and they are added to compactc's manifest, without which midnight-js loads no key.

import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { resolve } from "node:path";

import { ACCOUNT_CIRCUITS } from "./account.ts";

const account = resolve(import.meta.dir, "../contracts/managed/Account");
const toolchain = `${process.env.COMPACT_DIRECTORY ?? `${homedir()}/.compact`}/versions/0.35.0`;

// zkir-v3 compiles every circuit it finds.
for (const file of readdirSync(`${account}/zkir`)) {
  if (!ACCOUNT_CIRCUITS.includes(file.replace(/\.zkir$/, ""))) rmSync(`${account}/zkir/${file}`);
}
mkdirSync(`${account}/keys`, { recursive: true });
const zkir = `${toolchain}/${readdirSync(toolchain)[0]}/zkir-v3`;
const made = Bun.spawnSync([zkir, "compile-many", `${account}/zkir`, `${account}/keys`], { stdout: "inherit", stderr: "inherit" });
if (made.exitCode !== 0) throw new Error(`zkir-v3 exited with ${made.exitCode}`);

const path = `${account}/compiler/contract-manifest.json`;
const manifest = JSON.parse(readFileSync(path, "utf8"));
for (const directory of ["keys", "zkir"]) {
  const files = readdirSync(`${account}/${directory}`).map((name) => {
    const bytes = readFileSync(`${account}/${directory}/${name}`);
    return [name, { type: "file", size: bytes.length, hash: createHash("sha256").update(bytes).digest("hex") }];
  });
  manifest[directory] = { type: "directory", ...Object.fromEntries(files) };
}
writeFileSync(path, JSON.stringify(manifest, null, 2));
