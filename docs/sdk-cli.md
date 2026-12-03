# CLI Reference

> Command-line interface for managing wallets, signing, and key operations.

This document is non-normative reference implementation documentation. CLI syntax does not define the OWS standard.

## Install

```bash
curl -fsSL https://docs.openwallet.sh/install.sh | bash
```

Or build from source:

```bash
git clone https://github.com/open-wallet-standard/core.git
cd core/ows
cargo build --workspace --release
```

## Wallet Commands

### `ows wallet create`

Create a new wallet. Generates a BIP-39 mnemonic and derives addresses for all supported chains.

```bash
ows wallet create --name "my-wallet"
```

| Flag | Description |
|------|-------------|
| `--name <NAME>` | Wallet name (required) |
| `--show-mnemonic` | Display the generated mnemonic once at creation time |
| `--words <12\|24>` | Mnemonic word count (default: 12) |
| `--key <CURVE>` | Create a key-only wallet instead: one fresh key on this curve (`jubjub`), no mnemonic, no accounts. Needs `--bind` |
| `--bind <CHAIN:NETWORK:ADDRESS>` | With `--key`, which needs it: what the key is made for, in the style of CAIP-10, e.g. `midnight:preview:<account>` |
| `--scheme <SCHEME>` | With `--key`: the one signing scheme the key is made for, which never changes. On Midnight `midnight:account:grant:auth:v1` (MIP-0033 grants, the default) or `midnight:account:auth:v1` (a contract that gates its circuits by MIP-0013) |

With `--key`, OWS draws one key in the vault instead of a mnemonic. The wallet derives no accounts and is created not exportable: no command returns its key, and no import replaces it. `--bind` stores what the key is made for with it, as given; the chain's signer refuses to sign for anything else (see [Midnight](midnight.md#key-only-jubjub-wallets-and-mip-0033-grants)). A binding that signer would never sign for is refused, and no wallet is created: a chain other than Midnight, or an address that is not an account contract (64 hex digits). It prints, labels padded to 13 columns:

```
wallet       treasury-agent
key          jubjub
bind         midnight:preview:7a1ec0de…c09d
fingerprint  3f9a 07c2 … e41b c21e
```

The fingerprint is the first and last 8 hex digits of the public key's wire form, in groups of four.

The key is encrypted under the empty passphrase: `ows wallet create` reads no `OWS_PASSPHRASE`, with `--key` or without. So whoever can run `ows` against the vault signs as the wallet's owner, past every policy, and an agent that holds a token must run as another OS user, unable to read the vault ([Owner and token](midnight.md#owner-and-token)). The Rust, Node and Python functions that create a key-only wallet take a passphrase.

Output of a mnemonic wallet:

```
Created wallet 3198bc9c-...
  eip155:1                              0xab16...   m/44'/60'/0'/0/0
  solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp  7Kz9...    m/44'/501'/0'/0'
  sui:mainnet                              0x...      m/44'/784'/0'/0'/0'
  bip122:000000000019d6689c085ae165831e93   bc1q...    m/84'/0'/0'/0/0
  cosmos:cosmoshub-4                     cosmos1... m/44'/118'/0'/0/0
  tron:mainnet                           TKLm...    m/44'/195'/0'/0/0
  xrpl:mainnet                           rHsM...    m/44'/144'/0'/0/0
```

### `ows wallet import`

Import an existing wallet from a mnemonic or private key.

```bash
# Import from mnemonic (reads from OWS_MNEMONIC env or stdin)
echo "goose puzzle decorate ..." | ows wallet import --name "imported" --mnemonic

# Import from private key (reads from OWS_PRIVATE_KEY env or stdin)
echo "4c0883a691..." | ows wallet import --name "from-evm" --private-key

# Import an Ed25519 key (e.g. from Solana)
echo "9d61b19d..." | ows wallet import --name "from-sol" --private-key --chain solana

# Import explicit keys for all three curves via environment variables
OWS_SECP256K1_KEY="4c0883a691..." \
OWS_ED25519_KEY="9d61b19d..." \
OWS_ED25519_BIP32_KEY="cafe..." \
  ows wallet import --name "all-curves"
```

| Flag | Description |
|------|-------------|
| `--name <NAME>` | Wallet name (required) |
| `--mnemonic` | Import a mnemonic phrase |
| `--private-key` | Import a raw private key |
| `--chain <CHAIN>` | Source chain for private key import (determines curve, default: evm) |
| `--index <N>` | Account index for HD derivation (mnemonic only, default: 0) |
| `OWS_SECP256K1_KEY` | Explicit secp256k1 private key via environment variable |
| `OWS_ED25519_KEY` | Explicit Ed25519 private key via environment variable |
| `OWS_ED25519_BIP32_KEY` | Explicit Ed25519-BIP32 extended private key (hex) via environment variable |

Private key imports generate all 13 chain-family accounts: the provided key is used for its curve's chains, and random keys fill the other curves (secp256k1, Ed25519, Ed25519-BIP32). Use `OWS_SECP256K1_KEY`, `OWS_ED25519_KEY`, and `OWS_ED25519_BIP32_KEY` together to supply all three curves explicitly.

### `ows wallet export`

Export a wallet's secret to stdout. Requires an interactive terminal.

```bash
ows wallet export --wallet "my-wallet"
```

- Mnemonic wallets output the phrase.
- Private key wallets output JSON: `{"secp256k1":"hex...","ed25519":"hex...","ed25519_bip32":"hex..."}`.
- A wallet that is not exportable (every key-only wallet) is refused, and no passphrase is asked for.

If the wallet is passphrase-protected, you will be prompted.

### `ows wallet list`

List all wallets in the vault. No credential is needed.

```bash
ows wallet list [--json]
```

A key-only wallet lists its one key instead of accounts, and the typed-data domains it signs, named as the specifications that define them name them:

```
ID:      5d8b4753-…
Name:    treasury-agent
Secured: ✓ (encrypted)
  jubjub key → 3f9a07c2…e41bc21e
  Fingerprint: 3f9a 07c2 … e41b c21e
  Bind: midnight:preview:7a1ec0de…c09d
  Signs: midnight:account:grant:request:v1
  Signs: midnight:account:grant:auth:v1
Created: 2026-11-30T10:00:00+00:00
```

With `--json`, the wallets as an array: `id`, `name`, `accounts`, `created_at`, and for a key-only wallet `key` with `curve`, `public_key`, `fingerprint`, `bind` and `signs`. A consumer reads `signs` to learn what a wallet signs before asking it to; a record without a binding, which OWS does not write, signs nothing and lists no `signs`.

### `ows wallet delete`

Delete a wallet from the vault. Without `--confirm` nothing is deleted, and the command says what would be lost.

```bash
ows wallet delete --wallet "my-wallet" --confirm
```

Deleting a wallet leaves the API keys made for it: each key file keeps its own copy of the wallet's secret, encrypted under that key's token, until the key is revoked. OWS signs nothing with such a key once the wallet is gone, but whoever has the file and its token can decrypt the copy. So revoke the wallet's keys as well (`ows key list` shows which wallets each key is for, `ows key revoke` deletes one). After the delete the command names them, on stderr, and prints nothing of the kind if no key names the wallet:

```
note: API key files still hold an encrypted copy of this wallet's secret until they are revoked (`ows key revoke --id <ID> --confirm`):
  7a2f1b3c-4d5e-6f7a-8b9c-0d1e2f3a4b5c
```

A key that names other wallets too is revoked for all of them.

A key-only wallet cannot be exported first. Deleting a bound one warns that this does not revoke its key where it was registered: a grant or registration made for it stays on chain until it is revoked there.

### `ows wallet info`

Show vault path and supported chains.

```bash
ows wallet info
```

## Policy Commands

### `ows policy create`

Register a policy from a JSON file.

```bash
ows policy create --file base-policy.json
```

Policy JSON format:

```json
{
  "id": "base-only",
  "name": "Base and Sepolia until year end",
  "version": 1,
  "created_at": "2026-03-22T00:00:00Z",
  "rules": [
    { "type": "allowed_chains", "chain_ids": ["eip155:8453", "eip155:84532"] },
    { "type": "expires_at", "timestamp": "2026-12-31T00:00:00Z" }
  ],
  "action": "deny"
}
```

Rules are AND-combined — all must pass. Supported declarative rule types:

| Rule | Description |
|------|-------------|
| `allowed_chains` | Deny if chain is not in the list |
| `expires_at` | Deny if current time is past the timestamp |

Policies can also specify an `executable` field for custom validation — receives PolicyContext on stdin, writes `{"allow": true}` or `{"allow": false, "reason": "..."}` to stdout.

### `ows policy list`

```bash
ows policy list
```

### `ows policy show`

```bash
ows policy show --id base-only
```

### `ows policy delete`

```bash
ows policy delete --id base-only --confirm
```

## Key Commands

### `ows key create`

Create an API key for agent access to one or more wallets. The owner's passphrase is required to re-encrypt the mnemonic under the token.

```bash
ows key create --name "claude-agent" \
  --wallet my-wallet \
  --policy base-only \
  --policy agent-expiry
```

| Flag | Description |
|------|-------------|
| `--name <NAME>` | Key name (required) |
| `--wallet <NAME>` | Wallet name or ID (repeatable) |
| `--policy <ID>` | Policy ID to attach (repeatable) |
| `--expires-at <TS>` | Optional expiry (ISO-8601) |

Output includes the raw token (`ows_key_...`) — shown once. The agent uses this token in place of the passphrase.

### `ows key list`

```bash
ows key list
```

Lists all keys with ID, name, wallets, policies, and creation time. Tokens are never displayed.

### `ows key revoke`

```bash
ows key revoke --id <key-id> --confirm
```

Deletes the key file. The encrypted secret copy is gone — the token becomes useless.

## End-to-End Example: Agent Access

```bash
# Create a wallet
ows wallet create --name agent-treasury

# Define a policy: Base chain only, expires at end of year
cat > policy.json << 'EOF'
{
  "id": "agent-limits",
  "name": "Agent Safety Limits",
  "version": 1,
  "created_at": "2026-03-22T00:00:00Z",
  "rules": [
    { "type": "allowed_chains", "chain_ids": ["eip155:8453"] },
    { "type": "expires_at", "timestamp": "2026-12-31T23:59:59Z" }
  ],
  "action": "deny"
}
EOF
ows policy create --file policy.json

# Create an API key with the policy attached
ows key create --name "claude" --wallet agent-treasury --policy agent-limits
# Output: ows_key_a1b2c3d4... (save this)

# Agent signs on Base — policy allows it
OWS_PASSPHRASE="ows_key_a1b2c3d4..." \
  ows sign tx --wallet agent-treasury --chain base --tx 0x02f8...

# Agent tries Ethereum mainnet — policy denies it
OWS_PASSPHRASE="ows_key_a1b2c3d4..." \
  ows sign tx --wallet agent-treasury --chain ethereum --tx 0x02f8...
# error: policy denied: chain eip155:1 not in allowlist

# Owner signs with the wallet passphrase — no policy enforcement
OWS_PASSPHRASE="your-wallet-passphrase" \
  ows sign tx --wallet agent-treasury --chain ethereum --tx 0x02f8...
# Owner mode bypasses all policies

# Revoke the agent's access
ows key revoke --id <key-id> --confirm
# Token is now useless
```

## Signing Commands

### `ows sign message`

Sign a message with chain-specific formatting (e.g., EIP-191 for EVM, `\x19TRON Signed Message` for Tron).

```bash
# EVM (Ethereum mainnet)
ows sign message --wallet "my-wallet" --chain ethereum --message "hello world"

# Solana
ows sign message --wallet "my-wallet" --chain solana --message "hello world"

# Bitcoin
ows sign message --wallet "my-wallet" --chain bitcoin --message "hello world"

# Base via bare chain ID
ows sign message --wallet "my-wallet" --chain 8453 --message "hello world"
```

| Flag | Description |
|------|-------------|
| `--wallet <NAME>` | Wallet name or ID |
| `--chain <CHAIN>` | Chain name (`ethereum`, `base`, `arbitrum`, …), CAIP-2 ID (`eip155:8453`), or bare EVM chain ID (`8453`) |
| `--message <MSG>` | Message to sign (not needed with `--typed-data`) |
| `--encoding <ENC>` | Message encoding: `utf8` (default) or `hex` |
| `--address <ADDR>` | Address that will be used to sign the message (e.g. stake/base/enterprise address on Cardano) |
| `--typed-data <JSON>` | Typed data JSON, in the chain's typed-data form: EIP-712 on EVM chains, inline only; on Midnight a MIP-0033 grant request draft or an authorisation request (MIP-0013's scheme, or MIP-0033's grant scheme for a withdrawal), signed by a bound key-only JubJub wallet, inline or a path to a file holding it (a value not starting with `{` is a path, to a regular file of at most 1 MiB) |
| `--index <N>` | Account index (HD derivation; default `0`, or on Midnight the wallet's stored account). Not for a key-only wallet |
| `--json` | Output structured JSON |

On Midnight, `--typed-data` takes one of two forms, each refused unless the wallet is a key-only JubJub wallet bound to the account and network it names. An authorisation request names a `scheme`, a grant request draft does not. The owner (passphrase, no policy) and a token (its policies first) sign alike.

On Midnight a path may name any file `ows` can read, also under a token, so a refusal of either form quotes nothing of the JSON: no value, key, type name or circuit. It says what was expected and at which member (`args[0].type: expected one of …`), or the line and column. Inline JSON gets the same messages. A policy's reason is printed as the policy wrote it.

A **grant request draft**, a MIP-0033 §9.1 `GrantRequest` without `v`, `grantee`, `iat`, `exp` and `nonce` and with at least one element in `grants`, is completed with the key (`v` first, the draft's members in order, then `grantee`, `iat`, `exp` = `iat` + 600 and a random 32-byte `nonce`), serialised once as compact JSON in base64url and signed. It prints the request and proof in full:

```
request      eyJ2IjoxLCJjaGFpbiI6Im1pZG5pZ2h0OnByZXZpZXciLCJhdWQiOi…
proof        {"type":"signature","key_signature":"1b6f…09ce"}
fingerprint  3f9a 07c2 … e41b c21e
expires      in 600 s
```

With `--json`: `{"expires_in": 600, "fingerprint": "…", "proof": {"key_signature": "…", "type": "signature"}, "request": "…"}`. A request that expired is simply signed again.

An **authorisation request** is the call a contract's gated circuit checks a signature for, on any contract that gates its circuits on a signature verified in-circuit against a registered key. It names one of two schemes: `midnight:account:auth:v1` (MIP-0013) with the account's `authNonce`, or `midnight:account:grant:auth:v1` (MIP-0033, a grant withdrawal) with the grant's `grantId`, `issuedAt` and `nonce`:

```json
{"scheme": "midnight:account:auth:v1", "account": "<64 hex>", "circuit": "<name>",
 "args": [{"type": "Bytes<32>", "value": "…"}, {"type": "Uint<128>", "value": "300000"}],
 "witnesses": [], "authNonce": "7"}
```

```json
{"scheme": "midnight:account:grant:auth:v1", "account": "<64 hex>", "circuit": "withdraw_unshielded",
 "grantId": "<64 hex>", "issuedAt": "41",
 "args": [{"type": "Bytes<32>", "value": "…"}, {"type": "Uint<128>", "value": "300000"},
          {"type": "UserAddress", "value": "…"}],
 "witnesses": [], "nonce": "0"}
```

`scheme` must be the one the wallet's key was made for, and `account` the binding's account. `circuit` names the circuit, or the grant's operation; OWS composes the tag `<scheme>:<circuit>` itself. `args` are the circuit's signed arguments in declaration order and `witnesses` the values its witnesses return, each `{"type", "value"}` for a primitive (`Bytes<n>`, `Uint<n>`, `ContractAddress`, `UserAddress`, `ZswapCoinPublicKey`, `JubjubPoint`) or `{"type": "<struct>", "fields": […]}`. A grant withdrawal (`withdraw_unshielded`, `withdraw_shielded`, `withdraw_shielded_to_contract`) is refused unless its values have exactly its operation's types ([the table](midnight.md#what-it-signs)), and any other grant operation is refused. A MIP-0013 circuit's typing is not checked, so a token signs one only when a policy of it lists the tag ([`allowed_typed_data_domains`](03-policy-engine.md#allowed_typed_data_domains)). OWS signs the scheme's challenge (MIP-0013 §5.1, or MIP-0033 §6.3, which adds the grant id and issue time after the key) and prints the 104-byte signature `R.x ‖ R.y ‖ s ‖ u64le(grind_nonce)` as 208 hex digits. With `--json`:

```json
{
  "signature": "…208 hex…",
  "scheme": "midnight:account:auth:v1",
  "public_key": "…128 hex…",
  "fields": { "scheme": "midnight:account:auth:v1", "pk": "…", "sigR": "…", "sigS": "…", "grindNonce": 3 }
}
```

`signature` and `public_key` are in the key's wire form (little-endian coordinates, as `wallet list` shows the key); `fields` are the authorising material the circuit takes, `pk` and `sigR` as `x ‖ y` and `sigS` as big-endian hex numbers.

### `ows sign tx`

Sign a raw transaction (hex-encoded bytes).

```bash
ows sign tx --wallet "my-wallet" --chain ethereum --tx "02f8..."
ows sign tx --wallet "my-wallet" --chain solana --tx "deadbeef..."
```

| Flag | Description |
|------|-------------|
| `--wallet <NAME>` | Wallet name or ID |
| `--chain <CHAIN>` | Chain name (`ethereum`, `base`, `arbitrum`, …), CAIP-2 ID (`eip155:8453`), or bare EVM chain ID (`8453`) |
| `--tx <HEX>` | Hex-encoded transaction bytes |
| `--json` | Output structured JSON |

Passphrases and API tokens are supplied via `OWS_PASSPHRASE` or an interactive prompt, not a dedicated `--passphrase` flag. Creating and importing a wallet take neither: both encrypt under the empty passphrase. A signing command takes an API token out of its environment (`OWS_PASSPHRASE` and `LWS_PASSPHRASE` both cleared) before any policy runs, so no process it starts inherits the token.

## Mnemonic Commands

### `ows mnemonic generate`

Generate a new BIP-39 mnemonic phrase.

```bash
ows mnemonic generate --words 24
```

### `ows mnemonic derive`

Derive an address from a mnemonic for a given chain. Reads the mnemonic from the `OWS_MNEMONIC` environment variable or stdin.

```bash
echo "word1 word2 ..." | ows mnemonic derive --chain ethereum
```

## Payment Commands

### `ows pay request`

Make an HTTP request with automatic x402 payment handling. If the server returns 402, the CLI detects the payment requirements, signs an EIP-3009 `TransferWithAuthorization` for USDC, and retries with the payment header.

```bash
ows pay request "https://api.example.com/data" --wallet "my-wallet"
ows pay request "https://api.example.com/submit" --wallet "my-wallet" --method POST --body '{"query":"test"}'
```

| Flag | Description |
|------|-------------|
| `--wallet <NAME>` | Wallet name (required) |
| `--method <METHOD>` | HTTP method: GET, POST, PUT, DELETE, PATCH (default: GET) |
| `--body <JSON>` | Request body (JSON string) |
| `--no-passphrase` | Skip passphrase prompt (use empty passphrase) |

### `ows pay discover`

Discover x402-enabled services from the Bazaar directory. Supports pagination and client-side search filtering.

```bash
ows pay discover
ows pay discover --query "weather"
ows pay discover --limit 20 --offset 100
```

| Flag | Description |
|------|-------------|
| `--query <SEARCH>` | Filter services by URL or description |
| `--limit <N>` | Max results per page (default: 100) |
| `--offset <N>` | Offset into results for pagination |

## Funding Commands

### `ows fund deposit`

Create a MoonPay deposit that generates multi-chain deposit addresses. Send crypto to any of the provided addresses and it will auto-convert to USDC on your chosen chain.

```bash
ows fund deposit --wallet "my-wallet"
ows fund deposit --wallet "my-wallet" --chain base
```

| Flag | Description |
|------|-------------|
| `--wallet <NAME>` | Wallet name (required) |
| `--chain <CHAIN>` | Target chain (default: base) |

### `ows fund balance`

Check token balances for a wallet on a given chain.

```bash
ows fund balance --wallet "my-wallet" --chain base
```

| Flag | Description |
|------|-------------|
| `--wallet <NAME>` | Wallet name (required) |
| `--chain <CHAIN>` | Chain to query (required) |

For **Cardano**, balances use the RPC URL from config

## System Commands

### `ows update`

Update the `ows` binary to the latest release. Also updates Node.js and Python bindings if they are installed.

```bash
ows update
ows update --force   # re-download even if already on latest
```

### `ows uninstall`

Remove `ows` from the system. Also uninstalls Node.js and Python bindings if present.

```bash
ows uninstall          # keep wallet data
ows uninstall --purge  # also remove ~/.ows (all wallet data)
```

## File Layout

```
~/.ows/
  bin/
    ows                     # CLI binary
  wallets/
    <uuid>.json             # Encrypted wallet (AES-256-GCM + scrypt)
  policies/
    <id>.json               # Policy definitions (not secret)
  keys/
    <uuid>.json             # API key files (0600 permissions)
  logs/
    audit.jsonl             # Audit log
```
