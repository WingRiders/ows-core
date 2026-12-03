# Storage Format

> The storage format is the core of the OWS standard. It defines how wallets, API keys, and policies are encrypted and stored on the local filesystem. Everything else — signing, policy enforcement, language bindings — operates on these files.

OWS extends the Ethereum Keystore v3 format with per-chain type adaptations, stored in a well-known directory with strict filesystem permissions. Any implementation that reads and writes these files correctly is a conforming OWS implementation.

## Vault Directory Structure

```
~/.ows/
├── config.json                    # Global configuration
├── wallets/
│   ├── <wallet-id>.json           # Encrypted wallet file (one per wallet)
│   └── ...
├── keys/
│   ├── <key-id>.json              # API key + encrypted wallet secrets (one per key)
│   └── ...
├── policies/
│   ├── <policy-id>.json           # Policy definition (declarative rules and/or executable)
│   └── ...
└── logs/
    └── audit.jsonl                # Append-only audit log
```

### Filesystem Permissions

```
~/.ows/                       drwx------  (700)
~/.ows/wallets/               drwx------  (700)
~/.ows/wallets/*.json         -rw-------  (600)
~/.ows/keys/                  drwx------  (700)
~/.ows/keys/*.json            -rw-------  (600)
~/.ows/policies/              drwxr-xr-x  (755)
~/.ows/policies/*.json        -rw-r--r--  (644)
~/.ows/config.json            -rw-------  (600)
~/.ows/logs/audit.jsonl       -rw-------  (600)
```

The `wallets/` and `keys/` directories contain encrypted secrets and MUST be readable only by the owner. Implementations MUST verify permissions on startup and refuse to operate if these directories are world-readable or group-readable.

The `policies/` directory uses relaxed permissions (755/644) because policy files are not secret — they contain rule definitions and paths to executables, not key material.

## Wallet File Format

Each wallet is stored as a single JSON file extending the Ethereum Keystore v3 structure:

```json
{
  "ows_version": 2,
  "id": "3198bc9c-6672-5ab3-d995-4942343ae5b6",
  "name": "agent-treasury",
  "created_at": "2026-02-27T10:30:00Z",
  "accounts": [
    {
      "account_id": "eip155:8453:0xab16a96D359eC26a11e2C2b3d8f8B8942d5Bfcdb",
      "address": "0xab16a96D359eC26a11e2C2b3d8f8B8942d5Bfcdb",
      "chain_id": "eip155:8453",
      "derivation_path": "m/44'/60'/0'/0/0"
    }
  ],
  "crypto": {
    "cipher": "aes-256-gcm",
    "cipherparams": {
      "iv": "6087dab2f9fdbbfaddc31a90"
    },
    "ciphertext": "5318b4d5bcd28de64ee5559e671353e16f075ecae9f99c7a79a38af5f869aa46",
    "auth_tag": "3c5d8c2f1a4b6e9d0f2a5c8b",
    "kdf": "scrypt",
    "kdfparams": {
      "dklen": 32,
      "n": 65536,
      "r": 8,
      "p": 1,
      "salt": "ae3cd4e7013836a3df6bd7241b12db061dbe2c6785853cce422d148a624ce0bd"
    }
  },
  "key_type": "mnemonic",
  "metadata": {}
}
```

### Field Definitions

| Field | Type | Required | Description |
|---|---|---|---|
| `ows_version` | integer | yes | Schema version (currently `2`) |
| `id` | string | yes | UUID v4 wallet identifier |
| `name` | string | yes | Human-readable wallet name |
| `created_at` | string | yes | ISO 8601 creation timestamp |
| `accounts` | array | yes | Derived accounts (see Account object) |
| `crypto` | object | yes | Encryption parameters (see Crypto object) |
| `key_type` | string or object | yes | `mnemonic` (BIP-39), `private_key` (raw), or `{"key_only": {…}}` (one key on a named curve, see below) |
| `metadata` | object | no | Extensible metadata |
| `exportable` | boolean | no | `false` for a wallet whose secret stays in this vault: export refuses it, and no import writes a secret under its name. Set at creation; nothing clears it. Absent (exportable) otherwise. |

### Key-only wallets

A key-only wallet holds one key on a named curve, drawn in the vault from OS randomness rather than derived from a mnemonic. It has no accounts (`"accounts": []`) and stays out of the per-chain derivation every other wallet gets. It is created with `"exportable": false`.

```json
{
  "accounts": [],
  "key_type": {
    "key_only": {
      "curve": "jubjub",
      "public_key": "3f9a07c2…e41bc21e",
      "bind": "midnight:preview:7a1ec0de…c09d"
    }
  },
  "exportable": false
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `curve` | string | yes | The key's curve. `jubjub`: Midnight's in-circuit curve |
| `public_key` | string | yes | The public key in its curve's wire form, lowercase hex. For JubJub, `x ‖ y`, each a 32-byte little-endian field element (128 hex digits) |
| `bind` | string | no | What the key was made for, `<chain>:<network>:<address>` in the style of CAIP-10, stored as given. The chain's signer checks it when the wallet is created, by the rule it signs by, and refuses to sign for anything else. OWS creates no key without one, and signs nothing with a record that has none |
| `scheme` | string | no | The one signing scheme the key was made for, stored as given and never changed. The chain's signer checks it as it checks the binding. Midnight reads a record without one as a grant key, `midnight:account:grant:auth:v1` |

Everything in the record is readable without a credential, as a wallet's addresses are.

## API Key File Format

Each API key is stored as a JSON file in `~/.ows/keys/`. The key file contains metadata, policy attachments, and **encrypted copies of wallet secrets** re-encrypted under the API token (see [Policy Engine](03-policy-engine) for the full cryptographic design).

```json
{
  "id": "7a2f1b3c-4d5e-6f7a-8b9c-0d1e2f3a4b5c",
  "name": "claude-agent",
  "token_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "created_at": "2026-03-22T10:30:00Z",
  "wallet_ids": ["3198bc9c-6672-5ab3-d995-4942343ae5b6"],
  "policy_ids": ["spending-limit", "base-only"],
  "expires_at": null,
  "wallet_secrets": {
    "3198bc9c-6672-5ab3-d995-4942343ae5b6": {
      "cipher": "aes-256-gcm",
      "cipherparams": { "iv": "a1b2c3d4e5f6a7b8c9d0e1f2" },
      "ciphertext": "...",
      "auth_tag": "...",
      "kdf": "hkdf-sha256",
      "kdfparams": { "dklen": 32, "salt": "...", "info": "ows-api-key-v1" }
    }
  }
}
```

### Field Definitions

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | UUID v4 key identifier |
| `name` | string | yes | Human-readable label for the key |
| `token_hash` | string | yes | SHA-256 hex digest of the raw token. The raw token (`ows_key_<64 hex chars>`) is shown once at creation and never stored. |
| `created_at` | string | yes | ISO 8601 creation timestamp |
| `wallet_ids` | array | yes | Wallet IDs this key is authorized to access |
| `policy_ids` | array | yes | Policy IDs evaluated on every request made with this key |
| `expires_at` | string | no | ISO 8601 expiry timestamp. `null` means no expiry. |
| `wallet_secrets` | object | yes | Map of wallet ID → CryptoEnvelope. Each entry is the wallet's decrypted secret re-encrypted under HKDF(token), whether that secret is a mnemonic phrase or private-key JSON. |

The `keys/` directory and its contents use the same strict permissions as `wallets/` (`700` for the directory, `600` for files) because `wallet_secrets` contains encrypted key material and `token_hash` must be protected against local reads.

Revoking an API key means deleting the key file. The encrypted secret copies are destroyed. The original wallet file and other API keys are unaffected. Deleting a wallet is the reverse: it deletes the wallet file only, and every API key made for the wallet keeps its encrypted copy until that key is revoked.

### Crypto Object

The `crypto` object follows Keystore v3 conventions with two upgrades:

1. **AES-256-GCM** is the default cipher (upgraded from AES-128-CTR). GCM provides authenticated encryption, eliminating the need for a separate MAC field.
2. **scrypt** remains the recommended KDF for wallet files (passphrase-derived). **HKDF-SHA256** is used for API key files (token-derived).

| Field | Type | Description |
|---|---|---|
| `cipher` | string | `aes-256-gcm` (recommended) or `aes-128-ctr` (v3 compat) |
| `cipherparams.iv` | string | Hex-encoded initialization vector |
| `ciphertext` | string | Hex-encoded encrypted key material |
| `auth_tag` | string | Hex-encoded GCM auth tag (only for `aes-256-gcm`) |
| `kdf` | string | `scrypt`, `hkdf-sha256`, or `pbkdf2` |
| `kdfparams` | object | KDF-specific parameters (see below) |

**scrypt kdfparams** (wallet files — passphrase input):

| Field | Type | Description |
|---|---|---|
| `dklen` | integer | Derived key length in bytes (32) |
| `n` | integer | CPU/memory cost parameter (must be power of 2, minimum 2^16) |
| `r` | integer | Block size (8) |
| `p` | integer | Parallelization (1) |
| `salt` | string | Hex-encoded random salt (32 bytes) |

**hkdf-sha256 kdfparams** (API key files — token input):

| Field | Type | Description |
|---|---|---|
| `dklen` | integer | Derived key length in bytes (32) |
| `salt` | string | Hex-encoded random salt (32 bytes) |
| `info` | string | Context string (`"ows-api-key-v1"`) |

For `aes-128-ctr` (backward compat), a `mac` field with `keccak-256(dk[16..31] ++ ciphertext)` is required, following the Keystore v3 spec.

### What Gets Encrypted

The `ciphertext` contains the encrypted form of either:

- **BIP-39 mnemonic entropy** (128 or 256 bits) — when `key_type` is `mnemonic`. The mnemonic can derive keys for any supported chain via BIP-44 derivation paths.
- **Raw private key** (32 bytes for secp256k1/ed25519) — when `key_type` is `private_key`. Used for imported single-chain keys.
- **The one key of a key-only wallet**, in the form its curve's signer reads — when `key_type` is `key_only`. A JubJub key is stored as 64 hex digits of its little-endian scalar.

Storing the mnemonic (rather than individual private keys) enables a single encrypted blob to derive accounts across multiple chains and indices.

## Passphrase Management

The vault passphrase is used to derive the encryption key via the configured KDF. OWS does NOT define how the passphrase is obtained — this is deliberately left to the implementation:

- **Interactive CLI**: Prompt at first use, optionally cache in OS keychain for a session
- **Agent/daemon mode**: Read from a file descriptor (RECOMMENDED), an environment variable (`OWS_PASSPHRASE`), or a hardware token. Environment variables are the least secure option — they are readable via `/proc/[pid]/environ` by same-user processes and leak into crash dumps and child process environments. Implementations using `OWS_PASSPHRASE` MUST clear it from the process environment immediately after reading.
- **Unlocked mode** (development only): A config flag that uses a well-known passphrase — MUST produce a visible warning

The passphrase MUST be at least 12 characters. Implementations SHOULD enforce this at wallet creation time.

## Audit Log

All signing operations are appended to `~/.ows/logs/audit.jsonl`:

```json
{
  "timestamp": "2026-02-27T10:35:22Z",
  "wallet_id": "3198bc9c-6672-5ab3-d995-4942343ae5b6",
  "operation": "broadcast_transaction",
  "chain_id": "eip155:8453",
  "details": "tx_hash=0xabc123..."
}
```

Current CLI audit operations:

| Operation | Scope | Recorded when |
|---|---|---|
| `create_wallet`, `import_wallet`, `export_wallet`, `delete_wallet`, `rename_wallet` | wallet | the vault's wallet set changes |
| `sign_transaction` | wallet | a transaction signing is **attempted**, whether or not it is broadcast |
| `sign_message` | wallet | a message or typed-data signing is **attempted** |
| `sign_grant_request` | wallet | a Midnight grant request is signed, or refused by a policy |
| `sign_authorisation` | wallet | a Midnight in-circuit authorisation (a contract call's signature) is signed, or refused by a policy: under MIP-0013's scheme, or under MIP-0033's for a grant withdrawal |
| `broadcast_transaction` | wallet | signed bytes are submitted to a node |
| `read_balance` | wallet | an API token unseals a Midnight account key to read its balances, whether the policy allows it or not |
| `create_api_key`, `revoke_api_key` | wallet | an agent credential is minted or revoked — one record per wallet the key reaches |
| `create_policy`, `delete_policy` | vault | the policy set changes |

Signing and broadcasting are recorded separately, because they are separable: a signature — on Midnight, a fully sealed and submittable transaction — can be produced by one party and submitted by another, so a `broadcast_transaction` record alone does not account for every artifact a wallet has released.

A command that both signs and broadcasts (`sign send-tx`) writes both records: a policy gates the signing, so recording only the broadcast would leave the signing half invisible — and a refused attempt invisible entirely.

`details` is a flat list of `name=value` fields separated by `, `. Text OWS did not make itself (typed data, names, policy ids, a policy's reason, a node's transaction hash) has `%`, `,`, `=`, control characters, line and paragraph separators (U+2028, U+2029) and format characters (Unicode's Cf, the bidi controls among them) percent-encoded as UTF-8, so it cannot end its own field or line, add another, or reorder what a viewer shows; percent-decoding a value gives the text back. A policy id in a list has its spaces encoded too, and a rename is `<old> -> <new>`, with `>` encoded inside the names.

Signing records carry two `details` fields:

- `actor=owner` or `actor=api_key` — distinguishing what a human did from what an autonomous agent did under a minted token. The token itself is never recorded.
- `outcome=allowed`, or `outcome=denied, policy=<id>, reason=<text>` — the policy verdict. A denial is recorded under the **same** operation name as a success, so a refused attempt is a record rather than an absence, and an agent repeatedly hitting its cap is visible in the trail.

A message, typed-data or grant-request record says more about who asked and what was signed:

- Under a token, `key_id=<id>, key_name=<name>` right after the actor, and on allow `policy=<ids>` (space-separated, or `none`) after the outcome: the policies that allowed it.
- Typed data adds `primary_type=<type>`.
- A Midnight in-circuit authorisation (`sign_authorisation`), under either scheme, is a typed-data record that names its circuit as `primary_type`, its scheme and the account, and a grant withdrawal its `grant_id=<64 hex>` before the scheme: `kind=typed_data, actor=api_key, key_id=…, key_name=treasury-agent, primary_type=swap_exact_in, scheme=midnight:account:auth:v1, account=<64 hex>, outcome=allowed, policy=dex-only`, or `… primary_type=withdraw_shielded, grant_id=9c41…, scheme=midnight:account:grant:auth:v1, account=<64 hex>, outcome=allowed, policy=passport-grant`.
- A grant request (`sign_grant_request`) names the wallet, its key and the account it is bound to, and once signed the digest its proof signs and when it expires: `kind=grant_request, actor=owner, name=treasury-agent, public_key=<128 hex>, account=<64 hex>, request_digest=<64 hex>, expires_at=<unix seconds>, outcome=allowed`.
- Creating a key-only wallet records `create_wallet` with `kind=key_only, curve=jubjub, name=<name>, public_key=<hex>`, then `bind=<chain>:<network>:<address>` and the binding's chain as `chain_id` when the key is bound.

Only a policy denial is recorded as `outcome=denied`. Any other failure — a network error, a malformed request, a missing prover — is the operation breaking rather than a policy deciding, and is not an audit event. `reason` is text an executable policy produced, so implementations SHOULD bound its length and MUST encode it as above.

All fields except `timestamp` and `operation` are optional. `wallet_id` is present for every **wallet-scoped** operation and is always the wallet's id, never its (renameable) name; it is absent for **vault-scoped** operations — policy registration and deletion — which belong to no single wallet. Omitting it, rather than recording a placeholder, keeps a per-wallet query over the log from picking up records that are not about a wallet.

The audit log is append-only. Implementations MUST NOT allow deletion or modification of existing entries. Log rotation is permitted (e.g., monthly archives).

## Backward Compatibility

Any valid Ethereum Keystore v3 file can be imported into an OWS vault. The importer:

1. Reads the v3 JSON
2. Wraps it in the OWS envelope (adds `ows_version`, `name`, `accounts`)
3. Optionally re-encrypts with AES-256-GCM

Exported OWS wallets with `cipher: "aes-128-ctr"` and `key_type: "private_key"` are valid Keystore v3 files (minus the OWS envelope fields, which are ignored by v3 parsers).

## References

- [Ethereum Web3 Secret Storage Definition](https://ethereum.org/developers/docs/data-structures-and-encoding/web3-secret-storage)
- [ERC-2335: BLS12-381 Keystore](https://eips.ethereum.org/EIPS/eip-2335)
- [BIP-39: Mnemonic Seed Phrases](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki)
- [NIST SP 800-38D: GCM Mode](https://csrc.nist.gov/publications/detail/sp/800-38d/final)
