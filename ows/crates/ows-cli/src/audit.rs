use serde::Serialize;

use ows_core::Config;
use ows_signer::chains::midnight_auth::{AUTH_SCHEME, AUTH_SCHEMES};
use std::fs::{self, OpenOptions};
use std::io::Write;

#[derive(Debug, Serialize)]
pub struct AuditEntry {
    pub timestamp: String,
    /// The wallet the operation acted on. Absent only for **vault-scoped** operations — registering
    /// or deleting a policy — which belong to no single wallet; every wallet-scoped operation carries
    /// it, and it is always the wallet's **id**, never its (renameable) name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wallet_id: Option<String>,
    pub operation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

/// Append an audit entry to the audit log.
/// Creates the log directory and file if they don't exist.
/// Silently ignores write failures (audit should not break operations).
pub fn log_audit(entry: &AuditEntry) {
    let config = Config::default();
    let log_dir = config.vault_path.join("logs");
    let log_path = log_dir.join("audit.jsonl");

    let _ = fs::create_dir_all(&log_dir);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&log_dir, fs::Permissions::from_mode(0o700));
    }

    if let Ok(json) = serde_json::to_string(entry) {
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&log_path) {
            let _ = writeln!(file, "{}", json);

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&log_path, fs::Permissions::from_mode(0o600));
            }
        }
    }
}

/// Generic wallet event logger. All wallet audit helpers delegate here.
pub fn log_wallet_event(
    wallet_id: &str,
    operation: &str,
    chain_id: Option<&str>,
    address: Option<&str>,
    details: Option<String>,
) {
    log_audit(&AuditEntry {
        timestamp: chrono::Utc::now().to_rfc3339(),
        wallet_id: Some(wallet_id.to_string()),
        operation: operation.to_string(),
        chain_id: chain_id.map(String::from),
        address: address.map(String::from),
        details,
    });
}

/// Generic vault-scoped event logger, for operations that belong to the vault rather than to any one
/// wallet — policy registration and deletion.
pub fn log_vault_event(operation: &str, details: Option<String>) {
    log_audit(&AuditEntry {
        timestamp: chrono::Utc::now().to_rfc3339(),
        wallet_id: None,
        operation: operation.to_string(),
        chain_id: None,
        address: None,
        details,
    });
}

/// Unicode's line and paragraph separators (Zl, Zp) and its format characters (Cf), the bidi
/// controls among them, as first and last of each range (Unicode 16).
const FORMAT_CHARACTERS: [(char, char); 21] = [
    ('\u{AD}', '\u{AD}'),
    ('\u{600}', '\u{605}'),
    ('\u{61C}', '\u{61C}'),
    ('\u{6DD}', '\u{6DD}'),
    ('\u{70F}', '\u{70F}'),
    ('\u{890}', '\u{891}'),
    ('\u{8E2}', '\u{8E2}'),
    ('\u{180E}', '\u{180E}'),
    ('\u{200B}', '\u{200F}'),
    ('\u{2028}', '\u{202E}'),
    ('\u{2060}', '\u{2064}'),
    ('\u{2066}', '\u{206F}'),
    ('\u{FEFF}', '\u{FEFF}'),
    ('\u{FFF9}', '\u{FFFB}'),
    ('\u{110BD}', '\u{110BD}'),
    ('\u{110CD}', '\u{110CD}'),
    ('\u{13430}', '\u{1343F}'),
    ('\u{1BCA0}', '\u{1BCA3}'),
    ('\u{1D173}', '\u{1D17A}'),
    ('\u{E0001}', '\u{E0001}'),
    ('\u{E0020}', '\u{E007F}'),
];

/// Text from outside OWS (typed data, a name, a policy's answer, a node's) as it goes into a
/// record's `details`: `%`, `,`, `=`, control characters, line separators and format characters are
/// percent-encoded, so the text can neither end its own field or line, nor add another, nor change
/// the order a viewer shows the record in, and decodes back to what it was.
fn encoded(text: &str) -> String {
    let is_format = |ch| {
        FORMAT_CHARACTERS
            .iter()
            .any(|(first, last)| (*first..=*last).contains(&ch))
    };
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if matches!(ch, '%' | ',' | '=') || ch.is_control() || is_format(ch) {
            for byte in ch.encode_utf8(&mut [0; 4]).bytes() {
                out.push_str(&format!("%{byte:02X}"));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Policy ids as a record lists them: separated by spaces, so a space inside one is encoded too;
/// `none` when there are none.
fn policy_list(policy_ids: &[String]) -> String {
    if policy_ids.is_empty() {
        return "none".to_string();
    }
    policy_ids
        .iter()
        .map(|id| encoded(id).replace(' ', "%20"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// How the caller proved its authority for a signing operation, recorded so the trail separates what
/// a human did from what an autonomous agent did under a minted token.
pub enum Actor {
    /// The wallet owner's envelope passphrase — full authority, no policy gate.
    Owner,
    /// An `ows_key_…` API token — policy-gated. The token itself is never recorded.
    ApiKey,
}

impl Actor {
    /// Classify the credential the CLI is about to use. Reads only the token *prefix*; the value
    /// never reaches an audit record.
    pub fn from_passphrase(passphrase: Option<&str>) -> Self {
        if passphrase.is_some_and(|p| p.starts_with(ows_lib::key_store::TOKEN_PREFIX)) {
            Actor::ApiKey
        } else {
            Actor::Owner
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Actor::Owner => "owner",
            Actor::ApiKey => "api_key",
        }
    }
}

/// The verdict a policy-gated operation reached. Recorded under the **same** operation name as a
/// successful one, so an allow and a deny sit side by side in the trail and a refused attempt is not
/// simply an absence.
pub enum Outcome<'a> {
    Allowed,
    Denied { policy_id: &'a str, reason: &'a str },
}

/// Longest policy-supplied `reason` an audit record carries. The text comes from an executable
/// policy's own output, so it is bounded here rather than trusted to be short.
const MAX_REASON: usize = 500;

impl Outcome<'_> {
    fn describe(&self) -> String {
        match self {
            Outcome::Allowed => "outcome=allowed".to_string(),
            Outcome::Denied { policy_id, reason } => {
                let reason = if reason.len() > MAX_REASON {
                    let cut = &reason[..reason.floor_char_boundary(MAX_REASON)];
                    format!("{}…", encoded(cut))
                } else {
                    encoded(reason)
                };
                let policy_id = encoded(policy_id);
                format!("outcome=denied, policy={policy_id}, reason={reason}")
            }
        }
    }
}

/// Classify a policy-gated call's error as a policy verdict, or `None` when it is not one.
///
/// Only `PolicyDenied` is a verdict. Every other error — a network failure, a malformed request, a
/// missing prover — is the operation failing rather than a policy deciding, and recording those would
/// turn the audit trail into an error log.
pub fn denial(err: &ows_lib::OwsLibError) -> Option<Outcome<'_>> {
    match err {
        ows_lib::OwsLibError::Core(ows_core::OwsError::PolicyDenied { policy_id, reason }) => {
            Some(Outcome::Denied { policy_id, reason })
        }
        _ => None,
    }
}

/// Convenience: log a wallet creation event with all accounts.
pub fn log_wallet_created(info: &ows_lib::WalletInfo) {
    let details = info
        .accounts
        .iter()
        .map(|a| format!("{}={}", a.chain_id, a.address))
        .collect::<Vec<_>>()
        .join(", ");
    log_wallet_event(&info.id, "create_wallet", None, None, Some(details));
}

/// Convenience: log a key-only wallet's creation, naming its key and binding instead of accounts it
/// has none of. A bound key's record carries the chain of its binding.
pub fn log_key_only_wallet_created(info: &ows_lib::WalletInfo) {
    let Some(key) = &info.key else {
        return;
    };
    let chain = key
        .bind
        .as_deref()
        .and_then(|bind| bind.rsplit_once(':'))
        .map(|(chain, _)| chain);
    log_wallet_event(
        &info.id,
        "create_wallet",
        chain,
        None,
        Some(key_only_created_details(&info.name, key)),
    );
}

fn key_only_created_details(name: &str, key: &ows_lib::KeyOnlyInfo) -> String {
    let mut details = format!(
        "kind=key_only, curve={}, name={}, public_key={}",
        key.curve,
        encoded(name),
        encoded(&key.public_key)
    );
    if let Some(bind) = &key.bind {
        details.push_str(&format!(", bind={}", encoded(bind)));
    }
    details
}

/// Convenience: log a wallet import event with all accounts.
pub fn log_wallet_imported(info: &ows_lib::WalletInfo) {
    let details = info
        .accounts
        .iter()
        .map(|a| format!("{}={}", a.chain_id, a.address))
        .collect::<Vec<_>>()
        .join(", ");
    log_wallet_event(&info.id, "import_wallet", None, None, Some(details));
}

/// Convenience: log a wallet export event.
pub fn log_wallet_exported(wallet_id: &str) {
    log_wallet_event(wallet_id, "export_wallet", None, None, None);
}

/// Convenience: log a wallet deletion event.
pub fn log_wallet_deleted(wallet_id: &str, name: &str) {
    log_wallet_event(
        wallet_id,
        "delete_wallet",
        None,
        None,
        Some(format!("name={}", encoded(name))),
    );
}

/// Convenience: log a wallet rename event.
pub fn log_wallet_renamed(wallet_id: &str, old_name: &str, new_name: &str) {
    log_wallet_event(
        wallet_id,
        "rename_wallet",
        None,
        None,
        Some(renamed_details(old_name, new_name)),
    );
}

/// `<old> -> <new>`, with `>` encoded inside the names, so neither can stand in for the arrow.
fn renamed_details(old_name: &str, new_name: &str) -> String {
    let name = |name: &str| encoded(name).replace('>', "%3E");
    format!("{} -> {}", name(old_name), name(new_name))
}

/// Convenience: log a broadcast event.
pub fn log_broadcast(wallet_id: &str, chain_id: &str, tx_hash: &str) {
    log_wallet_event(
        wallet_id,
        "broadcast_transaction",
        Some(chain_id),
        None,
        Some(format!("tx_hash={}", encoded(tx_hash))),
    );
}

/// Convenience: log a transaction signing that produced a signature but broadcast nothing. The
/// artifact leaves the wallet and can be submitted by anyone holding it — on Midnight `sign tx`
/// returns a fully sealed, submittable transaction — so it is traced in its own right, separately
/// from any later `broadcast_transaction`.
pub fn log_transaction_signed(wallet_id: &str, chain_id: &str, actor: &Actor, outcome: &Outcome) {
    log_wallet_event(
        wallet_id,
        "sign_transaction",
        Some(chain_id),
        None,
        Some(format!("actor={}, {}", actor.as_str(), outcome.describe())),
    );
}

/// Convenience: log an account key unsealed to read balances. A read signs nothing, but under a token
/// the key is released by a policy decision, so the read and any denial are traced like a signing.
pub fn log_balance_read(wallet_id: &str, chain_id: &str, actor: &Actor, outcome: &Outcome) {
    log_wallet_event(
        wallet_id,
        "read_balance",
        Some(chain_id),
        None,
        Some(format!("actor={}, {}", actor.as_str(), outcome.describe())),
    );
}

/// The API key a token-gated call ran under, as its record names it. Never the token itself.
pub struct ApiKeyRef {
    pub id: String,
    pub name: String,
    pub policy_ids: Vec<String>,
}

impl ApiKeyRef {
    /// The key `token` belongs to, found by the token's hash; `None` when no key matches.
    pub fn of_token(token: &str) -> Option<Self> {
        let key = ows_lib::key_store::load_api_key_by_token_hash(
            &ows_lib::key_store::hash_token(token),
            None,
        )
        .ok()?;
        Some(Self {
            id: key.id,
            name: key.name,
            policy_ids: key.policy_ids,
        })
    }
}

/// The details of a signing record: its kind and actor, under a token the key that asked, what was
/// signed (`subject`, already `k=v, …`), then the verdict, and on allow the policies that allowed
/// it (a denial names the one that refused). So the trail shows which agent asked and which policy
/// decided.
fn signing_details(
    kind: &str,
    actor: &Actor,
    key: Option<&ApiKeyRef>,
    subject: &str,
    outcome: &Outcome,
) -> String {
    let mut details = format!("kind={kind}, actor={}", actor.as_str());
    if let Some(key) = key {
        details.push_str(&format!(
            ", key_id={}, key_name={}",
            encoded(&key.id),
            encoded(&key.name)
        ));
    }
    if !subject.is_empty() {
        details.push_str(", ");
        details.push_str(subject);
    }
    details.push_str(", ");
    details.push_str(&outcome.describe());
    if let (Some(key), Outcome::Allowed) = (key, outcome) {
        details.push_str(&format!(", policy={}", policy_list(&key.policy_ids)));
    }
    details
}

/// What a grant request's record names: the wallet and its key, the account the key is bound to,
/// and once it is signed, the digest its proof signs and when it expires (UNIX seconds).
pub struct GrantRequestSummary {
    pub name: String,
    pub public_key: String,
    pub account: String,
    pub signed: Option<(String, u64)>,
}

impl GrantRequestSummary {
    fn describe(&self) -> String {
        let mut subject = format!(
            "name={}, public_key={}, account={}",
            encoded(&self.name),
            encoded(&self.public_key),
            encoded(&self.account)
        );
        if let Some((request_digest, expires_at)) = &self.signed {
            subject.push_str(&format!(
                ", request_digest={request_digest}, expires_at={expires_at}"
            ));
        }
        subject
    }
}

/// Convenience: log a grant request signed, or refused by a policy, as `sign_grant_request`.
pub fn log_grant_request(
    wallet_id: &str,
    chain_id: &str,
    actor: &Actor,
    key: Option<&ApiKeyRef>,
    request: &GrantRequestSummary,
    outcome: &Outcome,
) {
    log_wallet_event(
        wallet_id,
        "sign_grant_request",
        Some(chain_id),
        None,
        Some(signing_details(
            "grant_request",
            actor,
            key,
            &request.describe(),
            outcome,
        )),
    );
}

/// What a typed-data signature covered, as its record names it.
pub struct TypedDataSummary {
    primary_type: String,
    grant_id: Option<String>,
    /// An in-circuit authorisation's scheme (MIP-0013's or MIP-0033's grant scheme), beside which
    /// its record names the account.
    scheme: Option<&'static str>,
    account: Option<String>,
}

/// Longest caller-supplied `primaryType` a record carries.
const MAX_PRIMARY_TYPE: usize = 100;

impl TypedDataSummary {
    /// The primary type of typed data JSON; for a Midnight authorisation request (no
    /// `primaryType`, one of the two authorisation schemes) its circuit as the primary type, its
    /// scheme, its account and, under the grant scheme, its grant id.
    pub fn of(typed_data_json: &str) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_str(typed_data_json).ok()?;
        let bounded = |text: &str| text.chars().take(MAX_PRIMARY_TYPE).collect::<String>();
        let hex32 = |text: &str| {
            let digits = text
                .strip_prefix("0x")
                .or_else(|| text.strip_prefix("0X"))
                .unwrap_or(text);
            (digits.len() == 64 && digits.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| digits.to_ascii_lowercase())
        };
        let scheme = value
            .get("scheme")
            .and_then(|s| s.as_str())
            .and_then(|s| AUTH_SCHEMES.into_iter().find(|known| *known == s));
        if let (None, Some(scheme)) = (value.get("primaryType"), scheme) {
            return Some(Self {
                primary_type: bounded(value.get("circuit")?.as_str()?),
                grant_id: (scheme != AUTH_SCHEME)
                    .then(|| {
                        value
                            .get("grantId")
                            .and_then(|g| g.as_str())
                            .and_then(hex32)
                    })
                    .flatten(),
                scheme: Some(scheme),
                account: value
                    .get("account")
                    .and_then(|a| a.as_str())
                    .and_then(hex32),
            });
        }
        Some(Self {
            primary_type: bounded(value.get("primaryType")?.as_str()?),
            grant_id: None,
            scheme: None,
            account: None,
        })
    }

    /// The operation a record of this signature is written under: an in-circuit authorisation's
    /// own, `sign_authorisation`, since what it authorises is a contract call; any other typed data
    /// is recorded as `sign_message`.
    fn operation(&self) -> &'static str {
        if self.scheme.is_some() {
            "sign_authorisation"
        } else {
            "sign_message"
        }
    }

    /// An in-circuit authorisation's scheme; `None` for any other typed data.
    pub fn scheme(&self) -> Option<&'static str> {
        self.scheme
    }

    fn describe(&self) -> String {
        let mut subject = format!("primary_type={}", encoded(&self.primary_type));
        if let Some(grant_id) = &self.grant_id {
            subject.push_str(&format!(", grant_id={grant_id}"));
        }
        if let Some(scheme) = self.scheme {
            subject.push_str(&format!(", scheme={scheme}"));
        }
        if let Some(account) = &self.account {
            subject.push_str(&format!(", account={account}"));
        }
        subject
    }
}

/// Convenience: log a message or typed-data signing. `kind` distinguishes the two, since a typed-data
/// signature can authorize on-chain value movement. Under a token the record names the key, and
/// typed data its primary type. An in-circuit authorisation, under either scheme, is recorded under
/// its own operation, `sign_authorisation`, with its scheme, account and (for a grant) grant id;
/// everything else under `sign_message`.
pub fn log_message_signed(
    wallet_id: &str,
    chain_id: &str,
    kind: &str,
    actor: &Actor,
    key: Option<&ApiKeyRef>,
    typed_data: Option<&TypedDataSummary>,
    outcome: &Outcome,
) {
    let subject = typed_data
        .map(TypedDataSummary::describe)
        .unwrap_or_default();
    log_wallet_event(
        wallet_id,
        typed_data.map_or("sign_message", TypedDataSummary::operation),
        Some(chain_id),
        None,
        Some(signing_details(kind, actor, key, &subject, outcome)),
    );
}

/// Convenience: log an API key minting, once per wallet the key was granted — the key is what turns
/// a policy into enforcement, so the trail records which wallets it reaches and under which policies.
/// The token is never recorded.
pub fn log_api_key_created(key_id: &str, name: &str, wallet_ids: &[String], policy_ids: &[String]) {
    let details = format!(
        "key_id={key_id}, name={}, policies={}",
        encoded(name),
        policy_list(policy_ids)
    );
    for wallet_id in wallet_ids {
        log_wallet_event(
            wallet_id,
            "create_api_key",
            None,
            None,
            Some(details.clone()),
        );
    }
}

/// Convenience: log an API key revocation, once per wallet the key reached.
pub fn log_api_key_revoked(key_id: &str, name: &str, wallet_ids: &[String]) {
    for wallet_id in wallet_ids {
        log_wallet_event(
            wallet_id,
            "revoke_api_key",
            None,
            None,
            Some(format!("key_id={key_id}, name={}", encoded(name))),
        );
    }
}

/// Convenience: log a policy registration — vault-scoped, since a policy belongs to no single wallet
/// until a key mints it in.
pub fn log_policy_registered(policy_id: &str, name: &str, rule_count: usize, executable: bool) {
    log_vault_event(
        "create_policy",
        Some(format!(
            "policy_id={}, name={}, rules={rule_count}, executable={executable}",
            encoded(policy_id),
            encoded(name)
        )),
    );
}

/// Convenience: log a policy deletion. Every key naming the deleted policy stops working (enforcement
/// fails closed), so this is a trail of why those keys began to fail.
pub fn log_policy_deleted(policy_id: &str, name: &str) {
    log_vault_event(
        "delete_policy",
        Some(format!(
            "policy_id={}, name={}",
            encoded(policy_id),
            encoded(name)
        )),
    );
}

/// Append an audit entry to the audit log at a specific vault path.
/// Like `log_audit` but allows specifying the vault directory (for testing).
#[cfg(test)]
pub fn log_audit_at(entry: &AuditEntry, vault_path: &std::path::Path) {
    let log_dir = vault_path.join("logs");
    let log_path = log_dir.join("audit.jsonl");

    let _ = fs::create_dir_all(&log_dir);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&log_dir, fs::Permissions::from_mode(0o700));
    }

    if let Ok(json) = serde_json::to_string(entry) {
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&log_path) {
            let _ = writeln!(file, "{}", json);

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&log_path, fs::Permissions::from_mode(0o600));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ows_signer::chains::midnight_auth::GRANT_AUTH_SCHEME;
    use std::io::BufRead;

    #[test]
    fn char_audit_entry_written_to_file() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        let entry = AuditEntry {
            timestamp: "2026-03-22T10:00:00Z".to_string(),
            wallet_id: Some("test-wallet-id".to_string()),
            operation: "create_wallet".to_string(),
            chain_id: None,
            address: None,
            details: Some("test details".to_string()),
        };

        log_audit_at(&entry, vault);

        let log_path = vault.join("logs/audit.jsonl");
        assert!(log_path.exists(), "audit log file should exist");

        let contents = std::fs::read_to_string(&log_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();
        assert_eq!(parsed["wallet_id"], "test-wallet-id");
        assert_eq!(parsed["operation"], "create_wallet");
        assert_eq!(parsed["details"], "test details");
        assert_eq!(parsed["timestamp"], "2026-03-22T10:00:00Z");
    }

    #[test]
    fn char_audit_multiple_entries_appended() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        for i in 0..3 {
            let entry = AuditEntry {
                timestamp: format!("2026-03-22T10:0{}:00Z", i),
                wallet_id: Some(format!("wallet-{i}")),
                operation: "create_wallet".to_string(),
                chain_id: None,
                address: None,
                details: None,
            };
            log_audit_at(&entry, vault);
        }

        let log_path = vault.join("logs/audit.jsonl");
        let file = std::fs::File::open(&log_path).unwrap();
        let lines: Vec<String> = std::io::BufReader::new(file)
            .lines()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(lines.len(), 3, "should have 3 audit entries");

        // Verify each line is valid JSON
        for (i, line) in lines.iter().enumerate() {
            let parsed: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(parsed["wallet_id"], format!("wallet-{i}"));
        }
    }

    #[test]
    fn char_audit_broadcast_entry() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        let entry = AuditEntry {
            timestamp: chrono::Utc::now().to_rfc3339(),
            wallet_id: Some("bc-wallet".to_string()),
            operation: "broadcast_transaction".to_string(),
            chain_id: Some("eip155:8453".to_string()),
            address: None,
            details: Some("tx_hash=0xabc123".to_string()),
        };
        log_audit_at(&entry, vault);

        let log_path = vault.join("logs/audit.jsonl");
        let contents = std::fs::read_to_string(&log_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();
        assert_eq!(parsed["operation"], "broadcast_transaction");
        assert_eq!(parsed["chain_id"], "eip155:8453");
        assert!(parsed["details"]
            .as_str()
            .unwrap()
            .contains("tx_hash=0xabc123"));
    }

    #[test]
    fn char_audit_entry_skips_none_fields() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        let entry = AuditEntry {
            timestamp: "2026-03-22T10:00:00Z".to_string(),
            wallet_id: Some("w1".to_string()),
            operation: "create_wallet".to_string(),
            chain_id: None,
            address: None,
            details: None,
        };
        log_audit_at(&entry, vault);

        let log_path = vault.join("logs/audit.jsonl");
        let contents = std::fs::read_to_string(&log_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();

        // Optional None fields should not be serialized
        assert!(parsed.get("chain_id").is_none());
        assert!(parsed.get("address").is_none());
        assert!(parsed.get("details").is_none());
    }

    /// A vault-scoped record (a policy operation) omits `wallet_id` entirely rather than carrying a
    /// placeholder, so a per-wallet query over the log never picks it up.
    #[test]
    fn vault_scoped_entry_omits_the_wallet_id() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        let entry = AuditEntry {
            timestamp: "2026-03-22T10:00:00Z".to_string(),
            wallet_id: None,
            operation: "create_policy".to_string(),
            chain_id: None,
            address: None,
            details: Some("policy_id=cap, name=Movement cap".to_string()),
        };
        log_audit_at(&entry, vault);

        let contents = std::fs::read_to_string(vault.join("logs/audit.jsonl")).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();
        assert!(parsed.get("wallet_id").is_none());
        assert_eq!(parsed["operation"], "create_policy");
    }

    /// The actor classification reads only the token *prefix* — an audit record says whether an agent
    /// or the owner acted, and never carries the credential itself.
    #[test]
    fn actor_classifies_the_credential_without_recording_it() {
        let token = format!("{}deadbeef", ows_lib::key_store::TOKEN_PREFIX);
        assert_eq!(Actor::from_passphrase(Some(&token)).as_str(), "api_key");
        assert_eq!(Actor::from_passphrase(Some("hunter2")).as_str(), "owner");
        assert_eq!(Actor::from_passphrase(None).as_str(), "owner");
    }

    /// Only a `PolicyDenied` is a policy verdict. Any other failure is the operation breaking, not a
    /// policy deciding — recording those would turn the trail into an error log.
    #[test]
    fn only_a_policy_denial_counts_as_a_verdict() {
        let denied = ows_lib::OwsLibError::Core(ows_core::OwsError::PolicyDenied {
            policy_id: "cap".into(),
            reason: "summed movement 5000000 (cap 1000000)".into(),
        });
        let described = denial(&denied).expect("a denial is a verdict").describe();
        assert!(described.contains("outcome=denied"));
        assert!(described.contains("policy=cap"));
        assert!(described.contains("summed movement 5000000"));

        let broken = ows_lib::OwsLibError::Core(ows_core::OwsError::ApiKeyNotFound);
        assert!(denial(&broken).is_none(), "a failure is not a verdict");
    }

    /// A policy's `reason` is text the policy author controls, so the record bounds it instead of
    /// trusting it to be short.
    #[test]
    fn a_long_policy_reason_is_truncated() {
        let denied = ows_lib::OwsLibError::Core(ows_core::OwsError::PolicyDenied {
            policy_id: "verbose".into(),
            reason: "x".repeat(MAX_REASON * 3),
        });
        let described = denial(&denied).unwrap().describe();
        assert!(described.ends_with('…'));
        assert!(described.len() < MAX_REASON * 2);
    }

    /// A key-only wallet has no accounts to name, so its record names the key, and the binding when
    /// there is one.
    #[test]
    fn a_key_only_wallet_record_names_its_key() {
        let mut key = ows_lib::KeyOnlyInfo {
            curve: ows_core::KeyCurve::Jubjub,
            public_key: "ab".repeat(64),
            fingerprint: "abab abab … abab abab".into(),
            bind: None,
            signs: Vec::new(),
        };
        assert_eq!(
            key_only_created_details("treasury-agent", &key),
            format!(
                "kind=key_only, curve=jubjub, name=treasury-agent, public_key={}",
                "ab".repeat(64)
            )
        );
        key.bind = Some(format!("midnight:stagenet:{}", "11".repeat(32)));
        assert_eq!(
            key_only_created_details("treasury-agent", &key),
            format!(
                "kind=key_only, curve=jubjub, name=treasury-agent, public_key={}, \
                 bind=midnight:stagenet:{}",
                "ab".repeat(64),
                "11".repeat(32)
            )
        );
    }

    fn agent_key() -> ApiKeyRef {
        ApiKeyRef {
            id: "7a2f1b3c".into(),
            name: "treasury-agent".into(),
            policy_ids: vec!["passport-grant".into()],
        }
    }

    fn grant_request(signed: bool) -> GrantRequestSummary {
        GrantRequestSummary {
            name: "treasury-agent".into(),
            public_key: "ab".repeat(64),
            account: "11".repeat(32),
            signed: signed.then(|| ("cd".repeat(32), 1_798_000_600)),
        }
    }

    /// The owner's grant request record names the wallet, the account, the digest and the verdict;
    /// under a token it also names the key and the policy that decided, and never the token.
    #[test]
    fn a_grant_request_record_names_the_account_digest_and_verdict() {
        let owner = signing_details(
            "grant_request",
            &Actor::Owner,
            None,
            &grant_request(true).describe(),
            &Outcome::Allowed,
        );
        assert_eq!(
            owner,
            format!(
                "kind=grant_request, actor=owner, name=treasury-agent, public_key={}, account={}, \
                 request_digest={}, expires_at=1798000600, outcome=allowed",
                "ab".repeat(64),
                "11".repeat(32),
                "cd".repeat(32)
            )
        );

        let token = signing_details(
            "grant_request",
            &Actor::ApiKey,
            Some(&agent_key()),
            &grant_request(true).describe(),
            &Outcome::Allowed,
        );
        assert!(token.starts_with(
            "kind=grant_request, actor=api_key, key_id=7a2f1b3c, key_name=treasury-agent, name="
        ));
        assert!(token.ends_with("outcome=allowed, policy=passport-grant"));

        let denied = signing_details(
            "grant_request",
            &Actor::ApiKey,
            Some(&agent_key()),
            &grant_request(false).describe(),
            &Outcome::Denied {
                policy_id: "passport-grant",
                reason: "grant requests need the owner",
            },
        );
        assert!(!denied.contains("request_digest"));
        assert!(denied.ends_with(
            "outcome=denied, policy=passport-grant, reason=grant requests need the owner"
        ));
        assert!(!denied.contains("ows_key_"));
    }

    fn withdrawal() -> TypedDataSummary {
        TypedDataSummary::of(&format!(
            r#"{{"scheme":"midnight:account:grant:auth:v1","account":"{}","circuit":"withdraw_shielded","grantId":"{}","issuedAt":"41","args":[],"witnesses":[],"nonce":"7"}}"#,
            "ab".repeat(32),
            "9C".repeat(32)
        ))
        .unwrap()
    }

    fn message_details(
        actor: &Actor,
        key: Option<&ApiKeyRef>,
        typed_data: Option<&TypedDataSummary>,
        outcome: &Outcome,
    ) -> String {
        let subject = typed_data
            .map(TypedDataSummary::describe)
            .unwrap_or_default();
        signing_details("typed_data", actor, key, &subject, outcome)
    }

    /// A typed-data signature under a token names the key, the policy that decided and its verdict,
    /// and never the token.
    #[test]
    fn a_token_typed_data_record_names_the_key_and_the_deciding_policy() {
        let allowed = message_details(
            &Actor::ApiKey,
            Some(&agent_key()),
            Some(&withdrawal()),
            &Outcome::Allowed,
        );
        assert_eq!(
            allowed,
            format!(
                "kind=typed_data, actor=api_key, key_id=7a2f1b3c, key_name=treasury-agent, \
                 primary_type=withdraw_shielded, grant_id={}, scheme=midnight:account:grant:auth:v1, \
                 account={}, outcome=allowed, policy=passport-grant",
                "9c".repeat(32),
                "ab".repeat(32)
            )
        );

        let denied = message_details(
            &Actor::ApiKey,
            Some(&agent_key()),
            Some(&withdrawal()),
            &Outcome::Denied {
                policy_id: "passport-grant",
                reason: "[R1] your rule: 400 000 > 300 000",
            },
        );
        assert!(denied.contains("key_name=treasury-agent"));
        assert!(denied.ends_with(
            "outcome=denied, policy=passport-grant, reason=[R1] your rule: 400 000 > 300 000"
        ));
        assert!(!denied.contains("ows_key_"));
    }

    /// The details split the way a reader splits them: into fields at `, `, then at the first `=`.
    fn fields(details: &str) -> Vec<(&str, &str)> {
        details
            .split(", ")
            .map(|field| field.split_once('=').unwrap_or((field, "")))
            .collect()
    }

    /// Text a token holder, a policy or a name supplies stays inside its own field: an EIP-712
    /// `primaryType` can be any string, and must not read as a verdict.
    #[test]
    fn text_from_outside_neither_adds_nor_closes_a_field() {
        let forged = "Mail, outcome=denied, policy=spend-cap";
        let typed_data =
            TypedDataSummary::of(&serde_json::json!({ "primaryType": forged }).to_string())
                .unwrap();
        let key = ApiKeyRef {
            id: "7a2f1b3c".into(),
            name: forged.into(),
            policy_ids: vec![forged.into(), "cap".into()],
        };
        let allowed = message_details(
            &Actor::ApiKey,
            Some(&key),
            Some(&typed_data),
            &Outcome::Allowed,
        );
        let encoded = "Mail%2C outcome%3Ddenied%2C policy%3Dspend-cap";
        assert_eq!(
            fields(&allowed),
            [
                ("kind", "typed_data"),
                ("actor", "api_key"),
                ("key_id", "7a2f1b3c"),
                ("key_name", encoded),
                ("primary_type", encoded),
                ("outcome", "allowed"),
                ("policy", &format!("{} cap", encoded.replace(' ', "%20"))),
            ]
        );

        let denied = message_details(
            &Actor::ApiKey,
            None,
            Some(&typed_data),
            &Outcome::Denied {
                policy_id: forged,
                reason: "5,000 over\n, outcome=allowed",
            },
        );
        assert_eq!(
            fields(&denied),
            [
                ("kind", "typed_data"),
                ("actor", "api_key"),
                ("primary_type", encoded),
                ("outcome", "denied"),
                ("policy", encoded),
                ("reason", "5%2C000 over%0A%2C outcome%3Dallowed"),
            ]
        );

        let request = GrantRequestSummary {
            name: forged.into(),
            ..grant_request(false)
        };
        assert_eq!(fields(&request.describe())[0], ("name", encoded));
        let key = ows_lib::KeyOnlyInfo {
            curve: ows_core::KeyCurve::Jubjub,
            public_key: "ab".repeat(64),
            fingerprint: String::new(),
            bind: None,
            signs: Vec::new(),
        };
        assert_eq!(
            fields(&key_only_created_details(forged, &key))[2],
            ("name", encoded)
        );
        assert_eq!(
            renamed_details("a -> b", "c, d=e"),
            "a -%3E b -> c%2C d%3De"
        );
    }

    /// A record is one line of text to whoever reads the log, in a viewer that breaks lines at
    /// U+2028 or applies a bidi control as well.
    #[test]
    fn line_separators_and_format_characters_are_encoded() {
        let forged = "a\u{2028}b\u{2029}c\u{202E}d\u{2066}e\u{200F}f\u{FEFF}g\u{E0001}h\u{85}i";
        assert_eq!(
            encoded(forged),
            "a%E2%80%A8b%E2%80%A9c%E2%80%AEd%E2%81%A6e%E2%80%8Ff%EF%BB%BFg%F3%A0%80%81h%C2%85i"
        );
        let summary =
            TypedDataSummary::of(&serde_json::json!({ "primaryType": forged }).to_string())
                .unwrap();
        assert!(summary.describe().is_ascii());
        // Each range at its ends, and the character after it, which is not one.
        for (first, last) in FORMAT_CHARACTERS {
            assert!(encoded(&first.to_string()).starts_with('%'));
            assert!(encoded(&last.to_string()).starts_with('%'));
            let next = char::from_u32(last as u32 + 1).unwrap();
            assert_eq!(encoded(&next.to_string()), next.to_string());
        }
        for text in [
            "Čeština, 中文",
            "400 000 > 300 000 ✓",
            "a\u{A0}b\u{2027}c\u{202F}d",
        ] {
            assert_eq!(encoded(text), text.replace(',', "%2C"));
        }
    }

    #[test]
    fn an_owner_record_names_no_key_and_a_message_record_stays_as_it_was() {
        let details = message_details(&Actor::Owner, None, Some(&withdrawal()), &Outcome::Allowed);
        assert!(details.starts_with("kind=typed_data, actor=owner, primary_type=withdraw_shielded"));
        assert!(details.ends_with("outcome=allowed"));
        assert_eq!(
            signing_details("message", &Actor::Owner, None, "", &Outcome::Allowed),
            "kind=message, actor=owner, outcome=allowed"
        );
    }

    fn authorisation(account: &str) -> String {
        format!(
            r#"{{"scheme":"midnight:account:auth:v1","account":"{account}","circuit":"swap_exact_in","args":[],"witnesses":[],"authNonce":"7"}}"#
        )
    }

    /// An authorisation record names the circuit as its primary type, the scheme and the account,
    /// beside the actor and the verdict.
    #[test]
    fn an_authorisation_record_names_its_circuit_scheme_and_account() {
        let summary =
            TypedDataSummary::of(&authorisation(&format!("0x{}", "AB".repeat(32)))).unwrap();
        assert_eq!(
            message_details(&Actor::Owner, None, Some(&summary), &Outcome::Allowed),
            format!(
                "kind=typed_data, actor=owner, primary_type=swap_exact_in, \
                 scheme=midnight:account:auth:v1, account={}, outcome=allowed",
                "ab".repeat(32)
            )
        );
        let denied = message_details(
            &Actor::ApiKey,
            Some(&agent_key()),
            Some(&summary),
            &Outcome::Denied {
                policy_id: "dex-only",
                reason: "amount 400000 > 300000",
            },
        );
        assert_eq!(
            denied,
            format!(
                "kind=typed_data, actor=api_key, key_id=7a2f1b3c, key_name=treasury-agent, \
                 primary_type=swap_exact_in, scheme=midnight:account:auth:v1, account={}, \
                 outcome=denied, policy=dex-only, reason=amount 400000 > 300000",
                "ab".repeat(32)
            )
        );

        // Recorded under its own operation, as a grant withdrawal is, unlike any other typed data.
        assert_eq!(summary.operation(), "sign_authorisation");
        assert_eq!(withdrawal().operation(), "sign_authorisation");
        let permit = TypedDataSummary::of(r#"{"primaryType":"Permit","domain":{}}"#).unwrap();
        assert_eq!(permit.operation(), "sign_message");
        assert!(permit.grant_id.is_none() && permit.scheme.is_none());

        let malformed = TypedDataSummary::of(&authorisation("x, y=z")).unwrap();
        assert!(malformed.account.is_none());
        assert_eq!(malformed.scheme, Some(AUTH_SCHEME));
        let other_scheme = authorisation(&"ab".repeat(32)).replace("auth:v1", "auth:v2");
        assert!(TypedDataSummary::of(&other_scheme).is_none());
    }

    #[test]
    fn a_grant_id_that_is_not_32_bytes_of_hex_is_left_out() {
        let malformed = TypedDataSummary::of(
            r#"{"scheme":"midnight:account:grant:auth:v1","account":"x","circuit":"withdraw_shielded","grantId":"x, y=z"}"#,
        )
        .unwrap();
        assert!(malformed.grant_id.is_none());
        assert_eq!(malformed.scheme, Some(GRANT_AUTH_SCHEME));
        // MIP-0013 has no grant id, whatever the request carries.
        let account = TypedDataSummary::of(&authorisation(&"ab".repeat(32)).replace(
            r#""authNonce""#,
            &format!(r#""grantId":"{}","authNonce""#, "9c".repeat(32)),
        ))
        .unwrap();
        assert!(account.grant_id.is_none());
        assert!(TypedDataSummary::of("not json").is_none());
        assert!(TypedDataSummary::of(r#"{"chain":"midnight:stagenet"}"#).is_none());
    }

    /// The cut lands on a character boundary: byte `MAX_REASON` falls inside a two-byte `ñ` here, and
    /// slicing there would panic and lose the denial record.
    #[test]
    fn a_long_multibyte_policy_reason_is_truncated_without_panicking() {
        let denied = ows_lib::OwsLibError::Core(ows_core::OwsError::PolicyDenied {
            policy_id: "verbose".into(),
            reason: format!("a{}", "ñ".repeat(300)),
        });
        let described = denial(&denied).unwrap().describe();
        assert!(described.ends_with('…'));
        assert!(described.contains(&"ñ".repeat(249)));
    }

    #[cfg(unix)]
    #[test]
    fn char_audit_read_only_dir_does_not_panic() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        // Create logs dir as read-only
        let log_dir = vault.join("logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::set_permissions(&log_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

        let entry = AuditEntry {
            timestamp: "2026-03-22T10:00:00Z".to_string(),
            wallet_id: Some("w1".to_string()),
            operation: "create_wallet".to_string(),
            chain_id: None,
            address: None,
            details: None,
        };

        // This should not panic — audit failures are silently ignored
        log_audit_at(&entry, vault);

        // Restore permissions for cleanup
        std::fs::set_permissions(&log_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn char_audit_log_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path();

        let entry = AuditEntry {
            timestamp: "2026-03-22T10:00:00Z".to_string(),
            wallet_id: Some("w1".to_string()),
            operation: "create_wallet".to_string(),
            chain_id: None,
            address: None,
            details: None,
        };
        log_audit_at(&entry, vault);

        let log_path = vault.join("logs/audit.jsonl");
        let meta = std::fs::metadata(&log_path).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "audit log file should have 0600 permissions, got {:04o}",
            mode
        );

        let log_dir = vault.join("logs");
        let dir_meta = std::fs::metadata(&log_dir).unwrap();
        let dir_mode = dir_meta.permissions().mode() & 0o777;
        assert_eq!(
            dir_mode, 0o700,
            "logs directory should have 0700 permissions, got {:04o}",
            dir_mode
        );
    }
}
