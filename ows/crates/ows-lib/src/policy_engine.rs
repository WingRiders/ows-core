use ows_core::{Policy, PolicyContext, PolicyResult, PolicyRule};
use std::io::Write as _;
use std::process::Command;
use std::time::{Duration, Instant};

/// Evaluate all policies against a context. AND semantics: short-circuits on
/// first denial. Returns `PolicyResult::allowed()` if every policy passes.
pub fn evaluate_policies(policies: &[Policy], context: &PolicyContext) -> PolicyResult {
    for policy in policies {
        let result = evaluate_one(policy, context);
        if !result.allow {
            return result;
        }
    }
    PolicyResult::allowed()
}

/// Evaluate a single policy: declarative rules first, then executable (if any).
fn evaluate_one(policy: &Policy, context: &PolicyContext) -> PolicyResult {
    // Declarative rules — fast, in-process
    for rule in &policy.rules {
        let result = evaluate_rule(rule, &policy.id, context);
        if !result.allow {
            return result;
        }
    }

    // Executable — only if declarative rules passed
    if let Some(ref exe) = policy.executable {
        return evaluate_executable(
            exe,
            policy.config.as_ref(),
            &policy.id,
            context,
            policy.timeout(),
        );
    }

    PolicyResult::allowed()
}

// ---------------------------------------------------------------------------
// Declarative rule evaluation
// ---------------------------------------------------------------------------

fn evaluate_rule(rule: &PolicyRule, policy_id: &str, ctx: &PolicyContext) -> PolicyResult {
    match rule {
        PolicyRule::AllowedChains { chain_ids } => eval_allowed_chains(policy_id, chain_ids, ctx),
        PolicyRule::ExpiresAt { timestamp } => eval_expires_at(policy_id, timestamp, ctx),
        PolicyRule::AllowedTypedDataContracts { contracts } => {
            eval_allowed_typed_data_contracts(policy_id, contracts, ctx)
        }
        PolicyRule::AllowedTypedDataDomains { domains } => {
            eval_allowed_typed_data_domains(policy_id, domains, ctx)
        }
    }
}

/// Whether one of `policies` lists `domain` in an `allowed_typed_data_domains` rule.
pub fn lists_typed_data_domain(policies: &[Policy], domain: &str) -> bool {
    policies
        .iter()
        .flat_map(|policy| &policy.rules)
        .any(|rule| match rule {
            PolicyRule::AllowedTypedDataDomains { domains } => domains.iter().any(|d| d == domain),
            _ => false,
        })
}

fn eval_allowed_chains(policy_id: &str, chain_ids: &[String], ctx: &PolicyContext) -> PolicyResult {
    if chain_ids.iter().any(|c| c == &ctx.chain_id) {
        PolicyResult::allowed()
    } else {
        PolicyResult::denied(
            policy_id,
            format!("chain {} not in allowlist", ctx.chain_id),
        )
    }
}

fn eval_expires_at(policy_id: &str, timestamp: &str, ctx: &PolicyContext) -> PolicyResult {
    let now = chrono::DateTime::parse_from_rfc3339(&ctx.timestamp);
    let exp = chrono::DateTime::parse_from_rfc3339(timestamp);
    match (now, exp) {
        (Ok(now), Ok(exp)) if now > exp => {
            PolicyResult::denied(policy_id, format!("policy expired at {timestamp}"))
        }
        (Ok(_), Ok(_)) => PolicyResult::allowed(),
        _ => PolicyResult::denied(
            policy_id,
            format!(
                "invalid timestamp in expiry check: ctx={}, rule={}",
                ctx.timestamp, timestamp
            ),
        ),
    }
}

fn eval_allowed_typed_data_domains(
    policy_id: &str,
    domains: &[String],
    ctx: &PolicyContext,
) -> PolicyResult {
    let Some(typed_data) = &ctx.typed_data else {
        return PolicyResult::allowed();
    };
    match &typed_data.domain_name {
        None => PolicyResult::denied(
            policy_id,
            "typed data has no domain name but policy requires one",
        ),
        Some(name) if domains.contains(name) => PolicyResult::allowed(),
        Some(_) => PolicyResult::denied(policy_id, "typed data domain not in allowed list"),
    }
}

fn eval_allowed_typed_data_contracts(
    policy_id: &str,
    contracts: &[String],
    ctx: &PolicyContext,
) -> PolicyResult {
    let td = match &ctx.typed_data {
        None => return PolicyResult::allowed(),
        Some(td) => td,
    };

    let contract = match &td.verifying_contract {
        None => {
            return PolicyResult::denied(
                policy_id,
                "typed data has no verifyingContract but policy requires one",
            );
        }
        Some(c) => c,
    };

    let contract_lower = contract.to_lowercase();
    if contracts.iter().any(|c| c.to_lowercase() == contract_lower) {
        PolicyResult::allowed()
    } else {
        PolicyResult::denied(
            policy_id,
            format!("verifyingContract {contract} not in allowed list"),
        )
    }
}

// ---------------------------------------------------------------------------
// Executable policy evaluation
// ---------------------------------------------------------------------------

fn evaluate_executable(
    exe: &str,
    config: Option<&serde_json::Value>,
    policy_id: &str,
    ctx: &PolicyContext,
    timeout: Duration,
) -> PolicyResult {
    // Build stdin payload: context + policy_config
    let mut payload = serde_json::to_value(ctx).unwrap_or_default();
    if let Some(cfg) = config {
        payload
            .as_object_mut()
            .map(|m| m.insert("policy_config".to_string(), cfg.clone()));
    }

    let stdin_bytes = match serde_json::to_vec(&payload) {
        Ok(b) => b,
        Err(e) => {
            return PolicyResult::denied(policy_id, format!("failed to serialize context: {e}"))
        }
    };

    // The policy's time runs from here: reading its input is part of it.
    let started = Instant::now();

    // A token in OWS_PASSPHRASE, together with the API key file, decrypts the key's copy of each
    // wallet secret. A policy decides on its input alone and needs no credential.
    let mut child = match Command::new(exe)
        .env_remove("OWS_PASSPHRASE")
        .env_remove("LWS_PASSPHRASE")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return PolicyResult::denied(policy_id, format!("failed to start executable: {e}"))
        }
    };

    // Write stdin
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&stdin_bytes);
    }

    let output = match wait_with_timeout(&mut child, started, timeout) {
        Ok(output) => output,
        Err(reason) => return PolicyResult::denied(policy_id, reason),
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return PolicyResult::denied(
            policy_id,
            format!(
                "executable exited with {}: {}",
                output.status,
                stderr.trim()
            ),
        );
    }

    // Parse stdout as PolicyResult
    match serde_json::from_slice::<PolicyResult>(&output.stdout) {
        Ok(result) => {
            if !result.allow {
                // Ensure the policy_id is set even if the executable omitted it
                PolicyResult::denied(
                    policy_id,
                    result
                        .reason
                        .unwrap_or_else(|| "denied by executable".into()),
                )
            } else {
                PolicyResult::allowed()
            }
        }
        Err(e) => PolicyResult::denied(policy_id, format!("invalid JSON from executable: {e}")),
    }
}

/// Wait for `child` to exit and collect what it printed. All of it must be there within `timeout` of
/// `started`: an answer found later is refused, also when the process has exited meanwhile.
fn wait_with_timeout(
    child: &mut std::process::Child,
    started: Instant,
    timeout: Duration,
) -> Result<std::process::Output, String> {
    let timed_out = || format!("executable timed out after {} ms", timeout.as_millis());
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => {
                // Process has exited — collect output.
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                if let Some(mut out) = child.stdout.take() {
                    use std::io::Read;
                    let _ = out.read_to_end(&mut stdout);
                }
                if let Some(mut err) = child.stderr.take() {
                    use std::io::Read;
                    let _ = err.read_to_end(&mut stderr);
                }
                let status = child.wait().map_err(|e| e.to_string())?;
                if started.elapsed() > timeout {
                    return Err(timed_out());
                }
                return Ok(std::process::Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            Ok(None) => {
                let left = timeout.saturating_sub(started.elapsed());
                if left.is_zero() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(timed_out());
                }
                // The looks get closer together as the time runs out, so that an answer given just
                // in time is not found, and refused, only after it.
                let pause = (left / 2).clamp(Duration::from_millis(1), Duration::from_millis(50));
                std::thread::sleep(pause);
            }
            Err(e) => return Err(format!("failed to wait on executable: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ows_core::policy::{
        SpendingContext, TransactionContext, TransactionEffect, TypedDataContext,
    };
    use ows_core::{PolicyAction, PolicyRequestType};

    const DEFAULT_TIMEOUT: Duration =
        Duration::from_millis(ows_core::policy::DEFAULT_POLICY_TIMEOUT_MS);

    fn base_context() -> PolicyContext {
        PolicyContext {
            chain_id: "eip155:8453".to_string(),
            wallet_id: "wallet-1".to_string(),
            api_key_id: "key-1".to_string(),
            request_type: PolicyRequestType::SignTransaction,
            transaction: Some(TransactionContext {
                effects: vec![TransactionEffect {
                    address: "0x742d35Cc6634C0532925a3b844Bc9e7595f2bD0C".into(),
                    diff: vec![("ETH".into(), "100000000000000000".into())], // 0.1 ETH
                }],
                raw_hex: "0x02f8...".to_string(),
                data: None,
                chain_extra: None,
            }),
            spending: SpendingContext {
                daily_total: "50000000000000000".to_string(), // 0.05 ETH already spent
                date: "2026-03-22".to_string(),
            },
            timestamp: "2026-03-22T10:35:22Z".to_string(),
            typed_data: None,
        }
    }

    fn policy_with_rules(id: &str, rules: Vec<PolicyRule>) -> Policy {
        Policy {
            id: id.to_string(),
            name: id.to_string(),
            version: 1,
            created_at: "2026-03-22T10:00:00Z".to_string(),
            rules,
            executable: None,
            config: None,
            timeout_ms: None,
            action: PolicyAction::Deny,
        }
    }

    // --- AllowedChains ---

    #[test]
    fn allowed_chains_passes_matching_chain() {
        let ctx = base_context(); // chain_id = eip155:8453
        let policy = policy_with_rules(
            "chains",
            vec![PolicyRule::AllowedChains {
                chain_ids: vec!["eip155:8453".to_string(), "eip155:84532".to_string()],
            }],
        );

        let result = evaluate_policies(&[policy], &ctx);
        assert!(result.allow);
    }

    #[test]
    fn allowed_chains_denies_non_matching() {
        let ctx = base_context();
        let policy = policy_with_rules(
            "chains",
            vec![PolicyRule::AllowedChains {
                chain_ids: vec!["eip155:1".to_string()], // mainnet only
            }],
        );

        let result = evaluate_policies(&[policy], &ctx);
        assert!(!result.allow);
        assert!(result.reason.unwrap().contains("not in allowlist"));
    }

    // --- ExpiresAt ---

    #[test]
    fn expires_at_allows_before_expiry() {
        let ctx = base_context(); // timestamp = 2026-03-22T10:35:22Z
        let policy = policy_with_rules(
            "exp",
            vec![PolicyRule::ExpiresAt {
                timestamp: "2026-04-01T00:00:00Z".to_string(),
            }],
        );

        let result = evaluate_policies(&[policy], &ctx);
        assert!(result.allow);
    }

    #[test]
    fn expires_at_denies_after_expiry() {
        let ctx = base_context(); // timestamp = 2026-03-22T10:35:22Z
        let policy = policy_with_rules(
            "exp",
            vec![PolicyRule::ExpiresAt {
                timestamp: "2026-03-01T00:00:00Z".to_string(), // already expired
            }],
        );

        let result = evaluate_policies(&[policy], &ctx);
        assert!(!result.allow);
        assert!(result.reason.unwrap().contains("expired"));
    }

    // --- Multi-rule / multi-policy AND semantics ---

    #[test]
    fn multiple_rules_all_must_pass() {
        let ctx = base_context();
        let policy = policy_with_rules(
            "multi",
            vec![
                PolicyRule::AllowedChains {
                    chain_ids: vec!["eip155:8453".to_string()],
                },
                PolicyRule::ExpiresAt {
                    timestamp: "2026-04-01T00:00:00Z".to_string(),
                },
            ],
        );

        let result = evaluate_policies(&[policy], &ctx);
        assert!(result.allow);
    }

    #[test]
    fn short_circuits_on_first_denial() {
        let ctx = base_context();
        let policies = vec![
            policy_with_rules(
                "pass",
                vec![PolicyRule::AllowedChains {
                    chain_ids: vec!["eip155:8453".to_string()],
                }],
            ),
            policy_with_rules(
                "fail",
                vec![PolicyRule::AllowedChains {
                    chain_ids: vec!["eip155:1".to_string()], // wrong chain
                }],
            ),
            policy_with_rules(
                "never-reached",
                vec![PolicyRule::ExpiresAt {
                    timestamp: "2020-01-01T00:00:00Z".to_string(),
                }],
            ),
        ];

        let result = evaluate_policies(&policies, &ctx);
        assert!(!result.allow);
        assert_eq!(result.policy_id.unwrap(), "fail");
    }

    #[test]
    fn empty_policies_allows() {
        let ctx = base_context();
        let result = evaluate_policies(&[], &ctx);
        assert!(result.allow);
    }

    #[test]
    fn policy_with_no_rules_and_no_executable_allows() {
        let ctx = base_context();
        let policy = policy_with_rules("empty", vec![]);
        let result = evaluate_policies(&[policy], &ctx);
        assert!(result.allow);
    }

    // --- Executable policy ---

    #[test]
    fn executable_invalid_json_denies() {
        let ctx = base_context();
        // sh without args just reads stdin, won't produce valid JSON → denied
        let result = evaluate_executable("sh", None, "exe-invalid", &ctx, DEFAULT_TIMEOUT);
        assert!(!result.allow);
    }

    #[test]
    fn executable_nonexistent_binary_denies() {
        let ctx = base_context();
        let result = evaluate_executable(
            "/nonexistent/binary",
            None,
            "bad-exe",
            &ctx,
            DEFAULT_TIMEOUT,
        );
        assert!(!result.allow);
        assert!(result.reason.unwrap().contains("failed to start"));
    }

    #[test]
    fn executable_with_script() {
        // Create a temp script that outputs {"allow": true}
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("allow.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\ncat > /dev/null\necho '{\"allow\": true}'\n",
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let ctx = base_context();
        let result = evaluate_executable(
            script.to_str().unwrap(),
            None,
            "script-allow",
            &ctx,
            DEFAULT_TIMEOUT,
        );
        assert!(result.allow);
    }

    #[test]
    fn executable_deny_script() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("deny.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\ncat > /dev/null\necho '{\"allow\": false, \"reason\": \"nope\"}'\n",
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let ctx = base_context();
        let result = evaluate_executable(
            script.to_str().unwrap(),
            None,
            "script-deny",
            &ctx,
            DEFAULT_TIMEOUT,
        );
        assert!(!result.allow);
        assert_eq!(result.reason.as_deref(), Some("nope"));
        assert_eq!(result.policy_id.as_deref(), Some("script-deny"));
    }

    #[test]
    fn executable_nonzero_exit_denies() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("fail.sh");
        std::fs::write(&script, "#!/bin/sh\nexit 1\n").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let ctx = base_context();
        let result = evaluate_executable(
            script.to_str().unwrap(),
            None,
            "exit-fail",
            &ctx,
            DEFAULT_TIMEOUT,
        );
        assert!(!result.allow);
    }

    #[test]
    fn rules_prefilter_before_executable() {
        // If declarative rules deny, executable should not run
        let dir = tempfile::tempdir().unwrap();
        // Create a marker file approach: if exe runs, it creates a file
        let marker = dir.path().join("ran");
        let script = dir.path().join("marker.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\ntouch {}\necho '{{\"allow\": true}}'\n",
                marker.display()
            ),
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let ctx = base_context();
        let policy = Policy {
            id: "prefilter".to_string(),
            name: "prefilter".to_string(),
            version: 1,
            created_at: "2026-03-22T10:00:00Z".to_string(),
            rules: vec![PolicyRule::AllowedChains {
                chain_ids: vec!["eip155:1".to_string()], // wrong chain → deny
            }],
            executable: Some(script.to_str().unwrap().to_string()),
            config: None,
            timeout_ms: None,
            action: PolicyAction::Deny,
        };

        let result = evaluate_policies(&[policy], &ctx);
        assert!(!result.allow);
        assert!(!marker.exists(), "executable should not have run");
    }

    fn executable_policy(
        id: &str,
        script_body: &str,
        timeout_ms: Option<u64>,
    ) -> (Policy, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("policy.sh");
        std::fs::write(&script, script_body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let policy = Policy {
            executable: Some(script.to_str().unwrap().to_string()),
            timeout_ms,
            ..policy_with_rules(id, vec![])
        };
        (policy, dir)
    }

    #[test]
    fn an_executable_past_its_policys_timeout_is_a_denial() {
        let (policy, _dir) = executable_policy(
            "slow",
            "#!/bin/sh\ncat >/dev/null\nsleep 2\necho '{\"allow\": true}'\n",
            Some(200),
        );
        let started = std::time::Instant::now();
        let result = evaluate_policies(&[policy], &base_context());
        assert!(!result.allow);
        assert_eq!(result.policy_id.as_deref(), Some("slow"));
        assert_eq!(
            result.reason.as_deref(),
            Some("executable timed out after 200 ms")
        );
        assert!(started.elapsed() < Duration::from_millis(1500));
    }

    /// No timing decides this one: the process has exited before the first look, and its time was up
    /// before that.
    #[test]
    fn an_answer_found_after_the_timeout_is_refused_though_the_process_has_exited() {
        let started = Instant::now();
        let mut child = Command::new("sh")
            .args(["-c", "echo '{\"allow\": true}'"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.wait().unwrap();
        assert_eq!(
            wait_with_timeout(&mut child, started, Duration::ZERO).unwrap_err(),
            "executable timed out after 0 ms"
        );
    }

    /// The input is larger than a pipe holds, so writing it waits for the policy to read it.
    #[test]
    fn the_timeout_covers_the_time_a_policy_takes_to_read_its_input() {
        let (policy, _dir) = executable_policy(
            "slow-reader",
            "#!/bin/sh\nsleep 0.3\ncat >/dev/null\necho '{\"allow\": true}'\n",
            Some(200),
        );
        let mut ctx = base_context();
        ctx.transaction.as_mut().unwrap().raw_hex = "00".repeat(1 << 20);
        let result = evaluate_policies(&[policy], &ctx);
        assert!(!result.allow);
        assert_eq!(
            result.reason.as_deref(),
            Some("executable timed out after 200 ms")
        );
    }

    /// The policy itself exits at once; what it left running answers after the timeout.
    #[test]
    fn a_verdict_printed_after_the_timeout_by_a_process_the_policy_started_is_a_denial() {
        let (policy, _dir) = executable_policy(
            "background",
            "#!/bin/sh\ncat >/dev/null\n(sleep 0.7; echo '{\"allow\": true}') &\nexit 0\n",
            Some(500),
        );
        let result = evaluate_policies(&[policy], &base_context());
        assert!(!result.allow);
        assert_eq!(
            result.reason.as_deref(),
            Some("executable timed out after 500 ms")
        );
    }

    #[test]
    fn an_executable_within_its_policys_timeout_decides() {
        let (policy, _dir) = executable_policy(
            "patient",
            "#!/bin/sh\ncat >/dev/null\nsleep 1\necho '{\"allow\": true}'\n",
            Some(3_000),
        );
        assert!(evaluate_policies(&[policy], &base_context()).allow);
    }

    #[test]
    fn an_executable_reads_the_typed_data_chain_extra() {
        let dir = tempfile::tempdir().unwrap();
        let seen = dir.path().join("stdin.json");
        let (policy, _script_dir) = executable_policy(
            "chain-extra",
            &format!(
                "#!/bin/sh\ncat > {}\necho '{{\"allow\": true}}'\n",
                seen.display()
            ),
            None,
        );
        let mut ctx = base_context();
        ctx.request_type = PolicyRequestType::SignTypedData;
        ctx.transaction = None;
        ctx.typed_data = Some(TypedDataContext {
            chain_extra: Some(serde_json::json!({"fields": {"amount": "300000"}})),
            ..typed_data_context(None)
        });

        assert!(evaluate_policies(&[policy], &ctx).allow);
        let input: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&seen).unwrap()).unwrap();
        assert_eq!(
            input["typed_data"]["chain_extra"]["fields"]["amount"],
            "300000"
        );
    }

    #[test]
    fn a_policy_without_a_timeout_gets_the_default() {
        let (policy, _dir) = executable_policy("default", "#!/bin/sh\n", None);
        assert_eq!(policy.timeout(), DEFAULT_TIMEOUT);
    }

    // --- AllowedTypedDataContracts ---

    fn typed_data_context(verifying_contract: Option<&str>) -> TypedDataContext {
        TypedDataContext {
            verifying_contract: verifying_contract.map(String::from),
            domain_chain_id: Some(8453),
            primary_type: "PermitSingle".into(),
            domain_name: Some("Permit2".into()),
            domain_version: Some("1".into()),
            raw_json: "{}".into(),
            chain_extra: None,
        }
    }

    /// A domain is listed whole and as written, on any chain; signing that is no typed data passes.
    #[test]
    fn allowed_typed_data_domains_denies_a_domain_it_does_not_list() {
        let rule = |domains: &[&str]| {
            policy_with_rules(
                "domains",
                vec![PolicyRule::AllowedTypedDataDomains {
                    domains: domains.iter().map(|d| d.to_string()).collect(),
                }],
            )
        };
        assert!(evaluate_policies(&[rule(&[])], &base_context()).allow);

        let mut ctx = base_context();
        ctx.typed_data = Some(typed_data_context(None));
        assert!(evaluate_policies(&[rule(&["Other", "Permit2"])], &ctx).allow);
        for unlisted in [&[][..], &["permit2"], &["Permit"], &["Permit2 "]] {
            let result = evaluate_policies(&[rule(unlisted)], &ctx);
            assert!(!result.allow, "{unlisted:?}");
            assert_eq!(result.policy_id.as_deref(), Some("domains"));
        }
        // Every policy of a token has to allow the request, so each list has to name the domain.
        assert!(!evaluate_policies(&[rule(&["Permit2"]), rule(&["Other"])], &ctx).allow);

        ctx.typed_data.as_mut().unwrap().domain_name = None;
        let nameless = evaluate_policies(&[rule(&["Permit2"])], &ctx);
        assert!(nameless.reason.unwrap().contains("no domain name"));
    }

    #[test]
    fn allowed_typed_data_contracts_matching_allows() {
        let mut ctx = base_context();
        ctx.typed_data = Some(typed_data_context(Some(
            "0x000000000022D473030F116dDEE9F6B43aC78BA3",
        )));
        let policy = policy_with_rules(
            "td",
            vec![PolicyRule::AllowedTypedDataContracts {
                contracts: vec!["0x000000000022D473030F116dDEE9F6B43aC78BA3".into()],
            }],
        );
        let result = evaluate_policies(&[policy], &ctx);
        assert!(result.allow);
    }

    #[test]
    fn allowed_typed_data_contracts_non_matching_denies() {
        let mut ctx = base_context();
        ctx.typed_data = Some(typed_data_context(Some("0xDEAD")));
        let policy = policy_with_rules(
            "td",
            vec![PolicyRule::AllowedTypedDataContracts {
                contracts: vec!["0x000000000022D473030F116dDEE9F6B43aC78BA3".into()],
            }],
        );
        let result = evaluate_policies(&[policy], &ctx);
        assert!(!result.allow);
        assert!(result.reason.unwrap().contains("not in allowed list"));
    }

    #[test]
    fn allowed_typed_data_contracts_case_insensitive() {
        let mut ctx = base_context();
        ctx.typed_data = Some(typed_data_context(Some(
            "0x000000000022d473030f116ddee9f6b43ac78ba3",
        )));
        let policy = policy_with_rules(
            "td",
            vec![PolicyRule::AllowedTypedDataContracts {
                contracts: vec!["0x000000000022D473030F116dDEE9F6B43aC78BA3".into()],
            }],
        );
        let result = evaluate_policies(&[policy], &ctx);
        assert!(result.allow);
    }

    #[test]
    fn allowed_typed_data_contracts_no_typed_data_passes() {
        let ctx = base_context();
        let policy = policy_with_rules(
            "td",
            vec![PolicyRule::AllowedTypedDataContracts {
                contracts: vec!["0x000000000022D473030F116dDEE9F6B43aC78BA3".into()],
            }],
        );
        let result = evaluate_policies(&[policy], &ctx);
        assert!(result.allow);
    }

    #[test]
    fn allowed_typed_data_contracts_no_verifying_contract_denies() {
        let mut ctx = base_context();
        ctx.typed_data = Some(typed_data_context(None));
        let policy = policy_with_rules(
            "td",
            vec![PolicyRule::AllowedTypedDataContracts {
                contracts: vec!["0x000000000022D473030F116dDEE9F6B43aC78BA3".into()],
            }],
        );
        let result = evaluate_policies(&[policy], &ctx);
        assert!(!result.allow);
        assert!(result.reason.unwrap().contains("no verifyingContract"));
    }

    #[test]
    fn allowed_typed_data_contracts_empty_list_denies_everything() {
        let mut ctx = base_context();
        ctx.typed_data = Some(typed_data_context(Some(
            "0x000000000022D473030F116dDEE9F6B43aC78BA3",
        )));
        let policy = policy_with_rules(
            "td",
            vec![PolicyRule::AllowedTypedDataContracts { contracts: vec![] }],
        );
        let result = evaluate_policies(&[policy], &ctx);
        assert!(!result.allow);
        assert!(result.reason.unwrap().contains("not in allowed list"));
    }

    #[test]
    fn combined_rules_with_typed_data_contracts() {
        let mut ctx = base_context();
        ctx.typed_data = Some(typed_data_context(Some(
            "0x000000000022D473030F116dDEE9F6B43aC78BA3",
        )));
        let policy = policy_with_rules(
            "combined",
            vec![
                PolicyRule::AllowedChains {
                    chain_ids: vec!["eip155:8453".into()],
                },
                PolicyRule::AllowedTypedDataContracts {
                    contracts: vec!["0x000000000022D473030F116dDEE9F6B43aC78BA3".into()],
                },
                PolicyRule::ExpiresAt {
                    timestamp: "2027-01-01T00:00:00Z".into(),
                },
            ],
        );
        let result = evaluate_policies(&[policy], &ctx);
        assert!(result.allow);
    }
}
