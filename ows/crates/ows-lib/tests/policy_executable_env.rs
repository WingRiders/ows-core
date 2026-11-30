//! A policy executable runs without the caller's credential. This is its own test binary because it
//! sets process-wide environment variables, which no other test may be reading at the same time.

use ows_core::policy::SpendingContext;
use ows_core::{Policy, PolicyAction, PolicyContext, PolicyRequestType};
use ows_lib::policy_engine::evaluate_policies;

#[test]
fn a_policy_executable_does_not_see_the_token() {
    let dir = tempfile::tempdir().unwrap();
    let env_dump = dir.path().join("env.txt");
    let script = dir.path().join("dump-env.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncat >/dev/null\nenv > {}\necho '{{\"allow\": true}}'\n",
            env_dump.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    std::env::set_var("OWS_PASSPHRASE", "ows_key_secret-token");
    std::env::set_var("LWS_PASSPHRASE", "ows_key_legacy-token");
    std::env::set_var("OWS_POLICY_ENV_PROBE", "visible");

    let policy = Policy {
        id: "env".into(),
        name: "env".into(),
        version: 1,
        created_at: "2026-11-24T10:00:00Z".into(),
        rules: vec![],
        executable: Some(script.to_str().unwrap().into()),
        config: None,
        timeout_ms: None,
        action: PolicyAction::Deny,
    };
    let context = PolicyContext {
        chain_id: "eip155:8453".into(),
        wallet_id: "w".into(),
        api_key_id: "k".into(),
        request_type: PolicyRequestType::SignTypedData,
        transaction: None,
        spending: SpendingContext {
            daily_total: "0".into(),
            date: "2026-11-24".into(),
        },
        timestamp: "2026-11-24T10:00:00Z".into(),
        typed_data: None,
    };
    assert!(evaluate_policies(&[policy], &context).allow);

    let env = std::fs::read_to_string(&env_dump).unwrap();
    assert!(env.contains("OWS_POLICY_ENV_PROBE=visible"), "{env}");
    assert!(!env.contains("ows_key_"), "{env}");
    assert!(!env.contains("OWS_PASSPHRASE"));
    assert!(!env.contains("LWS_PASSPHRASE"));
}
