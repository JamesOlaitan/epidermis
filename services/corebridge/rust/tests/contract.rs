use epidermis_service_bridge::{execute, Request};
use serde_json::{json, Value};

fn run(value: Value) -> Value {
    execute(serde_json::from_value::<Request>(value).unwrap())
}

#[test]
fn settings_use_core_boundaries() {
    for (ttl, valid) in [(0, false), (1, true), (300, true), (301, false)] {
        let result = run(
            json!({"operation": "validate_settings", "audience": "bank.example",
            "policy": {"required_claims": [], "min_distinct_approvers": 2}, "ttl_seconds": ttl}),
        );
        assert_eq!(result.get("error").is_none(), valid);
    }
    for (count, valid) in [(0, false), (1, true), (16, true), (17, false)] {
        let result = run(
            json!({"operation": "validate_settings", "audience": "bank.example",
            "policy": {"required_claims": [], "min_distinct_approvers": count}, "ttl_seconds": 60}),
        );
        assert_eq!(result.get("error").is_none(), valid);
    }
}

#[test]
fn challenge_creation_reuses_action_rules() {
    let input = json!({"operation": "create_challenge", "audience": "bank.example",
        "action": {"kind": "transfer", "fields": [["amount", "10"], ["currency", "USD"]]}, "issued_at": 100, "expires_at": 160});
    let result = run(input.clone());
    assert_eq!(result["challenge"]["audience"], "bank.example");
    assert_eq!(result["challenge"]["nonce"].as_str().unwrap().len(), 64);
    let mut invalid = input;
    invalid["action"]["fields"] = json!([["currency", "USD"], ["amount", "10"]]);
    assert!(run(invalid).get("error").is_some());
}

#[test]
fn transport_rejects_unknown_fields_and_noncanonical_identifiers() {
    let invalid = json!({"operation": "create_challenge", "audience": "bank.example",
        "action": {"kind": "transfer", "fields": [["amount", "10", "hidden"]]}, "issued_at": 100, "expires_at": 160});
    assert!(serde_json::from_value::<Request>(invalid).is_err());
    assert!(epidermis_service_bridge::wire::decode_id(&"AB".repeat(32)).is_err());
    assert!(epidermis_service_bridge::wire::decode_id(&"ab".repeat(31)).is_err());
    assert!(epidermis_service_bridge::wire::decode_id(&"ab".repeat(32)).is_ok());
}

#[test]
fn reader_enforces_the_shared_transport_boundary() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let request = json!({"operation": "validate_settings", "audience": "bank.example",
        "policy": {"required_claims": [], "min_distinct_approvers": 2}, "ttl_seconds": 60});
    let limit = epidermis_service_bridge::max_request_bytes();
    for (size, expected) in [(limit, None), (limit + 1, Some("request_too_large"))] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_epidermis-service-bridge"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut bytes = serde_json::to_vec(&request).unwrap();
        bytes.resize(size, b' ');
        child.stdin.take().unwrap().write_all(&bytes).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        let response: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(response["error"]["code"].as_str(), expected);
        if expected.is_none() {
            assert_eq!(response["valid"], true);
        }
    }
}

#[test]
fn settings_reject_unsatisfiable_claim_requirements() {
    for (claims, valid) in [
        (json!([{"kind":"role","value":"admin"}]), true),
        (json!([{"kind":"","value":"admin"}]), false),
        (json!([{"kind":"role","value":""}]), false),
        (
            json!([{"kind":"role","value":"admin"},{"kind":"role","value":"approver"}]),
            false,
        ),
        (
            json!([{"kind":"x".repeat(128),"value":"x".repeat(512)}]),
            true,
        ),
        (json!([{"kind":"x".repeat(129),"value":"admin"}]), false),
    ] {
        let result = run(
            json!({"operation":"validate_settings","audience":"bank.example",
            "policy":{"required_claims":claims,"min_distinct_approvers":1},"ttl_seconds":60}),
        );
        if valid {
            assert_eq!(result["valid"], true);
        } else {
            assert_eq!(result["error"]["code"], "invalid_policy");
        }
    }
}
