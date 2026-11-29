use epidermis_core::{
    Action, Challenge, Claim, Credential, CredentialBody, InMemoryReplayStore,
    InMemoryTrustRegistry, KeyPair, Policy, Verifier,
};
use epidermis_wallet_native::{execute, review::ApprovalContext, Request};
use epidermis_wire as wire;
use serde_json::{json, Value};

struct Fixture {
    context: ApprovalContext,
    holder: KeyPair,
    issuer: KeyPair,
    action: Action,
    challenge: Challenge,
}

impl Fixture {
    fn new() -> Self {
        let issuer = KeyPair::generate().unwrap();
        let holder = KeyPair::generate().unwrap();
        let action = Action::new(
            "bank.transfer".into(),
            vec![("amount_minor".into(), "2500000000".into())],
        )
        .unwrap();
        let challenge = Challenge::new("bank.example".into(), &action, 100, 200).unwrap();
        let credential = Credential::issue(
            CredentialBody::new(
                "employer".into(),
                [1; 32],
                holder.public_key(),
                vec![Claim {
                    kind: "role".into(),
                    value: "approver".into(),
                }],
                90,
                180,
            )
            .unwrap(),
            &issuer,
        )
        .unwrap();
        let context = ApprovalContext {
            request_json: json!({
                "id": hex::encode(challenge.nonce),
                "action": {"kind": action.kind, "fields": action.fields},
                "challenge": wire::Challenge::from(challenge.clone()),
                "required_claims": [{"kind": "role", "value": "approver"}],
                "required_approvers": 1,
            })
            .to_string(),
            credential_json: serde_json::to_string(&wire::Credential::from(credential)).unwrap(),
            issuer: wire::Issuer {
                id: "employer".into(),
                public_key: hex::encode(issuer.public_key().0),
                allowed_claim_kinds: vec!["role".into()],
                active: true,
            },
            holder_public_key: hex::encode(holder.public_key().0),
            expected_audience: "bank.example".into(),
        };
        Self {
            context,
            holder,
            issuer,
            action,
            challenge,
        }
    }

    fn review(&self, now: u64) -> Result<Value, &'static str> {
        execute(
            Request::Review {
                context: self.context.clone(),
                now,
            },
            &[],
        )
    }

    fn mutate_request(&mut self, change: impl FnOnce(&mut Value)) {
        let mut request: Value = serde_json::from_str(&self.context.request_json).unwrap();
        change(&mut request);
        self.context.request_json = request.to_string();
    }
}

#[test]
fn reviewed_approval_verifies_with_the_existing_core() {
    let fixture = Fixture::new();
    let review = fixture.review(100).unwrap();
    assert_eq!(review["review"]["expires_at"], 180);
    let digest = review["review"]["context_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let result = execute(
        Request::Sign {
            context: fixture.context.clone(),
            review_digest: digest,
            now: 110,
        },
        &fixture.holder.export_secret_bytes(),
    )
    .unwrap();
    let submission: Value =
        serde_json::from_str(result["approval_json"].as_str().unwrap()).unwrap();
    let proof: wire::Presentation =
        serde_json::from_value(submission["presentations"][0].clone()).unwrap();
    let mut registry = InMemoryTrustRegistry::default();
    registry.add_issuer(
        "employer".into(),
        fixture.issuer.public_key(),
        ["role".into()],
    );
    let replay = InMemoryReplayStore::default();
    assert!(replay.register(&fixture.challenge));
    let verifier = Verifier {
        registry: &registry,
        replay_store: &replay,
        audience: "bank.example",
    };
    verifier
        .verify(
            &fixture.action,
            &fixture.challenge,
            &[proof.try_into().unwrap()],
            &Policy {
                required_claims: vec![],
                min_distinct_approvers: 1,
            },
            110,
        )
        .unwrap();
}

#[test]
fn request_binding_rejects_changes() {
    let mut fixture = Fixture::new();
    fixture.mutate_request(|request| request["action"]["fields"][0][1] = json!("1"));
    assert_eq!(fixture.review(100).unwrap_err(), "action_mismatch");
    fixture.context.expected_audience = "other.example".into();
    assert_eq!(fixture.review(100).unwrap_err(), "audience_mismatch");
    fixture.mutate_request(|request| request["id"] = json!("00".repeat(32)));
    assert_eq!(fixture.review(100).unwrap_err(), "request_mismatch");
}

#[test]
fn approval_checks_time_again_at_signing() {
    let fixture = Fixture::new();
    assert_eq!(fixture.review(99).unwrap_err(), "request_expired");
    assert!(fixture.review(179).is_ok());
    assert_eq!(fixture.review(180).unwrap_err(), "credential_not_valid");
    assert_eq!(fixture.review(200).unwrap_err(), "request_expired");
    let digest = fixture.review(100).unwrap()["review"]["context_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        execute(
            Request::Sign {
                context: fixture.context,
                review_digest: digest,
                now: 180
            },
            &fixture.holder.export_secret_bytes()
        )
        .unwrap_err(),
        "credential_not_valid"
    );
}

#[test]
fn changed_context_cannot_reuse_a_confirmation() {
    let mut fixture = Fixture::new();
    let digest = fixture.review(100).unwrap()["review"]["context_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    fixture.mutate_request(|request| request["required_approvers"] = json!(2));
    assert_eq!(
        execute(
            Request::Sign {
                context: fixture.context,
                review_digest: digest,
                now: 100
            },
            &fixture.holder.export_secret_bytes()
        )
        .unwrap_err(),
        "review_changed"
    );
}

#[test]
fn credential_requires_the_enrolled_key_and_trusted_issuer() {
    let mut fixture = Fixture::new();
    fixture.context.holder_public_key = "00".repeat(32);
    assert_eq!(fixture.review(100).unwrap_err(), "credential_key_mismatch");
    fixture.context.holder_public_key = hex::encode(fixture.holder.public_key().0);
    fixture.context.issuer.active = false;
    assert_eq!(fixture.review(100).unwrap_err(), "credential_not_valid");
    fixture.context.issuer.active = true;
    fixture.context.issuer.allowed_claim_kinds.clear();
    assert_eq!(fixture.review(100).unwrap_err(), "credential_not_valid");
}

#[test]
fn direction_controls_cannot_hide_signed_values() {
    let mut fixture = Fixture::new();
    let action = Action::new(
        "bank.transfer".into(),
        vec![("destination".into(), "safe\u{202e}evil".into())],
    )
    .unwrap();
    fixture.mutate_request(|request| {
        request["action"] = json!({"kind": action.kind, "fields": action.fields});
        request["challenge"]["action_digest"] = json!(hex::encode(action.digest()));
    });
    assert_eq!(fixture.review(100).unwrap_err(), "unsafe_display_text");
}

#[test]
fn document_size_limit_includes_the_boundary() {
    let document = format!("{}0", " ".repeat((1 << 20) - 1));
    assert_eq!(
        epidermis_wallet_native::review::decode_document::<u8>(&document).unwrap(),
        0
    );
    assert_eq!(
        epidermis_wallet_native::review::decode_document::<u8>(&(document + " ")).unwrap_err(),
        "document_too_large"
    );
}

#[test]
fn secret_key_restoration_preserves_signatures() {
    let original = KeyPair::generate().unwrap();
    let restored = KeyPair::from_secret_bytes(&original.export_secret_bytes()).unwrap();
    assert_eq!(original.public_key(), restored.public_key());
    assert!(original
        .public_key()
        .verify(b"wallet", &restored.sign(b"wallet").unwrap()));
    assert!(KeyPair::from_secret_bytes(&[0; 63]).is_err());
    assert!(KeyPair::from_secret_bytes(&[0; 65]).is_err());
}

#[test]
fn ffi_owns_success_and_failure_buffers() {
    use epidermis_wallet_native::{
        epidermis_wallet_call, epidermis_wallet_free, epidermis_wallet_generate_key,
    };
    let key = epidermis_wallet_generate_key();
    assert_eq!(key.status, 0);
    assert_eq!(key.len, epidermis_core::crypto::SECRET_KEY_LEN);
    let input = br#"{"operation":"public_key"}"#;
    // These buffers stay alive throughout the call and are each freed exactly once.
    unsafe {
        let public = epidermis_wallet_call(input.as_ptr(), input.len(), key.data, key.len);
        assert_eq!(public.status, 0);
        let value: Value =
            serde_json::from_slice(std::slice::from_raw_parts(public.data, public.len)).unwrap();
        assert_eq!(value["public_key"].as_str().unwrap().len(), 64);
        epidermis_wallet_free(public);
        let invalid = epidermis_wallet_call(input.as_ptr(), input.len(), key.data, key.len - 1);
        assert_ne!(invalid.status, 0);
        epidermis_wallet_free(invalid);
        let missing = epidermis_wallet_call(std::ptr::null(), 0, std::ptr::null(), 0);
        assert_ne!(missing.status, 0);
        epidermis_wallet_free(missing);
        epidermis_wallet_free(key);
    }
}
