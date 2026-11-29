pub use epidermis_wire as wire;

use epidermis_core::{self as core, InMemoryReplayStore, InMemoryTrustRegistry, PublicKey};
use serde::{Deserialize, Serialize};

/// max_request_bytes reads the transport budget shared with the Go client.
pub fn max_request_bytes() -> usize {
    include_str!("../../../protocol/bridge_request_limit.txt")
        .trim()
        .parse()
        .expect("invalid embedded bridge request limit")
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    ValidateSettings {
        audience: String,
        policy: wire::Policy,
        ttl_seconds: u64,
    },
    CreateChallenge {
        audience: String,
        action: wire::Action,
        issued_at: u64,
        expires_at: u64,
    },
    Verify(VerifyRequest),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyRequest {
    pub audience: String,
    pub action: wire::Action,
    pub challenge: wire::Challenge,
    pub presentations: Vec<wire::Presentation>,
    pub policy: wire::Policy,
    pub now: u64,
    pub issuers: Vec<wire::Issuer>,
    pub revoked: Vec<String>,
}

#[derive(Serialize)]
pub struct Error {
    pub code: String,
}

/// execute dispatches one service request to its protocol operation.
pub fn execute(request: Request) -> serde_json::Value {
    let outcome = match request {
        Request::ValidateSettings {
            audience,
            policy,
            ttl_seconds,
        } => validate_settings(audience, policy, ttl_seconds),
        Request::CreateChallenge {
            audience,
            action,
            issued_at,
            expires_at,
        } => create_challenge(audience, action, issued_at, expires_at),
        Request::Verify(request) => verify_request(request),
    };
    outcome.unwrap_or_else(|code| serde_json::json!({"error": Error { code }}))
}

/// validate_settings checks configured protocol settings using core rules.
fn validate_settings(
    audience: String,
    policy: wire::Policy,
    ttl: u64,
) -> Result<serde_json::Value, String> {
    if !core::Policy::from(policy).validate() {
        return Err("invalid_policy".into());
    }
    let action = core::Action::new(
        "configuration".into(),
        vec![("check".into(), "settings".into())],
    )
    .map_err(str::to_owned)?;
    core::Challenge::new(audience, &action, 0, ttl).map_err(|_| "invalid_settings".to_owned())?;
    Ok(serde_json::json!({"valid": true}))
}

/// create_challenge builds a protocol challenge using the core constructor.
fn create_challenge(
    audience: String,
    action: wire::Action,
    issued_at: u64,
    expires_at: u64,
) -> Result<serde_json::Value, String> {
    let challenge = core::Challenge::new(audience, &action.into(), issued_at, expires_at)
        .map_err(|_| "invalid_action_or_challenge".to_owned())?;
    Ok(serde_json::json!({"challenge": wire::Challenge::from(challenge)}))
}

/// load_registry converts the server's trusted snapshot for core verification.
fn load_registry(
    issuers: Vec<wire::Issuer>,
    revoked: Vec<String>,
) -> Result<InMemoryTrustRegistry, String> {
    let mut registry = InMemoryTrustRegistry::default();
    for issuer in issuers {
        let key = wire::decode_bytes(&issuer.public_key).map_err(str::to_owned)?;
        registry.add_issuer(
            issuer.id.clone(),
            PublicKey(key),
            issuer.allowed_claim_kinds,
        );
        if !issuer.active {
            registry.deactivate_issuer(&issuer.id);
        }
    }
    for id in revoked {
        registry.revoke(wire::decode_id(&id).map_err(str::to_owned)?);
    }
    Ok(registry)
}

/// verify_request controls conversion of a service request for verification.
fn verify_request(request: VerifyRequest) -> Result<serde_json::Value, String> {
    let challenge: core::Challenge = request.challenge.try_into().map_err(str::to_owned)?;
    let presentations = request
        .presentations
        .into_iter()
        .map(TryInto::try_into)
        .collect::<Result<Vec<core::Presentation>, _>>()
        .map_err(str::to_owned)?;
    let registry = load_registry(request.issuers, request.revoked)?;
    verify_approvals(
        &request.audience,
        &request.action.into(),
        &challenge,
        &presentations,
        &request.policy.into(),
        request.now,
        &registry,
    )
}

/// verify_approvals evaluates signatures through the core verifier.
fn verify_approvals(
    audience: &str,
    action: &core::Action,
    challenge: &core::Challenge,
    presentations: &[core::Presentation],
    policy: &core::Policy,
    now: u64,
    registry: &InMemoryTrustRegistry,
) -> Result<serde_json::Value, String> {
    // This store is local to one call. Go owns the durable, atomic consumption after this returns.
    let replay = InMemoryReplayStore::default();
    replay.register(challenge);
    let verifier = core::Verifier {
        audience,
        registry,
        replay_store: &replay,
    };
    let result = verifier
        .verify(action, challenge, presentations, policy, now)
        .map_err(decision_code)?;
    let valid_until = presentations
        .iter()
        .map(|p| p.credential.body.expires_at)
        .fold(challenge.expires_at, u64::min);
    Ok(serde_json::json!({"verification": wire::Verification {
        action_digest: hex::encode(result.action_digest),
        approver_fingerprints: result.approver_fingerprints.into_iter().map(hex::encode).collect(), valid_until,
    }}))
}

/// decision_code translates core errors into stable service decisions.
fn decision_code(error: core::VerifyError) -> String {
    use core::VerifyError::*;
    match error {
        InvalidPolicy => "invalid_policy",
        InvalidAction => "invalid_action",
        InvalidChallenge => "invalid_challenge",
        AudienceMismatch => "audience_mismatch",
        ActionMismatch => "action_mismatch",
        ChallengeExpired => "challenge_expired",
        InsufficientApprovals => "insufficient_approvals",
        DuplicateApprover => "duplicate_approver",
        InvalidCredential => "invalid_credential",
        UntrustedIssuer => "untrusted_issuer",
        UnauthorizedClaim => "unauthorized_claim",
        CredentialExpired => "credential_expired",
        RevokedCredential => "revoked_credential",
        InvalidPresentation => "invalid_presentation",
        Replay => "replay",
    }
    .into()
}
