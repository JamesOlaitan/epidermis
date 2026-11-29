use epidermis_core::{self as core, InMemoryTrustRegistry, PublicKey};
use epidermis_wire as wire;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_DOCUMENT_BYTES: usize = 1 << 20;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalContext {
    pub request_json: String,
    pub credential_json: String,
    pub issuer: wire::Issuer,
    pub holder_public_key: String,
    pub expected_audience: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRequest {
    pub id: String,
    pub action: wire::Action,
    pub challenge: wire::Challenge,
    pub required_claims: Vec<wire::Claim>,
    pub required_approvers: usize,
}

pub struct ValidatedApproval {
    pub request: ApprovalRequest,
    pub credential: core::Credential,
    pub challenge: core::Challenge,
}

#[derive(Serialize)]
pub struct ReviewSummary {
    pub context_digest: String,
    pub action: wire::Action,
    pub audience: String,
    pub challenge_id: String,
    pub expires_at: u64,
    pub credential_id: String,
    pub issuer_id: String,
    pub required_approvers: usize,
    pub required_claims: Vec<wire::Claim>,
}

#[derive(Serialize)]
pub struct CredentialSummary {
    pub id: String,
    pub issuer: String,
    pub claims: Vec<wire::Claim>,
    pub expires_at: u64,
}

/// decode_document bounds mobile documents before their typed decoding.
pub fn decode_document<T: serde::de::DeserializeOwned>(document: &str) -> Result<T, &'static str> {
    if document.len() > MAX_DOCUMENT_BYTES {
        return Err("document_too_large");
    }
    serde_json::from_str(document).map_err(|_| "invalid_document")
}

/// validate_review checks the exact context retained by the native approval flow.
pub fn validate_review(
    context: &ApprovalContext,
    now: u64,
) -> Result<ValidatedApproval, &'static str> {
    let request: ApprovalRequest = decode_document(&context.request_json)?;
    let credential: wire::Credential = decode_document(&context.credential_json)?;
    let credential = credential.try_into()?;
    let action: core::Action = request.action.clone().into();
    let challenge: core::Challenge = request.challenge.clone().try_into()?;
    validate_request(
        &request,
        &action,
        &challenge,
        &context.expected_audience,
        now,
    )?;
    validate_display(&request.action, &context.expected_audience)?;
    validate_credential(context, &credential, &request.required_claims, now)?;
    Ok(ValidatedApproval {
        request,
        credential,
        challenge,
    })
}

/// validate_request binds the reviewed fields to the service's challenge.
fn validate_request(
    request: &ApprovalRequest,
    action: &core::Action,
    challenge: &core::Challenge,
    audience: &str,
    now: u64,
) -> Result<(), &'static str> {
    if !action.is_valid() || !challenge.is_valid() {
        return Err("invalid_request");
    }
    if wire::decode_id(&request.id)? != challenge.nonce {
        return Err("request_mismatch");
    }
    if challenge.audience != audience {
        return Err("audience_mismatch");
    }
    if challenge.action_digest != action.digest() {
        return Err("action_mismatch");
    }
    if now < challenge.issued_at || now >= challenge.expires_at {
        return Err("request_expired");
    }
    let policy = core::Policy {
        required_claims: request
            .required_claims
            .iter()
            .cloned()
            .map(Into::into)
            .collect(),
        min_distinct_approvers: request.required_approvers,
    };
    if !policy.validate() {
        return Err("invalid_policy");
    }
    Ok(())
}

/// validate_credential delegates assertion rules to the shared credential verifier.
fn validate_credential(
    context: &ApprovalContext,
    credential: &core::Credential,
    claims: &[wire::Claim],
    now: u64,
) -> Result<(), &'static str> {
    let public_key = wire::decode_bytes(&context.holder_public_key)?;
    if credential.body.subject_key.0 != public_key {
        return Err("credential_key_mismatch");
    }
    let mut registry = InMemoryTrustRegistry::default();
    let issuer = &context.issuer;
    registry.add_issuer(
        issuer.id.clone(),
        PublicKey(wire::decode_bytes(&issuer.public_key)?),
        issuer.allowed_claim_kinds.clone(),
    );
    if !issuer.active {
        registry.deactivate_issuer(&issuer.id);
    }
    let claims: Vec<core::Claim> = claims.iter().cloned().map(Into::into).collect();
    core::verify_credential(credential, &claims, &registry, now).map_err(|_| "credential_not_valid")
}

/// validate_display rejects text that could visually conceal signed values.
fn validate_display(action: &wire::Action, audience: &str) -> Result<(), &'static str> {
    let texts = std::iter::once(action.kind.as_str())
        .chain(std::iter::once(audience))
        .chain(
            action
                .fields
                .iter()
                .flat_map(|(name, value)| [name.as_str(), value.as_str()]),
        );
    if texts.flat_map(str::chars).any(unsafe_display_character) {
        return Err("unsafe_display_text");
    }
    Ok(())
}

/// unsafe_display_character identifies control or directional formatting in an action.
fn unsafe_display_character(character: char) -> bool {
    character.is_control()
        || matches!(character,
        '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// context_digest binds confirmation to the retained request and credential.
pub fn context_digest(context: &ApprovalContext) -> Result<String, &'static str> {
    let bytes = serde_json::to_vec(context).map_err(|_| "invalid_document")?;
    let mut hash = Sha256::new();
    hash.update(b"epidermis:wallet-review:v1\0");
    hash.update(bytes);
    Ok(hex::encode(hash.finalize()))
}

/// review_summary produces display data exclusively from validated inputs.
pub fn review_summary(
    context: &ApprovalContext,
    validated: ValidatedApproval,
) -> Result<ReviewSummary, &'static str> {
    Ok(ReviewSummary {
        context_digest: context_digest(context)?,
        action: validated.request.action,
        audience: validated.challenge.audience,
        challenge_id: validated.request.id,
        expires_at: validated
            .challenge
            .expires_at
            .min(validated.credential.body.expires_at),
        credential_id: hex::encode(validated.credential.body.id),
        issuer_id: validated.credential.body.issuer,
        required_approvers: validated.request.required_approvers,
        required_claims: validated.request.required_claims,
    })
}

/// credential_summary validates an assertion before it is saved in the wallet.
pub fn credential_summary(
    context: &ApprovalContext,
    now: u64,
) -> Result<CredentialSummary, &'static str> {
    let wire_credential: wire::Credential = decode_document(&context.credential_json)?;
    let credential: core::Credential = wire_credential.try_into()?;
    validate_credential(context, &credential, &[], now)?;
    Ok(CredentialSummary {
        id: hex::encode(credential.body.id),
        issuer: credential.body.issuer,
        claims: credential
            .body
            .claims
            .into_iter()
            .map(|claim| wire::Claim {
                kind: claim.kind,
                value: claim.value,
            })
            .collect(),
        expires_at: credential.body.expires_at,
    })
}
