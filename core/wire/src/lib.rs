//! Shared service and wallet JSON conversion; protocol rules remain in core.
use epidermis_core as core;
use serde::{Deserialize, Serialize};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub kind: String,
    pub fields: Vec<(String, String)>,
}
impl From<Action> for core::Action {
    fn from(value: Action) -> Self {
        Self {
            kind: value.kind,
            fields: value.fields,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub kind: String,
    pub value: String,
}
impl From<Claim> for core::Claim {
    fn from(value: Claim) -> Self {
        Self {
            kind: value.kind,
            value: value.value,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub required_claims: Vec<Claim>,
    pub min_distinct_approvers: usize,
}
impl From<Policy> for core::Policy {
    fn from(value: Policy) -> Self {
        Self {
            required_claims: value.required_claims.into_iter().map(Into::into).collect(),
            min_distinct_approvers: value.min_distinct_approvers,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub audience: String,
    pub nonce: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub action_digest: String,
}
impl TryFrom<Challenge> for core::Challenge {
    type Error = &'static str;
    fn try_from(value: Challenge) -> Result<Self, Self::Error> {
        Ok(Self {
            audience: value.audience,
            nonce: decode_id(&value.nonce)?,
            issued_at: value.issued_at,
            expires_at: value.expires_at,
            action_digest: decode_id(&value.action_digest)?,
        })
    }
}
impl From<core::Challenge> for Challenge {
    fn from(value: core::Challenge) -> Self {
        Self {
            audience: value.audience,
            nonce: hex::encode(value.nonce),
            issued_at: value.issued_at,
            expires_at: value.expires_at,
            action_digest: hex::encode(value.action_digest),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialBody {
    pub id: String,
    pub issuer: String,
    pub subject_id: String,
    pub subject_key: String,
    pub claims: Vec<Claim>,
    pub not_before: u64,
    pub expires_at: u64,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub body: CredentialBody,
    pub signature: String,
}
impl TryFrom<Credential> for core::Credential {
    type Error = &'static str;
    fn try_from(value: Credential) -> Result<Self, Self::Error> {
        let body = value.body;
        Ok(Self {
            body: core::CredentialBody {
                id: decode_id(&body.id)?,
                issuer: body.issuer,
                subject_id: decode_id(&body.subject_id)?,
                subject_key: core::PublicKey(decode_bytes(&body.subject_key)?),
                claims: body.claims.into_iter().map(Into::into).collect(),
                not_before: body.not_before,
                expires_at: body.expires_at,
            },
            signature: core::Signature(decode_bytes(&value.signature)?),
        })
    }
}
impl From<core::Credential> for Credential {
    fn from(value: core::Credential) -> Self {
        let body = value.body;
        Self {
            body: CredentialBody {
                id: hex::encode(body.id),
                issuer: body.issuer,
                subject_id: hex::encode(body.subject_id),
                subject_key: hex::encode(body.subject_key.0),
                claims: body
                    .claims
                    .into_iter()
                    .map(|c| Claim {
                        kind: c.kind,
                        value: c.value,
                    })
                    .collect(),
                not_before: body.not_before,
                expires_at: body.expires_at,
            },
            signature: hex::encode(value.signature.0),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Presentation {
    pub credential: Credential,
    pub signature: String,
}
impl TryFrom<Presentation> for core::Presentation {
    type Error = &'static str;
    fn try_from(value: Presentation) -> Result<Self, Self::Error> {
        Ok(Self {
            credential: value.credential.try_into()?,
            signature: core::Signature(decode_bytes(&value.signature)?),
        })
    }
}
impl From<core::Presentation> for Presentation {
    fn from(value: core::Presentation) -> Self {
        Self {
            credential: value.credential.into(),
            signature: hex::encode(value.signature.0),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Issuer {
    pub id: String,
    pub public_key: String,
    pub allowed_claim_kinds: Vec<String>,
    pub active: bool,
}

#[derive(Serialize)]
pub struct Verification {
    pub action_digest: String,
    pub approver_fingerprints: Vec<String>,
    pub valid_until: u64,
}

/// decode_id reads a canonical 32-byte service identifier.
pub fn decode_id(value: &str) -> Result<[u8; 32], &'static str> {
    decode_bytes(value)?
        .try_into()
        .map_err(|_| "invalid_request")
}

/// decode_bytes reads lowercase hexadecimal from the service transport.
pub fn decode_bytes(value: &str) -> Result<Vec<u8>, &'static str> {
    if value
        .bytes()
        .any(|c| !c.is_ascii_digit() && !(b'a'..=b'f').contains(&c))
    {
        return Err("invalid_request");
    }
    hex::decode(value).map_err(|_| "invalid_request")
}
