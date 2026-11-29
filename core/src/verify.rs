use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use crate::crypto::{hash, PublicKey};
use crate::model::{presentation_bytes, Action, Challenge, Claim, Credential, Presentation};

/// Registry entries express which claims an issuer may assert.
#[derive(Clone, Debug)]
pub struct Issuer {
    pub public_key: PublicKey,
    pub allowed_claim_kinds: HashSet<String>,
    pub active: bool,
}

pub trait TrustRegistry {
    fn issuer(&self, id: &str) -> Option<&Issuer>;
    fn is_revoked(&self, credential_id: &[u8; 32]) -> bool;
}

#[derive(Default)]
pub struct InMemoryTrustRegistry {
    issuers: HashMap<String, Issuer>,
    revoked: HashSet<[u8; 32]>,
}
impl InMemoryTrustRegistry {
    pub fn add_issuer(
        &mut self,
        id: String,
        key: PublicKey,
        allowed_claim_kinds: impl IntoIterator<Item = String>,
    ) {
        self.issuers.insert(
            id,
            Issuer {
                public_key: key,
                allowed_claim_kinds: allowed_claim_kinds.into_iter().collect(),
                active: true,
            },
        );
    }
    pub fn deactivate_issuer(&mut self, id: &str) {
        if let Some(issuer) = self.issuers.get_mut(id) {
            issuer.active = false;
        }
    }
    pub fn revoke(&mut self, id: [u8; 32]) {
        self.revoked.insert(id);
    }
}
impl TrustRegistry for InMemoryTrustRegistry {
    fn issuer(&self, id: &str) -> Option<&Issuer> {
        self.issuers.get(id)
    }
    fn is_revoked(&self, id: &[u8; 32]) -> bool {
        self.revoked.contains(id)
    }
}

/// Must atomically consume an issued challenge once, after all checks pass.
pub trait ReplayStore {
    fn consume(&self, challenge_key: [u8; 32], now: u64) -> bool;
}

#[derive(Default)]
pub struct InMemoryReplayStore(Mutex<HashMap<[u8; 32], (u64, bool)>>);
impl InMemoryReplayStore {
    /// The relying party registers its own challenge before sending it to a wallet.
    pub fn register(&self, challenge: &Challenge) -> bool {
        use std::collections::hash_map::Entry;
        let mut entries = self.0.lock().expect("replay store mutex poisoned");
        match entries.entry(hash(&challenge.signing_bytes())) {
            Entry::Vacant(slot) => {
                slot.insert((challenge.expires_at, false));
                true
            }
            Entry::Occupied(_) => false,
        }
    }
}
impl ReplayStore for InMemoryReplayStore {
    fn consume(&self, key: [u8; 32], now: u64) -> bool {
        let mut entries = self.0.lock().expect("replay store mutex poisoned");
        match entries.get_mut(&key) {
            Some((expires_at, consumed)) if now < *expires_at && !*consumed => {
                *consumed = true;
                true
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Policy {
    /// Each approving holder must carry every required claim.
    pub required_claims: Vec<Claim>,
    pub min_distinct_approvers: usize,
}
impl Policy {
    pub fn validate(&self) -> bool {
        if self.min_distinct_approvers == 0 || self.min_distinct_approvers > 16 {
            return false;
        }
        // A credential has one value per kind; identical predicates are idempotent.
        let mut values = HashMap::new();
        self.required_claims.iter().all(|claim| {
            claim.is_valid()
                && values
                    .insert(&claim.kind, &claim.value)
                    .is_none_or(|previous| previous == &claim.value)
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyError {
    InvalidPolicy,
    InvalidAction,
    InvalidChallenge,
    AudienceMismatch,
    ActionMismatch,
    ChallengeExpired,
    InsufficientApprovals,
    DuplicateApprover,
    InvalidCredential,
    UntrustedIssuer,
    UnauthorizedClaim,
    CredentialExpired,
    RevokedCredential,
    InvalidPresentation,
    Replay,
}

#[derive(Clone, Debug)]
pub struct Verification {
    pub action_digest: [u8; 32],
    pub approver_fingerprints: Vec<[u8; 32]>,
}

pub struct Verifier<'a, R: TrustRegistry, S: ReplayStore> {
    pub registry: &'a R,
    pub replay_store: &'a S,
    pub audience: &'a str,
}

struct VerifiedApprover {
    fingerprint: [u8; 32],
    issuer: String,
    subject_id: [u8; 32],
}

impl<R: TrustRegistry, S: ReplayStore> Verifier<'_, R, S> {
    pub fn verify(
        &self,
        action: &Action,
        challenge: &Challenge,
        presentations: &[Presentation],
        policy: &Policy,
        now: u64,
    ) -> Result<Verification, VerifyError> {
        self.validate_request(action, challenge, presentations, policy, now)?;
        let approver_fingerprints = self.verify_approvals(presentations, challenge, policy, now)?;
        if !self
            .replay_store
            .consume(hash(&challenge.signing_bytes()), now)
        {
            return Err(VerifyError::Replay);
        }
        Ok(Verification {
            action_digest: action.digest(),
            approver_fingerprints,
        })
    }

    fn validate_request(
        &self,
        action: &Action,
        challenge: &Challenge,
        presentations: &[Presentation],
        policy: &Policy,
        now: u64,
    ) -> Result<(), VerifyError> {
        if !policy.validate() {
            return Err(VerifyError::InvalidPolicy);
        }
        if !action.is_valid() {
            return Err(VerifyError::InvalidAction);
        }
        if !challenge.is_valid() {
            return Err(VerifyError::InvalidChallenge);
        }
        if challenge.audience != self.audience {
            return Err(VerifyError::AudienceMismatch);
        }
        if challenge.action_digest != action.digest() {
            return Err(VerifyError::ActionMismatch);
        }
        if now < challenge.issued_at || now >= challenge.expires_at {
            return Err(VerifyError::ChallengeExpired);
        }
        if presentations.len() < policy.min_distinct_approvers {
            return Err(VerifyError::InsufficientApprovals);
        }
        Ok(())
    }

    fn verify_approvals(
        &self,
        presentations: &[Presentation],
        challenge: &Challenge,
        policy: &Policy,
        now: u64,
    ) -> Result<Vec<[u8; 32]>, VerifyError> {
        let mut seen_keys = HashSet::new();
        let mut seen_people = HashSet::new();
        let mut approvers = Vec::with_capacity(presentations.len());
        for presentation in presentations {
            let approver = self.verify_presentation(presentation, challenge, policy, now)?;
            if !seen_keys.insert(approver.fingerprint)
                || !seen_people.insert((approver.issuer, approver.subject_id))
            {
                return Err(VerifyError::DuplicateApprover);
            }
            approvers.push(approver.fingerprint);
        }
        Ok(approvers)
    }

    fn verify_presentation(
        &self,
        presentation: &Presentation,
        challenge: &Challenge,
        policy: &Policy,
        now: u64,
    ) -> Result<VerifiedApprover, VerifyError> {
        let body = &presentation.credential.body;
        verify_credential(
            &presentation.credential,
            &policy.required_claims,
            self.registry,
            now,
        )?;
        if !body.subject_key.verify(
            &presentation_bytes(&body.id, challenge),
            &presentation.signature,
        ) {
            return Err(VerifyError::InvalidPresentation);
        }
        Ok(VerifiedApprover {
            fingerprint: body.subject_key.fingerprint(),
            issuer: body.issuer.clone(),
            subject_id: body.subject_id,
        })
    }
}

/// verify_credential checks an issuer assertion without authorizing an action.
pub fn verify_credential(
    credential: &Credential,
    required_claims: &[Claim],
    registry: &impl TrustRegistry,
    now: u64,
) -> Result<(), VerifyError> {
    let body = &credential.body;
    if !body.is_valid() {
        return Err(VerifyError::InvalidCredential);
    }
    if now < body.not_before || now >= body.expires_at {
        return Err(VerifyError::CredentialExpired);
    }
    let issuer = registry
        .issuer(&body.issuer)
        .filter(|i| i.active)
        .ok_or(VerifyError::UntrustedIssuer)?;
    if body
        .claims
        .iter()
        .any(|claim| !issuer.allowed_claim_kinds.contains(&claim.kind))
    {
        return Err(VerifyError::UnauthorizedClaim);
    }
    if !issuer
        .public_key
        .verify(&body.signing_bytes(), &credential.signature)
    {
        return Err(VerifyError::InvalidCredential);
    }
    if registry.is_revoked(&body.id) {
        return Err(VerifyError::RevokedCredential);
    }
    if !required_claims
        .iter()
        .all(|required| body.claims.contains(required))
    {
        return Err(VerifyError::UnauthorizedClaim);
    }
    Ok(())
}
