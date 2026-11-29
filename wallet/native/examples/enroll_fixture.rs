//! Development enrollment fixture; never returns an issuer or holder private key.
use epidermis_core::{Claim, Credential, CredentialBody, KeyPair, PublicKey};
use epidermis_wire as wire;
use serde::Deserialize;
use std::io::{self, Read};

#[derive(Deserialize)]
struct Enrollment {
    public_keys: Vec<String>,
    now: u64,
    expires_at: u64,
    approval_role: Option<String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    io::stdin().take(16_384).read_to_string(&mut input)?;
    let request: Enrollment = serde_json::from_str(&input)?;
    if request.public_keys.is_empty() || request.public_keys.len() > 16 {
        return Err("invalid holder count".into());
    }
    let role = request
        .approval_role
        .unwrap_or_else(|| "treasury_approver".into());
    let issuer = KeyPair::generate()?;
    let mut credentials = Vec::new();
    for (index, key) in request.public_keys.into_iter().enumerate() {
        let body = CredentialBody::new(
            "demo-employer".into(),
            [index as u8 + 1; 32],
            PublicKey(wire::decode_bytes(&key)?),
            vec![Claim {
                kind: "role".into(),
                value: role.clone(),
            }],
            request.now,
            request.expires_at,
        )?;
        credentials.push(wire::Credential::from(Credential::issue(body, &issuer)?));
    }
    println!(
        "{}",
        serde_json::json!({
            "issuer": wire::Issuer { id: "demo-employer".into(), public_key: hex::encode(issuer.public_key().0), allowed_claim_kinds: vec!["role".into()], active: true },
            "credentials": credentials,
        })
    );
    Ok(())
}
