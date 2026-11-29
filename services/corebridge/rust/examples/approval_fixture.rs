//! Development-only issuer/wallet simulator. Never exports private keys.
use epidermis_core::{Claim, Credential, CredentialBody, KeyPair, Presentation};
use epidermis_service_bridge::wire;
use std::io::{self, Read};

/// read_challenge reads the server-issued challenge used by this test wallet.
fn read_challenge() -> Result<epidermis_core::Challenge, Box<dyn std::error::Error>> {
    let mut input = String::new();
    io::stdin().take(16_384).read_to_string(&mut input)?;
    let challenge: wire::Challenge = serde_json::from_str(&input)?;
    Ok(challenge.try_into()?)
}

/// create_approval signs one enrollment-backed development approval.
fn create_approval(
    issuer: &KeyPair,
    subject: u8,
    role: &str,
    challenge: &epidermis_core::Challenge,
) -> Result<wire::Presentation, Box<dyn std::error::Error>> {
    let holder = KeyPair::generate()?;
    let body = CredentialBody::new(
        "demo-employer".into(),
        [subject; 32],
        holder.public_key(),
        vec![Claim {
            kind: "role".into(),
            value: role.into(),
        }],
        challenge.issued_at,
        challenge.expires_at,
    )?;
    let credential = Credential::issue(body, issuer)?;
    Ok(Presentation::sign(credential, challenge, &holder)?.into())
}

/// main emits public test credentials for two distinct development holders.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let challenge = read_challenge()?;
    let role = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "treasury_approver".into());
    let issuer = KeyPair::generate()?;
    let approvals = vec![
        create_approval(&issuer, 1, &role, &challenge)?,
        create_approval(&issuer, 2, &role, &challenge)?,
    ];
    let public_issuer = wire::Issuer {
        id: "demo-employer".into(),
        public_key: hex::encode(issuer.public_key().0),
        allowed_claim_kinds: vec!["role".into()],
        active: true,
    };
    println!(
        "{}",
        serde_json::json!({"issuers": [public_issuer], "presentations": approvals})
    );
    Ok(())
}
