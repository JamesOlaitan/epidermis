mod ffi;
pub mod review;

use epidermis_core::{KeyPair, Presentation};
use epidermis_wire as wire;
pub use ffi::{
    epidermis_wallet_call, epidermis_wallet_free, epidermis_wallet_generate_key, WalletBuffer,
};
use review::{context_digest, validate_review, ApprovalContext};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    PublicKey,
    ImportCredential {
        context: ApprovalContext,
        now: u64,
    },
    Review {
        context: ApprovalContext,
        now: u64,
    },
    Sign {
        context: ApprovalContext,
        review_digest: String,
        now: u64,
    },
}

/// execute dispatches native operations without placing secrets in JSON.
pub fn execute(request: Request, secret: &[u8]) -> Result<serde_json::Value, &'static str> {
    match request {
        Request::PublicKey => {
            let key = KeyPair::from_secret_bytes(secret)?;
            Ok(serde_json::json!({"public_key": hex::encode(key.public_key().0)}))
        }
        Request::ImportCredential { context, now } => {
            Ok(serde_json::json!({"credential": review::credential_summary(&context, now)?}))
        }
        Request::Review { context, now } => {
            let validated = validate_review(&context, now)?;
            Ok(serde_json::json!({"review": review::review_summary(&context, validated)?}))
        }
        Request::Sign {
            context,
            review_digest,
            now,
        } => sign_review(context, &review_digest, now, secret),
    }
}

/// sign_review produces one holder approval for the exact reviewed context.
fn sign_review(
    context: ApprovalContext,
    reviewed: &str,
    now: u64,
    secret: &[u8],
) -> Result<serde_json::Value, &'static str> {
    if context_digest(&context)? != reviewed {
        return Err("review_changed");
    }
    let validated = validate_review(&context, now)?;
    let key = KeyPair::from_secret_bytes(secret)?;
    let proof = Presentation::sign(validated.credential, &validated.challenge, &key)
        .map_err(|_| "credential_key_mismatch")?;
    let submission = serde_json::json!({
        "challenge_id": validated.request.id,
        "presentations": [wire::Presentation::from(proof)],
    });
    Ok(serde_json::json!({"approval_json": submission.to_string()}))
}
