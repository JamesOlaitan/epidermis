use crate::{execute, Request};
use epidermis_core::KeyPair;
use std::panic::{catch_unwind, AssertUnwindSafe};
use zeroize::Zeroize;

const MAX_INPUT_BYTES: usize = 8 << 20;

#[repr(C)]
pub struct WalletBuffer {
    pub data: *mut u8,
    pub len: usize,
    pub capacity: usize,
    pub status: u32,
}

/// buffer transfers ownership of a native allocation to the platform adapter.
fn buffer(mut bytes: Vec<u8>, status: u32) -> WalletBuffer {
    let result = WalletBuffer {
        data: bytes.as_mut_ptr(),
        len: bytes.len(),
        capacity: bytes.capacity(),
        status,
    };
    std::mem::forget(bytes);
    result
}

/// failure returns a public error code without embedding input or secret bytes.
fn failure(code: &'static str) -> WalletBuffer {
    buffer(
        serde_json::json!({"error": code}).to_string().into_bytes(),
        1,
    )
}

/// epidermis_wallet_generate_key supplies key material only to the device vault adapter.
#[no_mangle]
pub extern "C" fn epidermis_wallet_generate_key() -> WalletBuffer {
    match catch_unwind(|| KeyPair::generate().map(|key| key.export_secret_bytes().to_vec())) {
        Ok(Ok(secret)) => buffer(secret, 0),
        _ => failure("key_generation_failed"),
    }
}

/// epidermis_wallet_call executes a bounded request inside the wallet process.
///
/// # Safety
/// Non-null pointers must reference readable allocations for their declared lengths.
/// Input memory remains owned by the caller throughout this synchronous call.
#[no_mangle]
pub unsafe extern "C" fn epidermis_wallet_call(
    input: *const u8,
    input_len: usize,
    secret: *const u8,
    secret_len: usize,
) -> WalletBuffer {
    if input.is_null()
        || input_len > MAX_INPUT_BYTES
        || (secret_len != 0 && secret.is_null())
        || (secret_len != 0 && secret_len != epidermis_core::crypto::SECRET_KEY_LEN)
    {
        return failure("invalid_input");
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let input = unsafe { std::slice::from_raw_parts(input, input_len) };
        let secret = if secret_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(secret, secret_len) }
        };
        let request: Request = serde_json::from_slice(input).map_err(|_| "invalid_document")?;
        execute(request, secret).map(|result| result.to_string().into_bytes())
    }));
    match outcome {
        Ok(Ok(bytes)) => buffer(bytes, 0),
        Ok(Err(code)) => failure(code),
        Err(_) => failure("native_failure"),
    }
}

/// epidermis_wallet_free erases the returned allocation before releasing it.
///
/// # Safety
/// Pass an unchanged buffer returned by this library exactly once.
#[no_mangle]
pub unsafe extern "C" fn epidermis_wallet_free(value: WalletBuffer) {
    if !value.data.is_null() {
        let mut bytes = unsafe { Vec::from_raw_parts(value.data, value.len, value.capacity) };
        bytes.zeroize();
    }
}
