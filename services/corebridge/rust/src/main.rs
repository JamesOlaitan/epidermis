use epidermis_service_bridge::{execute, max_request_bytes, Request};
use std::io::{self, Read};

/// read_request reads one bounded JSON request from stdin.
fn read_request() -> Result<Request, &'static str> {
    let mut bytes = Vec::new();
    io::stdin()
        .take((max_request_bytes() + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "invalid_request")?;
    if bytes.len() > max_request_bytes() {
        return Err("request_too_large");
    }
    serde_json::from_slice(&bytes).map_err(|_| "invalid_request")
}

/// main emits the response for one local adapter request.
fn main() {
    let response = read_request()
        .map(execute)
        .unwrap_or_else(|code| serde_json::json!({"error": {"code": code}}));
    println!("{response}");
}
