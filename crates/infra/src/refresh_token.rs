//! Refresh token generation and hashing.

use app::auth::RefreshTokenService;
use rand::RngExt;
use sha2::{Digest, Sha256};

#[derive(Clone)]
pub struct RefreshTokenServiceImpl;

impl RefreshTokenService for RefreshTokenServiceImpl {
    fn generate(&self) -> String {
        let mut bytes = [0u8; 32];
        rand::rng().fill(&mut bytes);
        base64_url_encode(&bytes)
    }

    fn hash(&self, token: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(token.as_bytes());
        hex::encode(hasher.finalize())
    }
}

fn base64_url_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut acc, &b| {
        let _ = write!(acc, "{b:02x}");
        acc
    })
}
