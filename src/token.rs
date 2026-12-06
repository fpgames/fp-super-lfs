use crate::auth::Operation;
use crate::error::AppError;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::Arc;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub const INTERNAL_TOKEN_PREFIX: &str = "lfs1.";

#[derive(Clone)]
pub struct TokenSigner {
    secret: Arc<Vec<u8>>,
}

#[derive(Debug, Serialize, Deserialize)]
struct TokenClaims {
    /// Authenticated GitHub login
    u: String,
    /// Lowercase `owner/repo`
    r: String,
    /// Allowed operation: `download` or `upload`
    op: String,
    /// Expiration UNIX timestamp (seconds)
    exp: i64,
}

impl TokenSigner {
    /// Construct from an explicit secret string, or generate a 32-byte random secret
    /// when not configured (valid for the lifetime of a single server instance).
    pub fn new(secret_opt: Option<&str>) -> Self {
        let bytes = match secret_opt {
            Some(s) if !s.is_empty() => s.as_bytes().to_vec(),
            _ => {
                let mut buf = vec![0u8; 32];
                rand::thread_rng().fill_bytes(&mut buf);
                buf
            }
        };
        Self {
            secret: Arc::new(bytes),
        }
    }

    pub fn issue(
        &self,
        username: &str,
        owner: &str,
        repo: &str,
        op: Operation,
        ttl_secs: u64,
    ) -> String {
        let op_str = match op {
            Operation::Download => "download",
            Operation::Upload => "upload",
        };
        let exp = Utc::now().timestamp() + ttl_secs as i64;
        let claims = TokenClaims {
            u: username.to_string(),
            r: format!(
                "{}/{}",
                owner.to_ascii_lowercase(),
                repo.to_ascii_lowercase()
            ),
            op: op_str.to_string(),
            exp,
        };
        let json = serde_json::to_vec(&claims).expect("TokenClaims serialization never fails");
        let payload_b64 = URL_SAFE_NO_PAD.encode(json);
        let sig_hex = self.sign_hex(&payload_b64);
        format!("{INTERNAL_TOKEN_PREFIX}{payload_b64}.{sig_hex}")
    }

    pub fn is_internal_token(token: &str) -> bool {
        token.starts_with(INTERNAL_TOKEN_PREFIX)
    }

    pub fn verify(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        required_op: Operation,
    ) -> Result<String, AppError> {
        let rest = token
            .strip_prefix(INTERNAL_TOKEN_PREFIX)
            .ok_or_else(|| AppError::unauthorized("invalid internal token format"))?;
        let (payload_b64, sig_hex) = rest
            .split_once('.')
            .ok_or_else(|| AppError::unauthorized("malformed internal token"))?;

        let expected_hex = self.sign_hex(payload_b64);
        let sig_ok: bool = expected_hex.as_bytes().ct_eq(sig_hex.as_bytes()).into();
        if !sig_ok {
            return Err(AppError::unauthorized(
                "invalid or tampered LFS session token",
            ));
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| AppError::unauthorized("corrupt LFS session token payload"))?;
        let claims: TokenClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|_| AppError::unauthorized("invalid LFS session token claims"))?;

        if Utc::now().timestamp() > claims.exp {
            return Err(AppError::unauthorized("LFS session token expired"));
        }

        let expected_repo = format!(
            "{}/{}",
            owner.to_ascii_lowercase(),
            repo.to_ascii_lowercase()
        );
        if claims.r != expected_repo {
            return Err(AppError::Forbidden(
                "LFS session token is not valid for this repository".to_string(),
            ));
        }

        let op_allowed = match required_op {
            Operation::Download => claims.op == "download" || claims.op == "upload",
            Operation::Upload => claims.op == "upload",
        };
        if !op_allowed {
            return Err(AppError::Forbidden(
                "LFS session token does not permit upload".to_string(),
            ));
        }

        Ok(claims.u)
    }

    fn sign_hex(&self, payload_b64: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("HMAC accepts key of any length");
        mac.update(payload_b64.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_and_verify_internal_token() {
        let signer = TokenSigner::new(Some("unit-test-secret"));
        let dl_tok = signer.issue("alice", "Example-Org", "Demo-Repo", Operation::Download, 60);
        assert!(TokenSigner::is_internal_token(&dl_tok));

        // Download succeeds case-insensitively on same repo
        assert_eq!(
            signer
                .verify(&dl_tok, "example-org", "demo-repo", Operation::Download)
                .unwrap(),
            "alice"
        );
        // Download token cannot upload
        assert!(signer
            .verify(&dl_tok, "example-org", "demo-repo", Operation::Upload)
            .is_err());
        // Cannot be reused on another repo
        assert!(signer
            .verify(&dl_tok, "example-org", "other-repo", Operation::Download)
            .is_err());

        // Upload token permits both upload and download
        let up_tok = signer.issue("bob", "example-org", "demo-repo", Operation::Upload, 60);
        assert_eq!(
            signer
                .verify(&up_tok, "example-org", "demo-repo", Operation::Upload)
                .unwrap(),
            "bob"
        );
        assert_eq!(
            signer
                .verify(&up_tok, "example-org", "demo-repo", Operation::Download)
                .unwrap(),
            "bob"
        );

        // Tampered token rejected
        let tampered = format!("{up_tok}0");
        assert!(signer
            .verify(&tampered, "example-org", "demo-repo", Operation::Upload)
            .is_err());
    }
}
