//! Secret-at-rest encryption with the master key (DESIGN.md §7).
//!
//! Ciphertext layout: `24-byte nonce || XChaCha20-Poly1305(ciphertext+tag)`.
//! `aad` binds a ciphertext to its column so values can't be swapped between rows/fields.

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};

const NONCE_LEN: usize = 24;

#[derive(Clone)]
pub struct MasterKey(XChaCha20Poly1305);

impl MasterKey {
    pub fn from_base64(b64: &str) -> Result<Self> {
        let raw = STANDARD
            .decode(b64.trim())
            .context("master key is not valid base64")?;
        if raw.len() != 32 {
            bail!("master key must be 32 bytes, got {}", raw.len());
        }
        let cipher = XChaCha20Poly1305::new_from_slice(&raw).map_err(|_| anyhow!("bad key"))?;
        Ok(Self(cipher))
    }

    pub fn generate_base64() -> String {
        let mut raw = [0u8; 32];
        rand::fill(&mut raw);
        STANDARD.encode(raw)
    }

    pub fn encrypt(&self, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::fill(&mut nonce);
        let ct = self
            .0
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("encryption with a valid key cannot fail");
        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    pub fn decrypt(&self, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if blob.len() < NONCE_LEN {
            bail!("ciphertext too short");
        }
        let (nonce, ct) = blob.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("length checked");
        self.0
            .decrypt(&XNonce::from(nonce), Payload { msg: ct, aad })
            .map_err(|_| anyhow!("decryption failed (wrong master key or corrupted data)"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper() {
        let k = MasterKey::from_base64(&MasterKey::generate_base64()).unwrap();
        let ct = k.encrypt(
            b"-----BEGIN RSA PRIVATE KEY-----",
            b"identities.private_key:1",
        );
        assert_eq!(
            k.decrypt(&ct, b"identities.private_key:1").unwrap(),
            b"-----BEGIN RSA PRIVATE KEY-----"
        );
        assert!(
            k.decrypt(&ct, b"identities.private_key:2").is_err(),
            "aad mismatch"
        );
        let mut bad = ct.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(k.decrypt(&bad, b"identities.private_key:1").is_err());

        let other = MasterKey::from_base64(&MasterKey::generate_base64()).unwrap();
        assert!(other.decrypt(&ct, b"identities.private_key:1").is_err());
    }

    #[test]
    fn rejects_bad_keys() {
        assert!(MasterKey::from_base64("not base64!").is_err());
        assert!(MasterKey::from_base64(&STANDARD.encode([0u8; 16])).is_err());
    }
}
