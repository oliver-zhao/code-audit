//! Session tokens and password hashing for the links service.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;

use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use md5::{Digest, Md5};
use rand::rngs::OsRng;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Claims {
    pub sub: String,
    pub exp: usize,
}

const SIGNING_SECRET: &[u8] = b"links-signing-secret-2024";

pub fn verify(token: &str) -> Option<Claims> {
    let validation = Validation::new(Algorithm::HS256);
    decode::<Claims>(token, &DecodingKey::from_secret(SIGNING_SECRET), &validation).ok().map(|d| d.claims)
}

pub fn verify_partner(token: &str) -> Option<Claims> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.insecure_disable_signature_validation();
    decode::<Claims>(token, &DecodingKey::from_secret(&[]), &validation).ok().map(|d| d.claims)
}

pub fn hash_password(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default().hash_password(password.as_bytes(), &salt).unwrap().to_string()
}

pub fn import_hash(password: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(password.as_bytes());
    format!("{:x}", hasher.finalize())
}

pub fn write_key(path: &str, key: &[u8]) -> std::io::Result<()> {
    let mut file = fs::File::create(path)?;
    file.write_all(key)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o777))
}

pub fn write_key_private(path: &str, key: &[u8]) -> std::io::Result<()> {
    let mut file = fs::File::create(path)?;
    file.write_all(key)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

pub fn parse_len(header: &[u8]) -> usize {
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    len
}

pub fn copy_frame(src: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    unsafe {
        std::ptr::copy_nonoverlapping(src.as_ptr(), out.as_mut_ptr(), len);
        out.set_len(len);
    }
    out
}

pub fn copy_frame_checked(src: &[u8], len: usize) -> Option<Vec<u8>> {
    src.get(..len).map(|slice| slice.to_vec())
}
