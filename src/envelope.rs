//! RFC 9807 envelope, with the client's static key pair being ML-KEM-768
//! derived from the randomized password, as `DeriveDiffieHellmanKeyPair` is
//! in the RFC. The record holds the real public key; the private key exists
//! only while a client with the right password is logging in.

use crate::{hkdf, hmac, mlkem, rng};

pub const NONCE_LEN: usize = 32;

#[derive(Clone)]
pub struct Envelope {
    pub nonce: [u8; NONCE_LEN],
    pub auth_tag: [u8; 64],
}

pub struct ClientKeys {
    pub public: [u8; mlkem::EK_LEN],
    pub private: [u8; mlkem::DK_LEN],
    pub export_key: [u8; 64],
}

fn expand(rwd: &[u8; 64], nonce: &[u8; NONCE_LEN], label: &[u8], len: usize) -> Vec<u8> {
    let mut info = nonce.to_vec();
    info.extend_from_slice(label);
    hkdf::expand(rwd, &info, len)
}

fn lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// `CleartextCredentials`: the server's public key and both identities,
/// each defaulting to the party's public key as in RFC 9807.
pub fn cleartext(server_pk: &[u8], client_pk: &[u8], server_id: Option<&[u8]>, client_id: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    lp(&mut out, server_pk);
    lp(&mut out, server_id.unwrap_or(server_pk));
    lp(&mut out, client_id.unwrap_or(client_pk));
    out
}

fn derive(rwd: &[u8; 64], nonce: &[u8; NONCE_LEN], server_pk: &[u8], ids: (Option<&[u8]>, Option<&[u8]>)) -> (ClientKeys, [u8; 64]) {
    let seed = expand(rwd, nonce, b"PrivateKey", 64);
    let (public, private) = mlkem::keygen_from_seed(seed[..32].try_into().unwrap(), seed[32..].try_into().unwrap());
    let auth_key = expand(rwd, nonce, b"AuthKey", 64);
    let export_key: [u8; 64] = expand(rwd, nonce, b"ExportKey", 64).try_into().unwrap();
    let mut msg = nonce.to_vec();
    msg.extend_from_slice(&cleartext(server_pk, &public, ids.0, ids.1));
    let tag = hmac::hmac_sha512(&auth_key, &msg);
    (ClientKeys { public, private, export_key }, tag)
}

pub fn masking_key(rwd: &[u8; 64]) -> [u8; 64] {
    hkdf::expand(rwd, b"MaskingKey", 64).try_into().unwrap()
}

pub fn store(rwd: &[u8; 64], server_pk: &[u8], server_id: Option<&[u8]>, client_id: Option<&[u8]>) -> (Envelope, ClientKeys) {
    let nonce: [u8; NONCE_LEN] = rng::bytes();
    let (keys, auth_tag) = derive(rwd, &nonce, server_pk, (server_id, client_id));
    (Envelope { nonce, auth_tag }, keys)
}

/// `None` unless the tag verifies, which needs the right password.
pub fn recover(rwd: &[u8; 64], server_pk: &[u8], env: &Envelope, server_id: Option<&[u8]>, client_id: Option<&[u8]>) -> Option<ClientKeys> {
    let (keys, tag) = derive(rwd, &env.nonce, server_pk, (server_id, client_id));
    if hmac::ct_eq(&tag, &env.auth_tag) { Some(keys) } else { None }
}

/// XOR with `Expand(masking_key, nonce || "CredentialResponsePad", len)`;
/// its own inverse.
pub fn mask(masking_key: &[u8; 64], nonce: &[u8; NONCE_LEN], data: &[u8]) -> Vec<u8> {
    let mut info = nonce.to_vec();
    info.extend_from_slice(b"CredentialResponsePad");
    let pad = hkdf::expand(masking_key, &info, data.len());
    data.iter().zip(pad.iter()).map(|(d, p)| d ^ p).collect()
}
