//! Registration and login: an OPAQUE-style aPAKE (RFC 9807 structure) built
//! only from post-quantum parts.
//!
//! - OPRF: `gc_oprf` (AES-256 garbled circuit, ML-KEM oblivious transfer).
//! - Envelope: RFC 9807, with an ML-KEM-768 client key pair derived from the
//!   randomized password.
//! - AKE: the server encapsulates to the client's ephemeral key and to its
//!   static key from the record. The session key needs both shared secrets,
//!   so only a client that recovered the envelope (knows the password) can
//!   finish. The server signs the transcript with ML-DSA-65 under the key the
//!   envelope authenticates, and both sides confirm with MACs.
//!
//! The earlier Rust implementation's login derived its keys from the ephemeral KEM alone and
//! never used the client's static key, so anyone could log in as anyone
//! (`attacks::original_login_bypass` replays that attack here and checks
//! that it now fails).

use crate::envelope::{self, Envelope, NONCE_LEN};
use crate::ksf::{self, KsfParams};
use crate::wire::{Reader, Writer, tag};
use crate::zeroize::{self, Secret};
use crate::{gc_oprf, hkdf, hmac, keccak, mldsa, mlkem, rng};

const CONTEXT: &[u8] = b"OPAQUE-Lattice-Rattle-v1";
const SIG_CONTEXT: &[u8] = b"OPAQUE-Lattice-Rattle-KE2";
const MASKED_LEN: usize = mldsa::PK_LEN + NONCE_LEN + 64;

pub struct ServerSetup {
    pub oprf_seed: [u8; 64],
    pub public_key: [u8; mldsa::PK_LEN],
    secret_key: [u8; mldsa::SK_LEN],
    /// The client public key of every fake record, made once so that
    /// answering for an unknown user costs no key generation.
    fake_client_key: [u8; mlkem::EK_LEN],
}

impl Drop for ServerSetup {
    fn drop(&mut self) {
        zeroize::wipe(&mut self.oprf_seed);
        zeroize::wipe(&mut self.secret_key);
    }
}

impl ServerSetup {
    pub fn generate() -> ServerSetup {
        let (public_key, secret_key) = mldsa::keygen();
        let (fake_client_key, mut dk) = mlkem::keygen();
        zeroize::wipe(&mut dk);
        ServerSetup { oprf_seed: rng::bytes(), public_key, secret_key, fake_client_key }
    }
}

#[derive(Clone, Copy, Default)]
pub struct Identities<'a> {
    pub server: Option<&'a [u8]>,
    pub client: Option<&'a [u8]>,
}

#[derive(Clone)]
pub struct RegistrationRecord {
    pub client_public_key: [u8; mlkem::EK_LEN],
    pub masking_key: [u8; 64],
    pub envelope: Envelope,
}

impl RegistrationRecord {
    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::new(tag::REGISTRATION_RECORD)
            .bytes(&self.client_public_key)
            .bytes(&self.masking_key)
            .bytes(&self.envelope.nonce)
            .bytes(&self.envelope.auth_tag)
            .finish()
    }

    pub fn from_bytes(b: &[u8]) -> Option<RegistrationRecord> {
        let mut r = Reader::new(b, tag::REGISTRATION_RECORD)?;
        let rec = RegistrationRecord {
            client_public_key: r.array()?,
            masking_key: r.array()?,
            envelope: Envelope { nonce: r.array()?, auth_tag: r.array()? },
        };
        r.end()?;
        mlkem::ek_is_valid(&rec.client_public_key).then_some(rec)
    }
}

/// A record for a credential id that is not registered (RFC 9807 section
/// 10.9). Answering with it makes KE2 for an unknown user look like KE2
/// for a real one: same sizes, a uniform-looking masked response, and the
/// login simply fails. Masking key and envelope come from the OPRF seed, so
/// repeated probes for one id see one consistent record. All fake records
/// share one client key: KE2 only carries a ciphertext to it, and ML-KEM
/// ciphertexts do not reveal which key they were made for.
pub fn fake_record(setup: &ServerSetup, credential_id: &[u8]) -> RegistrationRecord {
    let prk = Secret(hkdf::extract(b"opaque-lattice/fake-record/v1", &setup.oprf_seed));
    let mut seed = hkdf::expand(&prk[..], credential_id, 64 + NONCE_LEN + 64);
    let rec = RegistrationRecord {
        client_public_key: setup.fake_client_key,
        masking_key: seed[..64].try_into().unwrap(),
        envelope: Envelope { nonce: seed[64..64 + NONCE_LEN].try_into().unwrap(), auth_tag: seed[64 + NONCE_LEN..].try_into().unwrap() },
    };
    zeroize::wipe(&mut seed);
    rec
}

// ---------------- registration ----------------

pub struct RegistrationState {
    oprf: gc_oprf::ClientState,
    ksf: KsfParams,
}

pub struct RegistrationRequest {
    pub oprf: gc_oprf::Request,
}

pub struct RegistrationResponse {
    pub oprf: gc_oprf::Response,
    pub server_public_key: [u8; mldsa::PK_LEN],
}

impl RegistrationRequest {
    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::new(tag::REGISTRATION_REQUEST).var(&self.oprf.to_bytes()).finish()
    }

    pub fn from_bytes(b: &[u8]) -> Option<RegistrationRequest> {
        let mut r = Reader::new(b, tag::REGISTRATION_REQUEST)?;
        let oprf = gc_oprf::Request::from_bytes(r.var()?)?;
        r.end()?;
        Some(RegistrationRequest { oprf })
    }
}

impl RegistrationResponse {
    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::new(tag::REGISTRATION_RESPONSE).var(&self.oprf.to_bytes()).bytes(&self.server_public_key).finish()
    }

    pub fn from_bytes(b: &[u8]) -> Option<RegistrationResponse> {
        let mut r = Reader::new(b, tag::REGISTRATION_RESPONSE)?;
        let oprf = gc_oprf::Response::from_bytes(r.var()?)?;
        let server_public_key = r.array()?;
        r.end()?;
        Some(RegistrationResponse { oprf, server_public_key })
    }
}

/// The OPRF input, stretched before the OPRF (see `ksf::pre_stretch`).
fn oprf_input(password: &[u8], credential_id: &[u8], ksf: KsfParams) -> Secret<64> {
    Secret(ksf::pre_stretch(password, credential_id, ksf))
}

/// `ksf` fixes the Argon2id cost for both stretching steps, and must be the
/// same at login.
pub fn registration_start(password: &[u8], credential_id: &[u8], ksf: KsfParams) -> (RegistrationState, RegistrationRequest) {
    let (oprf, req) = gc_oprf::blind(&oprf_input(password, credential_id, ksf)[..]);
    (RegistrationState { oprf, ksf }, RegistrationRequest { oprf: req })
}

pub fn registration_respond(setup: &ServerSetup, req: &RegistrationRequest, credential_id: &[u8]) -> Option<RegistrationResponse> {
    let key = gc_oprf::derive_key(&setup.oprf_seed, credential_id);
    Some(RegistrationResponse { oprf: gc_oprf::evaluate(&key, &req.oprf)?, server_public_key: setup.public_key })
}

/// Returns the record to upload and the export key.
pub fn registration_finish(state: RegistrationState, resp: &RegistrationResponse, ids: Identities) -> Option<(RegistrationRecord, [u8; 64])> {
    let rwd = Secret(ksf::harden(&gc_oprf::finalize(state.oprf, &resp.oprf)?, state.ksf));
    let (envelope, keys) = envelope::store(&rwd, &resp.server_public_key, ids.server, ids.client);
    let record = RegistrationRecord { client_public_key: keys.public, masking_key: envelope::masking_key(&rwd), envelope };
    Some((record, keys.export_key))
}

// ---------------- login ----------------

pub struct KE1 {
    pub oprf: gc_oprf::Request,
    pub client_nonce: [u8; NONCE_LEN],
    pub client_ephemeral: [u8; mlkem::EK_LEN],
}

pub struct KE2 {
    pub oprf: gc_oprf::Response,
    pub masking_nonce: [u8; NONCE_LEN],
    pub masked_response: Vec<u8>,
    pub server_nonce: [u8; NONCE_LEN],
    pub ct_ephemeral: [u8; mlkem::CT_LEN],
    pub ct_static: [u8; mlkem::CT_LEN],
    pub server_mac: [u8; 64],
    pub signature: [u8; mldsa::SIG_LEN],
}

pub struct KE3 {
    pub client_mac: [u8; 64],
}

impl KE1 {
    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::new(tag::KE1).var(&self.oprf.to_bytes()).bytes(&self.client_nonce).bytes(&self.client_ephemeral).finish()
    }

    pub fn from_bytes(b: &[u8]) -> Option<KE1> {
        let mut r = Reader::new(b, tag::KE1)?;
        let ke1 = KE1 { oprf: gc_oprf::Request::from_bytes(r.var()?)?, client_nonce: r.array()?, client_ephemeral: r.array()? };
        r.end()?;
        Some(ke1)
    }
}

impl KE2 {
    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::new(tag::KE2)
            .var(&self.oprf.to_bytes())
            .bytes(&self.masking_nonce)
            .var(&self.masked_response)
            .bytes(&self.server_nonce)
            .bytes(&self.ct_ephemeral)
            .bytes(&self.ct_static)
            .bytes(&self.server_mac)
            .bytes(&self.signature)
            .finish()
    }

    pub fn from_bytes(b: &[u8]) -> Option<KE2> {
        let mut r = Reader::new(b, tag::KE2)?;
        let ke2 = KE2 {
            oprf: gc_oprf::Response::from_bytes(r.var()?)?,
            masking_nonce: r.array()?,
            masked_response: r.var()?.to_vec(),
            server_nonce: r.array()?,
            ct_ephemeral: r.array()?,
            ct_static: r.array()?,
            server_mac: r.array()?,
            signature: r.array()?,
        };
        r.end()?;
        Some(ke2)
    }
}

impl KE3 {
    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::new(tag::KE3).bytes(&self.client_mac).finish()
    }

    pub fn from_bytes(b: &[u8]) -> Option<KE3> {
        let mut r = Reader::new(b, tag::KE3)?;
        let ke3 = KE3 { client_mac: r.array()? };
        r.end()?;
        Some(ke3)
    }
}

pub struct ClientLoginState {
    oprf: gc_oprf::ClientState,
    ksf: KsfParams,
    oprf_request: [u8; 32],
    client_nonce: [u8; NONCE_LEN],
    ephemeral_ek: [u8; mlkem::EK_LEN],
    ephemeral_dk: Secret<{ mlkem::DK_LEN }>,
}

pub struct ServerLoginState {
    expected_client_mac: [u8; 64],
    session_key: [u8; 64],
}

impl Drop for ServerLoginState {
    fn drop(&mut self) {
        zeroize::wipe(&mut self.expected_client_mac);
        zeroize::wipe(&mut self.session_key);
    }
}

pub struct Keys {
    pub session_key: [u8; 64],
    pub server_mac: [u8; 64],
    pub client_mac: [u8; 64],
}

impl Drop for Keys {
    fn drop(&mut self) {
        zeroize::wipe(&mut self.session_key);
        zeroize::wipe(&mut self.server_mac);
        zeroize::wipe(&mut self.client_mac);
    }
}

fn lp(s: &mut keccak::Sponge, bytes: &[u8]) {
    s.absorb(&(bytes.len() as u32).to_be_bytes());
    s.absorb(bytes);
}

/// Hash of everything both sides saw, including both identities.
#[allow(clippy::too_many_arguments)]
pub fn transcript(
    server_pk: &[u8],
    client_pk: &[u8],
    ids: Identities,
    oprf_request: &[u8; 32],
    client_nonce: &[u8],
    client_ephemeral: &[u8],
    oprf_response: &[u8; 32],
    masking_nonce: &[u8],
    masked_response: &[u8],
    server_nonce: &[u8],
    ct_ephemeral: &[u8],
    ct_static: &[u8],
) -> [u8; 64] {
    let mut s = keccak::Sponge::sha3_512();
    lp(&mut s, CONTEXT);
    lp(&mut s, ids.client.unwrap_or(client_pk));
    lp(&mut s, ids.server.unwrap_or(server_pk));
    for part in [&oprf_request[..], client_nonce, client_ephemeral, &oprf_response[..], masking_nonce, masked_response, server_nonce, ct_ephemeral, ct_static] {
        lp(&mut s, part);
    }
    let mut out = [0u8; 64];
    s.squeeze(&mut out);
    out
}

pub fn derive_keys(ss_ephemeral: &[u8; 32], ss_static: &[u8; 32], th: &[u8; 64]) -> Keys {
    let mut ikm = ss_ephemeral.to_vec();
    ikm.extend_from_slice(ss_static);
    let prk = Secret(hkdf::extract(th, &ikm));
    zeroize::wipe(&mut ikm);
    let get = |label: &[u8]| -> [u8; 64] {
        let mut info = label.to_vec();
        info.extend_from_slice(th);
        hkdf::expand(&prk[..], &info, 64).try_into().unwrap()
    };
    Keys { session_key: get(b"SessionKey"), server_mac: get(b"ServerMAC"), client_mac: get(b"ClientMAC") }
}

fn client_mac_input(th: &[u8; 64], server_mac: &[u8; 64]) -> Vec<u8> {
    let mut v = th.to_vec();
    v.extend_from_slice(server_mac);
    v
}

pub fn login_start(password: &[u8], credential_id: &[u8], ksf: KsfParams) -> (ClientLoginState, KE1) {
    let (oprf, req) = gc_oprf::blind(&oprf_input(password, credential_id, ksf)[..]);
    let (ephemeral_ek, ephemeral_dk) = mlkem::keygen();
    let client_nonce: [u8; NONCE_LEN] = rng::bytes();
    let state = ClientLoginState { oprf, ksf, oprf_request: req.digest(), client_nonce, ephemeral_ek, ephemeral_dk: Secret(ephemeral_dk) };
    (state, KE1 { oprf: req, client_nonce, client_ephemeral: ephemeral_ek })
}

/// `None` if KE1 is malformed.
pub fn login_respond(setup: &ServerSetup, record: &RegistrationRecord, credential_id: &[u8], ke1: &KE1, ids: Identities) -> Option<(ServerLoginState, KE2)> {
    let key = gc_oprf::derive_key(&setup.oprf_seed, credential_id);
    let oprf = gc_oprf::evaluate(&key, &ke1.oprf)?;

    let masking_nonce: [u8; NONCE_LEN] = rng::bytes();
    let mut plain = setup.public_key.to_vec();
    plain.extend_from_slice(&record.envelope.nonce);
    plain.extend_from_slice(&record.envelope.auth_tag);
    let masked_response = envelope::mask(&record.masking_key, &masking_nonce, &plain);

    let (ct_ephemeral, ss_e) = mlkem::encaps(&ke1.client_ephemeral)?;
    let (ct_static, ss_s) = mlkem::encaps(&record.client_public_key)?;
    let (ss_e, ss_s) = (Secret(ss_e), Secret(ss_s));
    let server_nonce: [u8; NONCE_LEN] = rng::bytes();

    let th = transcript(&setup.public_key, &record.client_public_key, ids, &ke1.oprf.digest(), &ke1.client_nonce, &ke1.client_ephemeral, &oprf.digest(), &masking_nonce, &masked_response, &server_nonce, &ct_ephemeral, &ct_static);
    let keys = derive_keys(&ss_e, &ss_s, &th);
    let server_mac = hmac::hmac_sha512(&keys.server_mac, &th);
    let signature = mldsa::sign(&setup.secret_key, &client_mac_input(&th, &server_mac), SIG_CONTEXT);
    let expected_client_mac = hmac::hmac_sha512(&keys.client_mac, &client_mac_input(&th, &server_mac));

    let ke2 = KE2 { oprf, masking_nonce, masked_response, server_nonce, ct_ephemeral, ct_static, server_mac, signature };
    Some((ServerLoginState { expected_client_mac, session_key: keys.session_key }, ke2))
}

pub struct ClientLoginResult {
    pub session_key: [u8; 64],
    pub export_key: [u8; 64],
    pub server_public_key: [u8; mldsa::PK_LEN],
}

impl Drop for ClientLoginResult {
    fn drop(&mut self) {
        zeroize::wipe(&mut self.session_key);
        zeroize::wipe(&mut self.export_key);
    }
}

/// `None` on a wrong password or any tampering.
pub fn login_finish(state: ClientLoginState, ke2: &KE2, ids: Identities) -> Option<(KE3, ClientLoginResult)> {
    let oprf_response = ke2.oprf.digest();
    let rwd = Secret(ksf::harden(&gc_oprf::finalize(state.oprf, &ke2.oprf)?, state.ksf));
    if ke2.masked_response.len() != MASKED_LEN {
        return None;
    }
    let plain = envelope::mask(&Secret(envelope::masking_key(&rwd)), &ke2.masking_nonce, &ke2.masked_response);
    let server_pk: [u8; mldsa::PK_LEN] = plain[..mldsa::PK_LEN].try_into().unwrap();
    let env = Envelope {
        nonce: plain[mldsa::PK_LEN..mldsa::PK_LEN + NONCE_LEN].try_into().unwrap(),
        auth_tag: plain[mldsa::PK_LEN + NONCE_LEN..].try_into().unwrap(),
    };
    let client = envelope::recover(&rwd, &server_pk, &env, ids.server, ids.client)?;

    let th = transcript(&server_pk, &client.public, ids, &state.oprf_request, &state.client_nonce, &state.ephemeral_ek, &oprf_response, &ke2.masking_nonce, &ke2.masked_response, &ke2.server_nonce, &ke2.ct_ephemeral, &ke2.ct_static);
    if !mldsa::verify(&server_pk, &client_mac_input(&th, &ke2.server_mac), SIG_CONTEXT, &ke2.signature) {
        return None;
    }
    let ss_e = Secret(mlkem::decaps(&state.ephemeral_dk, &ke2.ct_ephemeral));
    let ss_s = Secret(mlkem::decaps(&client.private, &ke2.ct_static));
    let keys = derive_keys(&ss_e, &ss_s, &th);
    if !hmac::ct_eq(&hmac::hmac_sha512(&keys.server_mac, &th), &ke2.server_mac) {
        return None;
    }
    let client_mac = hmac::hmac_sha512(&keys.client_mac, &client_mac_input(&th, &ke2.server_mac));
    Some((KE3 { client_mac }, ClientLoginResult { session_key: keys.session_key, export_key: client.export_key, server_public_key: server_pk }))
}

pub fn login_finish_server(state: ServerLoginState, ke3: &KE3) -> Option<[u8; 64]> {
    if hmac::ct_eq(&state.expected_client_mac, &ke3.client_mac) { Some(state.session_key) } else { None }
}
