//! Attacks that are expected to succeed, in the style of the earlier Rust
//! implementation's `cryptanalysis` module: each test asserts that the attack
//! works.

use crate::{hmac, mlkem, opaque, pool};

/// A malicious Pool client recovers the server's key from four queries.
///
/// Each query sets limb `j`'s vector to `sum_{k<8} DELTA * 2^k * e_{8j+k+off}`,
/// so `floor(<a_j, sk> / DELTA) = sum_k 2^k sk_{8j+k+off}`, which is below
/// `P`: every limb returns eight key bits exactly, 128 bits per query.
pub fn pool_key_extraction(
    client: &mut pool::ClientPairing,
    server_key: &pool::ServerKey,
    server: &mut pool::ServerPairing,
) -> (pool::ServerKey, usize) {
    let mut sk = vec![false; pool::N];
    let mut queries = 0;
    let mut offset = 0;
    while offset < pool::N {
        let mut a = vec![0u32; pool::N * pool::LIMBS];
        for j in 0..pool::LIMBS {
            for k in 0..8 {
                let i = offset + 8 * j + k;
                if i < pool::N {
                    a[j * pool::N + i] = pool::DELTA << k;
                }
            }
        }
        let (cpre, spre, _) = pool::preprocess();
        let (st, req) = pool::request_vectors(client, cpre, &a);
        let resp = pool::blind_eval(server_key, server, spre, &req).expect("server answers");
        let z = pool::finalize(st, &resp);
        queries += 1;
        for j in 0..pool::LIMBS {
            for k in 0..8 {
                let i = offset + 8 * j + k;
                if i < pool::N {
                    sk[i] = (z[j] >> k) & 1 == 1;
                }
            }
        }
        offset += 8 * pool::LIMBS;
    }
    (pool::ServerKey { sk }, queries)
}

/// The bypass that worked against the earlier Rust implementation's login: send KE1 with
/// a wrong password and an attacker-owned ephemeral key, decapsulate KE2's
/// ciphertext and compute the client MAC. Here the session keys also need
/// the shared secret encapsulated to the client's static key, which only the
/// password unlocks. The attacker is given everything public, plus the
/// record's client public key. Returns whether the server accepted.
pub fn original_login_bypass(setup: &opaque::ServerSetup, record: &opaque::RegistrationRecord, credential_id: &[u8]) -> bool {
    let (_, ke1) = opaque::login_start(b"attacker does not know the password");
    let (eph_ek, eph_dk) = mlkem::keygen();
    let ke1 = opaque::KE1 { client_ephemeral: eph_ek, ..ke1 };
    let Some((server_state, ke2)) = opaque::login_respond(setup, record, credential_id, &ke1, opaque::Identities::default()) else {
        return false;
    };
    let ss_e = mlkem::decaps(&eph_dk, &ke2.ct_ephemeral);
    let th = opaque::transcript(&setup.public_key, &record.client_public_key, opaque::Identities::default(), &ke1.oprf.digest(), &ke1.client_nonce, &eph_ek, &ke2.oprf.digest(), &ke2.masking_nonce, &ke2.masked_response, &ke2.server_nonce, &ke2.ct_ephemeral, &ke2.ct_static);
    // The attacker cannot decapsulate `ct_static`; its best guess is the
    // implicit-rejection value under its own key.
    let ss_s = mlkem::decaps(&eph_dk, &ke2.ct_static);
    let keys = opaque::derive_keys(&ss_e, &ss_s, &th);
    let mut input = th.to_vec();
    input.extend_from_slice(&ke2.server_mac);
    let ke3 = opaque::KE3 { client_mac: hmac::hmac_sha512(&keys.client_mac, &input) };
    opaque::login_finish_server(server_state, &ke3).is_some()
}
