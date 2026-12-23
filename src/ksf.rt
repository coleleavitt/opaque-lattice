//! Key stretching (RFC 9807 section 3.1): Argon2id applied to the OPRF
//! output, folded back in with the unstretched value.
//!
//! `randomized_password = Extract("", oprf_output || Stretch(oprf_output))`
//!
//! Stretching after the OPRF slows the adversary OPAQUE models: one who has
//! stolen the server's record and OPRF key and grinds passwords offline.

use crate::{argon2, hkdf, keccak};

const KSF_SALT: &[u8] = b"OPAQUE-Lattice-KSF-Argon2id-v1";
const PRE_SALT_LABEL: &[u8] = b"opaque-lattice/ksf-pre/v1";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KsfParams {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KsfParams {
    /// OWASP baseline: 19 MiB, 2 passes, 1 lane.
    pub const fn owasp_baseline() -> KsfParams {
        KsfParams { m_cost: 19 * 1024, t_cost: 2, p_cost: 1 }
    }

    /// 64 MiB, 3 passes, 4 lanes.
    pub const fn hardened() -> KsfParams {
        KsfParams { m_cost: 64 * 1024, t_cost: 3, p_cost: 4 }
    }

    /// No real resistance to offline search; for tests only.
    pub const fn insecure_for_testing() -> KsfParams {
        KsfParams { m_cost: 64, t_cost: 1, p_cost: 1 }
    }
}

pub fn stretch(msg: &[u8], params: KsfParams) -> [u8; 64] {
    argon2::argon2id(msg, KSF_SALT, params.m_cost, params.t_cost, params.p_cost, 64).try_into().unwrap()
}

pub fn harden(oprf_output: &[u8], params: KsfParams) -> [u8; 64] {
    let mut ikm = oprf_output.to_vec();
    ikm.extend_from_slice(&stretch(oprf_output, params));
    hkdf::extract(&[], &ikm)
}

/// Stretching *before* the OPRF, salted with the credential id.
///
/// A malicious server that holds the record can garble a circuit that is
/// correct only when the OPRF input lies in a set of its choice, and learn
/// from each login whether it does. Without this step the input is a plain
/// hash of the password, so sorting a dictionary into such sets costs one
/// hash per word and about log2(dictionary) logins find the password,
/// skipping the post-OPRF stretching entirely (`attacks::predicate_garbling`).
/// With it, sorting costs one Argon2id per word, the same as the offline
/// attack OPAQUE already concedes to that server. The salt is public, so
/// that work can be done before a compromise.
pub fn pre_stretch(password: &[u8], credential_id: &[u8], params: KsfParams) -> [u8; 64] {
    let mut s = keccak::Sponge::sha3_256();
    s.absorb(PRE_SALT_LABEL);
    s.absorb(&(credential_id.len() as u64).to_be_bytes());
    s.absorb(credential_id);
    let mut salt = [0u8; 32];
    s.squeeze(&mut salt);
    argon2::argon2id(password, &salt, params.m_cost, params.t_cost, params.p_cost, 64).try_into().unwrap()
}
