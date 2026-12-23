//! Key stretching (RFC 9807 section 3.1): Argon2id applied to the OPRF
//! output, folded back in with the unstretched value.
//!
//! `randomized_password = Extract("", oprf_output || Stretch(oprf_output))`
//!
//! Stretching after the OPRF slows the adversary OPAQUE models: one who has
//! stolen the server's record and OPRF key and grinds passwords offline.

use crate::{argon2, hkdf};

const KSF_SALT: &[u8] = b"OPAQUE-Lattice-KSF-Argon2id-v1";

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
