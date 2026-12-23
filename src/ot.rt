//! 1-of-2 oblivious transfer from ML-KEM-768 (Masny and Rindal, "Endemic
//! Oblivious Transfer", CCS 2019, instantiated with Kyber as "KyberOT"),
//! and 1-of-N OT from log2(N) of them (Naor and Pinkas).
//!
//! For choice bit `b` the receiver makes a real key pair `pk_b`, picks a
//! uniform key `r_{1-b}` and sends `(r_0, r_1)` with `r_b = pk_b - H(r_{1-b})`.
//! The sender sets `pk_j = r_j + H(r_{1-j})` for both `j`, encapsulates to each
//! and pads message `j` with a key derived from that shared secret. The
//! receiver knows a secret key for `pk_b` only: a key for both would need
//! `H` to be programmable. ML-KEM public keys are pseudorandom (MLWE), so
//! `(r_0, r_1)` reveals nothing about `b`.
//!
//! The sender picks the matrix seed `rho` and the session id, so the receiver
//! cannot choose the matrix. `H` binds the session id and the OT's index, so
//! keys cannot be moved between instances.

use crate::wire::{Reader, Writer, tag};
use crate::{keccak, mlkem, rng, zeroize};
use mlkem::{CT_LEN, DK_LEN, EK_LEN};

#[derive(Clone)]
pub struct Setup {
    pub sid: [u8; 32],
    pub rho: [u8; 32],
}

impl Setup {
    pub fn new() -> Setup {
        Setup { sid: rng::bytes(), rho: rng::bytes() }
    }
}

pub struct Request {
    pub keys: Vec<[[u8; EK_LEN]; 2]>,
}

pub struct Response {
    pub cts: Vec<[[u8; CT_LEN]; 2]>,
    pub pads: Vec<[Vec<u8>; 2]>,
}

pub struct ReceiverState {
    choices: Vec<bool>,
    dks: Vec<[u8; DK_LEN]>,
    sid: [u8; 32],
}

impl Drop for ReceiverState {
    fn drop(&mut self) {
        zeroize::wipe(&mut self.choices);
        for dk in self.dks.iter_mut() {
            zeroize::wipe(dk);
        }
    }
}

impl Request {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new(tag::OT_REQUEST);
        w.u32(self.keys.len() as u32);
        for k in &self.keys {
            w.bytes(&k[0]).bytes(&k[1]);
        }
        w.finish()
    }

    pub fn from_bytes(b: &[u8]) -> Option<Request> {
        let mut r = Reader::new(b, tag::OT_REQUEST)?;
        let n = r.count(2 * EK_LEN)?;
        let mut keys = Vec::with_capacity(n);
        for _ in 0..n {
            keys.push([r.array()?, r.array()?]);
        }
        r.end()?;
        Some(Request { keys })
    }
}

impl Response {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new(tag::OT_RESPONSE);
        w.u32(self.cts.len() as u32);
        for i in 0..self.cts.len() {
            w.bytes(&self.cts[i][0]).bytes(&self.cts[i][1]).var(&self.pads[i][0]).var(&self.pads[i][1]);
        }
        w.finish()
    }

    pub fn from_bytes(b: &[u8]) -> Option<Response> {
        let mut r = Reader::new(b, tag::OT_RESPONSE)?;
        let n = r.count(2 * CT_LEN + 8)?;
        let mut cts = Vec::with_capacity(n);
        let mut pads = Vec::with_capacity(n);
        for _ in 0..n {
            cts.push([r.array()?, r.array()?]);
            pads.push([r.var()?.to_vec(), r.var()?.to_vec()]);
        }
        r.end()?;
        Some(Response { cts, pads })
    }
}

fn hash_key(setup_sid: &[u8; 32], index: usize, r: &[u8; EK_LEN], rho: &[u8; 32]) -> [u8; EK_LEN] {
    let mut seed = Vec::with_capacity(32 + 8 + EK_LEN);
    seed.extend_from_slice(setup_sid);
    seed.extend_from_slice(&(index as u64).to_le_bytes());
    seed.extend_from_slice(r);
    mlkem::ek_hash_to_key(&seed, rho)
}

fn pad(sid: &[u8; 32], index: usize, j: u8, ss: &[u8; 32], ct: &[u8; CT_LEN], len: usize) -> Vec<u8> {
    let mut s = keccak::Sponge::shake256();
    s.absorb(b"opaque-lattice/ot/pad/v1");
    s.absorb(sid);
    s.absorb(&(index as u64).to_le_bytes());
    s.absorb(&[j]);
    s.absorb(ss);
    s.absorb(ct);
    let mut out = vec![0u8; len];
    s.squeeze(&mut out);
    out
}

/// `a` if `bit`, else `b`, by masking: no branch or index on `bit`.
fn select(bit: bool, a: &[u8], b: &[u8]) -> Vec<u8> {
    let mask = (bit as u8).wrapping_neg();
    a.iter().zip(b.iter()).map(|(x, y)| (x & mask) | (y & !mask)).collect()
}

pub fn receiver_request(setup: &Setup, choices: &[bool]) -> (ReceiverState, Request) {
    let mut keys = Vec::with_capacity(choices.len());
    let mut dks = Vec::with_capacity(choices.len());
    for (i, &b) in choices.iter().enumerate() {
        let (pk, dk) = mlkem::keygen_with_rho(&rng::bytes(), &setup.rho, &rng::bytes());
        let other = mlkem::ek_random(&setup.rho);
        let mine = mlkem::ek_sub(&pk, &hash_key(&setup.sid, i, &other, &setup.rho));
        let first: [u8; EK_LEN] = select(b, &other, &mine).try_into().unwrap();
        let second: [u8; EK_LEN] = select(b, &mine, &other).try_into().unwrap();
        keys.push([first, second]);
        dks.push(dk);
    }
    (ReceiverState { choices: choices.to_vec(), dks, sid: setup.sid }, Request { keys })
}

/// `None` if the request is malformed (wrong count or an invalid key).
pub fn sender_respond(setup: &Setup, req: &Request, messages: &[[Vec<u8>; 2]]) -> Option<Response> {
    if req.keys.len() != messages.len() {
        return None;
    }
    let mut cts = Vec::with_capacity(messages.len());
    let mut pads = Vec::with_capacity(messages.len());
    for (i, (r, m)) in req.keys.iter().zip(messages.iter()).enumerate() {
        if !mlkem::ek_is_valid(&r[0]) || !mlkem::ek_is_valid(&r[1]) || r[0][EK_LEN - 32..] != setup.rho || r[1][EK_LEN - 32..] != setup.rho {
            return None;
        }
        let pk0 = mlkem::ek_add(&r[0], &hash_key(&setup.sid, i, &r[1], &setup.rho));
        let pk1 = mlkem::ek_add(&r[1], &hash_key(&setup.sid, i, &r[0], &setup.rho));
        let (c0, s0) = mlkem::encaps(&pk0)?;
        let (c1, s1) = mlkem::encaps(&pk1)?;
        let mut e0 = pad(&setup.sid, i, 0, &s0, &c0, m[0].len());
        let mut e1 = pad(&setup.sid, i, 1, &s1, &c1, m[1].len());
        for k in 0..e0.len() {
            e0[k] ^= m[0][k];
        }
        for k in 0..e1.len() {
            e1[k] ^= m[1][k];
        }
        cts.push([c0, c1]);
        pads.push([e0, e1]);
    }
    Some(Response { cts, pads })
}

pub fn receiver_finish(state: ReceiverState, resp: &Response) -> Option<Vec<Vec<u8>>> {
    if resp.cts.len() != state.choices.len() || resp.pads.len() != state.choices.len() {
        return None;
    }
    let mut out = Vec::with_capacity(state.choices.len());
    for i in 0..state.choices.len() {
        if resp.pads[i][0].len() != resp.pads[i][1].len() {
            return None;
        }
        let b = state.choices[i];
        let ct: [u8; CT_LEN] = select(b, &resp.cts[i][1], &resp.cts[i][0]).try_into().unwrap();
        let padded = select(b, &resp.pads[i][1], &resp.pads[i][0]);
        let ss = zeroize::Secret(mlkem::decaps(&state.dks[i], &ct));
        let mut m = pad(&state.sid, i, b as u8, &ss, &ct, padded.len());
        for k in 0..m.len() {
            m[k] ^= padded[k];
        }
        out.push(m);
    }
    Some(out)
}

/// One whole batch in memory, for tests and for callers that play both
/// roles. Returns the receiver's messages.
pub fn run_local(choices: &[bool], messages: &[[Vec<u8>; 2]]) -> Vec<Vec<u8>> {
    let setup = Setup::new();
    let (state, req) = receiver_request(&setup, choices);
    let resp = sender_respond(&setup, &req, messages).expect("valid request");
    receiver_finish(state, &resp).expect("valid response")
}

// ---- 1-of-N from log2(N) 1-of-2 OTs of 32-byte keys ----

fn n_mask(key: &[u8], x: usize, j: usize, len: usize) -> Vec<u8> {
    let mut s = keccak::Sponge::shake256();
    s.absorb(b"opaque-lattice/ot/1-of-n/v1");
    s.absorb(key);
    s.absorb(&(x as u64).to_le_bytes());
    s.absorb(&(j as u64).to_le_bytes());
    let mut out = vec![0u8; len];
    s.squeeze(&mut out);
    out
}

/// The sender's side: the key pairs to transfer with 1-of-2 OT, and the
/// table it sends in the clear. `messages.len()` must be a power of two.
pub fn n_sender_prepare(messages: &[Vec<u8>]) -> (Vec<[Vec<u8>; 2]>, Vec<Vec<u8>>) {
    let n = messages.len();
    assert!(n >= 2 && n & (n - 1) == 0);
    let bits = n.trailing_zeros() as usize;
    let mut keys = Vec::with_capacity(bits);
    for _ in 0..bits {
        keys.push([rng::bytes::<32>().to_vec(), rng::bytes::<32>().to_vec()]);
    }
    let mut table = Vec::with_capacity(n);
    for x in 0..n {
        let mut e = messages[x].clone();
        for j in 0..bits {
            let m = n_mask(&keys[j][(x >> j) & 1], x, j, e.len());
            for k in 0..e.len() {
                e[k] ^= m[k];
            }
        }
        table.push(e);
    }
    (keys, table)
}

pub fn n_choices(x: usize, bits: usize) -> Vec<bool> {
    let mut c = Vec::with_capacity(bits);
    for j in 0..bits {
        c.push((x >> j) & 1 == 1);
    }
    c
}

pub fn n_receiver_open(x: usize, keys: &[Vec<u8>], table: &[Vec<u8>]) -> Vec<u8> {
    let mut e = table[x].clone();
    for j in 0..keys.len() {
        let m = n_mask(&keys[j], x, j, e.len());
        for k in 0..e.len() {
            e[k] ^= m[k];
        }
    }
    e
}
