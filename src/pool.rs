//! Pool: an OT-based OPRF from Learning With Rounding (Davidson, Deo and
//! Tremblay Thibault, ACM CCS 2025, eprint 2025/1816).
//!
//! PRF: `F_sk(t, x) = floor(<H(t, x, j), sk> / DELTA) mod P` for each output
//! limb `j`, with `sk` in `{0,1}^N` and `H` a random oracle into `Z_Q^N`. The
//! parameters are the paper's 128-bit set: `N = 482`, `Q = 2^12`, `P = 2^8`,
//! so `DELTA = Q / P = 16`. Sixteen limbs give 128 output bits. Rounding is
//! by flooring, as in the authors' implementation.
//!
//! # Protocol (Figures 3 and 4 of the paper)
//!
//! - **Pairing**, once per client and server: N 1-of-2 OTs with the server as
//!   receiver. Its choice bits `b_i` are random and fixed, so instead of
//!   `N * tau` random OTs we transfer one 32-byte seed per position and expand
//!   it with SHAKE128 by (counter, limb). The server then sends
//!   `bbar_i = b_i XOR sk_i`, which is uniform because `b_i` is.
//! - **Preprocessing**, once per evaluation and independent of the input:
//!   one random 1-of-DELTA OT per limb with the server as sender. Its choice
//!   must be fresh each time: with a fixed choice, the server would learn
//!   `<a1 - a2, sk> mod DELTA` across two queries and could link them.
//! - **Online**: the client sends `N` masked elements of `Z_Q` and a 4-bit
//!   correction per limb, and the server answers with `DELTA` elements of
//!   `Z_P` per limb, of which the client can unmask exactly one.
//!
//! # Security: semi-honest only
//!
//! The paper proves security against semi-honest clients and servers. A
//! **malicious client is not bound to `a = H(t, x)`**: it can choose `a`
//! freely, and with `a = sum_k DELTA * 2^k * e_{i_k}` each limb returns eight
//! key bits. Four queries recover the whole key (`attacks::pool_key_extraction`).
//! That is fatal for an aPAKE, where anyone may ask for a login, so the
//! protocol in this crate uses the garbled-circuit OPRF instead. Pool remains
//! useful where clients are semi-honest, such as private set intersection.

use crate::wire::{Reader, Writer, tag};
use crate::{keccak, ot, rng, zeroize};

pub const N: usize = 482;
pub const Q: u32 = 1 << 12;
pub const P: u32 = 1 << 8;
pub const DELTA: u32 = Q / P;
pub const LIMBS: usize = 16;

#[derive(Clone)]
pub struct ServerKey {
    pub sk: Vec<bool>,
}

impl Drop for ServerKey {
    fn drop(&mut self) {
        zeroize::wipe(&mut self.sk);
    }
}

impl ServerKey {
    pub fn generate() -> ServerKey {
        let mut bytes = [0u8; N];
        rng::fill(&mut bytes);
        ServerKey { sk: bytes.iter().map(|b| b & 1 == 1).collect() }
    }
}

/// `H(t, x)`: `LIMBS` vectors of `N` elements of `Z_Q`, limb-major.
pub fn hash_to_vectors(t: &[u8], x: &[u8]) -> Vec<u32> {
    let mut s = keccak::Sponge::shake256();
    s.absorb(b"opaque-lattice/pool/H/v1");
    s.absorb(&(t.len() as u64).to_le_bytes());
    s.absorb(t);
    s.absorb(&(x.len() as u64).to_le_bytes());
    s.absorb(x);
    let mut buf = vec![0u8; 2 * N * LIMBS];
    s.squeeze(&mut buf);
    (0..N * LIMBS).map(|k| (buf[2 * k] as u32 | (buf[2 * k + 1] as u32) << 8) % Q).collect()
}

/// The PRF itself, with the key in the clear.
pub fn eval(key: &ServerKey, t: &[u8], x: &[u8]) -> [u8; LIMBS] {
    eval_vectors(key, &hash_to_vectors(t, x))
}

pub fn eval_vectors(key: &ServerKey, a: &[u32]) -> [u8; LIMBS] {
    let mut out = [0u8; LIMBS];
    for j in 0..LIMBS {
        let mut acc = 0u32;
        for i in 0..N {
            acc += a[j * N + i] * key.sk[i] as u32;
        }
        out[j] = ((acc % Q) / DELTA) as u8;
    }
    out
}

/// The random OT value `r_{c,i}` for every limb of evaluation `ctr`.
fn rot_values(seed: &[u8; 32], ctr: u64) -> [u32; LIMBS] {
    let mut s = keccak::Sponge::shake128();
    s.absorb(b"opaque-lattice/pool/rot/v1");
    s.absorb(seed);
    s.absorb(&ctr.to_le_bytes());
    let mut buf = [0u8; 2 * LIMBS];
    s.squeeze(&mut buf);
    let mut out = [0u32; LIMBS];
    for j in 0..LIMBS {
        out[j] = (buf[2 * j] as u32 | (buf[2 * j + 1] as u32) << 8) % Q;
    }
    out
}

// ---------------- pairing ----------------

pub struct ClientPairing {
    seeds: Vec<[[u8; 32]; 2]>,
    bbar: Vec<bool>,
    ctr: u64,
}

pub struct ServerPairing {
    b: Vec<bool>,
    seeds: Vec<[u8; 32]>,
    ctr: u64,
}

impl Drop for ClientPairing {
    fn drop(&mut self) {
        for s in self.seeds.iter_mut() {
            zeroize::wipe(&mut s[0]);
            zeroize::wipe(&mut s[1]);
        }
        zeroize::wipe(&mut self.bbar);
    }
}

impl Drop for ServerPairing {
    fn drop(&mut self) {
        zeroize::wipe(&mut self.b);
        for s in self.seeds.iter_mut() {
            zeroize::wipe(s);
        }
    }
}

/// Runs the N base OTs and the `bbar` message. Both roles are played here,
/// with every message passing through the real OT code; the wire sizes are
/// returned so callers can report them.
pub fn pair(key: &ServerKey) -> (ClientPairing, ServerPairing, usize) {
    let mut seeds = Vec::with_capacity(N);
    let mut msgs = Vec::with_capacity(N);
    for _ in 0..N {
        let s0: [u8; 32] = rng::bytes();
        let s1: [u8; 32] = rng::bytes();
        msgs.push([s0.to_vec(), s1.to_vec()]);
        seeds.push([s0, s1]);
    }
    let b: Vec<bool> = (0..N).map(|_| rng::below(2) == 1).collect();
    let setup = ot::Setup::new();
    let (st, req) = ot::receiver_request(&setup, &b);
    let resp = ot::sender_respond(&setup, &req, &msgs).expect("valid OT request");
    let wire = 64 + req.to_bytes().len() + resp.to_bytes().len() + N / 8 + 1;
    let got = ot::receiver_finish(st, &resp).expect("valid OT response");
    let server_seeds: Vec<[u8; 32]> = got.iter().map(|g| g.as_slice().try_into().unwrap()).collect();
    let bbar: Vec<bool> = (0..N).map(|i| b[i] ^ key.sk[i]).collect();
    (ClientPairing { seeds, bbar, ctr: 0 }, ServerPairing { b, seeds: server_seeds, ctr: 0 }, wire)
}

// ---------------- per-evaluation preprocessing ----------------

pub struct ClientPre {
    bprime: [u8; LIMBS],
    rprime: [u8; LIMBS],
}

pub struct ServerPre {
    rprime: [[u8; DELTA as usize]; LIMBS],
}

pub fn preprocess() -> (ClientPre, ServerPre, usize) {
    let mut rprime = [[0u8; DELTA as usize]; LIMBS];
    let mut bprime = [0u8; LIMBS];
    let mut key_msgs = Vec::new();
    let mut tables = Vec::new();
    let mut choices = Vec::new();
    let bits = DELTA.trailing_zeros() as usize;
    for j in 0..LIMBS {
        rng::fill(&mut rprime[j]);
        let entries: Vec<Vec<u8>> = (0..DELTA as usize).map(|k| vec![rprime[j][k]]).collect();
        let (keys, table) = ot::n_sender_prepare(&entries);
        key_msgs.extend(keys);
        tables.push(table);
        bprime[j] = rng::below(DELTA as u64) as u8;
        choices.extend(ot::n_choices(bprime[j] as usize, bits));
    }
    let setup = ot::Setup::new();
    let (st, req) = ot::receiver_request(&setup, &choices);
    let resp = ot::sender_respond(&setup, &req, &key_msgs).expect("valid OT request");
    let wire = 64 + req.to_bytes().len() + resp.to_bytes().len() + LIMBS * DELTA as usize;
    let keys = ot::receiver_finish(st, &resp).expect("valid OT response");
    let mut got = [0u8; LIMBS];
    for j in 0..LIMBS {
        got[j] = ot::n_receiver_open(bprime[j] as usize, &keys[j * bits..(j + 1) * bits], &tables[j])[0];
    }
    (ClientPre { bprime, rprime: got }, ServerPre { rprime }, wire)
}

// ---------------- online ----------------

pub struct Request {
    pub ctr: u64,
    pub e: Vec<u32>,
    pub bbar_prime: [u8; LIMBS],
}

impl Request {
    /// `ctr`, then the elements packed at 12 bits, then the corrections
    /// packed at 4 bits.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut packed = Vec::with_capacity(self.e.len() * 3 / 2 + 1);
        for pair in self.e.chunks(2) {
            let a = pair[0];
            let b = if pair.len() == 2 { pair[1] } else { 0 };
            packed.push(a as u8);
            packed.push((a >> 8) as u8 | (b << 4) as u8);
            packed.push((b >> 4) as u8);
        }
        let mut corr = [0u8; LIMBS / 2];
        for j in 0..LIMBS / 2 {
            corr[j] = self.bbar_prime[2 * j] | self.bbar_prime[2 * j + 1] << 4;
        }
        Writer::new(tag::POOL_REQUEST).u64(self.ctr).bytes(&packed).bytes(&corr).finish()
    }

    pub fn from_bytes(b: &[u8]) -> Option<Request> {
        let mut r = Reader::new(b, tag::POOL_REQUEST)?;
        let ctr = r.u64()?;
        let packed = r.take(N * LIMBS * 3 / 2)?;
        let corr = r.array::<{ LIMBS / 2 }>()?;
        r.end()?;
        let mut e = Vec::with_capacity(N * LIMBS);
        for c in packed.chunks(3) {
            e.push(c[0] as u32 | (c[1] as u32 & 15) << 8);
            e.push((c[1] >> 4) as u32 | (c[2] as u32) << 4);
        }
        let mut bbar_prime = [0u8; LIMBS];
        for j in 0..LIMBS / 2 {
            bbar_prime[2 * j] = corr[j] & 15;
            bbar_prime[2 * j + 1] = corr[j] >> 4;
        }
        Some(Request { ctr, e, bbar_prime })
    }
}

pub struct Response {
    pub y: [[u8; DELTA as usize]; LIMBS],
}

impl Response {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new(tag::POOL_RESPONSE);
        for row in &self.y {
            w.bytes(row);
        }
        w.finish()
    }

    pub fn from_bytes(b: &[u8]) -> Option<Response> {
        let mut r = Reader::new(b, tag::POOL_RESPONSE)?;
        let mut y = [[0u8; DELTA as usize]; LIMBS];
        for row in y.iter_mut() {
            *row = r.array()?;
        }
        r.end()?;
        Some(Response { y })
    }
}

pub struct ClientState {
    c_sum: [u32; LIMBS],
    rprime: [u8; LIMBS],
}

impl Drop for ClientState {
    fn drop(&mut self) {
        zeroize::wipe(&mut self.c_sum);
        zeroize::wipe(&mut self.rprime);
    }
}

impl Drop for ClientPre {
    fn drop(&mut self) {
        zeroize::wipe(&mut self.bprime);
        zeroize::wipe(&mut self.rprime);
    }
}

impl Drop for ServerPre {
    fn drop(&mut self) {
        for row in self.rprime.iter_mut() {
            zeroize::wipe(row);
        }
    }
}

pub fn request(pairing: &mut ClientPairing, pre: ClientPre, t: &[u8], x: &[u8]) -> (ClientState, Request) {
    request_vectors(pairing, pre, &hash_to_vectors(t, x))
}

/// The request for an arbitrary `a`. An honest client only ever passes
/// `H(t, x)`; nothing on the server side can tell the difference.
pub fn request_vectors(pairing: &mut ClientPairing, pre: ClientPre, a: &[u32]) -> (ClientState, Request) {
    let ctr = pairing.ctr;
    pairing.ctr += 1;
    let mut e = vec![0u32; N * LIMBS];
    let mut c_sum = [0u32; LIMBS];
    for i in 0..N {
        let r0 = rot_values(&pairing.seeds[i][0], ctr);
        let r1 = rot_values(&pairing.seeds[i][1], ctr);
        let (known, hidden) = if pairing.bbar[i] { (r1, r0) } else { (r0, r1) };
        for j in 0..LIMBS {
            let c = (Q - known[j]) % Q;
            e[j * N + i] = (a[j * N + i] + c + hidden[j]) % Q;
            c_sum[j] = (c_sum[j] + c) % Q;
        }
    }
    let mut bbar_prime = [0u8; LIMBS];
    for j in 0..LIMBS {
        bbar_prime[j] = ((c_sum[j] % DELTA + DELTA - pre.bprime[j] as u32) % DELTA) as u8;
    }
    (ClientState { c_sum, rprime: pre.rprime }, Request { ctr, e, bbar_prime })
}

/// `None` on a replayed or out-of-order counter: random OT values are
/// single-use.
pub fn blind_eval(key: &ServerKey, pairing: &mut ServerPairing, pre: ServerPre, req: &Request) -> Option<Response> {
    if req.ctr != pairing.ctr || req.e.len() != N * LIMBS {
        return None;
    }
    pairing.ctr += 1;
    let mut sum = [0u32; LIMBS];
    for i in 0..N {
        let r = rot_values(&pairing.seeds[i], req.ctr);
        let s = key.sk[i] as u32;
        for j in 0..LIMBS {
            let atil = (s * (req.e[j * N + i] % Q) + Q - r[j]) % Q;
            sum[j] = (sum[j] + atil) % Q;
        }
    }
    let mut y = [[0u8; DELTA as usize]; LIMBS];
    for j in 0..LIMBS {
        for k in 0..DELTA {
            let rounded = ((sum[j] + Q - k) % Q) / DELTA;
            let mask = pre.rprime[j][((k + DELTA - req.bbar_prime[j] as u32 % DELTA) % DELTA) as usize] as u32;
            y[j][k as usize] = ((rounded + mask) % P) as u8;
        }
    }
    Some(Response { y })
}

pub fn finalize(state: ClientState, resp: &Response) -> [u8; LIMBS] {
    let mut z = [0u8; LIMBS];
    for j in 0..LIMBS {
        let c = state.c_sum[j];
        let y = resp.y[j][(c % DELTA) as usize] as u32;
        let shift = (c - c % DELTA) / DELTA;
        z[j] = ((y + 2 * P - state.rprime[j] as u32 - shift % P) % P) as u8;
    }
    z
}
