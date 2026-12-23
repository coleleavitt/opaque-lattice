//! The protocol's OPRF: AES-256 evaluated under Yao's garbled circuits, with
//! the client's input wire labels fetched by ML-KEM oblivious transfer.
//!
//! `F_k(pw) = SHA-512(label || len(pw) || pw || AES-256_k(SHA3-256(pw)[..16]))`
//!
//! - **Client privacy**: the server only sees OT requests, which are
//!   pseudorandom under MLWE. Selective-failure attacks by a malicious
//!   garbler are blunted by the probe-resistant input encoding in `gc`.
//! - **Server key privacy against a malicious client**: a garbled circuit
//!   reveals only its output to the evaluator (Yao), and the OT gives the
//!   receiver one label per wire. A cheating client gets `AES_k` at one input
//!   of its choice per query, which is exactly what an OPRF allows. This is
//!   the property Pool lacks (`attacks::pool_key_extraction`).
//! - **Post-quantum**: ML-KEM for the OT, AES-256 and Keccak for the rest.
//!   Grover halves AES-256's key strength to 128 bits.
//!
//! - **A malicious garbler** may garble some other circuit, for example one
//!   that is correct only when the input lies in a set of its choice, and
//!   learn from each login whether the client accepted. Yao's protocol is
//!   only secure against a semi-honest garbler. A server holding the record
//!   can use this to binary-search a dictionary in about log2(size) logins
//!   (`attacks::predicate_garbling`). The protocol therefore feeds this OPRF
//!   a pre-stretched input (`ksf::pre_stretch`), so the search costs one
//!   Argon2id per word, like the offline attack such a server already has.
//!   The Legendre OPRF in this crate is the construction that removes the
//!   leak itself.
//!
//! Two moves, as OPAQUE needs: the client picks the OT session id and the
//! matrix seed is a hash of it, so the receiver cannot choose the matrix.

use crate::wire::{Reader, Writer, tag};
use crate::zeroize::SecretVec;
use crate::{aes, gc, hkdf, keccak, ot, sha512};

pub type Key = [u8; 32];

pub struct Request {
    pub sid: [u8; 32],
    pub ot: ot::Request,
}

pub struct Response {
    pub garbled: gc::Garbled,
    pub ot: ot::Response,
}

pub struct ClientState {
    password: SecretVec,
    ot: ot::ReceiverState,
}

impl Request {
    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::new(tag::OPRF_REQUEST).bytes(&self.sid).var(&self.ot.to_bytes()).finish()
    }

    pub fn from_bytes(b: &[u8]) -> Option<Request> {
        let mut r = Reader::new(b, tag::OPRF_REQUEST)?;
        let sid = r.array()?;
        let ot = ot::Request::from_bytes(r.var()?)?;
        r.end()?;
        Some(Request { sid, ot })
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut s = keccak::Sponge::sha3_256();
        s.absorb(&self.sid);
        for k in &self.ot.keys {
            s.absorb(&k[0]);
            s.absorb(&k[1]);
        }
        let mut out = [0u8; 32];
        s.squeeze(&mut out);
        out
    }
}

impl Response {
    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::new(tag::OPRF_RESPONSE).var(&self.garbled.to_bytes()).var(&self.ot.to_bytes()).finish()
    }

    pub fn from_bytes(b: &[u8]) -> Option<Response> {
        let mut r = Reader::new(b, tag::OPRF_RESPONSE)?;
        let garbled = gc::Garbled::from_bytes(r.var()?)?;
        let ot = ot::Response::from_bytes(r.var()?)?;
        r.end()?;
        Some(Response { garbled, ot })
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut s = keccak::Sponge::sha3_256();
        s.absorb(&self.garbled.to_bytes());
        for i in 0..self.ot.cts.len() {
            for j in 0..2 {
                s.absorb(&self.ot.cts[i][j]);
                s.absorb(&self.ot.pads[i][j]);
            }
        }
        let mut out = [0u8; 32];
        s.squeeze(&mut out);
        out
    }
}

fn setup_for(sid: &[u8; 32]) -> ot::Setup {
    let mut rho = [0u8; 32];
    let mut s = keccak::Sponge::shake256();
    s.absorb(b"opaque-lattice/gc-oprf/rho/v1");
    s.absorb(sid);
    s.squeeze(&mut rho);
    ot::Setup { sid: *sid, rho }
}

/// The AES input block for an OPRF input.
pub fn input_block(password: &[u8]) -> [u8; 16] {
    let mut s = keccak::Sponge::sha3_256();
    s.absorb(b"opaque-lattice/gc-oprf/input/v1");
    s.absorb(password);
    let mut out = [0u8; 16];
    s.squeeze(&mut out);
    out
}

fn output(password: &[u8], block: &[u8; 16]) -> [u8; 64] {
    let mut h = sha512::Sha512::new();
    h.update(b"opaque-lattice/gc-oprf/finalize/v1");
    h.update(&(password.len() as u64).to_be_bytes());
    h.update(password);
    h.update(block);
    let mut out = [0u8; 64];
    h.finish(&mut out);
    out
}

/// The per-credential key, as in RFC 9807's `DeriveKeyPair(seed, id)`.
pub fn derive_key(oprf_seed: &[u8; 64], credential_id: &[u8]) -> Key {
    let prk = hkdf::extract(b"opaque-lattice/gc-oprf/key/v1", oprf_seed);
    hkdf::expand(&prk, credential_id, 32).try_into().unwrap()
}

/// The PRF with the key in the clear.
pub fn eval(key: &Key, password: &[u8]) -> [u8; 64] {
    output(password, &aes::encrypt_block(&aes::expand_key(key), &input_block(password)))
}

pub fn blind(password: &[u8]) -> (ClientState, Request) {
    let sid: [u8; 32] = crate::rng::bytes();
    let choices = gc::encode_input(&input_block(password));
    let (st, req) = ot::receiver_request(&setup_for(&sid), &choices);
    (ClientState { password: SecretVec(password.to_vec()), ot: st }, Request { sid, ot: req })
}

/// `None` if the request is malformed.
pub fn evaluate(key: &Key, req: &Request) -> Option<Response> {
    if req.ot.keys.len() != gc::M_INPUT {
        return None;
    }
    let (garbled, pairs) = gc::garble(key);
    let msgs: Vec<[Vec<u8>; 2]> = pairs.iter().map(|p| [p[0].to_vec(), p[1].to_vec()]).collect();
    let ot = ot::sender_respond(&setup_for(&req.sid), &req.ot, &msgs)?;
    Some(Response { garbled, ot })
}

/// `None` if the response is malformed.
pub fn finalize(state: ClientState, resp: &Response) -> Option<[u8; 64]> {
    let ClientState { password, ot: st } = state;
    let got = ot::receiver_finish(st, &resp.ot)?;
    let mut labels = Vec::with_capacity(got.len());
    for g in &got {
        labels.push(<[u8; 16]>::try_from(g.as_slice()).ok()?);
    }
    let block = gc::evaluate(&resp.garbled, &labels);
    for l in labels.iter_mut() {
        crate::zeroize::wipe(l);
    }
    Some(output(&password, &block))
}
