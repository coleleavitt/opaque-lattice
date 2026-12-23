//! Attacks that are expected to succeed, in the style of the earlier Rust
//! implementation's `cryptanalysis` module: each test asserts that the attack
//! works.

use crate::aes::{self, Gates, RoundKeys};
use crate::gc::{self, KeyedGates};
use crate::{gc_oprf, hmac, mlkem, opaque, ot, pool, rng};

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
    let (_, ke1) = opaque::login_start(b"attacker does not know the password", credential_id, crate::ksf::KsfParams::insecure_for_testing());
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

/// A garbler that garbles AND gate number `target` as `NOT(a) AND b`. With
/// half-gates that costs one XOR of `delta`, and the evaluator cannot tell.
struct CheatingGarbler {
    delta: u128,
    nonce: u128,
    round_keys: RoundKeys,
    tables: Vec<[u8; 16]>,
    target: usize,
}

fn when(bit: u128, w: u128) -> u128 {
    (bit & 1).wrapping_neg() & w
}

impl Gates for CheatingGarbler {
    type Wire = u128;
    fn xor(&mut self, a: u128, b: u128) -> u128 { a ^ b }
    fn xnor(&mut self, a: u128, b: u128) -> u128 { a ^ b ^ self.delta }
    fn and(&mut self, a: u128, b: u128) -> u128 {
        let a = if self.tables.len() / 2 == self.target { a ^ self.delta } else { a };
        let tweak = self.tables.len() as u64;
        let a0 = gc::hash(a, tweak, self.nonce);
        let a1 = gc::hash(a ^ self.delta, tweak, self.nonce);
        let b0 = gc::hash(b, tweak + 1, self.nonce);
        let b1 = gc::hash(b ^ self.delta, tweak + 1, self.nonce);
        let garbler_half = a0 ^ a1 ^ when(b, self.delta);
        let evaluator_half = b0 ^ b1 ^ a;
        self.tables.push(garbler_half.to_le_bytes());
        self.tables.push(evaluator_half.to_le_bytes());
        a0 ^ when(a, garbler_half) ^ b0 ^ when(b, evaluator_half ^ a)
    }
}

impl KeyedGates for CheatingGarbler {
    fn add_key_bit(&mut self, w: u128, round: usize, byte: usize, bit: usize) -> u128 {
        w ^ when((self.round_keys[round][byte] >> bit) as u128, self.delta)
    }
}

/// The same tampered circuit on plain bits, so the attacker can predict
/// for each dictionary word whether the client will accept.
struct PlainTampered {
    round_keys: RoundKeys,
    ands: usize,
    target: usize,
}

impl Gates for PlainTampered {
    type Wire = bool;
    fn xor(&mut self, a: bool, b: bool) -> bool { a ^ b }
    fn xnor(&mut self, a: bool, b: bool) -> bool { !(a ^ b) }
    fn and(&mut self, a: bool, b: bool) -> bool {
        let hit = self.ands == self.target;
        self.ands += 1;
        (a ^ hit) & b
    }
}

impl KeyedGates for PlainTampered {
    fn add_key_bit(&mut self, w: bool, round: usize, byte: usize, bit: usize) -> bool {
        w ^ ((self.round_keys[round][byte] >> bit) & 1 == 1)
    }
}

fn tampered_is_correct(key: &gc_oprf::Key, target: usize, block: &[u8; 16]) -> bool {
    let rk = aes::expand_key(key);
    let bits = gc::encode_input(block);
    let mut g = PlainTampered { round_keys: rk, ands: 0, target };
    let out = gc::circuit(&mut g, &bits);
    let mut bytes = [0u8; 16];
    for i in 0..128 {
        bytes[i / 8] |= (out[i] as u8) << (i % 8);
    }
    bytes == aes::encrypt_block(&rk, block)
}

fn cheating_response(key: &gc_oprf::Key, target: usize, req: &gc_oprf::Request) -> gc_oprf::Response {
    let nonce: [u8; 16] = rng::bytes();
    let delta = u128::from_le_bytes(rng::bytes()) | 1;
    let mut zeros = Vec::new();
    let mut pairs = Vec::new();
    for _ in 0..gc::M_INPUT {
        let zero = u128::from_le_bytes(rng::bytes());
        zeros.push(zero);
        pairs.push([zero.to_le_bytes().to_vec(), (zero ^ delta).to_le_bytes().to_vec()]);
    }
    let mut g = CheatingGarbler { delta, nonce: u128::from_le_bytes(nonce), round_keys: aes::expand_key(key), tables: Vec::new(), target };
    let out = gc::circuit(&mut g, &zeros);
    let mut output_decode = [0u8; 16];
    for i in 0..128 {
        output_decode[i / 8] |= (out[i] as u8 & 1) << (i % 8);
    }
    let mut sid_setup = ot::Setup { sid: req.sid, rho: [0u8; 32] };
    let mut rho = [0u8; 32];
    let mut s = crate::keccak::Sponge::shake256();
    s.absorb(b"opaque-lattice/gc-oprf/rho/v1");
    s.absorb(&req.sid);
    s.squeeze(&mut rho);
    sid_setup.rho = rho;
    let ot = ot::sender_respond(&sid_setup, &req.ot, &pairs).expect("honest request");
    gc_oprf::Response { garbled: gc::Garbled { nonce, tables: g.tables, output_decode }, ot }
}

/// A malicious server holding a user's record binary-searches a dictionary
/// for the password, one login per step, by garbling a tampered circuit and
/// watching whether the client accepts. The client accepts exactly when its
/// OPRF output is right (only then does the envelope verify), so the oracle
/// here is that equality.
///
/// `victim_input` is what the honest client feeds the OPRF. `oprf_input`
/// maps a candidate password to the OPRF input; its cost per word is the
/// attacker's cost: SHA3 if the input were the bare password,
/// one Argon2id with `ksf::pre_stretch`. Returns the password found and the
/// number of logins used.
pub fn predicate_garbling(
    key: &gc_oprf::Key,
    dictionary: &[&[u8]],
    victim_input: &[u8],
    oprf_input: &dyn Fn(&[u8]) -> Vec<u8>,
) -> (Option<Vec<u8>>, usize) {
    let blocks: Vec<[u8; 16]> = dictionary.iter().map(|w| gc_oprf::input_block(&oprf_input(w))).collect();
    let mut alive: Vec<usize> = (0..dictionary.len()).collect();
    let mut logins = 0;
    while alive.len() > 1 && logins < 64 {
        // Pick the gate whose predicate splits the survivors most evenly.
        let mut best = (0usize, alive.len());
        for _ in 0..48 {
            let target = rng::below(gc::AND_GATES as u64) as usize;
            let ok = alive.iter().filter(|&&i| tampered_is_correct(key, target, &blocks[i])).count();
            let skew = (2 * ok).abs_diff(alive.len());
            if skew < best.1 {
                best = (target, skew);
            }
        }
        let target = best.0;
        // One login by the victim.
        let (st, req) = gc_oprf::blind(victim_input);
        let resp = cheating_response(key, target, &req);
        let accepted = gc_oprf::finalize(st, &resp) == Some(gc_oprf::eval(key, victim_input));
        logins += 1;
        alive.retain(|&i| tampered_is_correct(key, target, &blocks[i]) == accepted);
    }
    (alive.first().map(|&i| dictionary[i].to_vec()), logins)
}
