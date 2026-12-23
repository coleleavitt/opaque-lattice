//! Argon2id version 0x13 (RFC 9106). Lanes are computed one after another.

use crate::blake2b::{Blake2b, blake2b};
use crate::zeroize::wipe;

const WORDS: usize = 128;
const SLICES: usize = 4;
const VERSION: u32 = 0x13;
const TYPE_ID: u32 = 2;

pub type Block = [u64; WORDS];

/// The variable-length hash H' of RFC 9106, section 3.3.
fn long_hash(input: &[&[u8]], out: &mut [u8]) {
    let len = out.len();
    let mut s = Blake2b::new(len.min(64));
    s.update(&(len as u32).to_le_bytes());
    for part in input {
        s.update(part);
    }
    if len <= 64 {
        s.finalize_into(out);
        return;
    }
    let mut v = [0u8; 64];
    s.finalize_into(&mut v);
    out[..32].copy_from_slice(&v[..32]);
    let mut done = 32;
    while len - done > 64 {
        let mut prev = v;
        blake2b(&prev, &mut v);
        wipe(&mut prev);
        out[done..done + 32].copy_from_slice(&v[..32]);
        done += 32;
    }
    blake2b(&v, &mut out[done..]);
    wipe(&mut v);
}

#[inline(always)]
fn mul_add(a: u64, b: u64) -> u64 {
    let product = (a & 0xffff_ffff).wrapping_mul(b & 0xffff_ffff);
    a.wrapping_add(b).wrapping_add(product << 1)
}

#[inline(always)]
fn mix(a: u64, b: u64, c: u64, d: u64) -> (u64, u64, u64, u64) {
    let a = mul_add(a, b);
    let d = (d ^ a).rotate_right(32);
    let c = mul_add(c, d);
    let b = (b ^ c).rotate_right(24);
    let a = mul_add(a, b);
    let d = (d ^ a).rotate_right(16);
    let c = mul_add(c, d);
    let b = (b ^ c).rotate_right(63);
    (a, b, c, d)
}

/// The permutation P on the 8 pairs of words at `start + k * stride`.
#[inline(always)]
fn permute(z: &mut Block, start: usize, stride: usize) {
    let (i0, i1, i2, i3) = (start, start + stride, start + 2 * stride, start + 3 * stride);
    let (i4, i5, i6, i7) = (start + 4 * stride, start + 5 * stride, start + 6 * stride, start + 7 * stride);
    let (a0, b0, c0, d0) = mix(z[i0], z[i2], z[i4], z[i6]);
    let (a1, b1, c1, d1) = mix(z[i0 + 1], z[i2 + 1], z[i4 + 1], z[i6 + 1]);
    let (a2, b2, c2, d2) = mix(z[i1], z[i3], z[i5], z[i7]);
    let (a3, b3, c3, d3) = mix(z[i1 + 1], z[i3 + 1], z[i5 + 1], z[i7 + 1]);
    let (a0, b1, c2, d3) = mix(a0, b1, c2, d3);
    let (a1, b2, c3, d0) = mix(a1, b2, c3, d0);
    let (a2, b3, c0, d1) = mix(a2, b3, c0, d1);
    let (a3, b0, c1, d2) = mix(a3, b0, c1, d2);
    z[i0] = a0;
    z[i0 + 1] = a1;
    z[i1] = a2;
    z[i1 + 1] = a3;
    z[i2] = b0;
    z[i2 + 1] = b1;
    z[i3] = b2;
    z[i3 + 1] = b3;
    z[i4] = c0;
    z[i4 + 1] = c1;
    z[i5] = c2;
    z[i5 + 1] = c3;
    z[i6] = d0;
    z[i6 + 1] = d1;
    z[i7] = d2;
    z[i7 + 1] = d3;
}

/// The compression function G.
fn compress(x: &Block, y: &Block) -> Block {
    let mut r = [0u64; WORDS];
    for i in 0..WORDS {
        r[i] = x[i] ^ y[i];
    }
    let mut z = r;
    for i in 0..8 {
        permute(&mut z, 16 * i, 2);
    }
    for i in 0..8 {
        permute(&mut z, 2 * i, 16);
    }
    for i in 0..WORDS {
        z[i] ^= r[i];
    }
    wipe(&mut r);
    z
}

struct Shape {
    lanes: usize,
    lane_len: usize,
    segment_len: usize,
    passes: u32,
}

fn fill_segment(memory: &mut Vec<Block>, shape: &Shape, pass: u32, slice: usize, lane: usize) {
    let independent = pass == 0 && slice < SLICES / 2;
    let zero = [0u64; WORDS];
    let mut input = zero;
    input[0] = pass as u64;
    input[1] = lane as u64;
    input[2] = slice as u64;
    input[3] = (shape.lanes * shape.lane_len) as u64;
    input[4] = shape.passes as u64;
    input[5] = TYPE_ID as u64;
    let mut addresses = zero;

    let first = if pass == 0 && slice == 0 { 2 } else { 0 };
    for index in first..shape.segment_len {
        if independent && (index == first || index % WORDS == 0) {
            input[6] += 1;
            addresses = compress(&zero, &compress(&zero, &input));
        }
        let column = slice * shape.segment_len + index;
        let current = lane * shape.lane_len + column;
        let previous = lane * shape.lane_len + (column + shape.lane_len - 1) % shape.lane_len;
        let j = if independent { addresses[index % WORDS] } else { memory[previous][0] };

        let ref_lane = if pass == 0 && slice == 0 { lane } else { (j >> 32) as usize % shape.lanes };
        let finished = if pass == 0 { slice } else { SLICES - 1 } * shape.segment_len;
        let area = if ref_lane == lane {
            finished + index - 1
        } else if index == 0 {
            finished - 1
        } else {
            finished
        };
        let j1 = j & 0xffff_ffff;
        let x = (j1 * j1) >> 32;
        let back = ((area as u64 * x) >> 32) as usize;
        let start = if pass == 0 { 0 } else { (slice + 1) * shape.segment_len };
        let ref_column = (start + area - 1 - back) % shape.lane_len;

        let mut block = compress(&memory[previous], &memory[ref_lane * shape.lane_len + ref_column]);
        if pass > 0 {
            let old = &memory[current];
            for i in 0..WORDS {
                block[i] ^= old[i];
            }
        }
        memory[current] = block;
        wipe(&mut block);
    }
}

/// The memory with the first two blocks of each lane filled in.
fn initial_memory(
    password: &[u8],
    salt: &[u8],
    k: &[u8],
    x: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
    out_len: usize,
) -> (Shape, Vec<Block>) {
    assert!(p >= 1 && p < 1 << 24, "Argon2 lane count out of range");
    assert!(t >= 1, "Argon2 needs at least one pass");
    assert!(m_kib >= 8 * p, "Argon2 needs 8 KiB per lane");
    assert!(out_len >= 4, "Argon2 output too short");
    assert!(salt.len() >= 8, "Argon2 salt too short");

    let mut s = Blake2b::new(64);
    for v in [p, out_len as u32, m_kib, t, VERSION, TYPE_ID] {
        s.update(&v.to_le_bytes());
    }
    for field in [password, salt, k, x] {
        s.update(&(field.len() as u32).to_le_bytes());
        s.update(field);
    }
    let mut h0 = [0u8; 64];
    s.finalize_into(&mut h0);

    let lanes = p as usize;
    let segment_len = m_kib as usize / (SLICES * lanes);
    let shape = Shape { lanes, lane_len: SLICES * segment_len, segment_len, passes: t };
    let mut memory: Vec<Block> = vec![[0u64; WORDS]; lanes * shape.lane_len];
    let mut bytes = [0u8; 8 * WORDS];
    for lane in 0..lanes {
        for column in 0..2 {
            long_hash(&[&h0, &(column as u32).to_le_bytes(), &(lane as u32).to_le_bytes()], &mut bytes);
            let block = &mut memory[lane * shape.lane_len + column];
            for i in 0..8 * WORDS {
                block[i / 8] |= (bytes[i] as u64) << (8 * (i % 8));
            }
        }
    }
    wipe(&mut h0);
    wipe(&mut bytes);
    (shape, memory)
}

/// The first two slices of the first pass, which read addresses that don't depend on the
/// password. `ct` times it. The other slices leak the password through their addresses.
pub fn independent_half(password: &[u8], salt: &[u8], m_kib: u32) -> Vec<Block> {
    let (shape, mut memory) = initial_memory(password, salt, &[], &[], m_kib, 1, 1, 32);
    for slice in 0..SLICES / 2 {
        fill_segment(&mut memory, &shape, 0, slice, 0);
    }
    memory
}

/// Argon2id with the optional secret `k` and associated data `x` of RFC 9106.
/// Panics if a parameter is outside the RFC's range.
pub fn argon2id_with(
    password: &[u8],
    salt: &[u8],
    k: &[u8],
    x: &[u8],
    m_kib: u32,
    t: u32,
    p: u32,
    out_len: usize,
) -> Vec<u8> {
    let (shape, mut memory) = initial_memory(password, salt, k, x, m_kib, t, p, out_len);
    let lanes = shape.lanes;
    for pass in 0..t {
        for slice in 0..SLICES {
            for lane in 0..lanes {
                fill_segment(&mut memory, &shape, pass, slice, lane);
            }
        }
    }

    let mut last = [0u64; WORDS];
    let mut bytes = [0u8; 8 * WORDS];
    for lane in 0..lanes {
        let block = &memory[(lane + 1) * shape.lane_len - 1];
        for i in 0..WORDS {
            last[i] ^= block[i];
        }
    }
    for i in 0..8 * WORDS {
        bytes[i] = (last[i / 8] >> (8 * (i % 8))) as u8;
    }
    let mut out = vec![0u8; out_len];
    long_hash(&[&bytes], &mut out);
    wipe(&mut bytes);
    wipe(&mut last);
    for block in memory.iter_mut() {
        wipe(block);
    }
    out
}

pub fn argon2id(password: &[u8], salt: &[u8], m_kib: u32, t: u32, p: u32, out_len: usize) -> Vec<u8> {
    argon2id_with(password, salt, &[], &[], m_kib, t, p, out_len)
}
