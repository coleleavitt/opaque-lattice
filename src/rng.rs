//! Randomness from the Linux `getrandom` system call.

use std::os::linux;

const INTERRUPTED: isize = -4;

pub fn fill(buf: &mut [u8]) {
    let mut done = 0;
    while done < buf.len() {
        let n = linux::getrandom(&mut buf[done..], 0);
        if n > 0 {
            done += n as usize;
        } else if n != INTERRUPTED {
            panic!("getrandom failed: {}", n);
        }
    }
}

pub fn bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    fill(&mut out);
    out
}

/// Uniform in `0..bound`, by rejection, for `0 < bound <= 2^32`.
pub fn below(bound: u64) -> u64 {
    let limit = (1u64 << 32) - (1u64 << 32) % bound;
    loop {
        let v = u32::from_le_bytes(bytes::<4>()) as u64;
        if v < limit {
            return v % bound;
        }
    }
}
