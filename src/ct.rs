//! Timing tests of constant-time behaviour, after dudect (Reparaz, Balasch and
//! Verbauwhede, "Dude, is my code constant time?", DATE 2017).
//!
//! Each target runs on two classes of input, picked at random for each sample. Welch's
//! t-test then compares the two sets of times, for all samples and for those below several
//! percentiles, which cuts off interrupts and other slow outliers. `|t| > 4.5` in any of
//! them is a leak.
//!
//! A pass is evidence and no proof. It says that the times of these classes did not differ
//! by more than the noise, on this machine. It says nothing about which addresses a
//! function reads, if they were cached.
//!
//! The clock is `std::time::Instant`. That is a `clock_gettime` system call with a
//! resolution of 1 ns, as Rattle has no vDSO call and no `rdtsc`. Short targets run many
//! times in each sample.

use crate::{aes, argon2, gc, hkdf, hmac, mldsa, mlkem, ot, rng};
use mlkem::{CT_LEN, DK_LEN};
use std::hint::black_box;
use std::time::Instant;

const THRESHOLD: f64 = 4.5;
/// The share of the fastest samples that each t-test keeps, in thousandths.
const CROPS: [usize; 10] = [1000, 999, 990, 950, 900, 750, 500, 250, 100, 50];
/// How often each target is measured, to show whether a result is stable.
const RUNS: usize = 3;
/// How many inputs of each class there are.
const POOL: usize = 64;

/// What a result means.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// The classes differ in secrets only, so a leak is a bug.
    Constant,
    /// The harness has to find this one.
    Leak,
    /// The time may depend on the class, for the reason that is given.
    Informational(&'static str),
}

/// SplitMix64, to pick classes without a system call for each.
struct Picker(u64);

impl Picker {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
}

/// Welch's t, and the difference of the means of class 1 and class 0 in ns.
fn welch(samples: &[(u8, u64)], limit: u64) -> (f64, f64) {
    let mut n = [0.0f64; 2];
    let mut mean = [0.0f64; 2];
    let mut squares = [0.0f64; 2];
    for &(class, time) in samples {
        if time <= limit {
            let c = class as usize;
            let x = time as f64;
            n[c] += 1.0;
            let d = x - mean[c];
            mean[c] += d / n[c];
            squares[c] += d * (x - mean[c]);
        }
    }
    if n[0] < 50.0 || n[1] < 50.0 {
        return (0.0, 0.0);
    }
    let error = squares[0] / (n[0] - 1.0) / n[0] + squares[1] / (n[1] - 1.0) / n[1];
    let difference = mean[1] - mean[0];
    (if error > 0.0 { difference / error.sqrt() } else { 0.0 }, difference)
}

struct Harness {
    filter: String,
    picker: Picker,
    unexpected: u32,
}

impl Harness {
    fn wants(&self, name: &str) -> bool {
        name.contains(self.filter.as_str())
    }

    /// Measures `run` on what `prepare` makes for class 0 or 1. `prepare` isn't timed.
    fn measure<S, R>(
        &mut self,
        name: &str,
        expect: Expect,
        samples: usize,
        mut prepare: impl FnMut(usize, usize) -> S,
        mut run: impl FnMut(S) -> R,
    ) {
        if !self.wants(name) {
            return;
        }
        println!("{name}");
        let mut leaks = 0;
        for _ in 0..RUNS {
            let mut times: Vec<(u8, u64)> = Vec::with_capacity(samples);
            // The first few warm up the caches and the branch predictor.
            let warm_up = samples / 20 + 5;
            for i in 0..samples + warm_up {
                let r = self.picker.next();
                let class = (r & 1) as usize;
                let input = black_box(prepare(class, (r >> 1) as usize % POOL));
                let start = Instant::now();
                let result = run(input);
                let time = start.elapsed().as_nanos() as u64;
                black_box(&result);
                if i >= warm_up {
                    times.push((class as u8, time));
                }
            }
            let mut sorted: Vec<u64> = times.iter().map(|s| s.1).collect();
            sorted.sort_unstable();
            let mut line = String::new();
            let mut worst = (0.0f64, 0.0f64);
            for keep in CROPS {
                let (t, difference) = welch(&times, sorted[samples * keep / 1000 - 1]);
                if t.abs() > worst.0.abs() {
                    worst = (t, difference);
                }
                line.push_str(&format!(" {t:.1}"));
            }
            if worst.0.abs() > THRESHOLD {
                leaks += 1;
            }
            println!(
                "    n={samples} median={} ns  max |t|={:.1} (difference {:.1} ns)  t by crop:{line}",
                sorted[samples / 2],
                worst.0.abs(),
                worst.1,
            );
        }
        let ok = match expect {
            Expect::Constant => leaks == 0,
            Expect::Leak => leaks == RUNS,
            Expect::Informational(_) => true,
        };
        if !ok {
            self.unexpected += 1;
        }
        match expect {
            Expect::Constant => println!("  {} leak in {leaks} of {RUNS} runs", if ok { "ok  " } else { "LEAK" }),
            Expect::Leak => println!("  {} control: leak in {leaks} of {RUNS} runs", if ok { "ok  " } else { "FAIL" }),
            Expect::Informational(why) => println!("  info leak in {leaks} of {RUNS} runs; {why}"),
        }
    }

    /// Like `measure`, on inputs that are made in advance. Both classes have a pool of the
    /// same size, so that they are equally likely to be cached.
    fn pools<T: Copy, R>(
        &mut self,
        name: &str,
        expect: Expect,
        samples: usize,
        mut make: impl FnMut(usize) -> T,
        mut run: impl FnMut(&T) -> R,
    ) {
        if !self.wants(name) {
            return;
        }
        let mut pool = Vec::with_capacity(2 * POOL);
        for class in 0..2 {
            for _ in 0..POOL {
                pool.push(make(class));
            }
        }
        self.measure(name, expect, samples, |class, i| pool[class * POOL + i], |input: T| run(&input));
    }
}

/// `fixed` for class 0, and random bytes for class 1.
fn fixed_or_random<const N: usize>(class: usize, fixed: &[u8; N]) -> [u8; N] {
    let random = rng::bytes();
    if class == 0 { *fixed } else { random }
}

/// What not to do: returns at the first difference.
fn early_exit_eq(a: &[u8], b: &[u8]) -> bool {
    for i in 0..a.len() {
        if a[i] != b[i] {
            return false;
        }
    }
    true
}

fn pair(class: usize) -> [[u8; 64]; 2] {
    let a: [u8; 64] = rng::bytes();
    let mut b = a;
    b[0] ^= class as u8;
    [a, b]
}

fn labels(y: &[u8; 16], pairs: &[[[u8; 16]; 2]]) -> [[u8; 16]; gc::M_INPUT] {
    let mut out = [[0u8; 16]; gc::M_INPUT];
    for (i, bit) in gc::encode_input(y).iter().enumerate() {
        out[i] = pairs[i][*bit as usize];
    }
    out
}

fn symmetric(h: &mut Harness) {
    h.pools("control/early_exit_eq: equal vs first byte differs", Expect::Leak, 100_000, pair, |p| {
        for _ in 0..16 {
            black_box(early_exit_eq(black_box(&p[0]), black_box(&p[1])));
        }
    });
    h.pools("control/ct_eq: equal vs equal", Expect::Constant, 1_000_000, |_| pair(0), |p| {
        for _ in 0..16 {
            black_box(hmac::ct_eq(black_box(&p[0]), black_box(&p[1])));
        }
    });
    h.pools("hmac::ct_eq: equal vs first byte differs", Expect::Constant, 2_000_000, pair, |p| {
        for _ in 0..16 {
            black_box(hmac::ct_eq(black_box(&p[0]), black_box(&p[1])));
        }
    });

    let key: [u8; 64] = rng::bytes();
    h.pools("hmac::hmac_sha512: fixed vs random key", Expect::Constant, 200_000, |c| fixed_or_random(c, &key), |k| {
        hmac::hmac_sha512(k, b"message")
    });
    h.pools("hkdf::expand: fixed vs random key", Expect::Constant, 100_000, |c| fixed_or_random(c, &key), |k| {
        hkdf::expand(k, b"info", 128)
    });

    let input: [u8; 48] = rng::bytes();
    h.pools(
        "aes::encrypt_block: fixed vs random key and plaintext",
        Expect::Constant,
        500_000,
        |c| {
            let x = fixed_or_random(c, &input);
            let mut k = [0u8; 32];
            let mut p = [0u8; 16];
            k.copy_from_slice(&x[..32]);
            p.copy_from_slice(&x[32..]);
            (aes::expand_key(&k), p)
        },
        |x| {
            for _ in 0..4 {
                black_box(aes::encrypt_block(black_box(&x.0), black_box(&x.1)));
            }
        },
    );
    let key: [u8; 32] = rng::bytes();
    h.pools("aes::expand_key: fixed vs random key", Expect::Constant, 200_000, |c| fixed_or_random(c, &key), aes::expand_key);

    h.pools("argon2 data-independent half: fixed vs random password", Expect::Constant, 20_000, |c| fixed_or_random(c, &key), |p| {
        argon2::independent_half(p, b"some salt", 64)
    });
    h.pools(
        "argon2id whole: fixed vs random password",
        Expect::Informational("the second half reads addresses that depend on the password, by design"),
        20_000,
        |c| fixed_or_random(c, &key),
        |p| argon2::argon2id(p, b"some salt", 64, 1, 1, 32),
    );
}

fn kem(h: &mut Harness) {
    let (ek, dk) = mlkem::keygen();
    let (fixed_ct, _) = mlkem::encaps(&ek).unwrap();
    h.pools(
        "mlkem::decaps: valid vs corrupted ciphertext",
        Expect::Constant,
        100_000,
        |class| {
            let (mut ct, _) = mlkem::encaps(&ek).unwrap();
            ct[rng::below(CT_LEN as u64) as usize] ^= class as u8;
            ct
        },
        |ct| mlkem::decaps(&dk, ct),
    );

    // The matrix is sampled by rejection from `rho`, which is public. So keys that are to
    // differ in secrets only share it.
    let rho: [u8; 32] = rng::bytes();
    let sigma: [u8; 32] = rng::bytes();
    let z: [u8; 32] = rng::bytes();
    let (ek1, dk1) = mlkem::keygen_with_rho(&sigma, &rho, &z);
    let with_key = |class: usize, shared_rho: bool| -> ([u8; DK_LEN], [u8; CT_LEN]) {
        let (ek2, dk2) = if shared_rho {
            mlkem::keygen_with_rho(&rng::bytes(), &rho, &rng::bytes())
        } else {
            mlkem::keygen()
        };
        let (e, d) = if class == 0 { (ek1, dk1) } else { (ek2, dk2) };
        (d, mlkem::encaps(&e).unwrap().0)
    };
    h.pools("mlkem::decaps: fixed vs random secret key, same rho", Expect::Constant, 100_000, |c| with_key(c, true), |x| {
        mlkem::decaps(&x.0, &x.1)
    });
    h.pools(
        "mlkem::decaps: fixed vs random key pair",
        Expect::Informational("rejection sampling of the public matrix depends on rho"),
        50_000,
        |c| with_key(c, false),
        |x| mlkem::decaps(&x.0, &x.1),
    );
    h.pools(
        "mlkem::decaps: fixed ciphertext, fixed vs random secret key, same rho",
        Expect::Constant,
        100_000,
        |c| with_key(c, true).0,
        |d| mlkem::decaps(d, &fixed_ct),
    );
    h.pools("mlkem::keygen_with_rho: fixed vs random sigma, same rho", Expect::Constant, 100_000, |c| fixed_or_random(c, &sigma), |s| {
        mlkem::keygen_with_rho(s, &rho, &z)
    });
    h.pools(
        "mlkem::keygen_from_seed: fixed vs random seed",
        Expect::Informational("rejection sampling of the public matrix depends on rho"),
        50_000,
        |c| fixed_or_random(c, &sigma),
        |d| mlkem::keygen_from_seed(d, &z),
    );
    h.pools("mlkem::encaps_from_seed: fixed vs random message", Expect::Constant, 100_000, |c| fixed_or_random(c, &sigma), |m| {
        mlkem::encaps_from_seed(&ek, m)
    });
}

fn garbled_circuit(h: &mut Harness) {
    let y: [[u8; 16]; 2] = [rng::bytes(), rng::bytes()];
    h.pools("gc::encode_input: two inputs", Expect::Constant, 100_000, |c| y[c], gc::encode_input);
    if h.wants("gc::evaluate: labels of two inputs") {
        let (garbled, pairs) = gc::garble(&rng::bytes());
        h.pools("gc::evaluate: labels of two inputs", Expect::Constant, 3_000, |c| labels(&y[c], &pairs), |l| {
            gc::evaluate(&garbled, l)
        });
    }
    let key: [u8; 32] = rng::bytes();
    h.pools("gc::garble: fixed vs random key", Expect::Constant, 2_000, |c| fixed_or_random(c, &key), gc::garble);
}

fn oblivious_transfer(h: &mut Harness) {
    let messages = vec![[vec![1u8; 32], vec![2u8; 32]]];
    let setup = ot::Setup::new();
    let choice = |class: usize| [class == 1];
    h.pools(
        "ot::run_local: choice 0 vs 1",
        Expect::Constant,
        20_000,
        choice,
        |c| ot::run_local(c, &messages),
    );
    h.pools("ot::receiver_request: choice 0 vs 1", Expect::Constant, 40_000, choice, |c| ot::receiver_request(&setup, c));
    h.measure(
        "ot::receiver_finish: choice 0 vs 1",
        Expect::Constant,
        40_000,
        |class, _| {
            let (state, request) = ot::receiver_request(&setup, &choice(class));
            (state, ot::sender_respond(&setup, &request, &messages).unwrap())
        },
        |(state, response)| ot::receiver_finish(state, &response),
    );
}

fn signatures(h: &mut Harness) {
    let (_, sk) = mldsa::keygen_from_seed(&rng::bytes());
    let message: [u8; 32] = rng::bytes();
    h.pools(
        "mldsa::sign: fixed vs random message",
        Expect::Informational("signing repeats until a candidate passes, by design"),
        5_000,
        |c| fixed_or_random(c, &message),
        |m| mldsa::sign_deterministic(&sk, m, b""),
    );
}

/// Runs the targets whose name contains `filter`. Returns how many gave a result that they
/// should not have.
pub fn run(filter: &str) -> u32 {
    let mut h = Harness { filter: filter.to_string(), picker: Picker(u64::from_le_bytes(rng::bytes())), unexpected: 0 };
    println!("t-tests keep the fastest {CROPS:?} thousandths; |t| > {THRESHOLD} is a leak");
    symmetric(&mut h);
    kem(&mut h);
    garbled_circuit(&mut h);
    oblivious_transfer(&mut h);
    signatures(&mut h);
    println!("unexpected: {}", h.unexpected);
    h.unexpected
}
