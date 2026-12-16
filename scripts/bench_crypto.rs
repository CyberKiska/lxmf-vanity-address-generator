//! Compare Dalek operations on public fixtures. See rust/BENCHMARKS.md.
#![forbid(unsafe_code)]
use curve25519_dalek::{
    constants::ED25519_BASEPOINT_TABLE,
    edwards::{EdwardsBasepointTableRadix32, EdwardsPoint},
};
use ed25519_dalek::{SigningKey, hazmat::ExpandedSecretKey};
use sha2::{Digest, Sha256};
use std::{hint::black_box, time::Instant};
use zeroize::Zeroize;

const SEEDS: usize = 256;
type Seeds = [[u8; 32]; SEEDS];

fn measure<T>(label: &str, width: usize, count: usize, mut run: impl FnMut(usize) -> T) {
    let mut times = [0.0; 5];
    for t in &mut times {
        let start = Instant::now();
        for i in 0..count / width {
            black_box(run(i));
        }
        *t = start.elapsed().as_secs_f64() * 1e9 / count as f64;
    }
    times.sort_by(f64::total_cmp);
    println!("{label:<16} {:>9.2} ns/item", times[2]);
}

fn batch<const N: usize>(seeds: &Seeds, expected: &Seeds) {
    // Each point has its own signing seed. Only the field inversion is shared.
    let compute = |start: usize| {
        let mut points: [_; N] = std::array::from_fn(|i| {
            EdwardsPoint::mul_base(&ExpandedSecretKey::from(&seeds[start + i]).scalar)
        });
        let bytes = EdwardsPoint::compress_batch(&points).map(|p| p.to_bytes());
        points.zeroize();
        bytes
    };
    for i in (0..SEEDS).step_by(N) {
        assert_eq!(&compute(i), &expected[i..i + N]);
    }
    measure(&format!("batch {N}"), N, 32_768, |i| {
        compute(black_box(i * N % SEEDS))
    });
}

fn main() {
    let seeds: Seeds = std::array::from_fn(|i| Sha256::digest((i as u64).to_le_bytes()).into());
    let single = |i: usize| SigningKey::from_bytes(&seeds[i]).verifying_key().to_bytes();
    let expected: Seeds = std::array::from_fn(single);
    // Exclude construction of the larger table from the timed section.
    let wide = EdwardsBasepointTableRadix32::from(ED25519_BASEPOINT_TABLE);
    let radix = |i: usize| {
        (&wide * &ExpandedSecretKey::from(&seeds[i]).scalar)
            .compress()
            .to_bytes()
    };
    assert_eq!(expected, std::array::from_fn(radix));
    measure("SigningKey", 1, 32_768, |i| single(black_box(i % SEEDS)));
    measure("radix32", 1, 32_768, |i| radix(black_box(i % SEEDS)));
    batch::<2>(&seeds, &expected);
    batch::<4>(&seeds, &expected);
    batch::<8>(&seeds, &expected);
    batch::<16>(&seeds, &expected);
    batch::<32>(&seeds, &expected);
    measure("sha256 pair", 1, 1_048_576, |i| {
        let public = black_box(&expected.as_flattened()[i % (SEEDS * 32 - 64)..][..64]);
        let h = Sha256::digest(public);
        let mut material = [0u8; 26];
        material[..10]
            .copy_from_slice(&[0x6e, 0xc6, 0x0b, 0xc3, 0x18, 0xe2, 0xc0, 0xf0, 0xd9, 0x08]);
        material[10..].copy_from_slice(&h[..16]);
        Sha256::digest(material)
    });
    let mut buf = [0u8; 2048];
    for n in [32, 64, 256, 2048] {
        measure(&format!("OS {n} B"), 1, 32_768, |_| {
            getrandom::fill(black_box(&mut buf[..n])).unwrap()
        });
        buf.zeroize();
    }
}
