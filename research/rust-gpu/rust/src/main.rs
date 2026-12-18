// Throughput benchmark: Reticulum identity -> lxmf.delivery address.
// mode "segmented": fixed X25519 half, fresh Ed25519 seed per candidate (same as Go default).
// mode "walk": fixed Ed25519 half, X25519 scalar k0+8i via Edwards addition + batch inversion.
use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT as B, edwards::EdwardsPoint, montgomery::MontgomeryPoint};
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

fn name_hash() -> [u8; 10] { let h = Sha256::digest(b"lxmf.delivery"); h[..10].try_into().unwrap() }

#[inline(always)]
fn address(nh: &[u8; 10], xpub: &[u8; 32], edpub: &[u8; 32]) -> [u8; 16] {
    let mut p = [0u8; 64];
    p[..32].copy_from_slice(xpub); p[32..].copy_from_slice(edpub);
    let ih = Sha256::digest(p);
    let mut m = [0u8; 26];
    m[..10].copy_from_slice(nh); m[10..].copy_from_slice(&ih[..16]);
    Sha256::digest(m)[..16].try_into().unwrap()
}

fn rand32() -> [u8; 32] { let mut b = [0u8; 32]; getrandom::fill(&mut b).unwrap(); b }

// Clamped X25519 start. Rejecting the top 2^-31 of the range keeps k0 + 8i inside
// [2^254, 2^255) for any walk shorter than 2^220 steps.
fn clamped_start() -> [u8; 32] {
    loop {
        let mut k = rand32();
        k[0] &= 248; k[31] &= 127; k[31] |= 64;
        if !(k[31] == 127 && k[30] == 255 && k[29] == 255 && k[28] == 255) { return k; }
    }
}

fn add_small(k: &mut [u8; 32], mut v: u64) { // k += v (little endian)
    for b in k.iter_mut() { let s = *b as u64 + (v & 0xff); *b = s as u8; v = (v >> 8) + (s >> 8); if v == 0 { break; } }
}

fn segmented(nh: [u8; 10], stop: &AtomicBool, total: &AtomicU64, hits: &AtomicU64) {
    let xpub = MontgomeryPoint::mul_base_clamped(rand32()).to_bytes();
    let mut n = 0u64;
    while !stop.load(Relaxed) {
        for _ in 0..256 {
            let ed = SigningKey::from_bytes(&rand32()).verifying_key().to_bytes();
            let a = address(&nh, &xpub, &ed);
            if a[0] == 0xca && a[1] == 0xfe && a[2] == 0xba { hits.fetch_add(1, Relaxed); }
        }
        n += 256;
    }
    total.fetch_add(n, Relaxed);
}

const BATCH: usize = 1024;
const SEGMENT: u64 = 1 << 20;

fn walk(nh: [u8; 10], stop: &AtomicBool, total: &AtomicU64, hits: &AtomicU64, check: bool) {
    let step = B.mul_by_cofactor(); // [8]B
    let mut n = 0u64;
    let mut pts = vec![EdwardsPoint::default(); BATCH];
    'outer: while !stop.load(Relaxed) {
        let edpub = SigningKey::from_bytes(&rand32()).verifying_key().to_bytes();
        let k0 = clamped_start();
        let mut p = EdwardsPoint::mul_base_clamped(k0);
        let mut i = 0u64;
        while i < SEGMENT {
            for slot in pts.iter_mut() { *slot = p; p += step; }
            let us = EdwardsPoint::to_montgomery_batch(&pts);
            for (j, u) in us.iter().enumerate() {
                let a = address(&nh, u.as_bytes(), &edpub);
                if a[0] == 0xca && a[1] == 0xfe && a[2] == 0xba { hits.fetch_add(1, Relaxed); }
                if check && (j == 0 || j == BATCH - 1) {
                    let mut k = k0; add_small(&mut k, 8 * (i + j as u64));
                    assert_eq!(MontgomeryPoint::mul_base_clamped(k).to_bytes(), u.to_bytes(), "walk mismatch at {}", i + j as u64);
                }
            }
            i += BATCH as u64; n += BATCH as u64;
            if stop.load(Relaxed) { break 'outer; }
        }
    }
    total.fetch_add(n, Relaxed);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("segmented");
    let workers: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
    let secs: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(5);
    let nh = name_hash();
    if mode == "vector" {
        // Public RNS golden fixture. The Go checker independently reconstructs
        // the fixed test input, so only public fields cross the process boundary.
        let mut k = std::array::from_fn(|i| i as u8);
        k[31] = 0x5f;
        let seed = std::array::from_fn(|i| (i + 32) as u8);
        let step = B.mul_by_cofactor();
        let mut p = EdwardsPoint::mul_base_clamped(k);
        for _ in 0..1000 { p += step; }
        let u = p.to_montgomery().to_bytes();
        let ed = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        println!("{} {} {}", hex(&u), hex(&ed), hex(&address(&nh, &u, &ed)));
        return;
    }
    if mode == "split" { // per-candidate cost of the two parts of the walk, single core
        let n = 1u64 << 22;
        let edpub = SigningKey::from_bytes(&rand32()).verifying_key().to_bytes();
        let mut u = rand32(); let mut acc = 0u8; let t = Instant::now();
        for i in 0..n { u[0] = i as u8; u[1] = (i >> 8) as u8; u[2] = (i >> 16) as u8; acc ^= address(&nh, &u, &edpub)[0]; }
        let hash_ns = t.elapsed().as_nanos() as f64 / n as f64;
        let step = B.mul_by_cofactor(); let mut p = EdwardsPoint::mul_base_clamped(clamped_start());
        let mut pts = vec![EdwardsPoint::default(); BATCH]; let t = Instant::now();
        for _ in 0..(n as usize / BATCH) { for s in pts.iter_mut() { *s = p; p += step; } acc ^= EdwardsPoint::to_montgomery_batch(&pts)[7].as_bytes()[0]; }
        let ec_ns = t.elapsed().as_nanos() as f64 / n as f64;
        println!("split: 3x SHA-256 compress = {hash_ns:.1} ns, EC add + batch to_montgomery = {ec_ns:.1} ns (x{acc})");
        return;
    }
    let (stop, total, hits) = (AtomicBool::new(false), AtomicU64::new(0), AtomicU64::new(0));
    let t0 = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| match mode { "walk" => walk(nh, &stop, &total, &hits, false), "walkcheck" => walk(nh, &stop, &total, &hits, true), _ => segmented(nh, &stop, &total, &hits) });
        }
        std::thread::sleep(Duration::from_secs(secs));
        stop.store(true, Relaxed);
    });
    let dt = t0.elapsed().as_secs_f64();
    let t = total.load(Relaxed);
    println!("{mode} workers={workers} attempts={t} secs={dt:.2} rate={:.0}/s ns/cand/worker={:.1} hits(cafeba)={}", t as f64 / dt, dt * 1e9 * workers as f64 / t as f64, hits.load(Relaxed));
}
