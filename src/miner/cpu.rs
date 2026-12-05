use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crate::crypto::sha256::{sha256d, SHA256_IV, SHA256_K};
use crate::math::u256::{hash_le_meets_target, hash_le_to_difficulty};

use super::types::WorkTemplate;

#[inline(always)]
const fn ch(e: u32, f: u32, g: u32) -> u32 {
    (e & f) ^ ((!e) & g)
}

#[inline(always)]
const fn maj(a: u32, b: u32, c: u32) -> u32 {
    (a & b) ^ (a & c) ^ (b & c)
}

#[inline(always)]
const fn big_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

#[inline(always)]
const fn big_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

#[inline(always)]
const fn small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

#[inline(always)]
const fn small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

/// Reference CPU oracle that hashes the full 80-byte header with `nonce_u32` and verifies target.
pub fn verify_candidate_cpu(
    header80: &[u8; 80],
    nonce_u32: u32,
    target_le: &[u8; 32],
) -> Option<([u8; 32], f64)> {
    let mut hdr = *header80;
    hdr[76..80].copy_from_slice(&nonce_u32.to_le_bytes());
    let hash_le = sha256d(&hdr);
    if hash_le_meets_target(&hash_le, target_le) {
        let diff = hash_le_to_difficulty(&hash_le);
        Some((hash_le, diff))
    } else {
        None
    }
}

/// Fast CPU SHA-256d path using `Chunk1Invariants`, zero-folding, and Round-60 early exit.
#[inline]
pub fn sha256d_from_invariants_fast(
    template: &WorkTemplate,
    nonce_u32: u32,
) -> Option<[u8; 32]> {
    let w3 = nonce_u32.swap_bytes();
    let inv = &template.invariants;

    // Pass 1 message schedule (w[0..3] never read for i >= 20)
    let mut w = [0u32; 64];
    w[4] = 0x8000_0000;
    w[15] = 0x0000_0280;
    w[16] = inv.w16;
    w[17] = inv.w17;
    w[18] = inv.w18_const.wrapping_add(small_sigma0(w3));
    w[19] = inv.w19_const.wrapping_add(w3);
    for i in 20..64 {
        w[i] = small_sigma1(w[i - 2])
            .wrapping_add(w[i - 7])
            .wrapping_add(small_sigma0(w[i - 15]))
            .wrapping_add(w[i - 16]);
    }

    // Pass 1 Rounds 4..63 (Round 3 reduced via invariants)
    let r3 = &inv.state_r3;
    let mut a = inv.ca4.wrapping_add(w3);
    let mut b = r3[0];
    let mut c = r3[1];
    let mut d = r3[2];
    let mut e = inv.ce4.wrapping_add(w3);
    let mut f = r3[4];
    let mut g = r3[5];
    let mut h = r3[6];

    for i in 4..64 {
        let t1 = h
            .wrapping_add(big_sigma1(e))
            .wrapping_add(ch(e, f, g))
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let t2 = big_sigma0(a).wrapping_add(maj(a, b, c));
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    let mid = &template.midstate;
    let mut w2 = [0u32; 64];
    w2[0] = mid[0].wrapping_add(a);
    w2[1] = mid[1].wrapping_add(b);
    w2[2] = mid[2].wrapping_add(c);
    w2[3] = mid[3].wrapping_add(d);
    w2[4] = mid[4].wrapping_add(e);
    w2[5] = mid[5].wrapping_add(f);
    w2[6] = mid[6].wrapping_add(g);
    w2[7] = mid[7].wrapping_add(h);
    w2[8] = 0x8000_0000;
    w2[15] = 0x0000_0100;

    for i in 16..61 {
        w2[i] = small_sigma1(w2[i - 2])
            .wrapping_add(w2[i - 7])
            .wrapping_add(small_sigma0(w2[i - 15]))
            .wrapping_add(w2[i - 16]);
    }

    let [mut a2, mut b2, mut c2, mut d2, mut e2, mut f2, mut g2, mut h2] = SHA256_IV;
    for i in 0..60 {
        let t1 = h2
            .wrapping_add(big_sigma1(e2))
            .wrapping_add(ch(e2, f2, g2))
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w2[i]);
        let t2 = big_sigma0(a2).wrapping_add(maj(a2, b2, c2));
        h2 = g2;
        g2 = f2;
        f2 = e2;
        e2 = d2.wrapping_add(t1);
        d2 = c2;
        c2 = b2;
        b2 = a2;
        a2 = t1.wrapping_add(t2);
    }

    // Round 60 early exit
    let t1_60 = h2
        .wrapping_add(big_sigma1(e2))
        .wrapping_add(ch(e2, f2, g2))
        .wrapping_add(SHA256_K[60])
        .wrapping_add(w2[60]);
    let e61 = d2.wrapping_add(t1_60);

    if template.top32_zero {
        if e61 != 0xa41f_32e7 {
            return None;
        }
    } else {
        let h7_le = SHA256_IV[7].wrapping_add(e61).swap_bytes();
        if h7_le > template.target_words_le[7] {
            return None;
        }
    }

    let t2_60 = big_sigma0(a2).wrapping_add(maj(a2, b2, c2));
    h2 = g2;
    g2 = f2;
    f2 = e2;
    e2 = e61;
    d2 = c2;
    c2 = b2;
    b2 = a2;
    a2 = t1_60.wrapping_add(t2_60);

    for i in 61..64 {
        w2[i] = small_sigma1(w2[i - 2])
            .wrapping_add(w2[i - 7])
            .wrapping_add(small_sigma0(w2[i - 15]))
            .wrapping_add(w2[i - 16]);
        let t1 = h2
            .wrapping_add(big_sigma1(e2))
            .wrapping_add(ch(e2, f2, g2))
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w2[i]);
        let t2 = big_sigma0(a2).wrapping_add(maj(a2, b2, c2));
        h2 = g2;
        g2 = f2;
        f2 = e2;
        e2 = d2.wrapping_add(t1);
        d2 = c2;
        c2 = b2;
        b2 = a2;
        a2 = t1.wrapping_add(t2);
    }

    let final_words = [
        SHA256_IV[0].wrapping_add(a2),
        SHA256_IV[1].wrapping_add(b2),
        SHA256_IV[2].wrapping_add(c2),
        SHA256_IV[3].wrapping_add(d2),
        SHA256_IV[4].wrapping_add(e2),
        SHA256_IV[5].wrapping_add(f2),
        SHA256_IV[6].wrapping_add(g2),
        SHA256_IV[7].wrapping_add(h2),
    ];

    for i in (0..8).rev() {
        let hw = final_words[i].swap_bytes();
        let tw = template.target_words_le[i];
        if hw < tw {
            break;
        }
        if hw > tw {
            return None;
        }
    }

    let mut digest = [0u8; 32];
    for (i, word) in final_words.iter().enumerate() {
        digest[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    Some(digest)
}

#[derive(Clone, Debug, PartialEq)]
pub struct CpuScanResult {
    pub verified_hits: Vec<(u32, [u8; 32], f64)>,
    pub hashes_done: u64,
    pub elapsed_secs: f64,
    pub ghs: f64,
}

#[derive(Clone, Debug)]
pub struct CpuMiner {
    num_threads: usize,
}

impl CpuMiner {
    pub fn new(num_threads: usize) -> Self {
        let resolved = if num_threads == 0 {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        } else {
            num_threads
        };
        Self {
            num_threads: resolved.max(1),
        }
    }

    pub fn thread_count(&self) -> usize {
        self.num_threads
    }

    pub fn scan_range(
        &self,
        template: &WorkTemplate,
        start_nonce: u32,
        count: u64,
        cancel: Option<&AtomicBool>,
    ) -> CpuScanResult {
        let start_time = Instant::now();
        let max_from_start = (u32::MAX as u64 + 1) - (start_nonce as u64);
        let total = count.min(max_from_start);
        if total == 0 {
            return CpuScanResult {
                verified_hits: Vec::new(),
                hashes_done: 0,
                elapsed_secs: 0.0,
                ghs: 0.0,
            };
        }

        let threads = self.num_threads.min(total as usize).max(1);
        let base = total / (threads as u64);
        let rem = total % (threads as u64);

        let mut all_hits: Vec<(u32, [u8; 32], f64)> = Vec::new();
        let mut total_hashes: u64 = 0;

        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(threads);
            let mut offset = 0u64;
            for tid in 0..threads {
                let len = base + if (tid as u64) < rem { 1 } else { 0 };
                let t_start = (start_nonce as u64 + offset) as u32;
                offset += len;

                handles.push(scope.spawn(move || {
                    let mut local_hits = Vec::new();
                    let mut done = 0u64;
                    let mut i = 0u64;
                    while i < len {
                        if (i & 4095) == 0 {
                            if let Some(flag) = cancel {
                                if flag.load(Ordering::Relaxed) {
                                    break;
                                }
                            }
                        }
                        let nonce = t_start.wrapping_add(i as u32);
                        if sha256d_from_invariants_fast(template, nonce).is_some() {
                            if let Some((hash_le, diff)) = verify_candidate_cpu(
                                &template.header_template,
                                nonce,
                                &template.target_le,
                            ) {
                                local_hits.push((nonce, hash_le, diff));
                            }
                        }
                        done += 1;
                        i += 1;
                    }
                    (local_hits, done)
                }));
            }

            for handle in handles {
                let (hits, done) = handle.join().expect("CPU worker thread panicked");
                all_hits.extend(hits);
                total_hashes += done;
            }
        });

        all_hits.sort_unstable_by_key(|(nonce, _, _)| *nonce);
        let elapsed_secs = start_time.elapsed().as_secs_f64();
        let ghs = if elapsed_secs > 0.0 {
            (total_hashes as f64) / (elapsed_secs * 1e9)
        } else {
            0.0
        };

        CpuScanResult {
            verified_hits: all_hits,
            hashes_done: total_hashes,
            elapsed_secs,
            ghs,
        }
    }
}
