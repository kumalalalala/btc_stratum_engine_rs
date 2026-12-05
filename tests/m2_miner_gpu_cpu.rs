use std::collections::HashSet;
use std::time::{Duration, Instant};

use btc_stratum_engine_rs::crypto::sha256::sha256d;
use btc_stratum_engine_rs::encoding::hex::decode_hex;
use btc_stratum_engine_rs::math::u256::{
    difficulty_to_target_le, hash_le_meets_target, nbits_to_target,
};
use btc_stratum_engine_rs::miner::{
    encode_worker_extranonce2, sha256d_ptx_str, verify_candidate_cpu, CpuMiner, GpuMiner,
    HashDevice, MinerConfig, MinerError, MiningCoordinator, MiningJob, WorkTemplate,
};

const GENESIS_HEADER_HEX: &str = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
const GENESIS_NONCE: u32 = 2_083_236_893; // 0x7c2b_ac1d
const GENESIS_HASH_LE_HEX: &str =
    "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000";
const GENESIS_NBITS_BE: u32 = 0x1d00_ffff;

const LIVE_PUBLIC_POOL_HEADER_HEX: &str = "00000020f48fda82b362400ee1730e5c2c58a0279e81cb38c6ba00000000000000000000b7cf6369275f33b972fb980fb0e2794d74d4629616d5220d433cd34ce33631144817056b7316021700000000";
const LIVE_PUBLIC_POOL_HASH_LE_HEX: &str =
    "d394302857f4d84010e996e7c8cdd4a9af9cb8f102cb599fde56ddfd54df096d";

fn hex_to_array<const N: usize>(hex: &str) -> [u8; N] {
    let bytes = decode_hex(hex).expect("valid hex");
    assert_eq!(bytes.len(), N);
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    out
}

fn sub_one_lsb(bytes_le: &mut [u8; 32]) {
    for b in bytes_le.iter_mut() {
        if *b > 0 {
            *b -= 1;
            return;
        }
        *b = 0xff;
    }
    panic!("cannot subtract 1 from zero target");
}

#[test]
fn test_ptx_structure_and_gpu_jit_zero_local_spill() {
    let ptx = sha256d_ptx_str();
    assert!(ptx.contains(".version 7.8"));
    assert!(ptx.contains(".target sm_86"));
    assert!(ptx.contains("lop3.b32"));
    assert!(ptx.contains("shf.r.wrap.b32"));
    assert!(ptx.contains("0x00400022"));
    assert!(ptx.contains("0xa41f32e7"));
    assert!(ptx.contains("atom.global.add.u32"));
    assert!(!ptx.contains(".local"));
    assert!(!ptx.contains("atom.global.inc"));

    let mut gpu = GpuMiner::new(&MinerConfig::default()).expect("GPU init & PTX JIT");
    let info = gpu.device_info().clone();
    println!(
        "GPU JIT OK: name='{}' driver={} sm={}.{} SMs={} CU_FUNC_ATTRIBUTE_NUM_REGS={} CU_FUNC_ATTRIBUTE_LOCAL_SIZE_BYTES={} blocks/SM={} theoretical_occupancy_pct={}%",
        info.name,
        info.driver_version,
        info.compute_major,
        info.compute_minor,
        info.multiprocessor_count,
        info.num_regs,
        info.local_size_bytes,
        info.max_active_blocks_per_sm,
        info.theoretical_occupancy_pct
    );

    assert!(info.driver_version >= 11010);
    assert_eq!(info.compute_major, 8);
    assert_eq!(info.compute_minor, 6);
    assert_eq!(info.multiprocessor_count, 48);
    assert_eq!(info.local_size_bytes, 0);
    assert!(info.num_regs > 0);
    assert!(info.max_active_blocks_per_sm > 0);
    assert!(info.theoretical_occupancy_pct > 0);

    // Verify cross-thread migration + Drop safety (no CUDA_ERROR_INVALID_CONTEXT)
    let genesis_hdr: [u8; 80] = hex_to_array(GENESIS_HEADER_HEX);
    let target_le = nbits_to_target(GENESIS_NBITS_BE);
    let tmpl = WorkTemplate::from_header80(genesis_hdr, target_le);
    let handle = std::thread::spawn(move || {
        gpu.bind_to_current_thread()
            .expect("bind context on worker thread");
        let res = gpu
            .launch_batch(&tmpl, GENESIS_NONCE - 32, 64)
            .expect("launch on worker thread");
        assert_eq!(res.candidate_nonces, vec![GENESIS_NONCE]);
        // GpuMiner drops on this worker thread
    });
    handle.join().expect("worker thread join");
}

#[test]
fn test_genesis_d_ge_1_early_exit_gpu_and_cpu() {
    let genesis_hdr: [u8; 80] = hex_to_array(GENESIS_HEADER_HEX);
    let genesis_hash_le: [u8; 32] = hex_to_array(GENESIS_HASH_LE_HEX);
    assert_eq!(sha256d(&genesis_hdr), genesis_hash_le);

    let diff1_target = nbits_to_target(GENESIS_NBITS_BE);
    let tmpl = WorkTemplate::from_header80(genesis_hdr, diff1_target);
    assert!(tmpl.top32_zero);

    let start = GENESIS_NONCE - 12_345;
    let count = 65_536u64;

    let mut gpu = GpuMiner::new(&MinerConfig::default()).expect("GPU init");
    let (gpu_hits, gpu_hashes, _) = gpu
        .scan_range(&tmpl, start, count, None)
        .expect("GPU scan_range");
    assert_eq!(gpu_hashes, count);
    assert_eq!(gpu_hits, vec![GENESIS_NONCE]);

    let cpu = CpuMiner::new(12);
    let cpu_res = cpu.scan_range(&tmpl, start, count, None);
    assert_eq!(cpu_res.hashes_done, count);
    let cpu_hits: Vec<u32> = cpu_res.verified_hits.iter().map(|h| h.0).collect();
    assert_eq!(cpu_hits, vec![GENESIS_NONCE]);

    // Exact target boundary: target == genesis_hash_le -> hits
    let exact_tmpl = WorkTemplate::from_header80(genesis_hdr, genesis_hash_le);
    assert!(exact_tmpl.top32_zero);
    let (gpu_exact, _, _) = gpu
        .scan_range(&exact_tmpl, GENESIS_NONCE - 128, 256, None)
        .expect("GPU exact boundary");
    let cpu_exact: Vec<u32> = cpu
        .scan_range(&exact_tmpl, GENESIS_NONCE - 128, 256, None)
        .verified_hits
        .into_iter()
        .map(|h| h.0)
        .collect();
    assert_eq!(gpu_exact, vec![GENESIS_NONCE]);
    assert_eq!(cpu_exact, vec![GENESIS_NONCE]);

    // -1 LSB boundary: target == genesis_hash_le - 1 -> misses
    let mut below_target = genesis_hash_le;
    sub_one_lsb(&mut below_target);
    let below_tmpl = WorkTemplate::from_header80(genesis_hdr, below_target);
    assert!(below_tmpl.top32_zero);
    let (gpu_below, _, _) = gpu
        .scan_range(&below_tmpl, GENESIS_NONCE - 128, 256, None)
        .expect("GPU -1 LSB boundary");
    let cpu_below = cpu
        .scan_range(&below_tmpl, GENESIS_NONCE - 128, 256, None)
        .verified_hits;
    assert!(gpu_below.is_empty());
    assert!(cpu_below.is_empty());
}

#[test]
fn test_d_lt_1_nonzero_top32_fallback_gpu_and_cpu() {
    let mut gpu = GpuMiner::new(&MinerConfig::default()).expect("GPU init");
    let cpu = CpuMiner::new(12);
    let genesis_hdr: [u8; 80] = hex_to_array(GENESIS_HEADER_HEX);

    // 1) difficulty_to_target_le(0.0001) => target_words_le[7] > 0
    let t_0001 = difficulty_to_target_le(0.0001);
    let tmpl_0001 = WorkTemplate::from_header80(genesis_hdr, t_0001);
    assert!(!tmpl_0001.top32_zero);
    assert!(tmpl_0001.target_words_le[7] > 0);

    let (gpu_hits_1, _, _) = gpu
        .scan_range(&tmpl_0001, 0, 65_536, None)
        .expect("GPU d=0.0001");
    let cpu_hits_1: Vec<u32> = cpu
        .scan_range(&tmpl_0001, 0, 65_536, None)
        .verified_hits
        .into_iter()
        .map(|h| h.0)
        .collect();
    assert_eq!(gpu_hits_1, cpu_hits_1);

    // 2) difficulty_to_target_le(1e-9) => target_le[31] > 0 (scan 512 nonces so hits < max_hits=256)
    let t_1e9 = difficulty_to_target_le(1e-9);
    assert!(t_1e9[31] > 0);
    let tmpl_1e9 = WorkTemplate::from_header80(genesis_hdr, t_1e9);
    assert!(!tmpl_1e9.top32_zero);

    let (gpu_hits_2, _, _) = gpu
        .scan_range(&tmpl_1e9, 0, 512, None)
        .expect("GPU d=1e-9");
    let cpu_hits_2: Vec<u32> = cpu
        .scan_range(&tmpl_1e9, 0, 512, None)
        .verified_hits
        .into_iter()
        .map(|h| h.0)
        .collect();
    assert!(!gpu_hits_2.is_empty());
    assert_eq!(gpu_hits_2, cpu_hits_2);

    // 3) LIVE_PUBLIC_POOL_HEADER_HEX exact target_le[31] == 0x6d boundary and -1 LSB
    let live_hdr: [u8; 80] = hex_to_array(LIVE_PUBLIC_POOL_HEADER_HEX);
    let live_hash: [u8; 32] = hex_to_array(LIVE_PUBLIC_POOL_HASH_LE_HEX);
    assert_eq!(sha256d(&live_hdr), live_hash);
    assert!(live_hash[31] > 0);

    let live_exact = WorkTemplate::from_header80(live_hdr, live_hash);
    assert!(!live_exact.top32_zero);
    let (gpu_live_hit, _, _) = gpu
        .scan_range(&live_exact, 0, 256, None)
        .expect("GPU live exact");
    let cpu_live_hit: Vec<u32> = cpu
        .scan_range(&live_exact, 0, 256, None)
        .verified_hits
        .into_iter()
        .map(|h| h.0)
        .collect();
    assert!(gpu_live_hit.contains(&0));
    assert_eq!(gpu_live_hit, cpu_live_hit);

    let mut live_minus_one = live_hash;
    sub_one_lsb(&mut live_minus_one);
    let live_below = WorkTemplate::from_header80(live_hdr, live_minus_one);
    let (gpu_live_miss, _, _) = gpu
        .scan_range(&live_below, 0, 256, None)
        .expect("GPU live -1 LSB");
    let cpu_live_miss: Vec<u32> = cpu
        .scan_range(&live_below, 0, 256, None)
        .verified_hits
        .into_iter()
        .map(|h| h.0)
        .collect();
    assert!(!gpu_live_miss.contains(&0));
    assert_eq!(gpu_live_miss, cpu_live_miss);
}

#[test]
fn test_gpu_vs_cpu_equivalence_edge_nonces_and_max_hits_saturation() {
    let cfg = MinerConfig {
        max_hits_per_batch: 64,
        ..Default::default()
    };
    let mut gpu = GpuMiner::new(&cfg).expect("GPU init");
    let cpu = CpuMiner::new(12);

    // Dense target: tests atomic buffer saturation at max_hits = 64 without overflow or wraparound
    let hdr_live: [u8; 80] = hex_to_array(LIVE_PUBLIC_POOL_HEADER_HEX);
    let dense_tmpl = WorkTemplate::from_header80(hdr_live, [0xffu8; 32]);

    let batch0 = gpu
        .launch_batch(&dense_tmpl, 0, 256)
        .expect("dense batch at 0");
    assert_eq!(batch0.raw_hit_count, 256);
    assert_eq!(batch0.candidate_nonces.len(), 64);
    for &n in &batch0.candidate_nonces {
        assert!(n < 256);
        assert!(verify_candidate_cpu(&hdr_live, n, &[0xffu8; 32]).is_some());
    }

    // u32::MAX boundary without wraparound: request 1024 starting at u32::MAX - 511 => clamps to 512
    let mut top_target = [0xffu8; 32];
    top_target[31] = 0x10;
    let edge_tmpl = WorkTemplate::from_header80(hdr_live, top_target);
    let (gpu_edge, gpu_done, _) = gpu
        .scan_range(&edge_tmpl, u32::MAX - 511, 1024, None)
        .expect("GPU edge u32::MAX");
    let cpu_edge_res = cpu.scan_range(&edge_tmpl, u32::MAX - 511, 1024, None);
    let cpu_edge: Vec<u32> = cpu_edge_res.verified_hits.into_iter().map(|h| h.0).collect();
    assert_eq!(gpu_done, 512);
    assert_eq!(cpu_edge_res.hashes_done, 512);
    assert_eq!(gpu_edge, cpu_edge);

    // Synthetic headers across 16_384 nonces using a fresh GpuMiner with max_hits_per_batch = 4096
    let mut gpu_eq = GpuMiner::new(&MinerConfig {
        max_hits_per_batch: 4096,
        ..Default::default()
    })
    .expect("GPU init for equivalence");
    for seed in [0x11u8, 0x7au8, 0xc3u8] {
        let mut synth = hdr_live;
        synth[4] ^= seed;
        synth[36] = synth[36].wrapping_add(seed);
        synth[64] ^= seed;
        let tmpl = WorkTemplate::from_header80(synth, top_target);
        let (gpu_hits, _, _) = gpu_eq
            .scan_range(&tmpl, 0x0010_0000, 16_384, None)
            .expect("GPU synth");
        let cpu_hits: Vec<u32> = cpu
            .scan_range(&tmpl, 0x0010_0000, 16_384, None)
            .verified_hits
            .into_iter()
            .map(|h| h.0)
            .collect();
        assert!(!gpu_hits.is_empty());
        assert_eq!(gpu_hits, cpu_hits);
    }
}

#[test]
fn test_12_thread_cpu_disjointness_and_coordinator_audit() {
    // 1. Disjointness across worker_id = 0..=12, seq = 0..100 for extranonce2_size in [1, 2, 4, 8]
    for size in [1usize, 2, 4, 8] {
        let mut seen = HashSet::new();
        let seq_limit = if size == 1 { 19 } else { 100 };
        for wid in 0..=12usize {
            for seq in 0..seq_limit as u64 {
                let en2 = encode_worker_extranonce2(wid, seq, 13, size).expect("encode en2");
                assert_eq!(en2.len(), size);
                assert!(
                    seen.insert(en2),
                    "duplicate extranonce2 for size={size} wid={wid} seq={seq}"
                );
            }
        }
        assert_eq!(seen.len(), 13 * seq_limit);
    }

    // 2. Multi-thread CpuMiner matches single-thread scan with zero duplicates
    let hdr_live: [u8; 80] = hex_to_array(LIVE_PUBLIC_POOL_HEADER_HEX);
    let mut target = [0xffu8; 32];
    target[31] = 0x08;
    let tmpl = WorkTemplate::from_header80(hdr_live, target);

    let cpu1 = CpuMiner::new(1);
    let cpu12 = CpuMiner::new(12);
    assert_eq!(cpu12.thread_count(), 12);

    let r1: Vec<u32> = cpu1
        .scan_range(&tmpl, 1000, 20_000, None)
        .verified_hits
        .into_iter()
        .map(|h| h.0)
        .collect();
    let r12: Vec<u32> = cpu12
        .scan_range(&tmpl, 1000, 20_000, None)
        .verified_hits
        .into_iter()
        .map(|h| h.0)
        .collect();
    assert_eq!(r1, r12);
    let unique_r12: HashSet<u32> = r12.iter().copied().collect();
    assert_eq!(unique_r12.len(), r12.len());

    // 3. MiningCoordinator audit_passed guard + GPU/CPU disjoint share emission
    let cfg = MinerConfig {
        cpu_threads: 12,
        initial_gpu_batch_nonces: 1 << 23,
        min_gpu_batch_nonces: 1 << 20,
        ..Default::default()
    };
    let (coord, rx) = MiningCoordinator::new(cfg).expect("coordinator init");

    let mut bad_job = MiningJob {
        job_id: "unaudited".to_string(),
        version_u32: 0x2000_0000,
        prevhash_le_bytes: [0x11u8; 32],
        coinb1: vec![0x01, 0x00, 0x00, 0x00],
        coinb2: vec![0x00, 0x00, 0x00, 0x00],
        merkle_branches: vec![],
        ntime_u32: 0x6700_0000,
        nbits_u32: 0x1702_1673,
        clean_jobs: true,
        extranonce1: vec![0xaa, 0xbb, 0xcc, 0xdd],
        extranonce2_size: 8,
        share_difficulty: 0.0002,
        network_height: Some(870_000),
        audit_passed: false,
    };
    let err = coord.update_job(bad_job.clone()).unwrap_err();
    assert!(matches!(err, MinerError::AuditFailed(_)));

    bad_job.job_id = "audited-job-1".to_string();
    bad_job.audit_passed = true;
    let target_le = difficulty_to_target_le(bad_job.share_difficulty);
    coord
        .update_job(bad_job.clone())
        .expect("audited job accepted");
    coord.start(true, true).expect("start gpu + cpu");

    let mut seen_gpu = false;
    let mut seen_cpu = false;
    let mut gpu_en2s = HashSet::new();
    let mut cpu_en2s = HashSet::new();
    let mut seen_pairs = HashSet::new();

    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline && !(seen_gpu && seen_cpu) {
        if let Ok(share) = rx.recv_timeout(Duration::from_millis(100)) {
            let hdr = bad_job
                .build_header80(&share.extranonce2)
                .expect("build header");
            let (expected_hash, _) = verify_candidate_cpu(&hdr, share.nonce_u32, &target_le)
                .expect("share must pass CPU verification");
            assert_eq!(share.hash_le, expected_hash);
            assert!(hash_le_meets_target(&share.hash_le, &target_le));
            assert!(
                seen_pairs.insert((share.extranonce2.clone(), share.nonce_u32)),
                "duplicate (extranonce2, nonce) emitted"
            );
            match share.source {
                HashDevice::Gpu => {
                    seen_gpu = true;
                    gpu_en2s.insert(share.extranonce2);
                }
                HashDevice::Cpu => {
                    seen_cpu = true;
                    cpu_en2s.insert(share.extranonce2);
                }
            }
        }
    }

    let stats = coord.stats();
    coord.shutdown();

    assert!(seen_gpu, "expected at least one GPU share");
    assert!(seen_cpu, "expected at least one CPU share");
    assert!(
        gpu_en2s.is_disjoint(&cpu_en2s),
        "GPU and CPU extranonce2 sets must be disjoint"
    );
    assert!(stats.gpu_hashes_total > 0);
    assert!(stats.cpu_hashes_total > 0);
    assert_eq!(stats.gpu_false_positives, 0);
}

#[test]
fn test_gpu_tdr_safe_live_benchmark() {
    let mut gpu = GpuMiner::new(&MinerConfig::default()).expect("GPU init");
    let info = gpu.device_info().clone();
    assert_eq!(info.local_size_bytes, 0);

    let genesis_hdr: [u8; 80] = hex_to_array(GENESIS_HEADER_HEX);
    let diff1 = nbits_to_target(GENESIS_NBITS_BE);
    let tmpl = WorkTemplate::from_header80(genesis_hdr, diff1);

    // Warmup launch
    let _ = gpu
        .launch_batch(&tmpl, 0, 1 << 24)
        .expect("warmup launch");

    let mut total_hashes = 0u64;
    let mut total_ms = 0.0f64;

    // 8 batches of 2^25 nonces
    for i in 0..8u32 {
        let start_nonce = i.wrapping_mul(1 << 25);
        let res = gpu
            .launch_batch(&tmpl, start_nonce, 1 << 25)
            .expect("2^25 batch");
        assert!(
            res.elapsed_ms < 1500.0,
            "2^25 batch {i} took {} ms (risks WDDM TDR)",
            res.elapsed_ms
        );
        total_hashes += res.hashes_done;
        total_ms += res.elapsed_ms as f64;
        println!(
            "CUDA GPU batch 2^25 #{i}: elapsed_ms={:.3} ms, throughput={:.4} GH/s",
            res.elapsed_ms, res.ghs
        );
    }

    // 4 batches of 2^26 nonces
    for i in 0..4u32 {
        let start_nonce = 0x2000_0000u32.wrapping_add(i.wrapping_mul(1 << 26));
        let res = gpu
            .launch_batch(&tmpl, start_nonce, 1 << 26)
            .expect("2^26 batch");
        assert!(
            res.elapsed_ms < 1500.0,
            "2^26 batch {i} took {} ms (risks WDDM TDR)",
            res.elapsed_ms
        );
        total_hashes += res.hashes_done;
        total_ms += res.elapsed_ms as f64;
        println!(
            "CUDA GPU batch 2^26 #{i}: elapsed_ms={:.3} ms, throughput={:.4} GH/s",
            res.elapsed_ms, res.ghs
        );
    }

    let avg_ghs = (total_hashes as f64) / (total_ms * 1e6);
    println!(
        "CUDA GPU BENCHMARK SUMMARY: total_hashes={} total_ms={:.3} avg_GH/s={:.4} regs={} local_bytes={} occupancy={}%",
        total_hashes,
        total_ms,
        avg_ghs,
        info.num_regs,
        info.local_size_bytes,
        info.theoretical_occupancy_pct
    );
    assert!(avg_ghs > 0.0);
}
