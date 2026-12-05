use std::collections::{BTreeMap, VecDeque};
use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::encoding::json::JsonValue;
use crate::miner::{
    HashDevice as MinerDevice, MinerConfig, MinerStats, MiningCoordinator, MiningJob as MinerJob,
    ShareCandidate as MinerShare,
};
use crate::stratum::{
    validate_pool_endpoint_with_policy, EndpointPolicy, HashDevice as StratumDevice,
    MiningJob as StratumJob, PoolEndpoint, ShareCandidate as StratumShare, StratumClient,
    StratumConfig, StratumEvent, DEFAULT_POOL_ENDPOINT,
};
use crate::wallet::{unix_secs_to_iso8601_utc, Wallet};
use crate::web::server::{ApiError, SseHub, WebBackend};

const MAX_VALID_JOB_IDS: usize = 16;
const MAX_HASHRATE_HISTORY: usize = 120;
const MAX_ACTIVITY_ENTRIES: usize = 150;
const MAX_SUGGESTED_DIFF: f64 = 1e15;

/// Thin 1:1 bridge converting `stratum::MiningJob` into `miner::MiningJob`.
pub fn bridge_stratum_job_to_miner(job: &StratumJob) -> MinerJob {
    MinerJob {
        job_id: job.job_id.clone(),
        version_u32: job.version_u32,
        prevhash_le_bytes: job.prevhash_le_bytes,
        coinb1: job.coinb1.clone(),
        coinb2: job.coinb2.clone(),
        merkle_branches: job.merkle_branches.clone(),
        ntime_u32: job.ntime_u32,
        nbits_u32: job.nbits_u32,
        clean_jobs: job.clean_jobs,
        extranonce1: job.extranonce1.clone(),
        extranonce2_size: job.extranonce2_size,
        share_difficulty: job.share_difficulty,
        network_height: job.network_height,
        audit_passed: job.audit_passed,
    }
}

/// Thin 1:1 bridge converting `miner::ShareCandidate` into `stratum::ShareCandidate`.
pub fn bridge_miner_share_to_stratum(cand: &MinerShare) -> StratumShare {
    StratumShare {
        job_id: cand.job_id.clone(),
        extranonce2: cand.extranonce2.clone(),
        ntime_u32: cand.ntime_u32,
        nonce_u32: cand.nonce_u32,
        hash_le: cand.hash_le,
        difficulty: cand.difficulty,
        source: match cand.source {
            MinerDevice::Gpu => StratumDevice::Gpu,
            MinerDevice::Cpu => StratumDevice::Cpu,
        },
    }
}

#[derive(Clone, Debug, PartialEq)]
struct StratumConfigSignature {
    endpoint: String,
    payout_address: String,
    worker_name: String,
    suggested_difficulty: f64,
}

struct ActiveStratum {
    client: Arc<StratumClient>,
    session_gen: u64,
    config_sig: StratumConfigSignature,
    event_thread: Option<JoinHandle<()>>,
}

impl ActiveStratum {
    fn stop_and_join(mut self) {
        self.client.stop();
        if let Some(h) = self.event_thread.take() {
            let _ = h.join();
        }
    }
}

struct JobFilter {
    session_gen: u64,
    accepting_shares: bool,
    valid_job_ids: VecDeque<String>,
    last_valid_job: Option<MinerJob>,
}

#[derive(Clone, Debug)]
struct HashratePoint {
    ts: u64,
    gpu_ghs: f64,
    cpu_ghs: f64,
    total_ghs: f64,
}

#[derive(Clone, Debug)]
struct ActivityEntry {
    id: u64,
    timestamp: String,
    level: &'static str,
    category: &'static str,
    message: String,
}

struct TelemetryData {
    wallet: Option<Wallet>,
    pool_endpoint: String,
    suggested_diff: f64,
    worker_name: String,
    stratum_connected: bool,
    stratum_endpoint: Option<String>,
    extranonce1_hex: Option<String>,
    extranonce2_size: Option<usize>,
    stratum_status: &'static str,
    last_error: Option<String>,
    current_difficulty: Option<f64>,
    current_job_id: Option<String>,
    block_height: Option<u64>,
    audit_passed: Option<bool>,
    audit_reason: Option<String>,
    shares_accepted: u64,
    shares_rejected: u64,
    shares_stale: u64,
    best_diff: f64,
    smoothed_ghs: f64,
    peak_ghs: f64,
    hashrate_history: VecDeque<HashratePoint>,
    activity: VecDeque<ActivityEntry>,
    next_activity_id: u64,
}

impl TelemetryData {
    fn push_activity(
        &mut self,
        level: &'static str,
        category: &'static str,
        message: impl Into<String>,
    ) {
        let id = self.next_activity_id;
        self.next_activity_id += 1;
        let clean = sanitize_user_message(&message.into());
        if self.activity.len() >= MAX_ACTIVITY_ENTRIES {
            self.activity.pop_front();
        }
        self.activity.push_back(ActivityEntry {
            id,
            timestamp: now_utc_iso8601(),
            level,
            category,
            message: clean,
        });
    }
}

pub struct EngineState {
    wallet_path: PathBuf,
    control_lock: Mutex<()>,
    coordinator: Arc<MiningCoordinator>,
    gpu_available: bool,
    gpu_name: Option<String>,
    gpu_error: Option<String>,
    stratum_runtime: Mutex<Option<ActiveStratum>>,
    job_filter: RwLock<JobFilter>,
    telemetry: Mutex<TelemetryData>,
    sse_hub: Arc<SseHub>,
    shutdown_flag: Arc<AtomicBool>,
    stopped_once: AtomicBool,
    next_session_gen: AtomicU64,
    bg_threads: Mutex<Vec<JoinHandle<()>>>,
}

impl Drop for EngineState {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl EngineState {
    pub fn new(data_dir: PathBuf) -> Result<Arc<Self>, String> {
        let wallet_path = data_dir.join("wallet.json");

        let (coordinator, share_rx, gpu_available, gpu_name, gpu_error) =
            match MiningCoordinator::new(MinerConfig {
                enable_gpu: true,
                enable_cpu: true,
                ..Default::default()
            }) {
                Ok((coord, rx)) => {
                    let info = coord.gpu_info();
                    let available = info.is_some();
                    let name = info.map(|i| i.name);
                    (Arc::new(coord), rx, available, name, None)
                }
                Err(gpu_err) => {
                    let (coord, rx) = MiningCoordinator::new(MinerConfig {
                        enable_gpu: false,
                        enable_cpu: true,
                        ..Default::default()
                    })
                    .map_err(|e| format!("Failed to initialize CPU mining coordinator: {e}"))?;
                    let msg = sanitize_user_message(&gpu_err.to_string());
                    (Arc::new(coord), rx, false, None, Some(msg))
                }
            };

        let mut telemetry = TelemetryData {
            wallet: None,
            pool_endpoint: DEFAULT_POOL_ENDPOINT.to_string(),
            suggested_diff: 2.0,
            worker_name: "rig1".to_string(),
            stratum_connected: false,
            stratum_endpoint: None,
            extranonce1_hex: None,
            extranonce2_size: None,
            stratum_status: "idle",
            last_error: None,
            current_difficulty: None,
            current_job_id: None,
            block_height: None,
            audit_passed: None,
            audit_reason: None,
            shares_accepted: 0,
            shares_rejected: 0,
            shares_stale: 0,
            best_diff: 0.0,
            smoothed_ghs: 0.0,
            peak_ghs: 0.0,
            hashrate_history: VecDeque::with_capacity(MAX_HASHRATE_HISTORY),
            activity: VecDeque::with_capacity(MAX_ACTIVITY_ENTRIES),
            next_activity_id: 1,
        };

        match OpenOptions::new().read(true).open(&wallet_path) {
            Ok(_) => match Wallet::load(&wallet_path) {
                Ok(w) => {
                    let addr = w.address().to_string();
                    telemetry.wallet = Some(w);
                    telemetry.push_activity("ok", "wallet", format!("Loaded saved wallet {addr}"));
                }
                Err(_) => {
                    telemetry.push_activity(
                        "warn",
                        "wallet",
                        "Existing wallet file could not be validated at startup",
                    );
                }
            },
            Err(e) if e.kind() == ErrorKind::NotFound => {
                telemetry.push_activity("info", "system", "Engine initialized on Mainnet");
            }
            Err(_) => {
                telemetry.push_activity("info", "system", "Engine initialized on Mainnet");
            }
        }

        let state = Arc::new(Self {
            wallet_path,
            control_lock: Mutex::new(()),
            coordinator,
            gpu_available,
            gpu_name,
            gpu_error,
            stratum_runtime: Mutex::new(None),
            job_filter: RwLock::new(JobFilter {
                session_gen: 0,
                accepting_shares: false,
                valid_job_ids: VecDeque::with_capacity(MAX_VALID_JOB_IDS),
                last_valid_job: None,
            }),
            telemetry: Mutex::new(telemetry),
            sse_hub: Arc::new(SseHub::new()),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            stopped_once: AtomicBool::new(false),
            next_session_gen: AtomicU64::new(1),
            bg_threads: Mutex::new(Vec::new()),
        });

        let weak_fwd = Arc::downgrade(&state);
        let fwd_stop = Arc::clone(&state.shutdown_flag);
        let fwd_handle = thread::Builder::new()
            .name("engine-share-fwd".to_string())
            .spawn(move || run_share_forwarder(weak_fwd, share_rx, fwd_stop))
            .map_err(|e| format!("Failed to spawn share forwarder thread: {e}"))?;

        let weak_tel = Arc::downgrade(&state);
        let tel_stop = Arc::clone(&state.shutdown_flag);
        let tel_handle = thread::Builder::new()
            .name("engine-telemetry".to_string())
            .spawn(move || run_telemetry_sampler(weak_tel, tel_stop))
            .map_err(|e| format!("Failed to spawn telemetry sampler thread: {e}"))?;

        {
            let mut bg = state.bg_threads.lock().unwrap_or_else(|e| e.into_inner());
            bg.push(fwd_handle);
            bg.push(tel_handle);
        }

        Ok(state)
    }

    pub fn shutdown(&self) {
        if self.stopped_once.swap(true, Ordering::AcqRel) {
            return;
        }
        self.shutdown_flag.store(true, Ordering::Release);

        let active_stratum = {
            let mut rt = self.stratum_runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.take()
        };
        if let Some(active) = active_stratum {
            active.stop_and_join();
        }

        {
            let mut filter = self.job_filter.write().unwrap_or_else(|e| e.into_inner());
            filter.accepting_shares = false;
            filter.valid_job_ids.clear();
            filter.last_valid_job = None;
        }

        self.coordinator.clear_job();
        self.coordinator.shutdown();

        let threads: Vec<JoinHandle<()>> = {
            let mut bg = self.bg_threads.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *bg)
        };
        for h in threads {
            let _ = h.join();
        }
    }

    fn build_state_json(&self) -> JsonValue {
        let stats: MinerStats = self.coordinator.stats();
        let tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());

        let mut wallet_map = BTreeMap::new();
        if let Some(ref w) = tel.wallet {
            let info = w.info();
            wallet_map.insert("loaded".to_string(), JsonValue::Bool(true));
            wallet_map.insert("address".to_string(), JsonValue::from(info.address));
            wallet_map.insert("pubkey_hex".to_string(), JsonValue::from(info.pubkey_hex));
            wallet_map.insert("created_at".to_string(), JsonValue::from(info.created_at));
        } else {
            wallet_map.insert("loaded".to_string(), JsonValue::Bool(false));
            wallet_map.insert("address".to_string(), JsonValue::Null);
            wallet_map.insert("pubkey_hex".to_string(), JsonValue::Null);
            wallet_map.insert("created_at".to_string(), JsonValue::Null);
        }

        let mut mining_map = BTreeMap::new();
        mining_map.insert("gpu_active".to_string(), JsonValue::Bool(stats.gpu_active));
        mining_map.insert("cpu_active".to_string(), JsonValue::Bool(stats.cpu_active));
        mining_map.insert(
            "gpu_available".to_string(),
            JsonValue::Bool(self.gpu_available),
        );
        mining_map.insert(
            "gpu_name".to_string(),
            match &self.gpu_name {
                Some(n) => JsonValue::from(n.as_str()),
                None => JsonValue::Null,
            },
        );
        mining_map.insert(
            "gpu_error".to_string(),
            match &self.gpu_error {
                Some(e) => JsonValue::from(sanitize_user_message(e)),
                None => JsonValue::Null,
            },
        );
        mining_map.insert(
            "cpu_threads".to_string(),
            JsonValue::from_u64(stats.cpu_threads as u64),
        );

        let history_json: Vec<JsonValue> = tel
            .hashrate_history
            .iter()
            .map(|pt| {
                let mut m = BTreeMap::new();
                m.insert("ts".to_string(), JsonValue::from_u64(pt.ts));
                m.insert("gpu_ghs".to_string(), JsonValue::from_f64_or_null(pt.gpu_ghs));
                m.insert("cpu_ghs".to_string(), JsonValue::from_f64_or_null(pt.cpu_ghs));
                m.insert(
                    "total_ghs".to_string(),
                    JsonValue::from_f64_or_null(pt.total_ghs),
                );
                JsonValue::Object(m)
            })
            .collect();

        let mut hashrate_map = BTreeMap::new();
        hashrate_map.insert(
            "total_ghs".to_string(),
            JsonValue::from_f64_or_null(stats.total_hashrate_ghs),
        );
        hashrate_map.insert(
            "gpu_ghs".to_string(),
            JsonValue::from_f64_or_null(stats.gpu_hashrate_ghs),
        );
        hashrate_map.insert(
            "cpu_ghs".to_string(),
            JsonValue::from_f64_or_null(stats.cpu_hashrate_ghs),
        );
        hashrate_map.insert(
            "smoothed_ghs".to_string(),
            JsonValue::from_f64_or_null(tel.smoothed_ghs),
        );
        hashrate_map.insert(
            "peak_ghs".to_string(),
            JsonValue::from_f64_or_null(tel.peak_ghs),
        );
        hashrate_map.insert(
            "gpu_hashes_total".to_string(),
            JsonValue::from_u64(stats.gpu_hashes_total),
        );
        hashrate_map.insert(
            "cpu_hashes_total".to_string(),
            JsonValue::from_u64(stats.cpu_hashes_total),
        );
        hashrate_map.insert("history".to_string(), JsonValue::Array(history_json));

        let mut shares_map = BTreeMap::new();
        shares_map.insert(
            "accepted".to_string(),
            JsonValue::from_u64(tel.shares_accepted),
        );
        shares_map.insert(
            "rejected".to_string(),
            JsonValue::from_u64(tel.shares_rejected),
        );
        shares_map.insert("stale".to_string(), JsonValue::from_u64(tel.shares_stale));
        shares_map.insert(
            "best_diff".to_string(),
            JsonValue::from_f64_or_null(tel.best_diff),
        );

        let mut pool_map = BTreeMap::new();
        pool_map.insert(
            "endpoint".to_string(),
            JsonValue::from(tel.pool_endpoint.as_str()),
        );
        pool_map.insert(
            "connected".to_string(),
            JsonValue::Bool(tel.stratum_connected),
        );
        pool_map.insert(
            "worker".to_string(),
            JsonValue::from(tel.worker_name.as_str()),
        );
        pool_map.insert(
            "suggested_diff".to_string(),
            JsonValue::from_f64_or_null(tel.suggested_diff),
        );
        pool_map.insert(
            "session_diff".to_string(),
            if tel.stratum_connected {
                tel.current_difficulty
                    .map(JsonValue::from_f64_or_null)
                    .unwrap_or(JsonValue::Null)
            } else {
                JsonValue::Null
            },
        );
        pool_map.insert("status".to_string(), JsonValue::from(tel.stratum_status));
        pool_map.insert(
            "last_error".to_string(),
            match &tel.last_error {
                Some(e) => JsonValue::from(e.as_str()),
                None => JsonValue::Null,
            },
        );

        let mut stratum_map = BTreeMap::new();
        stratum_map.insert(
            "connected".to_string(),
            JsonValue::Bool(tel.stratum_connected),
        );
        stratum_map.insert(
            "endpoint".to_string(),
            match &tel.stratum_endpoint {
                Some(ep) => JsonValue::from(ep.as_str()),
                None => JsonValue::Null,
            },
        );
        stratum_map.insert(
            "extranonce1_hex".to_string(),
            match &tel.extranonce1_hex {
                Some(h) => JsonValue::from(h.as_str()),
                None => JsonValue::Null,
            },
        );
        stratum_map.insert(
            "extranonce2_size".to_string(),
            match tel.extranonce2_size {
                Some(sz) => JsonValue::from_u64(sz as u64),
                None => JsonValue::Null,
            },
        );
        stratum_map.insert(
            "current_difficulty".to_string(),
            tel.current_difficulty
                .map(JsonValue::from_f64_or_null)
                .unwrap_or(JsonValue::Null),
        );
        stratum_map.insert(
            "audit_passed".to_string(),
            match tel.audit_passed {
                Some(b) => JsonValue::Bool(b),
                None => JsonValue::Null,
            },
        );
        stratum_map.insert(
            "audit_reason".to_string(),
            match &tel.audit_reason {
                Some(r) => JsonValue::from(sanitize_user_message(r)),
                None => JsonValue::Null,
            },
        );

        let mut audit_map = BTreeMap::new();
        audit_map.insert(
            "passed".to_string(),
            match tel.audit_passed {
                Some(b) => JsonValue::Bool(b),
                None => JsonValue::Null,
            },
        );
        audit_map.insert(
            "status".to_string(),
            JsonValue::from(match tel.audit_passed {
                Some(true) => "verified",
                Some(false) => "blocked",
                None => "pending",
            }),
        );
        audit_map.insert(
            "detail".to_string(),
            match (tel.audit_passed, &tel.audit_reason) {
                (Some(true), _) => JsonValue::from("Coinbase payout verified for active wallet"),
                (Some(false), Some(r)) => JsonValue::from(sanitize_user_message(r)),
                (Some(false), None) => JsonValue::from("Coinbase payout verification failed"),
                (None, _) => JsonValue::from("Awaiting pool work"),
            },
        );

        let mut network_map = BTreeMap::new();
        network_map.insert(
            "block_height".to_string(),
            match tel.block_height {
                Some(h) => JsonValue::from_u64(h),
                None => JsonValue::Null,
            },
        );
        network_map.insert(
            "job_id".to_string(),
            match &tel.current_job_id {
                Some(j) => JsonValue::from(j.as_str()),
                None => JsonValue::Null,
            },
        );

        let activity_arr: Vec<JsonValue> = tel
            .activity
            .iter()
            .map(|entry| {
                let mut m = BTreeMap::new();
                m.insert("id".to_string(), JsonValue::from_u64(entry.id));
                m.insert(
                    "timestamp".to_string(),
                    JsonValue::from(entry.timestamp.as_str()),
                );
                m.insert("level".to_string(), JsonValue::from(entry.level));
                m.insert("category".to_string(), JsonValue::from(entry.category));
                m.insert("message".to_string(), JsonValue::from(entry.message.as_str()));
                JsonValue::Object(m)
            })
            .collect();

        let engine_status = if stats.gpu_active || stats.cpu_active {
            "mining"
        } else {
            "idle"
        };

        let mut root = BTreeMap::new();
        root.insert("engine_status".to_string(), JsonValue::from(engine_status));
        root.insert("wallet".to_string(), JsonValue::Object(wallet_map));
        root.insert("mining".to_string(), JsonValue::Object(mining_map));
        root.insert("hashrate".to_string(), JsonValue::Object(hashrate_map));
        root.insert("shares".to_string(), JsonValue::Object(shares_map));
        root.insert("pool".to_string(), JsonValue::Object(pool_map));
        root.insert("stratum".to_string(), JsonValue::Object(stratum_map));
        root.insert("coinbase_audit".to_string(), JsonValue::Object(audit_map));
        root.insert("network".to_string(), JsonValue::Object(network_map));
        root.insert("activity".to_string(), JsonValue::Array(activity_arr));

        JsonValue::Object(root)
    }

    fn broadcast_current_state(&self) {
        let snapshot = self.build_state_json();
        self.sse_hub.broadcast_state(&snapshot);
    }

    fn stop_stratum_and_clear_job(&self) {
        let old = {
            let mut rt = self.stratum_runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.take()
        };
        if let Some(active) = old {
            active.stop_and_join();
        }
        {
            let mut filter = self.job_filter.write().unwrap_or_else(|e| e.into_inner());
            filter.accepting_shares = false;
            filter.valid_job_ids.clear();
            filter.last_valid_job = None;
        }
        self.coordinator.clear_job();
    }

    fn start_stratum_session(
        self: &Arc<Self>,
        sig: StratumConfigSignature,
        policy: EndpointPolicy,
    ) -> Result<(), ApiError> {
        self.stop_stratum_and_clear_job();

        let session_gen = self.next_session_gen.fetch_add(1, Ordering::AcqRel);
        {
            let mut filter = self.job_filter.write().unwrap_or_else(|e| e.into_inner());
            filter.session_gen = session_gen;
            filter.accepting_shares = false;
            filter.valid_job_ids.clear();
            filter.last_valid_job = None;
        }
        {
            let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
            tel.stratum_connected = false;
            tel.stratum_endpoint = Some(sig.endpoint.clone());
            tel.extranonce1_hex = None;
            tel.extranonce2_size = None;
            tel.stratum_status = "connecting";
            tel.last_error = None;
            tel.current_difficulty = Some(sig.suggested_difficulty);
            tel.current_job_id = None;
            tel.audit_passed = None;
            tel.audit_reason = None;
        }

        let cfg = StratumConfig {
            endpoint: sig.endpoint.clone(),
            payout_address: sig.payout_address.clone(),
            worker_name: sig.worker_name.clone(),
            suggested_difficulty: sig.suggested_difficulty,
            policy,
            ..Default::default()
        };

        let client = Arc::new(
            StratumClient::start(cfg)
                .map_err(|e| ApiError::BadRequest(sanitize_user_message(&e)))?,
        );

        let weak_state = Arc::downgrade(self);
        let thread_client = Arc::clone(&client);
        let thread_stop = Arc::clone(&self.shutdown_flag);
        let event_thread = thread::Builder::new()
            .name(format!("stratum-events-{session_gen}"))
            .spawn(move || {
                run_stratum_event_loop(weak_state, thread_client, session_gen, thread_stop);
            })
            .map_err(|e| {
                client.stop();
                ApiError::Internal(format!("Failed to spawn pool event thread: {e}"))
            })?;

        let mut rt = self.stratum_runtime.lock().unwrap_or_else(|e| e.into_inner());
        *rt = Some(ActiveStratum {
            client,
            session_gen,
            config_sig: sig,
            event_thread: Some(event_thread),
        });
        Ok(())
    }

    fn handle_stratum_event(&self, session_gen: u64, event: StratumEvent) {
        {
            let filter = self.job_filter.read().unwrap_or_else(|e| e.into_inner());
            if filter.session_gen != session_gen {
                return;
            }
        }

        match event {
            StratumEvent::Connected {
                endpoint,
                extranonce1_hex,
                extranonce2_size,
            } => {
                {
                    let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                    tel.stratum_connected = true;
                    tel.stratum_endpoint = Some(endpoint.clone());
                    tel.extranonce1_hex = Some(extranonce1_hex);
                    tel.extranonce2_size = Some(extranonce2_size);
                    tel.stratum_status = "connected";
                    tel.last_error = None;
                    tel.push_activity("ok", "pool", format!("Connected to {endpoint}"));
                }
                self.broadcast_current_state();
            }
            StratumEvent::ExtranonceChanged {
                extranonce1_hex,
                extranonce2_size,
            } => {
                {
                    let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                    tel.extranonce1_hex = Some(extranonce1_hex);
                    tel.extranonce2_size = Some(extranonce2_size);
                    tel.push_activity(
                        "info",
                        "pool",
                        format!("Pool extranonce updated ({extranonce2_size} bytes)"),
                    );
                }
                self.broadcast_current_state();
            }
            StratumEvent::DifficultyChanged(diff) => {
                let updated_job = {
                    let mut filter = self.job_filter.write().unwrap_or_else(|e| e.into_inner());
                    if filter.session_gen != session_gen {
                        return;
                    }
                    if let Some(ref mut job) = filter.last_valid_job {
                        job.share_difficulty = diff;
                    }
                    filter.last_valid_job.clone()
                };
                if let Some(job) = updated_job {
                    let _ = self.coordinator.update_job(job);
                }
                {
                    let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                    tel.current_difficulty = Some(diff);
                    tel.push_activity(
                        "info",
                        "pool",
                        format!("Pool difficulty updated to {diff:.4}"),
                    );
                }
                self.broadcast_current_state();
            }
            StratumEvent::NewJob(sjob) => {
                let mjob = bridge_stratum_job_to_miner(&sjob);
                let job_id = mjob.job_id.clone();
                let diff = mjob.share_difficulty;
                let height = mjob.network_height;
                let clean_jobs = mjob.clean_jobs;

                {
                    let mut filter = self.job_filter.write().unwrap_or_else(|e| e.into_inner());
                    if filter.session_gen != session_gen {
                        return;
                    }
                    if clean_jobs {
                        filter.valid_job_ids.clear();
                    }
                    if !filter.valid_job_ids.iter().any(|id| id == &job_id) {
                        if filter.valid_job_ids.len() >= MAX_VALID_JOB_IDS {
                            filter.valid_job_ids.pop_front();
                        }
                        filter.valid_job_ids.push_back(job_id.clone());
                    }
                    filter.accepting_shares = true;
                    filter.last_valid_job = Some(mjob.clone());
                }

                let _ = self.coordinator.update_job(mjob);

                {
                    let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                    tel.audit_passed = Some(true);
                    tel.audit_reason = None;
                    tel.current_job_id = Some(job_id.clone());
                    tel.current_difficulty = Some(diff);
                    if let Some(h) = height {
                        tel.block_height = Some(h);
                    }
                    tel.push_activity("info", "work", format!("New pool work accepted (job {job_id})"));
                }
                self.broadcast_current_state();
            }
            StratumEvent::CoinbaseAuditFailed { job_id, reason } => {
                {
                    let mut filter = self.job_filter.write().unwrap_or_else(|e| e.into_inner());
                    if filter.session_gen != session_gen {
                        return;
                    }
                    filter.accepting_shares = false;
                    filter.valid_job_ids.clear();
                    filter.last_valid_job = None;
                }
                self.coordinator.clear_job();

                {
                    let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                    tel.audit_passed = Some(false);
                    tel.audit_reason = Some(sanitize_user_message(&reason));
                    tel.current_job_id = Some(job_id.clone());
                    tel.push_activity(
                        "error",
                        "security",
                        format!("Security check blocked job {job_id}: payout verification failed"),
                    );
                }
                self.broadcast_current_state();
            }
            StratumEvent::ShareAccepted {
                job_id, difficulty, ..
            } => {
                {
                    let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                    tel.shares_accepted = tel.shares_accepted.saturating_add(1);
                    if difficulty.is_finite() && difficulty > tel.best_diff {
                        tel.best_diff = difficulty;
                    }
                    tel.push_activity(
                        "ok",
                        "share",
                        format!("Share accepted on job {job_id} (difficulty {difficulty:.4})"),
                    );
                }
                self.broadcast_current_state();
            }
            StratumEvent::ShareRejected {
                job_id,
                reason,
                is_stale,
                ..
            } => {
                {
                    let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                    if is_stale {
                        tel.shares_stale = tel.shares_stale.saturating_add(1);
                        tel.push_activity(
                            "warn",
                            "share",
                            format!("Stale share on job {job_id}: {}", sanitize_user_message(&reason)),
                        );
                    } else {
                        tel.shares_rejected = tel.shares_rejected.saturating_add(1);
                        tel.push_activity(
                            "error",
                            "share",
                            format!(
                                "Share rejected on job {job_id}: {}",
                                sanitize_user_message(&reason)
                            ),
                        );
                    }
                }
                self.broadcast_current_state();
            }
            StratumEvent::Disconnected { reason } => {
                {
                    let mut filter = self.job_filter.write().unwrap_or_else(|e| e.into_inner());
                    if filter.session_gen != session_gen {
                        return;
                    }
                    filter.accepting_shares = false;
                    filter.valid_job_ids.clear();
                }
                self.coordinator.clear_job();

                {
                    let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                    tel.stratum_connected = false;
                    tel.stratum_status = "reconnecting";
                    tel.current_difficulty = None;
                    tel.last_error = Some(sanitize_user_message(&reason));
                    tel.push_activity(
                        "warn",
                        "pool",
                        format!("Pool connection lost: {}", sanitize_user_message(&reason)),
                    );
                }
                self.broadcast_current_state();
            }
            StratumEvent::Stopped => {
                {
                    let mut filter = self.job_filter.write().unwrap_or_else(|e| e.into_inner());
                    if filter.session_gen == session_gen {
                        filter.accepting_shares = false;
                        filter.valid_job_ids.clear();
                        filter.last_valid_job = None;
                    }
                }
                {
                    let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                    tel.stratum_connected = false;
                    tel.stratum_status = "idle";
                    tel.current_difficulty = None;
                    tel.current_job_id = None;
                    tel.audit_passed = None;
                    tel.audit_reason = None;
                }
                self.broadcast_current_state();
            }
        }
    }
}

impl WebBackend for Arc<EngineState> {
    fn state_json(&self) -> JsonValue {
        self.build_state_json()
    }

    fn generate_wallet(&self) -> Result<JsonValue, ApiError> {
        let _guard = self.control_lock.lock().unwrap_or_else(|e| e.into_inner());
        let stats = self.coordinator.stats();
        if stats.gpu_active || stats.cpu_active {
            return Err(ApiError::Conflict(
                "Stop active mining before generating a new wallet".to_string(),
            ));
        }

        let wallet = Wallet::generate_and_save(&self.wallet_path)
            .map_err(|e| ApiError::Internal(sanitize_user_message(&e)))?;
        let addr = wallet.address().to_string();

        {
            let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
            tel.wallet = Some(wallet);
            tel.push_activity("ok", "wallet", format!("Generated new Mainnet wallet {addr}"));
        }

        let snapshot = self.build_state_json();
        self.sse_hub.broadcast_state(&snapshot);
        Ok(snapshot)
    }

    fn load_wallet(&self) -> Result<JsonValue, ApiError> {
        let _guard = self.control_lock.lock().unwrap_or_else(|e| e.into_inner());
        let stats = self.coordinator.stats();
        if stats.gpu_active || stats.cpu_active {
            return Err(ApiError::Conflict(
                "Stop active mining before loading a different wallet".to_string(),
            ));
        }

        if !self.wallet_path.exists() {
            return Err(ApiError::NotFound(
                "wallet.json was not found in the working directory".to_string(),
            ));
        }

        let wallet = Wallet::load(&self.wallet_path)
            .map_err(|e| ApiError::BadRequest(sanitize_user_message(&e)))?;
        let addr = wallet.address().to_string();

        {
            let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
            tel.wallet = Some(wallet);
            tel.push_activity("ok", "wallet", format!("Loaded wallet {addr}"));
        }

        let snapshot = self.build_state_json();
        self.sse_hub.broadcast_state(&snapshot);
        Ok(snapshot)
    }

    fn reveal_wif(&self, body: &JsonValue) -> Result<JsonValue, ApiError> {
        let obj = body
            .as_object()
            .ok_or_else(|| ApiError::BadRequest("Request body must be a JSON object".to_string()))?;
        let confirm = obj
            .get("confirm")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        if !confirm {
            return Err(ApiError::BadRequest(
                "Explicit confirmation {\"confirm\": true} is required to reveal private key"
                    .to_string(),
            ));
        }

        let tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        let wallet = tel.wallet.as_ref().ok_or_else(|| {
            ApiError::NotFound("No wallet is currently loaded".to_string())
        })?;
        let secret = wallet
            .export_secret(true)
            .map_err(|e| ApiError::BadRequest(sanitize_user_message(&e)))?;

        let mut resp = BTreeMap::new();
        resp.insert("address".to_string(), JsonValue::from(wallet.address()));
        resp.insert("wif".to_string(), JsonValue::from(secret.wif));
        resp.insert("privkey_hex".to_string(), JsonValue::from(secret.privkey_hex));
        Ok(JsonValue::Object(resp))
    }

    fn start_mining(&self, body: &JsonValue) -> Result<JsonValue, ApiError> {
        let obj = body
            .as_object()
            .ok_or_else(|| ApiError::BadRequest("Request body must be a JSON object".to_string()))?;

        let gpu = match obj.get("gpu") {
            Some(v) => v
                .as_bool()
                .ok_or_else(|| ApiError::BadRequest("'gpu' must be a boolean".to_string()))?,
            None => false,
        };
        let cpu = match obj.get("cpu") {
            Some(v) => v
                .as_bool()
                .ok_or_else(|| ApiError::BadRequest("'cpu' must be a boolean".to_string()))?,
            None => false,
        };
        if !gpu && !cpu {
            return Err(ApiError::BadRequest(
                "At least one of 'gpu' or 'cpu' must be true".to_string(),
            ));
        }

        let pool_override = match obj.get("pool") {
            Some(v) if !v.is_null() => {
                let raw = v
                    .as_str()
                    .ok_or_else(|| ApiError::BadRequest("'pool' must be a string".to_string()))?;
                Some(validate_pool_with_policy(raw)?)
            }
            _ => None,
        };
        let diff_override = match obj.get("suggested_diff") {
            Some(v) if !v.is_null() => Some(validate_suggested_diff(v)?),
            _ => None,
        };
        let worker_override = match obj.get("worker") {
            Some(v) if !v.is_null() => {
                let raw = v
                    .as_str()
                    .ok_or_else(|| ApiError::BadRequest("'worker' must be a string".to_string()))?;
                Some(validate_worker_name(raw)?)
            }
            _ => None,
        };

        let _guard = self.control_lock.lock().unwrap_or_else(|e| e.into_inner());

        if gpu && !self.gpu_available {
            return Err(ApiError::BadRequest(
                self.gpu_error
                    .clone()
                    .unwrap_or_else(|| "GPU mining is not available on this system".to_string()),
            ));
        }

        let (sig, policy) = {
            let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
            let payout_address = tel
                .wallet
                .as_ref()
                .map(|w| w.address().to_string())
                .ok_or_else(|| {
                    ApiError::BadRequest(
                        "No wallet loaded. Generate or load a wallet before mining.".to_string(),
                    )
                })?;

            if let Some((ref ep, _)) = pool_override {
                tel.pool_endpoint = ep.canonical.clone();
            }
            if let Some(d) = diff_override {
                tel.suggested_diff = d;
            }
            if let Some(ref w) = worker_override {
                tel.worker_name = w.clone();
            }

            let policy = pool_override
                .as_ref()
                .map(|(_, p)| p.clone())
                .unwrap_or_else(|| pool_policy_for_raw(&tel.pool_endpoint));

            let sig = StratumConfigSignature {
                endpoint: tel.pool_endpoint.clone(),
                payout_address,
                worker_name: tel.worker_name.clone(),
                suggested_difficulty: tel.suggested_diff,
            };
            (sig, policy)
        };

        let needs_stratum_restart = {
            let rt = self.stratum_runtime.lock().unwrap_or_else(|e| e.into_inner());
            match rt.as_ref() {
                Some(active) => active.config_sig != sig || active.client.is_stopped(),
                None => true,
            }
        };

        if needs_stratum_restart {
            self.start_stratum_session(sig.clone(), policy)?;
        }

        if let Err(err) = self.coordinator.start(gpu, cpu) {
            let stats = self.coordinator.stats();
            if !stats.gpu_active && !stats.cpu_active {
                self.stop_stratum_and_clear_job();
            }
            return Err(ApiError::Internal(sanitize_user_message(&err.to_string())));
        }

        {
            let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
            let dev_label = match (gpu, cpu) {
                (true, true) => "GPU + CPU",
                (true, false) => "GPU",
                (false, true) => "CPU",
                (false, false) => "none",
            };
            tel.push_activity(
                "ok",
                "mining",
                format!("Started {dev_label} mining targeting {}", sig.endpoint),
            );
        }

        let snapshot = self.build_state_json();
        self.sse_hub.broadcast_state(&snapshot);
        Ok(snapshot)
    }

    fn stop_mining(&self, body: &JsonValue) -> Result<JsonValue, ApiError> {
        let obj = body
            .as_object()
            .ok_or_else(|| ApiError::BadRequest("Request body must be a JSON object".to_string()))?;

        let stop_gpu = match obj.get("gpu") {
            Some(v) => v
                .as_bool()
                .ok_or_else(|| ApiError::BadRequest("'gpu' must be a boolean".to_string()))?,
            None => true,
        };
        let stop_cpu = match obj.get("cpu") {
            Some(v) => v
                .as_bool()
                .ok_or_else(|| ApiError::BadRequest("'cpu' must be a boolean".to_string()))?,
            None => true,
        };

        let _guard = self.control_lock.lock().unwrap_or_else(|e| e.into_inner());

        self.coordinator.stop(stop_gpu, stop_cpu);
        let stats = self.coordinator.stats();
        let all_stopped = !stats.gpu_active && !stats.cpu_active;

        if all_stopped {
            self.stop_stratum_and_clear_job();
        }

        {
            let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
            if all_stopped {
                tel.stratum_connected = false;
                tel.stratum_endpoint = None;
                tel.extranonce1_hex = None;
                tel.extranonce2_size = None;
                tel.stratum_status = "idle";
                tel.current_difficulty = None;
                tel.current_job_id = None;
                tel.audit_passed = None;
                tel.audit_reason = None;
                tel.smoothed_ghs = 0.0;
                tel.push_activity("info", "mining", "Stopped all mining workers");
            } else {
                let stopped_label = match (stop_gpu, stop_cpu) {
                    (true, true) => "GPU + CPU",
                    (true, false) => "GPU",
                    (false, true) => "CPU",
                    (false, false) => "none",
                };
                tel.push_activity("info", "mining", format!("Stopped {stopped_label} worker"));
            }
        }

        let snapshot = self.build_state_json();
        self.sse_hub.broadcast_state(&snapshot);
        Ok(snapshot)
    }

    fn update_config(&self, body: &JsonValue) -> Result<JsonValue, ApiError> {
        let obj = body
            .as_object()
            .ok_or_else(|| ApiError::BadRequest("Request body must be a JSON object".to_string()))?;

        let has_pool = obj.get("pool").is_some_and(|v| !v.is_null());
        let has_diff = obj.get("suggested_diff").is_some_and(|v| !v.is_null());
        let has_worker = obj.get("worker").is_some_and(|v| !v.is_null());
        if !has_pool && !has_diff && !has_worker {
            return Err(ApiError::BadRequest(
                "Configuration request must specify pool, suggested_diff, or worker".to_string(),
            ));
        }

        let pool_parsed = match obj.get("pool") {
            Some(v) if !v.is_null() => {
                let raw = v
                    .as_str()
                    .ok_or_else(|| ApiError::BadRequest("'pool' must be a string".to_string()))?;
                Some(validate_pool_with_policy(raw)?)
            }
            _ => None,
        };
        let diff_parsed = match obj.get("suggested_diff") {
            Some(v) if !v.is_null() => Some(validate_suggested_diff(v)?),
            _ => None,
        };
        let worker_parsed = match obj.get("worker") {
            Some(v) if !v.is_null() => {
                let raw = v
                    .as_str()
                    .ok_or_else(|| ApiError::BadRequest("'worker' must be a string".to_string()))?;
                Some(validate_worker_name(raw)?)
            }
            _ => None,
        };

        let _guard = self.control_lock.lock().unwrap_or_else(|e| e.into_inner());

        let (sig_opt, policy, endpoint, diff, worker) = {
            let mut tel = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((ref ep, _)) = pool_parsed {
                tel.pool_endpoint = ep.canonical.clone();
            }
            if let Some(d) = diff_parsed {
                tel.suggested_diff = d;
            }
            if let Some(ref w) = worker_parsed {
                tel.worker_name = w.clone();
            }
            let config_msg = format!(
                "Configuration updated: {} (diff {}, worker {})",
                tel.pool_endpoint, tel.suggested_diff, tel.worker_name
            );
            tel.push_activity("info", "config", config_msg);

            let policy = pool_parsed
                .as_ref()
                .map(|(_, p)| p.clone())
                .unwrap_or_else(|| pool_policy_for_raw(&tel.pool_endpoint));
            let sig_opt = tel.wallet.as_ref().map(|w| StratumConfigSignature {
                endpoint: tel.pool_endpoint.clone(),
                payout_address: w.address().to_string(),
                worker_name: tel.worker_name.clone(),
                suggested_difficulty: tel.suggested_diff,
            });
            (
                sig_opt,
                policy,
                tel.pool_endpoint.clone(),
                tel.suggested_diff,
                tel.worker_name.clone(),
            )
        };

        let stats = self.coordinator.stats();
        if stats.gpu_active || stats.cpu_active {
            if let Some(sig) = sig_opt {
                let changed = {
                    let rt = self.stratum_runtime.lock().unwrap_or_else(|e| e.into_inner());
                    rt.as_ref().is_none_or(|a| a.config_sig != sig)
                };
                if changed {
                    self.start_stratum_session(sig, policy)?;
                }
            }
        }

        let _ = (endpoint, diff, worker);
        let snapshot = self.build_state_json();
        self.sse_hub.broadcast_state(&snapshot);
        Ok(snapshot)
    }

    fn sse_hub(&self) -> &Arc<SseHub> {
        &self.sse_hub
    }
}

fn run_stratum_event_loop(
    weak_state: Weak<EngineState>,
    client: Arc<StratumClient>,
    session_gen: u64,
    shutdown_flag: Arc<AtomicBool>,
) {
    while !shutdown_flag.load(Ordering::Acquire) {
        match client.recv_event_timeout(Duration::from_millis(200)) {
            Some(ev) => {
                let is_stopped = matches!(ev, StratumEvent::Stopped);
                if let Some(state) = weak_state.upgrade() {
                    state.handle_stratum_event(session_gen, ev);
                } else {
                    break;
                }
                if is_stopped {
                    break;
                }
            }
            None => {
                if client.is_stopped() || weak_state.strong_count() == 0 {
                    break;
                }
            }
        }
    }
}

fn run_share_forwarder(
    weak_state: Weak<EngineState>,
    share_rx: mpsc::Receiver<MinerShare>,
    shutdown_flag: Arc<AtomicBool>,
) {
    while !shutdown_flag.load(Ordering::Acquire) {
        match share_rx.recv_timeout(Duration::from_millis(150)) {
            Ok(cand) => {
                let Some(state) = weak_state.upgrade() else {
                    break;
                };
                let expected_gen = {
                    let filter = state.job_filter.read().unwrap_or_else(|e| e.into_inner());
                    if !filter.accepting_shares
                        || !filter.valid_job_ids.iter().any(|id| id == &cand.job_id)
                    {
                        continue;
                    }
                    filter.session_gen
                };

                let client_opt = {
                    let rt = state.stratum_runtime.lock().unwrap_or_else(|e| e.into_inner());
                    rt.as_ref()
                        .filter(|a| a.session_gen == expected_gen)
                        .map(|a| Arc::clone(&a.client))
                };

                if let Some(client) = client_opt {
                    let stratum_cand = bridge_miner_share_to_stratum(&cand);
                    let _ = client.submit_share(&stratum_cand);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if weak_state.strong_count() == 0 {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn run_telemetry_sampler(weak_state: Weak<EngineState>, shutdown_flag: Arc<AtomicBool>) {
    let mut tick: u64 = 0;
    while !shutdown_flag.load(Ordering::Acquire) {
        for _ in 0..10 {
            if shutdown_flag.load(Ordering::Acquire) {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }

        let Some(state) = weak_state.upgrade() else {
            break;
        };

        let stats = state.coordinator.stats();
        let gpu_err = state.coordinator.take_gpu_error();
        let active = stats.gpu_active || stats.cpu_active;
        let ts = now_unix_secs();

        {
            let mut tel = state.telemetry.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(err) = gpu_err {
                tel.push_activity("warn", "gpu", err);
            }
            if active {
                if tel.smoothed_ghs == 0.0 {
                    tel.smoothed_ghs = stats.total_hashrate_ghs;
                } else {
                    tel.smoothed_ghs = 0.7 * tel.smoothed_ghs + 0.3 * stats.total_hashrate_ghs;
                }
                if stats.total_hashrate_ghs > tel.peak_ghs {
                    tel.peak_ghs = stats.total_hashrate_ghs;
                }
                if tel.hashrate_history.len() >= MAX_HASHRATE_HISTORY {
                    tel.hashrate_history.pop_front();
                }
                tel.hashrate_history.push_back(HashratePoint {
                    ts,
                    gpu_ghs: stats.gpu_hashrate_ghs,
                    cpu_ghs: stats.cpu_hashrate_ghs,
                    total_ghs: stats.total_hashrate_ghs,
                });
            } else {
                tel.smoothed_ghs = 0.0;
            }
        }

        tick = tick.wrapping_add(1);
        if (active || tick.is_multiple_of(4)) && state.sse_hub.subscriber_count() > 0 {
            state.broadcast_current_state();
        }
    }
}

fn pool_policy_for_raw(raw: &str) -> EndpointPolicy {
    let trimmed = raw.trim();
    let rest = if let Some(idx) = trimmed.find("://") {
        &trimmed[idx + 3..]
    } else {
        trimmed
    };
    let host = if let Some(stripped) = rest.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else if let Some((h, _)) = rest.rsplit_once(':') {
        h
    } else {
        rest
    };
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        EndpointPolicy::DefaultStrict
    } else {
        EndpointPolicy::AllowCustomHosts(vec![clean])
    }
}

fn validate_pool_with_policy(raw: &str) -> Result<(PoolEndpoint, EndpointPolicy), ApiError> {
    let policy = pool_policy_for_raw(raw);
    let ep = validate_pool_endpoint_with_policy(raw, &policy)
        .map_err(|e| ApiError::BadRequest(sanitize_user_message(&e)))?;
    Ok((ep, policy))
}

fn validate_suggested_diff(val: &JsonValue) -> Result<f64, ApiError> {
    let d = val
        .as_f64()
        .ok_or_else(|| ApiError::BadRequest("'suggested_diff' must be a number".to_string()))?;
    if !d.is_finite() || d <= 0.0 || d > MAX_SUGGESTED_DIFF {
        return Err(ApiError::BadRequest(format!(
            "'suggested_diff' must be finite and in (0, {MAX_SUGGESTED_DIFF:e}]"
        )));
    }
    Ok(d)
}

fn validate_worker_name(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::BadRequest("Worker name cannot be empty".to_string()));
    }
    if trimmed.len() > 128 {
        return Err(ApiError::BadRequest(
            "Worker name exceeds 128 characters".to_string(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        return Err(ApiError::BadRequest(
            "Worker name cannot contain whitespace or control characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn sanitize_user_message(raw: &str) -> String {
    let low_initial = raw.to_ascii_lowercase();
    if low_initial.contains("loadlibrarya")
        || low_initial.contains("getprocaddress")
        || low_initial.contains("nvcuda.dll")
        || low_initial.contains("kernel32.dll")
    {
        return "GPU driver initialization failed".to_string();
    }
    if low_initial.contains("cumoduleloaddataex") {
        return "GPU kernel initialization failed".to_string();
    }

    const REPLACEMENTS: &[(&str, &str)] = &[
        ("c:\\windows\\system32\\nvcuda.dll", "GPU driver library"),
        ("nvcuda.dll", "GPU driver"),
        ("kernel32.dll", "system library"),
        ("loadlibrarya", "driver load"),
        ("getprocaddress", "driver symbol lookup"),
        ("cumoduleloaddataex", "GPU module load"),
        ("curesult=", "driver code "),
        ("curesult", "driver code"),
        ("cuinit", "GPU driver init"),
        ("cudrivergetversion", "GPU driver version query"),
        ("cudeviceget", "GPU device query"),
        ("cuctxcreate_v2", "GPU context creation"),
        ("cuctxdestroy_v2", "GPU context cleanup"),
        ("cuctxsetcurrent", "GPU context bind"),
        ("cuctxsynchronize", "GPU sync"),
        ("cumoduleunload", "GPU module unload"),
        ("cumodulegetfunction", "GPU kernel lookup"),
        ("cufuncgetattribute", "GPU kernel attribute"),
        ("cuoccupancymaxactiveblockspermultiprocessor", "GPU occupancy query"),
        ("cumemalloc_v2", "GPU memory alloc"),
        ("cumemfree_v2", "GPU memory free"),
        ("cumemcpyhtod_v2", "GPU memory upload"),
        ("cumemcpydtoh_v2", "GPU memory download"),
        ("cumemsetd32_v2", "GPU memory clear"),
        ("culaunchkernel", "GPU kernel launch"),
        ("cueventcreate", "GPU timer init"),
        ("cueventdestroy_v2", "GPU timer cleanup"),
        ("cueventrecord", "GPU timer mark"),
        ("cueventsynchronize", "GPU timer sync"),
        ("cueventelapsedtime", "GPU timer read"),
        ("cugeterrorstring", "GPU error lookup"),
        ("tx_in[0].scriptsig", "coinbase input"),
        ("tx_in_count", "coinbase input count"),
        ("tx_in", "coinbase input"),
        ("tx_out_count", "coinbase output count"),
        ("tx_out.script_pubkey", "output destination"),
        ("tx_out.value", "output amount"),
        ("tx_outs", "coinbase outputs"),
        ("tx_out", "coinbase output"),
        ("script_sig_len", "coinbase input length"),
        ("script_sig_end", "coinbase input boundary"),
        ("script_sig", "coinbase input"),
        ("scriptsig", "coinbase input"),
        ("script_pubkey_len", "payout script length"),
        ("script_pubkey", "payout script"),
        ("scriptpubkey", "payout script"),
        ("nlocktime", "coinbase footer"),
        ("nversion", "coinbase version"),
        ("nsequence", "coinbase sequence"),
        ("prevout_hash", "previous output reference"),
        ("prevout_index", "previous output index"),
        ("prevout", "input reference"),
        ("op_return", "data output"),
        ("bcryptgenrandom", "system RNG"),
        ("shf.r.wrap", "bit shift"),
        ("compactsize", "size prefix"),
        ("0xa41f32e7", "verification constant"),
        ("midstate", "hash state"),
        ("nvcuda", "GPU driver"),
        ("kernel32", "system library"),
        ("lop3", "logic op"),
        ("e_61", "hash word"),
        ("sm_86", "GPU architecture"),
        ("cu_func", "GPU kernel"),
        ("chunk1", "header tail"),
        ("w_16", "schedule word"),
        ("jacobian", "curve point"),
        ("montgomery", "modular math"),
        ("wddm", "display driver"),
        ("ptx", "GPU program"),
        ("shf", "shift"),
        ("tdr", "driver timeout"),
    ];

    let mut out = raw.to_string();
    for (needle, repl) in REPLACEMENTS {
        loop {
            let low = out.to_ascii_lowercase();
            let Some(idx) = low.find(needle) else {
                break;
            };
            out.replace_range(idx..idx + needle.len(), repl);
        }
    }
    out
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_utc_iso8601() -> String {
    unix_secs_to_iso8601_utc(now_unix_secs())
}
