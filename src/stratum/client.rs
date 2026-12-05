use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::encoding::bech32;
use crate::encoding::hex;
use crate::encoding::json::{self, JsonValue};
use crate::stratum::coinbase_audit::{audit_stratum_coinbase, PayoutPolicy};
use crate::stratum::work::{
    decode_stratum_prevhash, parse_be_hex_u32, submit_params, MiningJob, ShareCandidate,
};

pub const DEFAULT_POOL_ENDPOINT: &str = "public-pool.io:3333";
pub const SECONDARY_POOL_ENDPOINT: &str = "solo.ckpool.org:3333";
pub const BLOCKED_POOL_HOSTS: &[&str] = &["stratum.ckpool.org", "sgsolo.ckpool.org"];
pub const DEFAULT_USER_AGENT: &str = "btc_stratum_engine_rs/0.1";

const MAX_LINE_BYTES: usize = 1_048_576;

/// Policy controlling which remote Stratum endpoints are permitted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum EndpointPolicy {
    /// Allows `public-pool.io`, `solo.ckpool.org`, and loopback addresses (`127.0.0.1`, `localhost`, `::1`).
    #[default]
    DefaultStrict,
    /// Allows `DefaultStrict` hosts plus custom hostnames, while still blocking `BLOCKED_POOL_HOSTS`.
    AllowCustomHosts(Vec<String>),
}

/// Validated Stratum TCP endpoint (`host` + `port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolEndpoint {
    pub host: String,
    pub port: u16,
    pub canonical: String,
}

fn is_loopback_host(host_lower: &str) -> bool {
    matches!(host_lower, "127.0.0.1" | "localhost" | "::1")
}

/// Validates and normalizes a Stratum pool endpoint under `EndpointPolicy::DefaultStrict`.
pub fn validate_pool_endpoint(raw: &str) -> Result<PoolEndpoint, String> {
    validate_pool_endpoint_with_policy(raw, &EndpointPolicy::DefaultStrict)
}

/// Validates and normalizes a Stratum pool endpoint under `policy`.
///
/// Unreachable hosts in `BLOCKED_POOL_HOSTS` are always rejected first (case-insensitively
/// and after trailing-dot normalization) before missing-port checks, allowlist checks, or DNS/TCP.
pub fn validate_pool_endpoint_with_policy(
    raw: &str,
    policy: &EndpointPolicy,
) -> Result<PoolEndpoint, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("pool endpoint cannot be empty".to_string());
    }

    let rest = if let Some(idx) = trimmed.find("://") {
        let scheme = &trimmed[..idx];
        if !scheme.eq_ignore_ascii_case("stratum+tcp") {
            return Err(format!(
                "unsupported pool URL scheme '{scheme}' (expected stratum+tcp:// or host:port)"
            ));
        }
        &trimmed[idx + 3..]
    } else {
        trimmed
    };

    if rest.is_empty() {
        return Err("pool endpoint host cannot be empty".to_string());
    }
    if rest
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@'))
    {
        return Err("pool endpoint contains invalid characters or path".to_string());
    }

    let (host_raw, port_opt) = if let Some(stripped) = rest.strip_prefix('[') {
        let close_idx = stripped
            .find(']')
            .ok_or_else(|| "unclosed IPv6 '[' in pool endpoint".to_string())?;
        let h = &stripped[..close_idx];
        let after = &stripped[close_idx + 1..];
        let p = if after.is_empty() {
            None
        } else if let Some(port_str) = after.strip_prefix(':') {
            Some(port_str)
        } else {
            return Err("unexpected characters after ']' in IPv6 pool endpoint".to_string());
        };
        (h, p)
    } else {
        let colon_count = rest.bytes().filter(|&b| b == b':').count();
        if colon_count > 1 {
            return Err("IPv6 pool endpoint must be bracketed as [addr]:port".to_string());
        }
        if let Some((h, p)) = rest.rsplit_once(':') {
            (h, Some(p))
        } else {
            (rest, None)
        }
    };

    let host_lower = host_raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err("pool endpoint host cannot be empty".to_string());
    }

    // Blocked host check MUST execute before missing-port, allowlist, or DNS/TCP.
    if BLOCKED_POOL_HOSTS.contains(&host_lower.as_str()) {
        return Err(format!("pool host '{host_lower}' is blocked (unreachable)"));
    }

    let port_str = port_opt.ok_or_else(|| "pool endpoint must include ':port'".to_string())?;
    if port_str.is_empty() {
        return Err("pool endpoint port cannot be empty".to_string());
    }
    if port_str.starts_with('+') {
        return Err(format!("invalid pool port '{port_str}'"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid pool port '{port_str}'"))?;
    if port == 0 {
        return Err("pool endpoint port must be non-zero".to_string());
    }

    let allowed = if is_loopback_host(&host_lower)
        || host_lower == "public-pool.io"
        || host_lower == "solo.ckpool.org"
    {
        true
    } else {
        match policy {
            EndpointPolicy::DefaultStrict => false,
            EndpointPolicy::AllowCustomHosts(extra) => extra.iter().any(|h| {
                let mut norm = h.trim().trim_end_matches('.');
                if let Some(inner) = norm.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    norm = inner.trim().trim_end_matches('.');
                }
                let norm = norm.to_ascii_lowercase();
                !norm.is_empty() && norm == host_lower
            }),
        }
    };

    if !allowed {
        return Err(format!(
            "pool host '{host_lower}' is not in the allowed Stratum pool list"
        ));
    }

    let canonical = if host_lower.contains(':') {
        format!("[{host_lower}]:{port}")
    } else {
        format!("{host_lower}:{port}")
    };

    Ok(PoolEndpoint {
        host: host_lower,
        port,
        canonical,
    })
}

/// Configuration for `StratumClient`.
#[derive(Debug, Clone, PartialEq)]
pub struct StratumConfig {
    pub endpoint: String,
    pub payout_address: String,
    pub worker_name: String,
    pub password: String,
    pub user_agent: String,
    pub suggested_difficulty: f64,
    pub policy: EndpointPolicy,
    pub payout_policy: Option<PayoutPolicy>,
    pub connect_timeout: Duration,
    pub handshake_timeout: Duration,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub idle_timeout: Duration,
    pub reconnect_base_delay: Duration,
    pub reconnect_max_delay: Duration,
}

impl Default for StratumConfig {
    fn default() -> Self {
        Self {
            endpoint: DEFAULT_POOL_ENDPOINT.to_string(),
            payout_address: String::new(),
            worker_name: "rig1".to_string(),
            password: "x".to_string(),
            user_agent: DEFAULT_USER_AGENT.to_string(),
            suggested_difficulty: 2.0,
            policy: EndpointPolicy::DefaultStrict,
            payout_policy: None,
            connect_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(15),
            read_timeout: Duration::from_millis(500),
            write_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(120),
            reconnect_base_delay: Duration::from_secs(2),
            reconnect_max_delay: Duration::from_secs(30),
        }
    }
}

/// Snapshot of an active authenticated Stratum V1 session.
#[derive(Debug, Clone, PartialEq)]
pub struct StratumSession {
    pub endpoint: String,
    pub worker_name: String,
    pub extranonce1_hex: String,
    pub extranonce2_size: usize,
    pub share_difficulty: f64,
}

/// Asynchronous events emitted by `StratumClient`.
#[derive(Debug, Clone, PartialEq)]
pub enum StratumEvent {
    Connected {
        endpoint: String,
        extranonce1_hex: String,
        extranonce2_size: usize,
    },
    ExtranonceChanged {
        extranonce1_hex: String,
        extranonce2_size: usize,
    },
    DifficultyChanged(f64),
    NewJob(MiningJob),
    CoinbaseAuditFailed {
        job_id: String,
        reason: String,
    },
    ShareAccepted {
        id: u64,
        job_id: String,
        extranonce2_hex: String,
        ntime_be8: String,
        nonce_be8: String,
        difficulty: f64,
    },
    ShareRejected {
        id: u64,
        job_id: String,
        reason: String,
        is_stale: bool,
    },
    Disconnected {
        reason: String,
    },
    Stopped,
}

#[derive(Debug, Clone)]
struct ValidatedConfig {
    endpoint: PoolEndpoint,
    payout_address: String,
    full_worker: String,
    password: String,
    user_agent: String,
    suggested_difficulty: f64,
    payout_policy: PayoutPolicy,
}

fn validate_no_line_breaks(label: &str, s: &str) -> Result<(), String> {
    if s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("{label} contains invalid ASCII control characters"));
    }
    Ok(())
}

fn validate_config(config: &StratumConfig) -> Result<ValidatedConfig, String> {
    let endpoint = validate_pool_endpoint_with_policy(&config.endpoint, &config.policy)?;

    let spk = bech32::address_to_script_pubkey(&config.payout_address)?;
    if spk.len() != 22 || spk[0] != 0x00 || spk[1] != 0x14 {
        return Err(
            "payout_address must be a Mainnet P2WPKH bc1q... address (20-byte witness program)"
                .to_string(),
        );
    }

    if !config.suggested_difficulty.is_finite() || config.suggested_difficulty <= 0.0 {
        return Err(format!(
            "invalid suggested_difficulty: {}",
            config.suggested_difficulty
        ));
    }

    let worker = config.worker_name.trim();
    if worker.is_empty() {
        return Err("worker_name cannot be empty".to_string());
    }
    if worker.chars().any(|c| c.is_whitespace() || c.is_ascii_control()) {
        return Err("worker_name cannot contain whitespace or control characters".to_string());
    }
    validate_no_line_breaks("password", &config.password)?;
    validate_no_line_breaks("user_agent", &config.user_agent)?;
    if config.user_agent.trim().is_empty() {
        return Err("user_agent cannot be empty".to_string());
    }

    let addr_lower = config.payout_address.to_ascii_lowercase();
    let addr_prefix_lower = format!("{addr_lower}.");
    let worker_lower = worker.to_ascii_lowercase();
    let full_worker = if worker_lower == addr_lower || worker_lower.starts_with(&addr_prefix_lower)
    {
        worker.to_string()
    } else {
        format!("{}.{}", config.payout_address, worker)
    };

    let payout_policy = config
        .payout_policy
        .unwrap_or_else(|| PayoutPolicy::for_pool_host(&endpoint.host));

    Ok(ValidatedConfig {
        endpoint,
        payout_address: config.payout_address.clone(),
        full_worker,
        password: config.password.clone(),
        user_agent: config.user_agent.clone(),
        suggested_difficulty: config.suggested_difficulty,
        payout_policy,
    })
}

#[derive(Debug, Clone)]
struct PendingSubmit {
    job_id: String,
    extranonce2_hex: String,
    ntime_be8: String,
    nonce_be8: String,
    difficulty: f64,
}

struct SessionRuntime {
    extranonce1: Vec<u8>,
    extranonce1_hex: String,
    extranonce2_size: usize,
    job_extranonce2_sizes: VecDeque<(String, usize)>,
    share_difficulty: f64,
    payout_address: String,
    policy: PayoutPolicy,
    user_agent: String,
}

struct ActiveConn {
    endpoint: String,
    worker_name: String,
    authenticated: AtomicBool,
    shutdown_stream: TcpStream,
    writer: Mutex<TcpStream>,
    next_id: AtomicU64,
    pending_submits: Mutex<HashMap<u64, PendingSubmit>>,
    runtime: Mutex<SessionRuntime>,
}

impl ActiveConn {
    fn shutdown(&self) {
        let _ = self.shutdown_stream.shutdown(Shutdown::Both);
    }
}

/// Live Stratum V1 client managing TCP lifecycle, handshake, coinbase audit, and share submission.
pub struct StratumClient {
    stop_flag: Arc<AtomicBool>,
    active_conn: Arc<Mutex<Option<Arc<ActiveConn>>>>,
    events_rx: Mutex<mpsc::Receiver<StratumEvent>>,
    worker_handle: Mutex<Option<JoinHandle<()>>>,
}

impl StratumClient {
    /// Validates `config` synchronously, then spawns the background Stratum client thread.
    pub fn start(config: StratumConfig) -> Result<Self, String> {
        let validated = validate_config(&config)?;
        let (events_tx, events_rx) = mpsc::channel();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let active_conn: Arc<Mutex<Option<Arc<ActiveConn>>>> = Arc::new(Mutex::new(None));

        let thread_stop = Arc::clone(&stop_flag);
        let thread_conn = Arc::clone(&active_conn);
        let handle = thread::Builder::new()
            .name("stratum-client".to_string())
            .spawn(move || {
                run_client_loop(config, validated, thread_stop, thread_conn, events_tx);
            })
            .map_err(|e| format!("failed to spawn stratum-client thread: {e}"))?;

        Ok(Self {
            stop_flag,
            active_conn,
            events_rx: Mutex::new(events_rx),
            worker_handle: Mutex::new(Some(handle)),
        })
    }

    /// Non-blocking poll for the next `StratumEvent`.
    pub fn try_recv_event(&self) -> Option<StratumEvent> {
        let rx = self.events_rx.lock().unwrap_or_else(|e| e.into_inner());
        rx.try_recv().ok()
    }

    /// Waits up to `timeout` for the next `StratumEvent`.
    pub fn recv_event_timeout(&self, timeout: Duration) -> Option<StratumEvent> {
        let rx = self.events_rx.lock().unwrap_or_else(|e| e.into_inner());
        rx.recv_timeout(timeout).ok()
    }

    /// Returns a snapshot of the active authenticated session, or `None` if disconnected.
    pub fn session(&self) -> Option<StratumSession> {
        let conn = {
            let guard = self.active_conn.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().map(Arc::clone)
        }?;
        if !conn.authenticated.load(Ordering::Acquire) {
            return None;
        }
        let rt = conn.runtime.lock().unwrap_or_else(|e| e.into_inner());
        Some(StratumSession {
            endpoint: conn.endpoint.clone(),
            worker_name: conn.worker_name.clone(),
            extranonce1_hex: rt.extranonce1_hex.clone(),
            extranonce2_size: rt.extranonce2_size,
            share_difficulty: rt.share_difficulty,
        })
    }

    /// Formats and transmits `mining.submit` for a verified `ShareCandidate`.
    pub fn submit_share(&self, candidate: &ShareCandidate) -> Result<u64, String> {
        if self.stop_flag.load(Ordering::Acquire) {
            return Err("Stratum client is stopped".to_string());
        }
        let conn = {
            let guard = self.active_conn.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().map(Arc::clone)
        }
        .ok_or_else(|| "Stratum client is not connected".to_string())?;
        if !conn.authenticated.load(Ordering::Acquire) {
            return Err("Stratum session is not authenticated yet".to_string());
        }

        let (extranonce2_size, session_difficulty) = {
            let rt = conn.runtime.lock().unwrap_or_else(|e| e.into_inner());
            let job_en2_size = rt
                .job_extranonce2_sizes
                .iter()
                .rev()
                .find(|(jid, _)| jid == &candidate.job_id)
                .map(|(_, sz)| *sz)
                .unwrap_or(rt.extranonce2_size);
            (job_en2_size, rt.share_difficulty)
        };
        if !(1..=32).contains(&extranonce2_size) {
            return Err(format!(
                "invalid job extranonce2_size {extranonce2_size} (expected 1..=32)"
            ));
        }
        let difficulty = if candidate.difficulty.is_finite() && candidate.difficulty > 0.0 {
            candidate.difficulty
        } else {
            session_difficulty
        };

        let params = submit_params(candidate, &conn.worker_name, extranonce2_size)?;
        let id = conn.next_id.fetch_add(1, Ordering::Relaxed);

        {
            let mut pending = conn
                .pending_submits
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            pending.insert(
                id,
                PendingSubmit {
                    job_id: params[1].clone(),
                    extranonce2_hex: params[2].clone(),
                    ntime_be8: params[3].clone(),
                    nonce_be8: params[4].clone(),
                    difficulty,
                },
            );
        }

        let req = json_rpc_request(
            id,
            "mining.submit",
            params.into_iter().map(JsonValue::String).collect(),
        );
        if let Err(err) = send_json_rpc(&conn.writer, &req) {
            let mut pending = conn
                .pending_submits
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            pending.remove(&id);
            return Err(err);
        }

        Ok(id)
    }

    /// Returns `true` if `stop()` has been requested.
    pub fn is_stopped(&self) -> bool {
        self.stop_flag.load(Ordering::Acquire)
    }

    /// Signals shutdown, interrupts any active socket read/sleep, and joins the background thread.
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
        {
            let guard = self.active_conn.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(conn) = guard.as_ref() {
                conn.shutdown();
            }
        }
        let handle = {
            let mut guard = self.worker_handle.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(h) = handle {
            let _ = h.join();
        }
    }
}

impl std::fmt::Debug for StratumClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StratumClient")
            .field("stopped", &self.is_stopped())
            .finish()
    }
}

impl Drop for StratumClient {
    fn drop(&mut self) {
        self.stop();
    }
}

fn json_rpc_request(id: u64, method: &str, params: Vec<JsonValue>) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("id".to_string(), JsonValue::from_u64(id));
    map.insert("method".to_string(), JsonValue::from(method));
    map.insert("params".to_string(), JsonValue::Array(params));
    JsonValue::Object(map)
}

fn json_rpc_response(id: &JsonValue, result: JsonValue) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert("id".to_string(), id.clone());
    map.insert("result".to_string(), result);
    map.insert("error".to_string(), JsonValue::Null);
    JsonValue::Object(map)
}

fn send_json_rpc(writer: &Mutex<TcpStream>, obj: &JsonValue) -> Result<(), String> {
    let mut wire = json::to_json_string(obj);
    wire.push('\n');
    let mut stream = writer.lock().unwrap_or_else(|e| e.into_inner());
    stream
        .write_all(wire.as_bytes())
        .map_err(|e| format!("socket write error: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("socket flush error: {e}"))?;
    Ok(())
}

enum LineRead {
    Line(String),
    Timeout,
    Eof,
    Stopped,
}

fn read_bounded_line(
    reader: &mut BufReader<TcpStream>,
    line_buf: &mut Vec<u8>,
    stop_flag: &AtomicBool,
    deadline: Option<Instant>,
) -> Result<LineRead, String> {
    loop {
        if stop_flag.load(Ordering::Acquire) {
            return Ok(LineRead::Stopped);
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return Ok(LineRead::Timeout);
            }
        }

        match reader.fill_buf() {
            Ok(&[]) => {
                if stop_flag.load(Ordering::Acquire) {
                    return Ok(LineRead::Stopped);
                }
                return Ok(LineRead::Eof);
            }
            Ok(avail) => {
                if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                    let next_len = line_buf
                        .len()
                        .checked_add(pos + 1)
                        .ok_or_else(|| "JSON-RPC line length overflow".to_string())?;
                    if next_len > MAX_LINE_BYTES {
                        return Err(format!(
                            "JSON-RPC line exceeded maximum {MAX_LINE_BYTES} bytes"
                        ));
                    }
                    line_buf.extend_from_slice(&avail[..pos]);
                    reader.consume(pos + 1);
                    if line_buf.last() == Some(&b'\r') {
                        line_buf.pop();
                    }
                    let line = String::from_utf8(std::mem::take(line_buf))
                        .map_err(|e| format!("invalid UTF-8 on Stratum stream: {e}"))?;
                    return Ok(LineRead::Line(line));
                } else {
                    let next_len = line_buf
                        .len()
                        .checked_add(avail.len())
                        .ok_or_else(|| "JSON-RPC line length overflow".to_string())?;
                    if next_len > MAX_LINE_BYTES {
                        return Err(format!(
                            "JSON-RPC line exceeded maximum {MAX_LINE_BYTES} bytes"
                        ));
                    }
                    line_buf.extend_from_slice(avail);
                    let n = avail.len();
                    reader.consume(n);
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if stop_flag.load(Ordering::Acquire) {
                    return Ok(LineRead::Stopped);
                }
                return Ok(LineRead::Timeout);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => {
                if stop_flag.load(Ordering::Acquire) {
                    return Ok(LineRead::Stopped);
                }
                return Err(format!("socket read error: {e}"));
            }
        }
    }
}

fn connect_tcp(
    ep: &PoolEndpoint,
    config: &StratumConfig,
    stop_flag: &AtomicBool,
) -> Result<TcpStream, String> {
    let addrs: Vec<_> = (ep.host.as_str(), ep.port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {}: {e}", ep.canonical))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no socket addresses resolved for {}", ep.canonical));
    }

    let mut last_err = None;
    for addr in addrs {
        if stop_flag.load(Ordering::Acquire) {
            return Err("stopped".to_string());
        }
        match TcpStream::connect_timeout(&addr, config.connect_timeout) {
            Ok(stream) => {
                let socket_read_timeout = config.read_timeout.min(Duration::from_millis(100));
                stream
                    .set_read_timeout(Some(socket_read_timeout))
                    .map_err(|e| format!("set_read_timeout failed: {e}"))?;
                stream
                    .set_write_timeout(Some(config.write_timeout))
                    .map_err(|e| format!("set_write_timeout failed: {e}"))?;
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }

    Err(format!(
        "TCP connect to {} failed: {}",
        ep.canonical,
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_string())
    ))
}

fn format_rpc_error(err_val: &JsonValue) -> (String, Option<u64>) {
    if let Some(arr) = err_val.as_array() {
        let code = arr.first().and_then(JsonValue::as_u64);
        let msg = arr
            .get(1)
            .and_then(JsonValue::as_str)
            .map(ToString::to_string);
        let formatted = match (code, msg) {
            (Some(c), Some(m)) => format!("code {c}: {m}"),
            (None, Some(m)) => m,
            _ => json::to_json_string(err_val),
        };
        (formatted, code)
    } else if let Some(s) = err_val.as_str() {
        (s.to_string(), None)
    } else {
        (json::to_json_string(err_val), None)
    }
}

fn parse_subscribe_response(val: &JsonValue) -> Result<(Vec<u8>, String, usize), String> {
    if let Some(err) = val.get("error") {
        if !err.is_null() {
            let (msg, _) = format_rpc_error(err);
            return Err(format!("mining.subscribe rejected: {msg}"));
        }
    }
    let res = val
        .get("result")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "mining.subscribe response missing result array".to_string())?;
    if res.len() < 3 {
        return Err(format!(
            "mining.subscribe result expected >= 3 items, got {}",
            res.len()
        ));
    }
    let en1_hex = res[1]
        .as_str()
        .ok_or_else(|| "mining.subscribe extranonce1 is not a string".to_string())?;
    let extranonce1 = hex::decode_hex(en1_hex)
        .map_err(|e| format!("invalid extranonce1 hex '{en1_hex}': {e}"))?;
    if extranonce1.is_empty() {
        return Err("mining.subscribe returned empty extranonce1".to_string());
    }
    let en2_u64 = res[2]
        .as_u64()
        .ok_or_else(|| "mining.subscribe extranonce2_size is not a positive integer".to_string())?;
    let extranonce2_size = usize::try_from(en2_u64)
        .map_err(|_| "mining.subscribe extranonce2_size overflow".to_string())?;
    if !(1..=16).contains(&extranonce2_size) {
        return Err(format!(
            "invalid extranonce2_size {extranonce2_size} (expected 1..=16)"
        ));
    }

    let normalized_en1_hex = hex::encode_hex(&extranonce1);
    Ok((extranonce1, normalized_en1_hex, extranonce2_size))
}

fn handle_notify_params(
    params: &[JsonValue],
    rt: &mut SessionRuntime,
) -> Result<StratumEvent, String> {
    if rt.extranonce2_size == 0 || rt.extranonce1.is_empty() {
        return Err("received mining.notify before mining.subscribe completed".to_string());
    }
    if params.len() < 9 {
        return Err(format!(
            "mining.notify expected 9 params, got {}",
            params.len()
        ));
    }
    let job_id = params[0]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "mining.notify missing valid job_id string".to_string())?
        .to_string();

    let prevhash_hex = params[1]
        .as_str()
        .ok_or_else(|| "mining.notify missing prevhash string".to_string())?;
    let prevhash_le_bytes = decode_stratum_prevhash(prevhash_hex)?;

    let coinb1_hex = params[2]
        .as_str()
        .ok_or_else(|| "mining.notify missing coinb1 string".to_string())?;
    let coinb2_hex = params[3]
        .as_str()
        .ok_or_else(|| "mining.notify missing coinb2 string".to_string())?;

    let coinb1 = match hex::decode_hex(coinb1_hex) {
        Ok(b) => b,
        Err(e) => {
            return Ok(StratumEvent::CoinbaseAuditFailed {
                job_id,
                reason: format!("invalid coinb1 hex: {e}"),
            });
        }
    };
    let coinb2 = match hex::decode_hex(coinb2_hex) {
        Ok(b) => b,
        Err(e) => {
            return Ok(StratumEvent::CoinbaseAuditFailed {
                job_id,
                reason: format!("invalid coinb2 hex: {e}"),
            });
        }
    };

    let branch_vals = params[4]
        .as_array()
        .ok_or_else(|| "mining.notify merkle_branch is not an array".to_string())?;
    let mut merkle_branches = Vec::with_capacity(branch_vals.len());
    for item in branch_vals {
        let s = item
            .as_str()
            .ok_or_else(|| "mining.notify merkle_branch entry is not a string".to_string())?;
        merkle_branches.push(hex::decode_hex_32(s)?);
    }

    let version_hex = params[5]
        .as_str()
        .ok_or_else(|| "mining.notify missing version string".to_string())?;
    let version_u32 = parse_be_hex_u32(version_hex)?;

    let nbits_hex = params[6]
        .as_str()
        .ok_or_else(|| "mining.notify missing nbits string".to_string())?;
    let nbits_u32 = parse_be_hex_u32(nbits_hex)?;

    let ntime_hex = params[7]
        .as_str()
        .ok_or_else(|| "mining.notify missing ntime string".to_string())?;
    let ntime_u32 = parse_be_hex_u32(ntime_hex)?;

    let clean_jobs = params[8]
        .as_bool()
        .ok_or_else(|| "mining.notify clean_jobs is not a boolean".to_string())?;

    match audit_stratum_coinbase(
        &coinb1,
        &rt.extranonce1,
        rt.extranonce2_size,
        &coinb2,
        &rt.payout_address,
        rt.policy,
    ) {
        Ok(audit) => {
            rt.job_extranonce2_sizes.retain(|(jid, _)| jid != &job_id);
            if rt.job_extranonce2_sizes.len() >= 64 {
                rt.job_extranonce2_sizes.pop_front();
            }
            rt.job_extranonce2_sizes
                .push_back((job_id.clone(), rt.extranonce2_size));
            Ok(StratumEvent::NewJob(MiningJob {
                job_id,
                version_u32,
                prevhash_le_bytes,
                coinb1,
                coinb2,
                merkle_branches,
                ntime_u32,
                nbits_u32,
                clean_jobs,
                extranonce1: rt.extranonce1.clone(),
                extranonce2_size: rt.extranonce2_size,
                share_difficulty: rt.share_difficulty,
                network_height: audit.network_height,
                audit_passed: true,
            }))
        }
        Err(err) => Ok(StratumEvent::CoinbaseAuditFailed {
            job_id,
            reason: err.to_string(),
        }),
    }
}

fn handle_notification(
    val: &JsonValue,
    method: &str,
    conn: &ActiveConn,
) -> Result<Option<StratumEvent>, String> {
    match method {
        "mining.set_difficulty" => {
            let params = val
                .get("params")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| "mining.set_difficulty missing params array".to_string())?;
            let diff = params
                .first()
                .and_then(JsonValue::as_f64)
                .ok_or_else(|| "mining.set_difficulty params[0] is not a number".to_string())?;
            if !diff.is_finite() || diff <= 0.0 {
                return Err(format!("mining.set_difficulty invalid difficulty {diff}"));
            }
            {
                let mut rt = conn.runtime.lock().unwrap_or_else(|e| e.into_inner());
                rt.share_difficulty = diff;
            }
            Ok(Some(StratumEvent::DifficultyChanged(diff)))
        }
        "mining.notify" => {
            let mut rt = conn.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.extranonce2_size == 0 || rt.extranonce1.is_empty() {
                return Err("received mining.notify before mining.subscribe completed".to_string());
            }
            let params = val
                .get("params")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| "mining.notify missing params array".to_string())?;
            handle_notify_params(params, &mut rt).map(Some)
        }
        "mining.set_extranonce" => {
            let params = val
                .get("params")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| "mining.set_extranonce missing params array".to_string())?;
            if params.len() < 2 {
                return Err("mining.set_extranonce expected 2 params".to_string());
            }
            let en1_hex = params[0]
                .as_str()
                .ok_or_else(|| "mining.set_extranonce extranonce1 is not a string".to_string())?;
            let en1 = hex::decode_hex(en1_hex)?;
            if en1.is_empty() {
                return Err("mining.set_extranonce returned empty extranonce1".to_string());
            }
            let en2_u64 = params[1]
                .as_u64()
                .ok_or_else(|| "mining.set_extranonce extranonce2_size invalid".to_string())?;
            let en2_size = usize::try_from(en2_u64)
                .map_err(|_| "mining.set_extranonce extranonce2_size overflow".to_string())?;
            if !(1..=16).contains(&en2_size) {
                return Err(format!(
                    "mining.set_extranonce invalid size {en2_size}"
                ));
            }
            let normalized_en1_hex = hex::encode_hex(&en1);
            {
                let mut rt = conn.runtime.lock().unwrap_or_else(|e| e.into_inner());
                rt.extranonce1 = en1;
                rt.extranonce1_hex = normalized_en1_hex.clone();
                rt.extranonce2_size = en2_size;
            }
            Ok(Some(StratumEvent::ExtranonceChanged {
                extranonce1_hex: normalized_en1_hex,
                extranonce2_size: en2_size,
            }))
        }
        "client.get_version" => {
            if let Some(id) = val.get("id") {
                if !id.is_null() {
                    let ua = {
                        let rt = conn.runtime.lock().unwrap_or_else(|e| e.into_inner());
                        rt.user_agent.clone()
                    };
                    let resp = json_rpc_response(id, JsonValue::String(ua));
                    send_json_rpc(&conn.writer, &resp)?;
                }
            }
            Ok(None)
        }
        "client.reconnect" => Err("pool requested client.reconnect".to_string()),
        _ => Ok(None),
    }
}

fn handle_frame(val: &JsonValue, conn: &ActiveConn) -> Result<Option<StratumEvent>, String> {
    if let Some(method) = val.get("method").and_then(JsonValue::as_str) {
        return handle_notification(val, method, conn);
    }

    if let Some(id) = val.get("id").and_then(JsonValue::as_u64) {
        // id == 2 is mining.suggest_difficulty (optional reply drained silently).
        if id == 2 {
            return Ok(None);
        }

        let pending = {
            let mut map = conn
                .pending_submits
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(&id)
        };
        let Some(submit) = pending else {
            return Ok(None);
        };

        let err_val = val.get("error").filter(|e| !e.is_null());
        let accepted = val.get("result").and_then(JsonValue::as_bool) == Some(true)
            && err_val.is_none();

        if accepted {
            return Ok(Some(StratumEvent::ShareAccepted {
                id,
                job_id: submit.job_id,
                extranonce2_hex: submit.extranonce2_hex,
                ntime_be8: submit.ntime_be8,
                nonce_be8: submit.nonce_be8,
                difficulty: submit.difficulty,
            }));
        }

        let (reason, error_code) = if let Some(ev) = err_val {
            format_rpc_error(ev)
        } else {
            ("share rejected (result=false)".to_string(), None)
        };
        let lower = reason.to_ascii_lowercase();
        let is_stale = error_code == Some(21)
            || lower.contains("stale")
            || lower.contains("job not found");

        return Ok(Some(StratumEvent::ShareRejected {
            id,
            job_id: submit.job_id,
            reason,
            is_stale,
        }));
    }

    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn perform_handshake(
    conn: &ActiveConn,
    reader: &mut BufReader<TcpStream>,
    line_buf: &mut Vec<u8>,
    validated: &ValidatedConfig,
    handshake_timeout: Duration,
    stop_flag: &AtomicBool,
    early_events: &mut Vec<StratumEvent>,
) -> Result<(String, usize), String> {
    let deadline = Instant::now() + handshake_timeout;

    // Step 1: mining.subscribe (id: 1)
    let sub_req = json_rpc_request(
        1,
        "mining.subscribe",
        vec![JsonValue::String(validated.user_agent.clone())],
    );
    send_json_rpc(&conn.writer, &sub_req)?;

    let (en1_bytes, en1_hex, en2_size) = loop {
        match read_bounded_line(reader, line_buf, stop_flag, Some(deadline))? {
            LineRead::Stopped => return Err("stopped".to_string()),
            LineRead::Eof => return Err("server closed connection during mining.subscribe".to_string()),
            LineRead::Timeout => {
                if Instant::now() >= deadline {
                    return Err("handshake timeout waiting for mining.subscribe".to_string());
                }
            }
            LineRead::Line(line) => {
                if line.trim().is_empty() {
                    continue;
                }
                let val = json::parse_json(&line)?;
                if val.get("id").and_then(JsonValue::as_u64) == Some(1) {
                    break parse_subscribe_response(&val)?;
                }
                if let Some(method) = val.get("method").and_then(JsonValue::as_str) {
                    if let Some(ev) = handle_notification(&val, method, conn)? {
                        early_events.push(ev);
                    }
                }
            }
        }
    };

    {
        let mut rt = conn.runtime.lock().unwrap_or_else(|e| e.into_inner());
        rt.extranonce1 = en1_bytes;
        rt.extranonce1_hex = en1_hex.clone();
        rt.extranonce2_size = en2_size;
    }

    // Step 2: mining.suggest_difficulty (id: 2) — pipelined WITHOUT blocking on an id: 2 reply.
    let diff_val = if validated.suggested_difficulty.fract() == 0.0
        && validated.suggested_difficulty >= 1.0
        && validated.suggested_difficulty <= u64::MAX as f64
    {
        JsonValue::from_u64(validated.suggested_difficulty as u64)
    } else {
        JsonValue::from_f64_checked(validated.suggested_difficulty)?
    };
    let suggest_req = json_rpc_request(2, "mining.suggest_difficulty", vec![diff_val]);
    send_json_rpc(&conn.writer, &suggest_req)?;

    // Step 3: mining.authorize (id: 3)
    let auth_req = json_rpc_request(
        3,
        "mining.authorize",
        vec![
            JsonValue::String(validated.full_worker.clone()),
            JsonValue::String(validated.password.clone()),
        ],
    );
    send_json_rpc(&conn.writer, &auth_req)?;

    loop {
        match read_bounded_line(reader, line_buf, stop_flag, Some(deadline))? {
            LineRead::Stopped => return Err("stopped".to_string()),
            LineRead::Eof => return Err("server closed connection during mining.authorize".to_string()),
            LineRead::Timeout => {
                if Instant::now() >= deadline {
                    return Err("handshake timeout waiting for mining.authorize".to_string());
                }
            }
            LineRead::Line(line) => {
                if line.trim().is_empty() {
                    continue;
                }
                let val = json::parse_json(&line)?;
                let msg_id = val.get("id").and_then(JsonValue::as_u64);
                if msg_id == Some(2) {
                    // Drain optional suggest_difficulty reply gracefully.
                    continue;
                }
                if msg_id == Some(3) {
                    if let Some(err) = val.get("error").filter(|e| !e.is_null()) {
                        let (msg, _) = format_rpc_error(err);
                        return Err(format!("mining.authorize rejected: {msg}"));
                    }
                    if val.get("result").and_then(JsonValue::as_bool) != Some(true) {
                        return Err("mining.authorize returned false/non-true result".to_string());
                    }
                    break;
                }
                if let Some(method) = val.get("method").and_then(JsonValue::as_str) {
                    if let Some(ev) = handle_notification(&val, method, conn)? {
                        early_events.push(ev);
                    }
                }
            }
        }
    }

    Ok((en1_hex, en2_size))
}

fn sleep_interruptible(duration: Duration, stop_flag: &AtomicBool) {
    let deadline = Instant::now() + duration;
    while !stop_flag.load(Ordering::Acquire) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let step = (deadline - now).min(Duration::from_millis(50));
        thread::sleep(step);
    }
}

fn run_client_loop(
    config: StratumConfig,
    validated: ValidatedConfig,
    stop_flag: Arc<AtomicBool>,
    active_conn: Arc<Mutex<Option<Arc<ActiveConn>>>>,
    events_tx: mpsc::Sender<StratumEvent>,
) {
    let mut backoff = config.reconnect_base_delay.max(Duration::from_millis(50));
    let max_backoff = config.reconnect_max_delay.max(backoff);

    while !stop_flag.load(Ordering::Acquire) {
        let stream = match connect_tcp(&validated.endpoint, &config, &stop_flag) {
            Ok(s) => s,
            Err(reason) => {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let _ = events_tx.send(StratumEvent::Disconnected { reason });
                sleep_interruptible(backoff, &stop_flag);
                backoff = (backoff.saturating_mul(2)).min(max_backoff);
                continue;
            }
        };

        let writer_stream = match stream.try_clone() {
            Ok(s) => s,
            Err(e) => {
                let _ = stream.shutdown(Shutdown::Both);
                let _ = events_tx.send(StratumEvent::Disconnected {
                    reason: format!("stream clone failed: {e}"),
                });
                sleep_interruptible(backoff, &stop_flag);
                backoff = (backoff.saturating_mul(2)).min(max_backoff);
                continue;
            }
        };
        let shutdown_stream = match stream.try_clone() {
            Ok(s) => s,
            Err(e) => {
                let _ = stream.shutdown(Shutdown::Both);
                let _ = writer_stream.shutdown(Shutdown::Both);
                let _ = events_tx.send(StratumEvent::Disconnected {
                    reason: format!("stream clone failed: {e}"),
                });
                sleep_interruptible(backoff, &stop_flag);
                backoff = (backoff.saturating_mul(2)).min(max_backoff);
                continue;
            }
        };

        let conn = Arc::new(ActiveConn {
            endpoint: validated.endpoint.canonical.clone(),
            worker_name: validated.full_worker.clone(),
            authenticated: AtomicBool::new(false),
            shutdown_stream,
            writer: Mutex::new(writer_stream),
            next_id: AtomicU64::new(4),
            pending_submits: Mutex::new(HashMap::new()),
            runtime: Mutex::new(SessionRuntime {
                extranonce1: Vec::new(),
                extranonce1_hex: String::new(),
                extranonce2_size: 0,
                job_extranonce2_sizes: VecDeque::with_capacity(64),
                share_difficulty: validated.suggested_difficulty,
                payout_address: validated.payout_address.clone(),
                policy: validated.payout_policy,
                user_agent: validated.user_agent.clone(),
            }),
        });

        {
            let mut guard = active_conn.lock().unwrap_or_else(|e| e.into_inner());
            if stop_flag.load(Ordering::Acquire) {
                conn.shutdown();
                break;
            }
            *guard = Some(Arc::clone(&conn));
        }

        let mut reader = BufReader::new(stream);
        let mut line_buf = Vec::with_capacity(4096);
        let mut early_events = Vec::new();

        let disconnect_reason = match perform_handshake(
            &conn,
            &mut reader,
            &mut line_buf,
            &validated,
            config.handshake_timeout,
            &stop_flag,
            &mut early_events,
        ) {
            Ok((extranonce1_hex, extranonce2_size)) => {
                conn.authenticated.store(true, Ordering::Release);
                backoff = config.reconnect_base_delay.max(Duration::from_millis(50));
                let _ = events_tx.send(StratumEvent::Connected {
                    endpoint: validated.endpoint.canonical.clone(),
                    extranonce1_hex,
                    extranonce2_size,
                });
                for ev in early_events {
                    let _ = events_tx.send(ev);
                }

                let mut last_rx = Instant::now();
                loop {
                    match read_bounded_line(&mut reader, &mut line_buf, &stop_flag, None) {
                        Ok(LineRead::Stopped) => break None,
                        Ok(LineRead::Eof) => break Some("pool closed TCP connection".to_string()),
                        Ok(LineRead::Timeout) => {
                            if last_rx.elapsed() >= config.idle_timeout {
                                break Some("Stratum session idle timeout".to_string());
                            }
                        }
                        Ok(LineRead::Line(line)) => {
                            last_rx = Instant::now();
                            if line.trim().is_empty() {
                                continue;
                            }
                            match json::parse_json(&line)
                                .and_then(|val| handle_frame(&val, &conn))
                            {
                                Ok(Some(ev)) => {
                                    let _ = events_tx.send(ev);
                                }
                                Ok(None) => {}
                                Err(err) => break Some(err),
                            }
                        }
                        Err(err) => break Some(err),
                    }
                }
            }
            Err(err) => {
                if stop_flag.load(Ordering::Acquire) {
                    None
                } else {
                    Some(err)
                }
            }
        };

        conn.authenticated.store(false, Ordering::Release);
        {
            let mut guard = active_conn.lock().unwrap_or_else(|e| e.into_inner());
            *guard = None;
        }
        conn.shutdown();

        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        if let Some(reason) = disconnect_reason {
            let _ = events_tx.send(StratumEvent::Disconnected { reason });
        }
        sleep_interruptible(backoff, &stop_flag);
        backoff = (backoff.saturating_mul(2)).min(max_backoff);
    }

    let _ = events_tx.send(StratumEvent::Stopped);
}
