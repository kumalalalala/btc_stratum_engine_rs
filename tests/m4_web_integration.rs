use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use btc_stratum_engine_rs::encoding::base58::decode_wif_compressed;
use btc_stratum_engine_rs::encoding::bech32::address_to_script_pubkey;
use btc_stratum_engine_rs::encoding::hex::encode_hex;
use btc_stratum_engine_rs::encoding::json::{self, JsonValue};
use btc_stratum_engine_rs::state::{sanitize_user_message, EngineState};
use btc_stratum_engine_rs::web::{WebBackend, WebServer};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "btc_m4_{prefix}_{}_{nanos}_{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct TestServerGuard {
    _dir: TempDirGuard,
    state: Arc<EngineState>,
    server: Option<WebServer>,
}

impl TestServerGuard {
    fn start(prefix: &str) -> Self {
        Self::start_with_setup(prefix, |_| {})
    }

    fn start_with_setup<F>(prefix: &str, setup: F) -> Self
    where
        F: FnOnce(&PathBuf),
    {
        let dir = TempDirGuard::new(prefix);
        setup(&dir.path);
        let state = EngineState::new(dir.path.clone()).expect("EngineState::new");
        let backend: Arc<dyn WebBackend> = Arc::new(Arc::clone(&state));
        let server = WebServer::bind("127.0.0.1:0", backend).expect("WebServer::bind");
        Self {
            _dir: dir,
            state,
            server: Some(server),
        }
    }

    fn addr(&self) -> SocketAddr {
        self.server.as_ref().expect("server active").local_addr()
    }

    fn dir(&self) -> &PathBuf {
        &self._dir.path
    }
}

impl Drop for TestServerGuard {
    fn drop(&mut self) {
        if let Some(srv) = self.server.take() {
            srv.stop();
        }
        self.state.shutdown();
    }
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn body_str(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> JsonValue {
        let text = std::str::from_utf8(&self.body).expect("UTF-8 HTTP body");
        json::parse_json(text).expect("valid JSON HTTP body")
    }
}

fn raw_http_request(
    addr: SocketAddr,
    method: &str,
    target: &str,
    body: Option<&[u8]>,
) -> std::io::Result<HttpResponse> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let req = if let Some(b) = body {
        format!(
            "{method} {target} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            b.len()
        )
    } else {
        format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
    };

    stream.write_all(req.as_bytes())?;
    if let Some(b) = body {
        let _ = stream.write_all(b);
    }
    let _ = stream.flush();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| std::io::Error::other("missing HTTP header terminator"))?;
    let head_str = std::str::from_utf8(&raw[..split])
        .map_err(|_| std::io::Error::other("non-UTF8 HTTP headers"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| std::io::Error::other(format!("bad status line: {status_line}")))?;

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    Ok(HttpResponse {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    })
}

fn http_get(addr: SocketAddr, target: &str) -> HttpResponse {
    raw_http_request(addr, "GET", target, None).expect("HTTP GET")
}

fn http_post_json(addr: SocketAddr, target: &str, json_body: &str) -> HttpResponse {
    raw_http_request(addr, "POST", target, Some(json_body.as_bytes())).expect("HTTP POST")
}

fn assert_no_secret_leak(val: &JsonValue, context: &str) {
    fn walk(node: &JsonValue, path: &str, ctx: &str) {
        match node {
            JsonValue::Object(map) => {
                for (k, v) in map {
                    let low = k.to_ascii_lowercase();
                    let is_secret_key = low == "wif"
                        || low == "priv"
                        || low == "privkey"
                        || low == "private_key"
                        || low == "secret"
                        || low.ends_with("_wif")
                        || low.ends_with("_privkey")
                        || low.ends_with("_private_key")
                        || low.ends_with("_secret")
                        || low.starts_with("wif_")
                        || low.starts_with("privkey_");
                    if is_secret_key {
                        let non_empty_non_bool = match v {
                            JsonValue::Bool(_) | JsonValue::Null => false,
                            JsonValue::String(s) => !s.is_empty(),
                            _ => true,
                        };
                        assert!(
                            !non_empty_non_bool,
                            "secret key {path}.{k} leaked in {ctx}: {v:?}"
                        );
                    }
                    walk(v, &format!("{path}.{k}"), ctx);
                }
            }
            JsonValue::Array(arr) => {
                for (i, item) in arr.iter().enumerate() {
                    walk(item, &format!("{path}[{i}]"), ctx);
                }
            }
            _ => {}
        }
    }

    walk(val, "$", context);
    let raw = json::to_json_string(val);
    assert!(
        !has_wif_shape(&raw),
        "WIF-shaped string leaked in {context}: {raw}"
    );
}

fn has_wif_shape(text: &str) -> bool {
    let bytes = text.as_bytes();
    let is_b58 = |b: u8| {
        matches!(
            b,
            b'1'..=b'9'
                | b'A'..=b'H'
                | b'J'..=b'N'
                | b'P'..=b'Z'
                | b'a'..=b'k'
                | b'm'..=b'z'
        )
    };
    let mut i = 0;
    while i + 52 <= bytes.len() {
        if (bytes[i] == b'K' || bytes[i] == b'L') && bytes[i + 1..i + 52].iter().all(|&b| is_b58(b))
        {
            let prev_ok = i == 0 || !is_b58(bytes[i - 1]);
            let next_ok = i + 52 == bytes.len() || !is_b58(bytes[i + 52]);
            if prev_ok && next_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn assert_zero_jargon(text: &str, context: &str) {
    let low = text.to_ascii_lowercase();
    const FORBIDDEN: &[&str] = &[
        "lop3",
        "shf.r.wrap",
        "midstate",
        "e_61",
        "0xa41f32e7",
        "compactsize",
        "sm_86",
        "nvcuda",
        "bcryptgenrandom",
        "ptx",
        "wddm",
        "tdr",
        "jacobian",
        "montgomery",
        "chunk1",
        "w_16",
        "cu_func",
    ];
    for term in FORBIDDEN {
        assert!(
            !low.contains(term),
            "forbidden internal jargon '{term}' found in {context}"
        );
    }
}

fn wait_until<F>(timeout: Duration, desc: &str, mut pred: F)
where
    F: FnMut() -> bool,
{
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out after {:?} waiting for {desc}", timeout);
}

type SubmittedShareTuple = (String, String, String, String);

#[derive(Clone)]
struct FakeStratumState {
    methods: Arc<Mutex<Vec<String>>>,
    submits: Arc<Mutex<Vec<SubmittedShareTuple>>>,
    hijack_mode: Arc<AtomicBool>,
    send_honest_clean_job: Arc<AtomicBool>,
}

struct FakeStratumServer {
    addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    state: FakeStratumState,
}

impl FakeStratumServer {
    fn start(payout_addr: String, initial_hijack: bool, diff: f64) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake stratum");
        listener.set_nonblocking(true).expect("set_nonblocking");
        let addr = listener.local_addr().expect("fake stratum local_addr");

        let stop_flag = Arc::new(AtomicBool::new(false));
        let state = FakeStratumState {
            methods: Arc::new(Mutex::new(Vec::new())),
            submits: Arc::new(Mutex::new(Vec::new())),
            hijack_mode: Arc::new(AtomicBool::new(initial_hijack)),
            send_honest_clean_job: Arc::new(AtomicBool::new(false)),
        };

        let t_stop = Arc::clone(&stop_flag);
        let t_state = state.clone();
        let handle = thread::Builder::new()
            .name("test-fake-stratum".to_string())
            .spawn(move || run_fake_stratum(listener, t_stop, t_state, payout_addr, diff))
            .expect("spawn fake stratum");

        Self {
            addr,
            stop_flag,
            handle: Some(handle),
            state,
        }
    }

    fn endpoint(&self) -> String {
        format!("127.0.0.1:{}", self.addr.port())
    }

    fn trigger_honest_clean_job(&self) {
        self.state.hijack_mode.store(false, Ordering::Release);
        self.state
            .send_honest_clean_job
            .store(true, Ordering::Release);
    }

    fn submit_count(&self) -> usize {
        self.state
            .submits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn methods(&self) -> Vec<String> {
        self.state
            .methods
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl Drop for FakeStratumServer {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn build_notify_line(job_id: &str, payout_addr: &str, hijack: bool, clean_jobs: bool) -> String {
    let spk = if hijack {
        address_to_script_pubkey("bc1qq6hag67dl53wl99vzg42z8eyzfz2xlkvxechjp")
            .expect("attacker spk")
    } else {
        address_to_script_pubkey(payout_addr).expect("user spk")
    };
    let spk_hex = encode_hex(&spk);

    // version(4B) + tx_in_count(1B=01) + prevout(32B=00) + vout(4B=ffffffff)
    // + script_sig_len(1B=0c = 12 bytes: 4B BIP34 height 03aae90e + 4B en1 + 4B en2) + 03aae90e
    let coinb1 = "02000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0c03aae90e";
    // sequence(4B) + out_count(1B=01) + value(8B LE 1 BTC) + spk_len(1B=16) + spk(22B) + locktime(4B)
    let coinb2 = format!("ffffffff0100e1f5050000000016{spk_hex}00000000");

    format!(
        "{{\"id\":null,\"method\":\"mining.notify\",\"params\":[\"{job_id}\",\"82da8ff40e4062b35c0e73e127a0582c38cb819e0000bac60000000000000000\",\"{coinb1}\",\"{coinb2}\",[],\"20000000\",\"1d00ffff\",\"6742a1b0\",{clean_jobs}]}}\n"
    )
}

fn run_fake_stratum(
    listener: TcpListener,
    stop_flag: Arc<AtomicBool>,
    state: FakeStratumState,
    payout_addr: String,
    diff: f64,
) {
    let mut conns = Vec::new();
    while !stop_flag.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                let s_stop = Arc::clone(&stop_flag);
                let s_state = state.clone();
                let s_addr = payout_addr.clone();
                if let Ok(h) = thread::Builder::new()
                    .name("test-fake-stratum-conn".to_string())
                    .spawn(move || handle_fake_stratum_conn(stream, s_stop, s_state, s_addr, diff))
                {
                    conns.push(h);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => break,
        }
    }
    for h in conns {
        let _ = h.join();
    }
}

fn handle_fake_stratum_conn(
    mut stream: TcpStream,
    stop_flag: Arc<AtomicBool>,
    state: FakeStratumState,
    payout_addr: String,
    diff: f64,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let reader_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::new(reader_stream);
    let mut authorized = false;

    while !stop_flag.load(Ordering::Acquire) {
        if authorized
            && state
                .send_honest_clean_job
                .swap(false, Ordering::AcqRel)
        {
            let notify = build_notify_line("job_honest", &payout_addr, false, true);
            if stream.write_all(notify.as_bytes()).is_err() || stream.flush().is_err() {
                break;
            }
        }

        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(val) = json::parse_json(trimmed) else {
                    continue;
                };
                let id_num = val.get("id").and_then(JsonValue::as_u64).unwrap_or(1);
                let method = val
                    .get("method")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();

                {
                    let mut m = state.methods.lock().unwrap_or_else(|e| e.into_inner());
                    m.push(method.clone());
                }

                match method.as_str() {
                    "mining.subscribe" => {
                        let resp = format!(
                            "{{\"id\":{id_num},\"result\":[[[\"mining.set_difficulty\",\"1\"],[\"mining.notify\",\"1\"]],\"deadbeef\",4],\"error\":null}}\n"
                        );
                        if stream.write_all(resp.as_bytes()).is_err() || stream.flush().is_err() {
                            break;
                        }
                    }
                    "mining.suggest_difficulty" => {
                        let diff_msg = format!(
                            "{{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[{diff}]}}\n"
                        );
                        if stream.write_all(diff_msg.as_bytes()).is_err() || stream.flush().is_err()
                        {
                            break;
                        }
                    }
                    "mining.authorize" => {
                        let resp = format!("{{\"id\":{id_num},\"result\":true,\"error\":null}}\n");
                        let diff_msg = format!(
                            "{{\"id\":null,\"method\":\"mining.set_difficulty\",\"params\":[{diff}]}}\n"
                        );
                        let hijack = state.hijack_mode.load(Ordering::Acquire);
                        let job_id = if hijack { "job_hijack" } else { "job_init" };
                        let notify = build_notify_line(job_id, &payout_addr, hijack, true);
                        if stream.write_all(resp.as_bytes()).is_err()
                            || stream.write_all(diff_msg.as_bytes()).is_err()
                            || stream.write_all(notify.as_bytes()).is_err()
                            || stream.flush().is_err()
                        {
                            break;
                        }
                        authorized = true;
                    }
                    "mining.submit" => {
                        if let Some(params) = val.get("params").and_then(JsonValue::as_array) {
                            let job_id = params
                                .get(1)
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_string();
                            let en2 = params
                                .get(2)
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_string();
                            let ntime = params
                                .get(3)
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_string();
                            let nonce = params
                                .get(4)
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_string();
                            state
                                .submits
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push((job_id, en2, ntime, nonce));
                        }
                        let resp = format!("{{\"id\":{id_num},\"result\":true,\"error\":null}}\n");
                        if stream.write_all(resp.as_bytes()).is_err() || stream.flush().is_err() {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
}

#[test]
fn test_static_routes_theme_links_and_zero_jargon() {
    let guard = TestServerGuard::start("static");
    let addr = guard.addr();

    let html_res = http_get(addr, "/");
    assert_eq!(html_res.status, 200);
    assert!(html_res
        .header("content-type")
        .unwrap_or("")
        .contains("text/html"));
    let html = html_res.body_str();

    let head_res = raw_http_request(addr, "HEAD", "/", None).expect("HEAD /");
    assert_eq!(head_res.status, 200);
    assert!(head_res.body.is_empty());

    let css_res = http_get(addr, "/styles.css");
    assert_eq!(css_res.status, 200);
    assert!(css_res
        .header("content-type")
        .unwrap_or("")
        .contains("text/css"));
    let css = css_res.body_str();

    let js_res = http_get(addr, "/app.js");
    assert_eq!(js_res.status, 200);
    assert!(js_res
        .header("content-type")
        .unwrap_or("")
        .contains("javascript"));
    let js = js_res.body_str();

    let ico_res = http_get(addr, "/favicon.ico");
    assert_eq!(ico_res.status, 204);

    let css_html_low = format!("{css}\n{html}").to_ascii_lowercase();
    assert!(css_html_low.contains("#09090b"));
    assert!(css_html_low.contains("#7c3aed") || css_html_low.contains("#8b5cf6"));

    let html_js = format!("{html}\n{js}");
    assert!(html_js.contains("https://web.public-pool.io"));
    assert!(!html_js.contains("http://web.public-pool.io"));

    for line in html.lines() {
        let low = line.to_ascii_lowercase();
        if low.contains("<script") || low.contains("<link") {
            assert!(
                !low.contains("http://") && !low.contains("https://"),
                "external CDN script/link found: {line}"
            );
        }
    }

    for port in ["8888", "9010", "9222"] {
        assert!(!html_js.contains(port), "forbidden port {port} in UI assets");
    }

    let html_low = html.to_ascii_lowercase();
    for required in ["gpu", "cpu", "wallet", "<svg"] {
        assert!(html_low.contains(required), "missing '{required}' in HTML");
    }
    let html_js_low = html_js.to_ascii_lowercase();
    for required in ["gh/s", "accepted", "rejected", "stale"] {
        assert!(
            html_js_low.contains(required),
            "missing '{required}' in HTML/JS"
        );
    }
    for api_path in [
        "/api/state",
        "/api/events",
        "/api/wallet/generate",
        "/api/mining/start",
        "/api/mining/stop",
    ] {
        assert!(js.contains(api_path), "missing '{api_path}' in app.js");
    }

    assert_zero_jargon(&html, "index.html");
    assert_zero_jargon(&css, "styles.css");
    assert_zero_jargon(&js, "app.js");
    assert!(!has_wif_shape(&html_js));
}

#[test]
fn test_api_state_schema_and_zero_secret_leakage() {
    let guard = TestServerGuard::start("state_schema");
    let addr = guard.addr();

    let res = http_get(addr, "/api/state");
    assert_eq!(res.status, 200);
    assert!(res
        .header("content-type")
        .unwrap_or("")
        .contains("application/json"));

    let state = res.json();
    assert_no_secret_leak(&state, "initial /api/state");

    for key in [
        "engine_status",
        "wallet",
        "mining",
        "hashrate",
        "shares",
        "pool",
        "stratum",
        "coinbase_audit",
        "network",
        "activity",
    ] {
        assert!(state.get(key).is_some(), "missing top-level key '{key}'");
    }

    assert_eq!(
        state
            .get("wallet")
            .and_then(|w| w.get("loaded"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        state
            .get("pool")
            .and_then(|p| p.get("endpoint"))
            .and_then(JsonValue::as_str),
        Some("public-pool.io:3333")
    );
    let activity = state
        .get("activity")
        .and_then(JsonValue::as_array)
        .expect("activity array");
    assert!(activity.len() <= 500);
    assert_zero_jargon(&json::to_json_string(&JsonValue::Array(activity.to_vec())), "activity");
}

#[test]
fn test_sse_events_live_updates_disconnect_and_concurrency() {
    let guard = TestServerGuard::start("sse");
    let addr = guard.addr();

    let mut sse_stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("connect SSE");
    sse_stream
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    sse_stream
        .write_all(
            format!(
                "GET /api/events HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .expect("write SSE request");
    sse_stream.flush().unwrap();

    let mut reader = BufReader::new(sse_stream.try_clone().expect("clone SSE"));
    let mut header_lines = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read SSE header");
        assert!(n > 0, "SSE stream closed prematurely");
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        header_lines.push(trimmed.to_string());
    }
    assert!(header_lines[0].contains("200"), "SSE status: {:?}", header_lines[0]);
    assert!(
        header_lines
            .iter()
            .any(|h| h.to_ascii_lowercase().contains("content-type:")
                && h.to_ascii_lowercase().contains("text/event-stream")),
        "missing text/event-stream header: {:?}",
        header_lines
    );

    let read_next_sse_json = |r: &mut BufReader<TcpStream>| -> JsonValue {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let mut line = String::new();
            if r.read_line(&mut line).expect("read SSE line") == 0 {
                panic!("unexpected EOF on SSE");
            }
            let trimmed = line.trim();
            if let Some(payload) = trimmed.strip_prefix("data:") {
                let parsed = json::parse_json(payload.trim()).expect("valid JSON in SSE data:");
                assert_no_secret_leak(&parsed, "SSE frame");
                return parsed;
            }
        }
        panic!("timed out waiting for SSE data: frame");
    };

    let init_ev = read_next_sse_json(&mut reader);
    assert_eq!(
        init_ev
            .get("wallet")
            .and_then(|w| w.get("loaded"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );

    // Trigger state mutation and verify live SSE broadcast
    let gen_res = http_post_json(addr, "/api/wallet/generate", "{}");
    assert_eq!(gen_res.status, 200);
    let gen_addr = gen_res
        .json()
        .get("wallet")
        .and_then(|w| w.get("address"))
        .and_then(JsonValue::as_str)
        .expect("generated address")
        .to_string();

    let mut saw_wallet_event = false;
    for _ in 0..8 {
        let ev = read_next_sse_json(&mut reader);
        if ev
            .get("wallet")
            .and_then(|w| w.get("address"))
            .and_then(JsonValue::as_str)
            == Some(gen_addr.as_str())
        {
            saw_wallet_event = true;
            break;
        }
    }
    assert!(saw_wallet_event, "SSE stream did not receive wallet update");

    // 8 concurrent GET /api/state requests while SSE stream remains open
    let mut handles = Vec::new();
    for _ in 0..8 {
        handles.push(thread::spawn(move || http_get(addr, "/api/state").status));
    }
    for h in handles {
        assert_eq!(h.join().expect("state thread"), 200);
    }

    // Abrupt SSE disconnect must not crash or hang the server
    let _ = sse_stream.shutdown(Shutdown::Both);
    drop(reader);
    drop(sse_stream);

    let after = http_get(addr, "/api/state");
    assert_eq!(after.status, 200);
}

#[test]
fn test_wallet_endpoints_atomic_save_load_errors_and_guarded_wif() {
    let guard = TestServerGuard::start("wallet_api");
    let addr = guard.addr();

    // Missing wallet: load and reveal-wif must return 4xx without secret leaks
    let load_missing = http_post_json(addr, "/api/wallet/load", "{}");
    assert_eq!(load_missing.status, 404);

    let wif_no_wallet = http_post_json(addr, "/api/wallet/reveal-wif", "{\"confirm\":true}");
    assert_eq!(wif_no_wallet.status, 404);
    assert_no_secret_leak(&wif_no_wallet.json(), "reveal-wif no wallet");

    // Generate wallet -> atomic save, zero .tmp* leftovers, zero secret leak
    let gen = http_post_json(addr, "/api/wallet/generate", "{}");
    assert_eq!(gen.status, 200);
    let gen_json = gen.json();
    assert_no_secret_leak(&gen_json, "wallet generate response");

    let address = gen_json
        .get("wallet")
        .and_then(|w| w.get("address"))
        .and_then(JsonValue::as_str)
        .expect("bc1q address")
        .to_string();
    assert!(address.starts_with("bc1q"));
    assert!(guard.dir().join("wallet.json").is_file());

    for entry in fs::read_dir(guard.dir()).expect("read_dir") {
        let name = entry.expect("dir entry").file_name().to_string_lossy().into_owned();
        assert!(
            !name.contains(".tmp"),
            "leftover temporary file after atomic wallet save: {name}"
        );
    }

    // Guarded WIF reveal rejection cases
    let wif_empty = http_post_json(addr, "/api/wallet/reveal-wif", "{}");
    assert_eq!(wif_empty.status, 400);
    assert_no_secret_leak(&wif_empty.json(), "reveal-wif empty");

    let wif_false = http_post_json(addr, "/api/wallet/reveal-wif", "{\"confirm\":false}");
    assert_eq!(wif_false.status, 400);
    assert_no_secret_leak(&wif_false.json(), "reveal-wif confirm=false");

    // Guarded WIF reveal success case
    let wif_ok = http_post_json(addr, "/api/wallet/reveal-wif", "{\"confirm\":true}");
    assert_eq!(wif_ok.status, 200);
    let wif_json = wif_ok.json();
    let wif_str = wif_json
        .get("wif")
        .and_then(JsonValue::as_str)
        .expect("wif field");
    assert!(wif_str.starts_with('K') || wif_str.starts_with('L'));
    assert!(decode_wif_compressed(wif_str).is_ok());

    // Corrupt wallet.json rejected cleanly on load without overwriting file
    let wallet_file = guard.dir().join("wallet.json");
    let saved_contents = fs::read_to_string(&wallet_file).expect("read valid wallet.json");
    fs::write(&wallet_file, "{corrupt json").expect("write corrupt wallet.json");
    let bad_load = http_post_json(addr, "/api/wallet/load", "{}");
    assert_eq!(bad_load.status, 400);
    assert_eq!(
        fs::read_to_string(&wallet_file).unwrap(),
        "{corrupt json"
    );

    // Restore valid wallet.json and verify /api/wallet/load succeeds
    fs::write(&wallet_file, &saved_contents).expect("restore valid wallet.json");
    let good_load = http_post_json(addr, "/api/wallet/load", "{}");
    assert_eq!(good_load.status, 200);
    assert_eq!(
        good_load
            .json()
            .get("wallet")
            .and_then(|w| w.get("address"))
            .and_then(JsonValue::as_str),
        Some(address.as_str())
    );
    drop(guard);

    // Auto-load on restart from same wallet directory
    let restart_dir = TempDirGuard::new("autoload");
    fs::write(restart_dir.path.join("wallet.json"), &saved_contents).expect("seed wallet.json");
    let st = EngineState::new(restart_dir.path.clone()).expect("EngineState::new autoload");
    let backend: Arc<dyn WebBackend> = Arc::new(Arc::clone(&st));
    let srv = WebServer::bind("127.0.0.1:0", backend).expect("bind restart server");
    let res = http_get(srv.local_addr(), "/api/state");
    assert_eq!(res.status, 200);
    assert_eq!(
        res.json()
            .get("wallet")
            .and_then(|w| w.get("address"))
            .and_then(JsonValue::as_str),
        Some(address.as_str())
    );
    srv.stop();
    st.shutdown();
}

#[test]
fn test_config_validation_blocked_hosts_and_http_security() {
    let guard = TestServerGuard::start("security");
    let addr = guard.addr();

    let gen = http_post_json(addr, "/api/wallet/generate", "{}");
    assert_eq!(gen.status, 200);
    let orig_addr = gen
        .json()
        .get("wallet")
        .and_then(|w| w.get("address"))
        .and_then(JsonValue::as_str)
        .expect("wallet addr")
        .to_string();

    // Allowed pool targets
    for pool in [
        "127.0.0.1:13333",
        "localhost:13333",
        "public-pool.io:3333",
        "solo.ckpool.org:3333",
    ] {
        let body = format!("{{\"pool\":\"{pool}\",\"suggested_diff\":4}}");
        let res = http_post_json(addr, "/api/config", &body);
        assert_eq!(res.status, 200, "pool {pool} should be allowed");
    }

    // Wallet address preserved after config updates
    let st = http_get(addr, "/api/state").json();
    assert_eq!(
        st.get("wallet")
            .and_then(|w| w.get("address"))
            .and_then(JsonValue::as_str),
        Some(orig_addr.as_str())
    );

    // Blocked unreachable hosts
    for blocked in ["stratum.ckpool.org:3333", "sgsolo.ckpool.org:3333"] {
        let body = format!("{{\"pool\":\"{blocked}\",\"suggested_diff\":2}}");
        let res = http_post_json(addr, "/api/config", &body);
        assert_eq!(res.status, 400, "blocked host {blocked} must return 400");
    }

    // Invalid suggested_diff values
    for bad_diff in ["0", "-5", "\"nan\"", "1e30"] {
        let body = format!("{{\"pool\":\"public-pool.io:3333\",\"suggested_diff\":{bad_diff}}}");
        let res = http_post_json(addr, "/api/config", &body);
        assert_eq!(res.status, 400, "bad diff {bad_diff} must return 400");
    }

    // Path traversal blocked without secret leakage
    for trav in ["/../wallet.json", "/..%2fwallet.json"] {
        let res = http_get(addr, trav);
        assert!(
            matches!(res.status, 400 | 403 | 404),
            "traversal {trav} returned {}",
            res.status
        );
        let low = res.body_str().to_ascii_lowercase();
        assert!(!low.contains("privkey") && !low.contains("wif"));
    }

    // Wrong HTTP method -> 405
    let wrong_method = http_get(addr, "/api/wallet/generate");
    assert_eq!(wrong_method.status, 405);

    // Unknown path -> 404
    let not_found = http_get(addr, "/nonexistent");
    assert_eq!(not_found.status, 404);

    // Malformed JSON -> 400
    let bad_json = http_post_json(addr, "/api/config", "{broken");
    assert_eq!(bad_json.status, 400);

    // Oversized >64KB body -> 413 (or clean close) and server stays alive
    let huge = format!(
        "{{\"pool\":\"public-pool.io:3333\",\"worker\":\"{}\"}}",
        "A".repeat(70_000)
    );
    if let Ok(resp) = raw_http_request(addr, "POST", "/api/config", Some(huge.as_bytes())) {
        assert_eq!(resp.status, 413);
    }
    assert_eq!(http_get(addr, "/api/state").status, 200);
}

#[test]
fn test_mining_validation_and_selective_device_start_stop() {
    let guard = TestServerGuard::start("devices");
    let addr = guard.addr();

    // Start without wallet -> 400
    let no_wallet = http_post_json(addr, "/api/mining/start", "{\"gpu\":false,\"cpu\":true}");
    assert_eq!(no_wallet.status, 400);

    // Generate wallet
    let gen = http_post_json(addr, "/api/wallet/generate", "{}");
    assert_eq!(gen.status, 200);
    let payout_addr = gen
        .json()
        .get("wallet")
        .and_then(|w| w.get("address"))
        .and_then(JsonValue::as_str)
        .expect("wallet addr")
        .to_string();

    // Start with gpu:false, cpu:false -> 400
    let neither = http_post_json(addr, "/api/mining/start", "{\"gpu\":false,\"cpu\":false}");
    assert_eq!(neither.status, 400);

    let fake_pool = FakeStratumServer::start(payout_addr, false, 1.0);
    let ep = fake_pool.endpoint();

    let gpu_available = http_get(addr, "/api/state")
        .json()
        .get("mining")
        .and_then(|m| m.get("gpu_available"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);

    if gpu_available {
        let start_both = http_post_json(
            addr,
            "/api/mining/start",
            &format!("{{\"gpu\":true,\"cpu\":true,\"pool\":\"{ep}\",\"suggested_diff\":1.0,\"worker\":\"dual\"}}"),
        );
        assert_eq!(start_both.status, 200);

        // Stop CPU only -> GPU stays active
        let stop_cpu = http_post_json(addr, "/api/mining/stop", "{\"gpu\":false,\"cpu\":true}");
        assert_eq!(stop_cpu.status, 200);
        let st1 = stop_cpu.json();
        assert_eq!(
            st1.get("mining").and_then(|m| m.get("gpu_active")).and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            st1.get("mining").and_then(|m| m.get("cpu_active")).and_then(JsonValue::as_bool),
            Some(false)
        );

        // Re-enable CPU while GPU stays active, then stop GPU only -> CPU stays active
        let start_cpu = http_post_json(
            addr,
            "/api/mining/start",
            &format!("{{\"gpu\":false,\"cpu\":true,\"pool\":\"{ep}\",\"suggested_diff\":1.0,\"worker\":\"dual\"}}"),
        );
        assert_eq!(start_cpu.status, 200);

        let stop_gpu = http_post_json(addr, "/api/mining/stop", "{\"gpu\":true,\"cpu\":false}");
        assert_eq!(stop_gpu.status, 200);
        let st2 = stop_gpu.json();
        assert_eq!(
            st2.get("mining").and_then(|m| m.get("gpu_active")).and_then(JsonValue::as_bool),
            Some(false)
        );
        assert_eq!(
            st2.get("mining").and_then(|m| m.get("cpu_active")).and_then(JsonValue::as_bool),
            Some(true)
        );
    } else {
        let start_cpu = http_post_json(
            addr,
            "/api/mining/start",
            &format!("{{\"gpu\":false,\"cpu\":true,\"pool\":\"{ep}\",\"suggested_diff\":1.0,\"worker\":\"cpu1\"}}"),
        );
        assert_eq!(start_cpu.status, 200);
    }

    let stop_all = http_post_json(addr, "/api/mining/stop", "{\"gpu\":true,\"cpu\":true}");
    assert_eq!(stop_all.status, 200);
    let st_idle = stop_all.json();
    assert_eq!(
        st_idle
            .get("mining")
            .and_then(|m| m.get("gpu_active"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        st_idle
            .get("mining")
            .and_then(|m| m.get("cpu_active"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );
}

#[test]
fn test_cpu_mining_end_to_end_and_coinbase_hijack_recovery() {
    let guard = TestServerGuard::start("e2e_stratum");
    let addr = guard.addr();

    let gen = http_post_json(addr, "/api/wallet/generate", "{}");
    assert_eq!(gen.status, 200);
    let payout_addr = gen
        .json()
        .get("wallet")
        .and_then(|w| w.get("address"))
        .and_then(JsonValue::as_str)
        .expect("wallet addr")
        .to_string();

    // Start fake Stratum in hijack mode first
    let fake_pool = FakeStratumServer::start(payout_addr, true, 0.0001);
    let ep = fake_pool.endpoint();

    let start = http_post_json(
        addr,
        "/api/mining/start",
        &format!("{{\"gpu\":false,\"cpu\":true,\"pool\":\"{ep}\",\"suggested_diff\":2.0,\"worker\":\"audit_rig\"}}"),
    );
    assert_eq!(start.status, 200);

    // Wait for handshake + coinbase audit failure
    wait_until(Duration::from_secs(6), "audit_passed == false", || {
        let st = http_get(addr, "/api/state").json();
        st.get("stratum")
            .and_then(|s| s.get("audit_passed"))
            .and_then(JsonValue::as_bool)
            == Some(false)
    });

    // Verify exact handshake sequence and zero submits during hijack
    let methods = fake_pool.methods();
    let sub_idx = methods
        .iter()
        .position(|m| m == "mining.subscribe")
        .expect("mining.subscribe");
    let sug_idx = methods
        .iter()
        .position(|m| m == "mining.suggest_difficulty")
        .expect("mining.suggest_difficulty");
    let auth_idx = methods
        .iter()
        .position(|m| m == "mining.authorize")
        .expect("mining.authorize");
    assert!(sub_idx < sug_idx && sug_idx < auth_idx);
    thread::sleep(Duration::from_millis(350));
    assert_eq!(
        fake_pool.submit_count(),
        0,
        "hijacked coinbase must produce 0 share submissions"
    );

    // Recover with honest clean_jobs=true job and confirm accepted CPU share
    fake_pool.trigger_honest_clean_job();
    wait_until(Duration::from_secs(10), "audit recovery + accepted share", || {
        let st = http_get(addr, "/api/state").json();
        let audit_ok = st
            .get("stratum")
            .and_then(|s| s.get("audit_passed"))
            .and_then(JsonValue::as_bool)
            == Some(true);
        let accepted = st
            .get("shares")
            .and_then(|s| s.get("accepted"))
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        audit_ok && accepted >= 1
    });

    let final_state = http_get(addr, "/api/state").json();
    assert_no_secret_leak(&final_state, "post-share /api/state");
    assert_zero_jargon(&json::to_json_string(&final_state), "post-share /api/state");
    assert!(fake_pool.submit_count() >= 1);
    assert!(
        final_state
            .get("shares")
            .and_then(|s| s.get("best_diff"))
            .and_then(JsonValue::as_f64)
            .unwrap_or(0.0)
            > 0.0
    );
    assert_eq!(
        final_state
            .get("network")
            .and_then(|n| n.get("block_height"))
            .and_then(JsonValue::as_u64),
        Some(977_322)
    );

    // Stop cleanly
    let stop = http_post_json(addr, "/api/mining/stop", "{\"gpu\":true,\"cpu\":true}");
    assert_eq!(stop.status, 200);
    let _unique_methods: BTreeSet<String> = fake_pool.methods().into_iter().collect();
}

#[test]
fn test_cli_help_invalid_args_and_wallet_commands() {
    let exe = env!("CARGO_BIN_EXE_btc_stratum_engine_rs");
    let dir = TempDirGuard::new("cli");

    let help = Command::new(exe)
        .arg("--help")
        .current_dir(&dir.path)
        .output()
        .expect("run --help");
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help_out.contains("--port"));
    assert!(help_out.contains("--no-browser"));
    assert!(help_out.contains("--wallet-generate"));
    assert!(help_out.contains("--wallet-load"));

    let bad_flag = Command::new(exe)
        .arg("--unknown-flag")
        .current_dir(&dir.path)
        .output()
        .expect("run --unknown-flag");
    assert_eq!(bad_flag.status.code(), Some(2));

    let bad_port = Command::new(exe)
        .args(["--port", "0"])
        .current_dir(&dir.path)
        .output()
        .expect("run --port 0");
    assert_eq!(bad_port.status.code(), Some(2));

    let wallet_path = dir.path.join("cli_wallet.json");
    let gen = Command::new(exe)
        .arg("--wallet-generate")
        .arg(&wallet_path)
        .current_dir(&dir.path)
        .output()
        .expect("run --wallet-generate");
    assert!(gen.status.success());
    assert!(wallet_path.is_file());

    let load = Command::new(exe)
        .arg("--wallet-load")
        .arg(&wallet_path)
        .current_dir(&dir.path)
        .output()
        .expect("run --wallet-load");
    assert!(load.status.success());

    // --wallet-generate --help must print usage and exit 0 WITHOUT creating a '--help' file
    let gen_help = Command::new(exe)
        .args(["--wallet-generate", "--help"])
        .current_dir(&dir.path)
        .output()
        .expect("run --wallet-generate --help");
    assert!(gen_help.status.success());
    assert!(!dir.path.join("--help").exists());

    // Invalid --host and +--port must exit 2 immediately without starting engine/CUDA
    let bad_host = Command::new(exe)
        .args(["--host", "not_an_ip", "--no-browser", "--data-dir"])
        .arg(&dir.path)
        .output()
        .expect("run --host not_an_ip");
    assert_eq!(bad_host.status.code(), Some(2));

    let bad_host_port = Command::new(exe)
        .args(["--host", "127.0.0.1:9999", "--no-browser", "--data-dir"])
        .arg(&dir.path)
        .output()
        .expect("run --host 127.0.0.1:9999");
    assert_eq!(bad_host_port.status.code(), Some(2));

    let plus_port = Command::new(exe)
        .args(["--port", "+8080", "--no-browser"])
        .current_dir(&dir.path)
        .output()
        .expect("run --port +8080");
    assert_eq!(plus_port.status.code(), Some(2));
}

#[test]
fn test_split_packet_large_headers_config_null_idle_reset_and_sanitization() {
    let guard = TestServerGuard::start("tier5_fixes");
    let addr = guard.addr();

    // 1. Split-packet <16KB headers (~15.7KB) + >1KB body (~1.86KB) must return 200 OK (not 431)
    let worker_val = "rig_".to_string() + &"a".repeat(120);
    let body_pad = " ".repeat(1700);
    let json_body = format!(
        "{{\"pool\":\"public-pool.io:3333\",\"suggested_diff\":2,\"worker\":\"{worker_val}\"}}{body_pad}"
    );
    assert!(json_body.len() > 1800);

    let mut headers_prefix = format!(
        "POST /api/config HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        json_body.len()
    );
    let pad_line = format!("X-Pad: {}\r\n", "x".repeat(200));
    while headers_prefix.len() + pad_line.len() < 15_700 {
        headers_prefix.push_str(&pad_line);
    }
    headers_prefix.push_str("\r\n"); // total headers ~15.7KB; send without final \r\n first
    let split_at = headers_prefix.len() - 2;

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(&headers_prefix.as_bytes()[..split_at]).unwrap();
    stream.flush().unwrap();
    thread::sleep(Duration::from_millis(40));
    stream.write_all(&headers_prefix.as_bytes()[split_at..]).unwrap();
    stream.write_all(json_body.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut resp_raw = Vec::new();
    stream.read_to_end(&mut resp_raw).unwrap();
    let resp_str = String::from_utf8_lossy(&resp_raw);
    assert!(
        resp_str.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK on split <16KB headers + >1KB body, got: {}",
        resp_str.lines().next().unwrap_or("")
    );

    // Oversized >16KB headers must still return 431
    let mut too_big_hdrs = format!("GET /api/state HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    while too_big_hdrs.len() <= 16_500 {
        too_big_hdrs.push_str(&pad_line);
    }
    too_big_hdrs.push_str("\r\n");
    let mut big_stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).unwrap();
    big_stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    big_stream.write_all(too_big_hdrs.as_bytes()).unwrap();
    big_stream.flush().unwrap();
    let mut big_raw = Vec::new();
    big_stream.read_to_end(&mut big_raw).unwrap();
    let big_str = String::from_utf8_lossy(&big_raw);
    assert!(
        big_str.starts_with("HTTP/1.1 431"),
        "expected 431 on >16KB headers, got: {}",
        big_str.lines().next().unwrap_or("")
    );

    // 2. POST /api/config with "suggested_diff": null aligns with start_mining
    let set_diff = http_post_json(addr, "/api/config", r#"{"pool":"public-pool.io:3333","suggested_diff":7.5}"#);
    assert_eq!(set_diff.status, 200);
    let null_diff = http_post_json(addr, "/api/config", r#"{"pool":"solo.ckpool.org:3333","suggested_diff":null}"#);
    assert_eq!(null_diff.status, 200);
    let kept_diff = null_diff
        .json()
        .get("pool")
        .and_then(|p| p.get("suggested_diff"))
        .and_then(JsonValue::as_f64);
    assert_eq!(kept_diff, Some(7.5));

    // All-null config still rejected, and invalid non-null suggested_diff still rejected
    assert_eq!(http_post_json(addr, "/api/config", r#"{"suggested_diff":null}"#).status, 400);
    assert_eq!(http_post_json(addr, "/api/config", r#"{"pool":"public-pool.io:3333","suggested_diff":false}"#).status, 400);

    // 3. sanitize_user_message removes Win32/CUDA and consensus symbols
    let cuda_msg = sanitize_user_message(
        "CUDA initialization error: LoadLibraryA(C:\\Windows\\System32\\nvcuda.dll) via kernel32.dll GetProcAddress failed; cuModuleLoadDataEx CUresult=209",
    );
    let cuda_low = cuda_msg.to_ascii_lowercase();
    for bad in ["loadlibrarya", "getprocaddress", "cumoduleloaddataex", "curesult", "nvcuda.dll", "kernel32.dll"] {
        assert!(!cuda_low.contains(bad), "leaked '{bad}' in '{cuda_msg}'");
    }
    let cb_msg = sanitize_user_message(
        "trailing unparsed bytes after nLockTime: 4 bytes; tx_in[0].scriptSig mismatch",
    );
    let cb_low = cb_msg.to_ascii_lowercase();
    for bad in ["nlocktime", "scriptsig", "tx_in"] {
        assert!(!cb_low.contains(bad), "leaked '{bad}' in '{cb_msg}'");
    }

    // 4. Stop mining clears audit_passed, audit_reason, current_difficulty, and session_diff
    let gen = http_post_json(addr, "/api/wallet/generate", "{}");
    assert_eq!(gen.status, 200);
    let payout_addr = gen
        .json()
        .get("wallet")
        .and_then(|w| w.get("address"))
        .and_then(JsonValue::as_str)
        .unwrap()
        .to_string();
    let fake_pool = FakeStratumServer::start(payout_addr, true, 0.0005);
    let ep = fake_pool.endpoint();

    let start = http_post_json(
        addr,
        "/api/mining/start",
        &format!("{{\"gpu\":false,\"cpu\":true,\"pool\":\"{ep}\",\"suggested_diff\":2.0,\"worker\":\"idle_chk\"}}"),
    );
    assert_eq!(start.status, 200);
    wait_until(Duration::from_secs(6), "audit_passed == false", || {
        http_get(addr, "/api/state")
            .json()
            .get("stratum")
            .and_then(|s| s.get("audit_passed"))
            .and_then(JsonValue::as_bool)
            == Some(false)
    });

    let stopped = http_post_json(addr, "/api/mining/stop", r#"{"gpu":true,"cpu":true}"#);
    assert_eq!(stopped.status, 200);
    let st = stopped.json();
    assert!(st.get("stratum").and_then(|s| s.get("audit_passed")).is_some_and(JsonValue::is_null));
    assert!(st.get("stratum").and_then(|s| s.get("audit_reason")).is_some_and(JsonValue::is_null));
    assert!(st.get("stratum").and_then(|s| s.get("current_difficulty")).is_some_and(JsonValue::is_null));
    assert!(st.get("pool").and_then(|p| p.get("session_diff")).is_some_and(JsonValue::is_null));
    assert!(st.get("network").and_then(|n| n.get("job_id")).is_some_and(JsonValue::is_null));

    // 5. Verify app.js contains form dirty-tracking and connected-only sessionDiff
    let js = http_get(addr, "/app.js").body_str();
    assert!(js.contains("formDirty"));
    assert!(js.contains("resetFormDirty"));
}
