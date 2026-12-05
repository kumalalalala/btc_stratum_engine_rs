use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::encoding::json::{self, JsonValue};

const INDEX_HTML: &str = include_str!("assets/index.html");
const STYLES_CSS: &str = include_str!("assets/styles.css");
const APP_JS: &str = include_str!("assets/app.js");

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_SSE_CLIENTS: usize = 64;
const SSE_QUEUE_CAP: usize = 64;

const HTTP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const SSE_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const SSE_TICK_INTERVAL: Duration = Duration::from_millis(250);
const SSE_KEEPALIVE_TICKS: u32 = 60;
const ACCEPT_POLL_SLEEP: Duration = Duration::from_millis(10);

#[derive(Debug, Clone)]
pub enum ApiError {
    BadRequest(String),
    NotFound(String),
    Conflict(String),
    PayloadTooLarge(String),
    ServiceUnavailable(String),
    Internal(String),
}

impl ApiError {
    fn status_and_reason(&self) -> (u16, &'static str, &str) {
        match self {
            Self::BadRequest(msg) => (400, "Bad Request", msg.as_str()),
            Self::NotFound(msg) => (404, "Not Found", msg.as_str()),
            Self::Conflict(msg) => (409, "Conflict", msg.as_str()),
            Self::PayloadTooLarge(msg) => (413, "Payload Too Large", msg.as_str()),
            Self::ServiceUnavailable(msg) => (503, "Service Unavailable", msg.as_str()),
            Self::Internal(msg) => (500, "Internal Server Error", msg.as_str()),
        }
    }
}

pub trait WebBackend: Send + Sync + 'static {
    fn state_json(&self) -> JsonValue;
    fn generate_wallet(&self) -> Result<JsonValue, ApiError>;
    fn load_wallet(&self) -> Result<JsonValue, ApiError>;
    fn reveal_wif(&self, body: &JsonValue) -> Result<JsonValue, ApiError>;
    fn start_mining(&self, body: &JsonValue) -> Result<JsonValue, ApiError>;
    fn stop_mining(&self, body: &JsonValue) -> Result<JsonValue, ApiError>;
    fn update_config(&self, body: &JsonValue) -> Result<JsonValue, ApiError>;
    fn sse_hub(&self) -> &Arc<SseHub>;
}

pub struct SseHub {
    subscribers: Mutex<Vec<(u64, mpsc::SyncSender<String>)>>,
    next_client_id: AtomicU64,
    next_event_id: AtomicU64,
}

impl Default for SseHub {
    fn default() -> Self {
        Self::new()
    }
}

impl SseHub {
    pub fn new() -> Self {
        Self {
            subscribers: Mutex::new(Vec::new()),
            next_client_id: AtomicU64::new(1),
            next_event_id: AtomicU64::new(1),
        }
    }

    pub fn subscribe(&self) -> Result<(u64, mpsc::Receiver<String>), ApiError> {
        let mut subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        if subs.len() >= MAX_SSE_CLIENTS {
            return Err(ApiError::ServiceUnavailable(
                "Maximum concurrent live event streams reached".to_string(),
            ));
        }
        let id = self.next_client_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::sync_channel(SSE_QUEUE_CAP);
        subs.push((id, tx));
        Ok((id, rx))
    }

    pub fn unsubscribe(&self, client_id: u64) {
        let mut subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        subs.retain(|(id, _)| *id != client_id);
    }

    pub fn subscriber_count(&self) -> usize {
        let subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        subs.len()
    }

    pub fn broadcast_state(&self, state: &JsonValue) {
        let seq = self.next_event_id.fetch_add(1, Ordering::Relaxed);
        let payload = json::to_json_string(state);
        let frame = format!("event: state\nid: {seq}\ndata: {payload}\n\n");

        let mut subs = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        subs.retain(|(_, tx)| match tx.try_send(frame.clone()) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => true,
            Err(TrySendError::Disconnected(_)) => false,
        });
    }
}

pub struct WebServer {
    addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    accept_handle: Mutex<Option<JoinHandle<()>>>,
    conn_handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Drop for WebServer {
    fn drop(&mut self) {
        self.stop();
    }
}

impl WebServer {
    pub fn bind(bind_addr: &str, backend: Arc<dyn WebBackend>) -> Result<Self, String> {
        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| format!("Failed to bind HTTP server on '{bind_addr}': {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("Failed to read bound socket address: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("Failed to configure non-blocking listener: {e}"))?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let conn_handles = Arc::new(Mutex::new(Vec::new()));

        let thread_stop = Arc::clone(&stop_flag);
        let thread_conns = Arc::clone(&conn_handles);
        let accept_handle = thread::Builder::new()
            .name("web-http-accept".to_string())
            .spawn(move || {
                run_accept_loop(listener, backend, thread_stop, thread_conns);
            })
            .map_err(|e| format!("Failed to spawn HTTP accept thread: {e}"))?;

        Ok(Self {
            addr,
            stop_flag,
            accept_handle: Mutex::new(Some(accept_handle)),
            conn_handles,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(h) = self
            .accept_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = h.join();
        }
        let handles: Vec<JoinHandle<()>> = {
            let mut guard = self.conn_handles.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for h in handles {
            let _ = h.join();
        }
    }
}

fn run_accept_loop(
    listener: TcpListener,
    backend: Arc<dyn WebBackend>,
    stop_flag: Arc<AtomicBool>,
    conn_handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
) {
    let mut prune_tick: u32 = 0;
    while !stop_flag.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                let b = Arc::clone(&backend);
                let s = Arc::clone(&stop_flag);
                if let Ok(handle) = thread::Builder::new()
                    .name("web-http-conn".to_string())
                    .spawn(move || handle_connection(stream, b, s))
                {
                    let mut guard = conn_handles.lock().unwrap_or_else(|e| e.into_inner());
                    guard.retain(|h| !h.is_finished());
                    guard.push(handle);
                }
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                prune_tick = prune_tick.wrapping_add(1);
                if prune_tick.is_multiple_of(50) {
                    let mut guard = conn_handles.lock().unwrap_or_else(|e| e.into_inner());
                    guard.retain(|h| !h.is_finished());
                }
                thread::sleep(ACCEPT_POLL_SLEEP);
            }
            Err(_) => {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                thread::sleep(ACCEPT_POLL_SLEEP);
            }
        }
    }
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

enum ReadRequestResult {
    Parsed(HttpRequest),
    Closed,
    Error(u16, &'static str, String),
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len() {
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, 4));
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some((i, 2));
        }
    }
    None
}

fn is_unsafe_path(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    path.contains("..")
        || path.contains('\\')
        || path.contains('\0')
        || low.contains("%2e")
        || low.contains("%2f")
        || low.contains("%5c")
}

fn read_http_request(stream: &mut TcpStream) -> ReadRequestResult {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(HTTP_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_IO_TIMEOUT));

    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_split;

    loop {
        if let Some(found) = find_header_end(&buf) {
            header_split = found;
            break;
        }
        if buf.len() >= MAX_HEADER_BYTES + 4 {
            return ReadRequestResult::Error(
                431,
                "Request Header Fields Too Large",
                "Request headers exceed maximum allowed size".to_string(),
            );
        }
        match stream.read(&mut tmp) {
            Ok(0) => {
                if buf.is_empty() {
                    return ReadRequestResult::Closed;
                }
                return ReadRequestResult::Error(
                    400,
                    "Bad Request",
                    "Incomplete HTTP request headers".to_string(),
                );
            }
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return ReadRequestResult::Error(
                    408,
                    "Request Timeout",
                    "Timed out reading request headers".to_string(),
                );
            }
            Err(_) => return ReadRequestResult::Closed,
        }
    }

    let (hdr_end, sep_len) = header_split;
    if hdr_end > MAX_HEADER_BYTES {
        return ReadRequestResult::Error(
            431,
            "Request Header Fields Too Large",
            "Request headers exceed maximum allowed size".to_string(),
        );
    }

    let hdr_str = match std::str::from_utf8(&buf[..hdr_end]) {
        Ok(s) => s,
        Err(_) => {
            return ReadRequestResult::Error(
                400,
                "Bad Request",
                "Request headers must be valid UTF-8".to_string(),
            )
        }
    };

    let mut lines = hdr_str.split('\n').map(|l| l.trim_end_matches('\r'));
    let request_line = match lines.next() {
        Some(line) if !line.is_empty() => line,
        _ => {
            return ReadRequestResult::Error(
                400,
                "Bad Request",
                "Missing HTTP request line".to_string(),
            )
        }
    };

    let parts: Vec<&str> = request_line.split(' ').collect();
    if parts.len() != 3 {
        return ReadRequestResult::Error(
            400,
            "Bad Request",
            "Malformed HTTP request line".to_string(),
        );
    }
    let method = parts[0];
    let raw_target = parts[1];
    let version = parts[2];

    if method.is_empty()
        || !method
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b'-' || b == b'_')
    {
        return ReadRequestResult::Error(400, "Bad Request", "Invalid HTTP method".to_string());
    }
    if !version.starts_with("HTTP/1.") {
        return ReadRequestResult::Error(
            400,
            "Bad Request",
            "Unsupported HTTP protocol version".to_string(),
        );
    }
    if !raw_target.starts_with('/')
        || raw_target
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return ReadRequestResult::Error(400, "Bad Request", "Invalid request target".to_string());
    }

    let path = raw_target.split('?').next().unwrap_or(raw_target);
    if is_unsafe_path(path) {
        return ReadRequestResult::Error(400, "Bad Request", "Invalid request path".to_string());
    }

    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return ReadRequestResult::Error(
                400,
                "Bad Request",
                "Malformed HTTP header line".to_string(),
            );
        };
        let key = name.trim();
        if key.is_empty() || key.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return ReadRequestResult::Error(
                400,
                "Bad Request",
                "Invalid HTTP header name".to_string(),
            );
        }
        let val = value.trim();
        if key.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            return ReadRequestResult::Error(
                400,
                "Bad Request",
                "Chunked transfer encoding is not supported".to_string(),
            );
        }
        if key.eq_ignore_ascii_case("content-length") {
            let parsed = match val.parse::<usize>() {
                Ok(n) => n,
                Err(_) => {
                    return ReadRequestResult::Error(
                        400,
                        "Bad Request",
                        "Invalid Content-Length header".to_string(),
                    )
                }
            };
            if let Some(prev) = content_length {
                if prev != parsed {
                    return ReadRequestResult::Error(
                        400,
                        "Bad Request",
                        "Conflicting Content-Length headers".to_string(),
                    );
                }
            }
            content_length = Some(parsed);
        }
    }

    let body_len = content_length.unwrap_or(0);
    if body_len > MAX_BODY_BYTES {
        return ReadRequestResult::Error(
            413,
            "Payload Too Large",
            format!("Request body exceeds {MAX_BODY_BYTES} byte limit"),
        );
    }

    let body_start = hdr_end + sep_len;
    let mut body = Vec::with_capacity(body_len);
    let already = buf.len().saturating_sub(body_start);
    if already > 0 {
        let take = already.min(body_len);
        body.extend_from_slice(&buf[body_start..body_start + take]);
    }

    while body.len() < body_len {
        let remaining = body_len - body.len();
        let to_read = remaining.min(tmp.len());
        match stream.read(&mut tmp[..to_read]) {
            Ok(0) => {
                return ReadRequestResult::Error(
                    400,
                    "Bad Request",
                    "Unexpected EOF while reading request body".to_string(),
                )
            }
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return ReadRequestResult::Error(
                    408,
                    "Request Timeout",
                    "Timed out reading request body".to_string(),
                )
            }
            Err(_) => return ReadRequestResult::Closed,
        }
    }

    ReadRequestResult::Parsed(HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        body,
    })
}

fn handle_connection(
    mut stream: TcpStream,
    backend: Arc<dyn WebBackend>,
    stop_flag: Arc<AtomicBool>,
) {
    let req = match read_http_request(&mut stream) {
        ReadRequestResult::Parsed(r) => r,
        ReadRequestResult::Closed => return,
        ReadRequestResult::Error(code, reason, msg) => {
            let _ = write_json_error(&mut stream, code, reason, &msg, None);
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
    };

    if req.path == "/api/events" {
        match req.method.as_str() {
            "GET" => {
                serve_sse(&mut stream, &backend, &stop_flag);
            }
            _ => {
                let _ = write_json_error(
                    &mut stream,
                    405,
                    "Method Not Allowed",
                    "Method not allowed for /api/events",
                    Some("GET"),
                );
            }
        }
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    dispatch_standard_request(&mut stream, &req, &backend);
    let _ = stream.shutdown(Shutdown::Both);
}

fn dispatch_standard_request(stream: &mut TcpStream, req: &HttpRequest, backend: &Arc<dyn WebBackend>) {
    let method = req.method.as_str();
    let path = req.path.as_str();

    match path {
        "/" | "/index.html" => match method {
            "GET" => {
                let _ = write_bytes_response(
                    stream,
                    200,
                    "OK",
                    "text/html; charset=utf-8",
                    INDEX_HTML.as_bytes(),
                    "no-store",
                );
            }
            "HEAD" => {
                let _ = write_head_response(
                    stream,
                    200,
                    "OK",
                    "text/html; charset=utf-8",
                    INDEX_HTML.len(),
                    "no-store",
                );
            }
            _ => {
                let _ = write_json_error(
                    stream,
                    405,
                    "Method Not Allowed",
                    "Method not allowed",
                    Some("GET, HEAD"),
                );
            }
        },
        "/styles.css" => match method {
            "GET" => {
                let _ = write_bytes_response(
                    stream,
                    200,
                    "OK",
                    "text/css; charset=utf-8",
                    STYLES_CSS.as_bytes(),
                    "no-store",
                );
            }
            "HEAD" => {
                let _ = write_head_response(
                    stream,
                    200,
                    "OK",
                    "text/css; charset=utf-8",
                    STYLES_CSS.len(),
                    "no-store",
                );
            }
            _ => {
                let _ = write_json_error(
                    stream,
                    405,
                    "Method Not Allowed",
                    "Method not allowed",
                    Some("GET, HEAD"),
                );
            }
        },
        "/app.js" => match method {
            "GET" => {
                let _ = write_bytes_response(
                    stream,
                    200,
                    "OK",
                    "application/javascript; charset=utf-8",
                    APP_JS.as_bytes(),
                    "no-store",
                );
            }
            "HEAD" => {
                let _ = write_head_response(
                    stream,
                    200,
                    "OK",
                    "application/javascript; charset=utf-8",
                    APP_JS.len(),
                    "no-store",
                );
            }
            _ => {
                let _ = write_json_error(
                    stream,
                    405,
                    "Method Not Allowed",
                    "Method not allowed",
                    Some("GET, HEAD"),
                );
            }
        },
        "/favicon.ico" => match method {
            "GET" | "HEAD" => {
                let _ = write_empty_response(stream, 204, "No Content");
            }
            _ => {
                let _ = write_json_error(
                    stream,
                    405,
                    "Method Not Allowed",
                    "Method not allowed",
                    Some("GET, HEAD"),
                );
            }
        },
        "/api/state" => match method {
            "GET" => {
                let val = backend.state_json();
                let _ = write_json_ok(stream, 200, "OK", &val);
            }
            _ => {
                let _ = write_json_error(
                    stream,
                    405,
                    "Method Not Allowed",
                    "Method not allowed for /api/state",
                    Some("GET"),
                );
            }
        },
        "/api/wallet/generate" => match method {
            "POST" => match parse_json_body(&req.body, true) {
                Ok(_) => write_api_result(stream, backend.generate_wallet()),
                Err(e) => {
                    let _ = write_json_error(stream, 400, "Bad Request", &e, None);
                }
            },
            _ => {
                let _ = write_json_error(
                    stream,
                    405,
                    "Method Not Allowed",
                    "Method not allowed for /api/wallet/generate",
                    Some("POST"),
                );
            }
        },
        "/api/wallet/load" => match method {
            "POST" => match parse_json_body(&req.body, true) {
                Ok(_) => write_api_result(stream, backend.load_wallet()),
                Err(e) => {
                    let _ = write_json_error(stream, 400, "Bad Request", &e, None);
                }
            },
            _ => {
                let _ = write_json_error(
                    stream,
                    405,
                    "Method Not Allowed",
                    "Method not allowed for /api/wallet/load",
                    Some("POST"),
                );
            }
        },
        "/api/wallet/reveal-wif" => match method {
            "POST" => match parse_json_body(&req.body, false) {
                Ok(val) => write_api_result(stream, backend.reveal_wif(&val)),
                Err(e) => {
                    let _ = write_json_error(stream, 400, "Bad Request", &e, None);
                }
            },
            _ => {
                let _ = write_json_error(
                    stream,
                    405,
                    "Method Not Allowed",
                    "Method not allowed for /api/wallet/reveal-wif",
                    Some("POST"),
                );
            }
        },
        "/api/mining/start" => match method {
            "POST" => match parse_json_body(&req.body, false) {
                Ok(val) => write_api_result(stream, backend.start_mining(&val)),
                Err(e) => {
                    let _ = write_json_error(stream, 400, "Bad Request", &e, None);
                }
            },
            _ => {
                let _ = write_json_error(
                    stream,
                    405,
                    "Method Not Allowed",
                    "Method not allowed for /api/mining/start",
                    Some("POST"),
                );
            }
        },
        "/api/mining/stop" => match method {
            "POST" => match parse_json_body(&req.body, true) {
                Ok(val) => write_api_result(stream, backend.stop_mining(&val)),
                Err(e) => {
                    let _ = write_json_error(stream, 400, "Bad Request", &e, None);
                }
            },
            _ => {
                let _ = write_json_error(
                    stream,
                    405,
                    "Method Not Allowed",
                    "Method not allowed for /api/mining/stop",
                    Some("POST"),
                );
            }
        },
        "/api/config" => match method {
            "POST" => match parse_json_body(&req.body, false) {
                Ok(val) => write_api_result(stream, backend.update_config(&val)),
                Err(e) => {
                    let _ = write_json_error(stream, 400, "Bad Request", &e, None);
                }
            },
            _ => {
                let _ = write_json_error(
                    stream,
                    405,
                    "Method Not Allowed",
                    "Method not allowed for /api/config",
                    Some("POST"),
                );
            }
        },
        _ => {
            let _ = write_json_error(stream, 404, "Not Found", "Not found", None);
        }
    }
}

fn parse_json_body(raw: &[u8], allow_empty_object: bool) -> Result<JsonValue, String> {
    let s = std::str::from_utf8(raw).map_err(|_| "Request body must be valid UTF-8".to_string())?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        if allow_empty_object {
            return Ok(JsonValue::Object(BTreeMap::new()));
        }
        return Err("Request body must be a JSON object".to_string());
    }
    let val = json::parse_json(trimmed).map_err(|e| format!("Invalid JSON body: {e}"))?;
    if val.as_object().is_none() {
        return Err("JSON body root must be an object".to_string());
    }
    Ok(val)
}

fn write_api_result(stream: &mut TcpStream, res: Result<JsonValue, ApiError>) {
    match res {
        Ok(val) => {
            let _ = write_json_ok(stream, 200, "OK", &val);
        }
        Err(err) => {
            let (code, reason, msg) = err.status_and_reason();
            let _ = write_json_error(stream, code, reason, msg, None);
        }
    }
}

fn write_json_ok(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    val: &JsonValue,
) -> std::io::Result<()> {
    let body = json::to_json_string(val);
    write_bytes_response(
        stream,
        code,
        reason,
        "application/json; charset=utf-8",
        body.as_bytes(),
        "no-store",
    )
}

fn write_json_error(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    message: &str,
    allow_header: Option<&str>,
) -> std::io::Result<()> {
    let mut map = BTreeMap::new();
    map.insert("error".to_string(), JsonValue::from(message));
    map.insert("status".to_string(), JsonValue::from_u64(code as u64));
    let body = json::to_json_string(&JsonValue::Object(map));
    let body_bytes = body.as_bytes();

    let mut head = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n",
        body_bytes.len()
    );
    if let Some(allow) = allow_header {
        head.push_str(&format!("Allow: {allow}\r\n"));
    }
    head.push_str("\r\n");

    stream.write_all(head.as_bytes())?;
    stream.write_all(body_bytes)?;
    stream.flush()
}

fn write_bytes_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    cache_control: &str,
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: {cache_control}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn write_head_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    content_length: usize,
    cache_control: &str,
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {content_length}\r\n\
         Cache-Control: {cache_control}\r\n\
         Connection: close\r\n\
         \r\n"
    );
    stream.write_all(head.as_bytes())?;
    stream.flush()
}

fn write_empty_response(stream: &mut TcpStream, code: u16, reason: &str) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\
         \r\n"
    );
    stream.write_all(head.as_bytes())?;
    stream.flush()
}

fn serve_sse(stream: &mut TcpStream, backend: &Arc<dyn WebBackend>, stop_flag: &Arc<AtomicBool>) {
    let hub = backend.sse_hub();
    let (client_id, rx) = match hub.subscribe() {
        Ok(pair) => pair,
        Err(err) => {
            let (code, reason, msg) = err.status_and_reason();
            let _ = write_json_error(stream, code, reason, msg, None);
            return;
        }
    };

    let _ = stream.set_write_timeout(Some(SSE_WRITE_TIMEOUT));

    let headers = "HTTP/1.1 200 OK\r\n\
                   Content-Type: text/event-stream; charset=utf-8\r\n\
                   Cache-Control: no-cache\r\n\
                   Connection: close\r\n\
                   X-Accel-Buffering: no\r\n\
                   \r\n";

    if stream.write_all(headers.as_bytes()).is_err() {
        hub.unsubscribe(client_id);
        return;
    }

    let initial_json = json::to_json_string(&backend.state_json());
    let initial_frame = format!("event: state\nid: 0\ndata: {initial_json}\n\n");
    if stream.write_all(initial_frame.as_bytes()).is_err() || stream.flush().is_err() {
        hub.unsubscribe(client_id);
        return;
    }

    let mut idle_ticks: u32 = 0;
    let mut last_write = Instant::now();

    while !stop_flag.load(Ordering::Acquire) {
        match rx.recv_timeout(SSE_TICK_INTERVAL) {
            Ok(frame) => {
                if stream.write_all(frame.as_bytes()).is_err() {
                    break;
                }
                let mut broken = false;
                for _ in 0..8 {
                    match rx.try_recv() {
                        Ok(extra) => {
                            if stream.write_all(extra.as_bytes()).is_err() {
                                broken = true;
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if broken || stream.flush().is_err() {
                    break;
                }
                idle_ticks = 0;
                last_write = Instant::now();
            }
            Err(RecvTimeoutError::Timeout) => {
                idle_ticks += 1;
                if idle_ticks >= SSE_KEEPALIVE_TICKS
                    || last_write.elapsed() >= Duration::from_secs(15)
                {
                    if stream.write_all(b": keepalive\n\n").is_err() || stream.flush().is_err() {
                        break;
                    }
                    idle_ticks = 0;
                    last_write = Instant::now();
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }

    hub.unsubscribe(client_id);
}
