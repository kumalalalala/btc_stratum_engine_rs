use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use btc_stratum_engine_rs::state::EngineState;
use btc_stratum_engine_rs::wallet::Wallet;
use btc_stratum_engine_rs::web::{WebBackend, WebServer};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn SetConsoleCtrlHandler(
        handler_routine: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

#[cfg(windows)]
unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
    SHUTDOWN_REQUESTED.store(true, Ordering::Release);
    1
}

#[cfg(windows)]
fn install_ctrl_handler() {
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }
}

#[cfg(not(windows))]
fn install_ctrl_handler() {}

fn print_usage() {
    println!(
        "btc_stratum_engine_rs — Bitcoin Mainnet Solo Mining Engine\n\
         \n\
         USAGE:\n\
         \tbtc_stratum_engine_rs [OPTIONS]\n\
         \tbtc_stratum_engine_rs --wallet-generate [path]   (default: wallet.json)\n\
         \tbtc_stratum_engine_rs --wallet-load [path]       (default: wallet.json)\n\
         \tbtc_stratum_engine_rs --help\n\
         \n\
         OPTIONS:\n\
         \t--port <u16>        HTTP dashboard listen port (default: 8080)\n\
         \t--host <ip>         HTTP dashboard bind address (default: 127.0.0.1)\n\
         \t--data-dir <dir>    Directory containing wallet.json (default: .)\n\
         \t--no-browser        Run headless HTTP/SSE server without opening a browser\n\
         \t-h, --help          Show this help message"
    );
}

enum CliAction {
    Help,
    WalletGenerate(String),
    WalletLoad(String),
    Serve {
        host: String,
        port: u16,
        data_dir: PathBuf,
    },
}

fn parse_port(raw: &str) -> Result<u16, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "Invalid port '{raw}' (expected integer 1..=65535)"
        ));
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| format!("Invalid port '{raw}' (expected integer 1..=65535)"))?;
    if port == 0 {
        return Err("Port must be non-zero (1..=65535)".to_string());
    }
    Ok(port)
}

fn validate_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Host cannot be empty".to_string());
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok("localhost".to_string());
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return Ok(trimmed.to_string());
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Ok(ip) = inner.parse::<std::net::IpAddr>() {
            if ip.is_ipv6() {
                return Ok(trimmed.to_string());
            }
        }
    }
    Err(format!(
        "Invalid host '{trimmed}' (expected an IP address or 'localhost')"
    ))
}

fn parse_args(args: &[String]) -> Result<CliAction, String> {
    if args.is_empty() {
        return Ok(CliAction::Serve {
            host: "127.0.0.1".to_string(),
            port: 8080,
            data_dir: PathBuf::from("."),
        });
    }

    if args.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(CliAction::Help);
    }

    if args[0] == "--wallet-generate" {
        if args.len() > 2 {
            return Err("Too many arguments for --wallet-generate".to_string());
        }
        let path_str = args
            .get(1)
            .cloned()
            .unwrap_or_else(|| "wallet.json".to_string());
        return Ok(CliAction::WalletGenerate(path_str));
    }

    if args[0] == "--wallet-load" {
        if args.len() > 2 {
            return Err("Too many arguments for --wallet-load".to_string());
        }
        let path_str = args
            .get(1)
            .cloned()
            .unwrap_or_else(|| "wallet.json".to_string());
        return Ok(CliAction::WalletLoad(path_str));
    }

    let mut host = "127.0.0.1".to_string();
    let mut port: u16 = 8080;
    let mut data_dir = PathBuf::from(".");

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(CliAction::Help);
        } else if arg == "--no-browser" {
            i += 1;
        } else if arg == "--port" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "Missing value for --port".to_string())?;
            port = parse_port(val)?;
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--port=") {
            port = parse_port(val)?;
            i += 1;
        } else if arg == "--host" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "Missing value for --host".to_string())?;
            host = validate_host(val)?;
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--host=") {
            host = validate_host(val)?;
            i += 1;
        } else if arg == "--data-dir" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "Missing value for --data-dir".to_string())?;
            if val.trim().is_empty() {
                return Err("Data directory cannot be empty".to_string());
            }
            data_dir = PathBuf::from(val);
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--data-dir=") {
            if val.trim().is_empty() {
                return Err("Data directory cannot be empty".to_string());
            }
            data_dir = PathBuf::from(val);
            i += 1;
        } else {
            return Err(format!("Unrecognized argument: {arg}"));
        }
    }

    Ok(CliAction::Serve {
        host,
        port,
        data_dir,
    })
}

fn format_bind_addr(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let action = match parse_args(&args) {
        Ok(a) => a,
        Err(err) => {
            eprintln!("{err}");
            print_usage();
            std::process::exit(2);
        }
    };

    match action {
        CliAction::Help => {
            print_usage();
        }
        CliAction::WalletGenerate(path_str) => match Wallet::generate_and_save(Path::new(&path_str)) {
            Ok(wallet) => {
                let info = wallet.info();
                println!("Generated wallet saved to {path_str}");
                println!("address: {}", info.address);
                println!("pubkey_hex: {}", info.pubkey_hex);
                println!("created_at: {}", info.created_at);
            }
            Err(err) => {
                eprintln!("Error generating wallet: {err}");
                std::process::exit(1);
            }
        },
        CliAction::WalletLoad(path_str) => match Wallet::load(Path::new(&path_str)) {
            Ok(wallet) => {
                let info = wallet.info();
                println!("Loaded wallet from {path_str}");
                println!("address: {}", info.address);
                println!("pubkey_hex: {}", info.pubkey_hex);
                println!("created_at: {}", info.created_at);
            }
            Err(err) => {
                eprintln!("Error loading wallet: {err}");
                std::process::exit(1);
            }
        },
        CliAction::Serve {
            host,
            port,
            data_dir,
        } => {
            install_ctrl_handler();

            if data_dir != Path::new(".") {
                if let Err(err) = std::fs::create_dir_all(&data_dir) {
                    eprintln!("Failed to prepare data directory '{}': {err}", data_dir.display());
                    std::process::exit(1);
                }
            }

            let state = match EngineState::new(data_dir) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("Failed to initialize mining engine: {err}");
                    std::process::exit(1);
                }
            };

            let bind_addr = format_bind_addr(&host, port);
            let backend: Arc<dyn WebBackend> = Arc::new(Arc::clone(&state));
            let server = match WebServer::bind(&bind_addr, backend) {
                Ok(srv) => srv,
                Err(err) => {
                    eprintln!("{err}");
                    state.shutdown();
                    std::process::exit(1);
                }
            };

            println!(
                "Bitcoin Solo Miner dashboard listening on http://{}",
                server.local_addr()
            );
            println!("Press Ctrl+C to stop gracefully.");

            while !SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(50));
            }

            println!("Shutting down mining engine and web server...");
            server.stop();
            state.shutdown();
        }
    }
}
