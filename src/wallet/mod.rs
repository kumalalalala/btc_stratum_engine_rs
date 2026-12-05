pub mod rng;

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::{ripemd160, secp256k1};
use crate::encoding::{base58, bech32, hex, json::{self, JsonValue}};

/// Safe public wallet metadata (never contains private key or WIF).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletInfo {
    pub address: String,
    pub pubkey_hex: String,
    pub created_at: String,
}

/// Guarded secret export payload with redacted `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct WalletSecret {
    pub wif: String,
    pub privkey_hex: String,
}

impl core::fmt::Debug for WalletSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WalletSecret")
            .field("wif", &"[REDACTED]")
            .field("privkey_hex", &"[REDACTED]")
            .finish()
    }
}

/// Pure-Rust Mainnet P2WPKH (`bc1q...`) wallet holding an in-memory private key.
pub struct Wallet {
    privkey: [u8; 32],
    pubkey: [u8; 33],
    address: String,
    created_at: String,
}

impl core::fmt::Debug for Wallet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Wallet")
            .field("address", &self.address)
            .field("pubkey_hex", &hex::encode_hex(&self.pubkey))
            .field("created_at", &self.created_at)
            .field("privkey", &"[REDACTED]")
            .finish()
    }
}

impl Drop for Wallet {
    fn drop(&mut self) {
        rng::zeroize_bytes(&mut self.privkey);
    }
}

/// Converts UNIX seconds since `1970-01-01T00:00:00Z` to an ISO-8601 UTC timestamp string.
pub fn unix_secs_to_iso8601_utc(secs: u64) -> String {
    let days_since_epoch = (secs / 86_400) as i64;
    let sec_of_day = secs % 86_400;
    let hour = sec_of_day / 3_600;
    let minute = (sec_of_day % 3_600) / 60;
    let second = sec_of_day % 60;

    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, minute, second
    )
}

fn current_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    unix_secs_to_iso8601_utc(secs)
}

fn zeroize_string(s: &mut str) {
    // SAFETY: writing ASCII zeroes preserves valid UTF-8 for the buffer before drop.
    rng::zeroize_bytes(unsafe { s.as_bytes_mut() });
}

impl Wallet {
    /// Constructs a `Wallet` from a validated 32-byte private key scalar and UTC creation timestamp.
    pub fn from_private_key(privkey: [u8; 32], created_at: String) -> Result<Self, String> {
        if !rng::is_valid_secp256k1_scalar(&privkey) {
            return Err("Private key scalar must be in [1, n-1]".to_string());
        }
        if created_at.trim().is_empty() {
            return Err("created_at must not be empty".to_string());
        }
        let pubkey = secp256k1::compressed_pubkey(&privkey)?;
        let h160 = ripemd160::hash160(&pubkey);
        let address = bech32::encode_p2wpkh_mainnet(&h160)?;

        Ok(Self {
            privkey,
            pubkey,
            address,
            created_at,
        })
    }

    /// Generates a new Mainnet P2WPKH wallet using Windows `BCryptGenRandom`.
    pub fn generate() -> Result<Self, String> {
        let mut privkey = rng::generate_secp256k1_private_key()?;
        let created_at = current_utc_iso8601();
        let res = Self::from_private_key(privkey, created_at);
        rng::zeroize_bytes(&mut privkey);
        res
    }

    /// Generates a new wallet and persists it atomically to `path`.
    pub fn generate_and_save(path: &Path) -> Result<Self, String> {
        let wallet = Self::generate()?;
        wallet.save_atomic(path)?;
        Ok(wallet)
    }

    pub fn info(&self) -> WalletInfo {
        WalletInfo {
            address: self.address.clone(),
            pubkey_hex: hex::encode_hex(&self.pubkey),
            created_at: self.created_at.clone(),
        }
    }

    /// Exports WIF and hex private key only when `confirm == true`.
    pub fn export_secret(&self, confirm: bool) -> Result<WalletSecret, String> {
        if !confirm {
            return Err(
                "Explicit confirmation (confirm = true) is required to export wallet secret"
                    .to_string(),
            );
        }
        Ok(WalletSecret {
            wif: base58::encode_wif_compressed(&self.privkey),
            privkey_hex: hex::encode_hex(&self.privkey),
        })
    }

    /// Returns the 22-byte Native SegWit P2WPKH `scriptPubKey` (`0014<20B>`).
    pub fn script_pubkey(&self) -> Result<Vec<u8>, String> {
        bech32::address_to_script_pubkey(&self.address)
    }

    #[inline]
    pub fn address(&self) -> &str {
        &self.address
    }

    #[inline]
    pub fn pubkey_bytes(&self) -> &[u8; 33] {
        &self.pubkey
    }

    #[inline]
    pub fn created_at(&self) -> &str {
        &self.created_at
    }

    /// Atomically writes `wallet.json` via a same-directory temp file, `sync_all`, handle drop, and `rename`.
    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "Invalid wallet path: missing file name".to_string())?;

        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };

        if parent != Path::new(".") {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create wallet directory: {e}"))?;
        }

        let mut wif = base58::encode_wif_compressed(&self.privkey);
        let mut privkey_hex = hex::encode_hex(&self.privkey);

        let mut map = BTreeMap::new();
        map.insert("version".to_string(), JsonValue::from_u64(1));
        map.insert("network".to_string(), JsonValue::from("mainnet"));
        map.insert("address".to_string(), JsonValue::from(self.address.as_str()));
        map.insert(
            "pubkey_hex".to_string(),
            JsonValue::from(hex::encode_hex(&self.pubkey)),
        );
        map.insert(
            "privkey_hex".to_string(),
            JsonValue::from(privkey_hex.as_str()),
        );
        map.insert("wif".to_string(), JsonValue::from(wif.as_str()));
        map.insert(
            "created_at".to_string(),
            JsonValue::from(self.created_at.as_str()),
        );

        let mut json_payload = json::to_json_pretty(&JsonValue::Object(map));
        json_payload.push('\n');

        zeroize_string(&mut wif);
        zeroize_string(&mut privkey_hex);

        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let tmp_path = parent.join(format!(".{file_name}.{pid}.{nanos}.{seq}.tmp"));

        let write_result = (|| -> Result<(), String> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|e| format!("Failed to create temp wallet file: {e}"))?;
            file.write_all(json_payload.as_bytes())
                .map_err(|e| format!("Failed to write temp wallet file: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("Failed to sync temp wallet file: {e}"))?;
            drop(file);
            fs::rename(&tmp_path, path)
                .map_err(|e| format!("Failed to rename temp wallet file: {e}"))?;
            Ok(())
        })();

        zeroize_string(&mut json_payload);
        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }

    /// Loads `wallet.json` and validates schema and full cryptographic consistency.
    pub fn load(path: &Path) -> Result<Self, String> {
        let mut contents = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read wallet file '{}': {e}", path.display()))?;
        let parsed = json::parse_json(&contents);
        zeroize_string(&mut contents);
        let root = parsed?;

        let obj = root
            .as_object()
            .ok_or_else(|| "wallet.json root must be a JSON object".to_string())?;

        if let Some(ver) = obj.get("version") {
            if ver.as_u64() != Some(1) {
                return Err("wallet.json unsupported or invalid 'version' (expected 1)".to_string());
            }
        }
        if let Some(net) = obj.get("network") {
            if net.as_str() != Some("mainnet") {
                return Err(
                    "wallet.json unsupported or invalid 'network' (expected \"mainnet\")"
                        .to_string(),
                );
            }
        }

        let address = obj
            .get("address")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "wallet.json missing string field 'address'".to_string())?
            .to_string();
        let pubkey_hex = obj
            .get("pubkey_hex")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "wallet.json missing string field 'pubkey_hex'".to_string())?;
        let created_at = obj
            .get("created_at")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "wallet.json missing string field 'created_at'".to_string())?
            .to_string();

        if created_at.trim().is_empty() {
            return Err("wallet.json 'created_at' must not be empty".to_string());
        }

        let pk_hex_opt = match obj.get("privkey_hex") {
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| "wallet.json 'privkey_hex' must be a string".to_string())?,
            ),
            None => None,
        };
        let wif_opt = match obj.get("wif") {
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| "wallet.json 'wif' must be a string".to_string())?,
            ),
            None => None,
        };

        let mut pk_from_hex = pk_hex_opt
            .map(|h| -> Result<[u8; 32], String> {
                let bytes = hex::decode_hex_32(h)?;
                if !rng::is_valid_secp256k1_scalar(&bytes) {
                    return Err("wallet.json privkey_hex out of secp256k1 scalar range".to_string());
                }
                Ok(bytes)
            })
            .transpose()?;

        let mut pk_from_wif = wif_opt
            .map(base58::decode_wif_compressed)
            .transpose()?;

        let mut privkey = match (pk_from_hex, pk_from_wif) {
            (Some(a), Some(b)) => {
                if a != b {
                    if let Some(ref mut buf) = pk_from_hex {
                        rng::zeroize_bytes(buf);
                    }
                    if let Some(ref mut buf) = pk_from_wif {
                        rng::zeroize_bytes(buf);
                    }
                    return Err(
                        "wallet.json inconsistency: privkey_hex and wif do not match".to_string()
                    );
                }
                a
            }
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => {
                return Err(
                    "wallet.json must contain at least one of 'privkey_hex' or 'wif'".to_string(),
                )
            }
        };

        if let Some(ref mut buf) = pk_from_hex {
            rng::zeroize_bytes(buf);
        }
        if let Some(ref mut buf) = pk_from_wif {
            rng::zeroize_bytes(buf);
        }

        let derived_res = Self::from_private_key(privkey, created_at);
        rng::zeroize_bytes(&mut privkey);
        let derived = derived_res?;

        let decoded_pubkey = hex::decode_hex(pubkey_hex)
            .map_err(|e| format!("wallet.json invalid pubkey_hex: {e}"))?;
        if decoded_pubkey.len() != 33 || decoded_pubkey.as_slice() != derived.pubkey.as_slice() {
            return Err(
                "wallet.json inconsistency: pubkey_hex does not match derived public key"
                    .to_string(),
            );
        }

        let (ver, prog) = bech32::decode_bech32_segwit_v0(&address)
            .map_err(|e| format!("wallet.json invalid address: {e}"))?;
        if ver != 0 || prog.len() != 20 || address.to_ascii_lowercase() != derived.address {
            return Err(
                "wallet.json inconsistency: address does not match derived P2WPKH address"
                    .to_string(),
            );
        }

        Ok(derived)
    }

    /// Loads an existing wallet from `path`, or creates and saves a new one only if `path` does not exist.
    /// Corrupted/tampered existing files return `Err` and are never overwritten.
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        match OpenOptions::new().read(true).open(path) {
            Ok(_) => Self::load(path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::generate_and_save(path),
            Err(e) => Err(format!(
                "Failed to access wallet file '{}': {e}",
                path.display()
            )),
        }
    }
}
