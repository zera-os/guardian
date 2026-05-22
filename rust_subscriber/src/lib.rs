// Separate backfill module - does not affect existing subscriber code
pub mod backfill;

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_uint};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use once_cell::sync::Lazy;
use parking_lot::Mutex;
use solana_client::rpc_client::{RpcClient, GetConfirmedSignaturesForAddress2Config};
use solana_client::rpc_config::RpcTransactionConfig;
use solana_sdk::{commitment_config::CommitmentConfig, hash::hashv, pubkey::Pubkey, system_program};
use solana_transaction_status::{UiTransactionEncoding, option_serializer::OptionSerializer};
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Message as WsMessage, WebSocket};

type LogCallback = extern "C" fn(signature: *const c_char, slot: u64, logs_json: *const c_char);

#[no_mangle]
pub extern "C" fn rust_ffi_ping() -> u32 {
    1
}

struct Runner {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}
#[derive(serde::Serialize, serde::Deserialize, Default, Clone)]
struct BridgeState {
    last_signature: Option<String>,
    last_slot: u64,
}

fn read_env_bool(name: &str, default: bool) -> bool {
    std::env::var(name)
        .ok()
        .and_then(|v| {
            let s = v.to_ascii_lowercase();
            match s.as_str() {
                "1" | "true" | "yes" | "y" => Some(true),
                "0" | "false" | "no" | "n" => Some(false),
                _ => None,
            }
        })
        .unwrap_or(default)
}

fn derive_http_url_from_ws(ws: &str) -> Option<String> {
    // naive mapping: ws://host:8900 -> http://host:8899, wss -> https
    let mut url = ws.replace("wss://", "https://").replace("ws://", "http://");
    if let Some(idx) = url.rfind(':') {
        if url[idx..].starts_with(":8900") {
            url.replace_range(idx.., ":8899");
        }
    }
    Some(url)
}

fn load_state(path: &PathBuf) -> BridgeState {
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(_) => return BridgeState::default(),
    };
    let mut buf = String::new();
    if f.read_to_string(&mut buf).is_ok() {
        serde_json::from_str(&buf).unwrap_or_default()
    } else {
        BridgeState::default()
    }
}

fn save_state(path: &PathBuf, state: &BridgeState) {
    if let Ok(tmp_path) = path.with_extension("tmp").into_os_string().into_string() {
        if let Ok(mut f) = File::create(&tmp_path) {
            if let Ok(s) = serde_json::to_string(state) {
                let _ = f.write_all(s.as_bytes());
                let _ = f.sync_all();
                let _ = fs::rename(tmp_path, path);
            }
        }
    }
}

fn backfill_if_needed(http_url: &str, program: &Pubkey, state_path: &PathBuf, cb: LogCallback) {
    let do_backfill = read_env_bool("BACKFILL_ON_START", false);
    if !do_backfill {
        return;
    }
    let client = RpcClient::new(http_url.to_string());
    let mut state = load_state(state_path);
    let before: Option<solana_sdk::signature::Signature> = state
        .last_signature
        .as_ref()
        .and_then(|s| s.parse().ok());
    let sigs = match client.get_signatures_for_address_with_config(
        program,
        GetConfirmedSignaturesForAddress2Config {
            before,
            until: None,
            limit: Some(100),
            commitment: Some(CommitmentConfig::finalized()),
        },
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("backfill get_signatures error: {e}");
            return;
        }
    };
    let count = replay_signatures(&client, &sigs, cb, &mut state);
    if count > 0 {
        save_state(state_path, &state);
        println!("[SolSub] Startup backfill: replayed {} events", count);
    }
}

fn catchup_missed_events(http_url: &str, program: &Pubkey, state: &mut BridgeState, cb: LogCallback) -> u64 {
    let until_sig: Option<solana_sdk::signature::Signature> = state
        .last_signature
        .as_ref()
        .and_then(|s| s.parse().ok());

    if until_sig.is_none() {
        println!("[SolSub] No last signature to catch up from, skipping");
        return 0;
    }

    let client = RpcClient::new(http_url.to_string());

    let sigs = match client.get_signatures_for_address_with_config(
        program,
        GetConfirmedSignaturesForAddress2Config {
            before: None,
            until: until_sig,
            limit: Some(200),
            commitment: Some(CommitmentConfig::finalized()),
        },
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[SolSub] Catchup get_signatures error: {e}");
            return 0;
        }
    };

    let count = replay_signatures(&client, &sigs, cb, state);
    if count > 0 {
        println!("[SolSub] Catchup: replayed {} missed events", count);
    } else {
        println!("[SolSub] Catchup: no missed events");
    }
    count
}

fn replay_signatures(
    client: &RpcClient,
    sigs: &[solana_client::rpc_response::RpcConfirmedTransactionStatusWithSignature],
    cb: LogCallback,
    state: &mut BridgeState,
) -> u64 {
    let mut count: u64 = 0;
    for info in sigs.iter().rev() {
        if info.err.is_some() {
            continue;
        }
        if let Ok(sig) = info.signature.parse::<solana_sdk::signature::Signature>() {
            let cfg = RpcTransactionConfig {
                encoding: Some(UiTransactionEncoding::Json),
                commitment: Some(CommitmentConfig::finalized()),
                max_supported_transaction_version: Some(0),
            };
            if let Ok(tx) = client.get_transaction_with_config(&sig, cfg) {
                let logs: Vec<String> = match tx.transaction.meta {
                    Some(meta) => match meta.log_messages {
                        OptionSerializer::Some(logs) => logs,
                        _ => Vec::new(),
                    },
                    None => Vec::new(),
                };
                let logs_json = serde_json::to_string(&logs).unwrap_or_else(|_| "[]".to_string());
                let sig_c = CString::new(info.signature.clone()).unwrap_or_else(|_| CString::new("").unwrap());
                let logs_c = CString::new(logs_json).unwrap_or_else(|_| CString::new("[]").unwrap());
                cb(sig_c.as_ptr(), info.slot, logs_c.as_ptr());
                state.last_signature = Some(info.signature.clone());
                state.last_slot = info.slot;
                count += 1;
            }
        }
    }
    count
}

const PING_INTERVAL_SECS: u64 = 30;
const WS_READ_TIMEOUT_SECS: u64 = 5;

fn set_ws_read_timeout(ws: &WebSocket<MaybeTlsStream<TcpStream>>, timeout: Option<Duration>) {
    match ws.get_ref() {
        MaybeTlsStream::Plain(tcp) => { let _ = tcp.set_read_timeout(timeout); }
        MaybeTlsStream::Rustls(tls) => { let _ = tls.get_ref().set_read_timeout(timeout); }
        _ => {}
    }
}

fn subscribe_logs(
    ws_url: &str,
    program: &Pubkey,
) -> Result<WebSocket<MaybeTlsStream<TcpStream>>, Box<dyn std::error::Error>> {
    let (mut ws, _) = tungstenite::connect(ws_url)?;

    set_ws_read_timeout(&ws, Some(Duration::from_secs(10)));

    let subscribe = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "logsSubscribe",
        "params": [
            {"mentions": [program.to_string()]},
            {"commitment": "finalized"}
        ]
    });
    ws.send(WsMessage::Text(subscribe.to_string()))?;

    loop {
        match ws.read() {
            Ok(WsMessage::Text(text)) => {
                let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
                if v.get("result").is_some() && v.get("id").is_some() {
                    let sub_id = v["result"].as_u64().unwrap_or(0);
                    println!("[SolSub] Subscription confirmed (sub_id={})", sub_id);
                    break;
                }
                if v.get("error").is_some() {
                    return Err(format!("Subscribe error: {}", v["error"]).into());
                }
            }
            Ok(WsMessage::Close(_)) => return Err("Connection closed during subscribe".into()),
            Err(e) => return Err(format!("Error waiting for subscribe confirmation: {e}").into()),
            _ => {}
        }
    }

    set_ws_read_timeout(&ws, Some(Duration::from_secs(WS_READ_TIMEOUT_SECS)));
    Ok(ws)
}

static RUNNERS: Lazy<Mutex<HashMap<u32, Runner>>> = Lazy::new(|| Mutex::new(HashMap::new()));
static NEXT_ID: Lazy<Mutex<u32>> = Lazy::new(|| Mutex::new(1));

#[no_mangle]
pub extern "C" fn start_solana_logs_subscription(ws_url: *const c_char, program_id: *const c_char, cb: LogCallback) -> c_uint {
    let _ = env_logger::try_init();

    if ws_url.is_null() || program_id.is_null() {
        return 0;
    }

    let ws = unsafe { CStr::from_ptr(ws_url) }.to_string_lossy().to_string();
    let pid = unsafe { CStr::from_ptr(program_id) }.to_string_lossy().to_string();

    let program = match pid.parse::<Pubkey>() {
        Ok(p) => p,
        Err(_) => return 0,
    };

    let id = {
        let mut lock = NEXT_ID.lock();
        let id = *lock;
        *lock = lock.wrapping_add(1).max(1);
        id
    };

    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = stop.clone();

    let handle = thread::spawn(move || {
        // derive state path and http url
        let state_path = std::env::var("BRIDGE_STATE_PATH")
            .ok()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/app/state.json"));
        let http_url = std::env::var("HTTP_URL").ok().unwrap_or_else(|| derive_http_url_from_ws(&ws).unwrap_or_else(|| "http://127.0.0.1:8899".to_string()));
        println!("HTTP URL: {}", http_url);
        // Optional one-time backfill
        backfill_if_needed(&http_url, &program, &state_path, cb);

        let mut last_state = load_state(&state_path);
        let mut since_flush = 0u32;

        let mut backoff_ms: u64 = 500;
        let backoff_max: u64 = 30_000;

        let max_idle_secs: u64 = std::env::var("SOLANA_SUB_MAX_IDLE_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1800);
        let heartbeat_interval_secs: u64 = 300;

        let mut reconnect_count: u64 = 0;

        loop {
            if stop_clone.load(Ordering::Relaxed) {
                break;
            }

            reconnect_count += 1;
            println!("[SolSub] Connecting to WebSocket... (attempt #{})", reconnect_count);

            match subscribe_logs(&ws, &program) {
                Ok(mut ws_conn) => {
                    backoff_ms = 500;
                    let subscribe_time = std::time::Instant::now();
                    let mut last_event_time = std::time::Instant::now();
                    let mut last_heartbeat = std::time::Instant::now();
                    let mut last_ping = std::time::Instant::now();
                    let mut event_count: u64 = 0;

                    println!(
                        "[SolSub] ✅ Subscribed with keep-alive (ping={}s, max_idle={}s)",
                        PING_INTERVAL_SECS, max_idle_secs
                    );

                    loop {
                        if stop_clone.load(Ordering::Relaxed) {
                            break;
                        }

                        if last_heartbeat.elapsed() >= Duration::from_secs(heartbeat_interval_secs) {
                            let idle_secs = last_event_time.elapsed().as_secs();
                            let uptime_secs = subscribe_time.elapsed().as_secs();
                            println!(
                                "[SolSub] 💓 alive for {}m {}s | {} events | last event {}s ago",
                                uptime_secs / 60, uptime_secs % 60,
                                event_count, idle_secs
                            );
                            last_heartbeat = std::time::Instant::now();
                        }

                        if max_idle_secs > 0 && last_event_time.elapsed() >= Duration::from_secs(max_idle_secs) {
                            eprintln!(
                                "[SolSub] ⚠️ No events for {}s, forcing reconnect",
                                last_event_time.elapsed().as_secs()
                            );
                            break;
                        }

                        // Send keep-alive ping
                        if last_ping.elapsed() >= Duration::from_secs(PING_INTERVAL_SECS) {
                            match ws_conn.send(WsMessage::Ping(vec![])) {
                                Ok(_) => {
                                    last_ping = std::time::Instant::now();
                                }
                                Err(e) => {
                                    eprintln!("[SolSub] ❌ Ping failed: {e}");
                                    break;
                                }
                            }
                        }

                        match ws_conn.read() {
                            Ok(WsMessage::Text(text)) => {
                                let v: serde_json::Value = match serde_json::from_str(&text) {
                                    Ok(v) => v,
                                    Err(_) => continue,
                                };

                                if v.get("method").and_then(|m| m.as_str()) != Some("logsNotification") {
                                    continue;
                                }

                                let result = &v["params"]["result"];
                                let slot = result["context"]["slot"].as_u64().unwrap_or(0);
                                let signature = result["value"]["signature"]
                                    .as_str().unwrap_or("").to_string();
                                let logs: Vec<String> = result["value"]["logs"]
                                    .as_array()
                                    .map(|arr| arr.iter().filter_map(|l| l.as_str().map(String::from)).collect())
                                    .unwrap_or_default();

                                if signature.is_empty() { continue; }

                                event_count += 1;
                                last_event_time = std::time::Instant::now();

                                let sig_c = CString::new(signature.clone()).unwrap_or_else(|_| CString::new("").unwrap());
                                let logs_json = serde_json::to_string(&logs).unwrap_or_else(|_| "[]".to_string());
                                let logs_c = CString::new(logs_json).unwrap_or_else(|_| CString::new("[]").unwrap());
                                cb(sig_c.as_ptr(), slot, logs_c.as_ptr());

                                last_state.last_signature = Some(signature);
                                last_state.last_slot = slot;
                                since_flush += 1;
                                if since_flush >= 10 {
                                    save_state(&state_path, &last_state);
                                    since_flush = 0;
                                }
                            }
                            Ok(WsMessage::Pong(_)) => {}
                            Ok(WsMessage::Close(_)) => {
                                eprintln!("[SolSub] ❌ Server sent close frame");
                                break;
                            }
                            Err(tungstenite::Error::Io(ref e))
                                if e.kind() == std::io::ErrorKind::WouldBlock
                                    || e.kind() == std::io::ErrorKind::TimedOut =>
                            {
                                continue;
                            }
                            Err(e) => {
                                eprintln!("[SolSub] ❌ Subscription disconnected: {e}");
                                break;
                            }
                            _ => {}
                        }
                    }

                    let uptime = subscribe_time.elapsed().as_secs();
                    println!(
                        "[SolSub] Session ended after {}m {}s ({} events)",
                        uptime / 60, uptime % 60, event_count
                    );
                }
                Err(e) => {
                    eprintln!("[SolSub] ❌ Subscribe failed: {e}");
                }
            }

            // Catch up on any events missed while disconnected/idle
            if last_state.last_signature.is_some() {
                let caught = catchup_missed_events(&http_url, &program, &mut last_state, cb);
                if caught > 0 {
                    save_state(&state_path, &last_state);
                }
            }

            // backoff before retry
            let sleep_ms = backoff_ms;
            backoff_ms = (backoff_ms * 2).min(backoff_max);
            println!("[SolSub] Reconnecting in {}ms...", sleep_ms);
            let mut slept = 0u64;
            while slept < sleep_ms {
                if stop_clone.load(Ordering::Relaxed) { break; }
                std::thread::sleep(Duration::from_millis(250));
                slept += 250;
            }
        }
        // final flush
        save_state(&state_path, &last_state);
    });

    RUNNERS.lock().insert(id, Runner { stop, handle: Some(handle) });
    id
}

#[no_mangle]
pub extern "C" fn stop_solana_logs_subscription(id: c_uint) {
    let mut runners = RUNNERS.lock();
    if let Some(mut r) = runners.remove(&(id as u32)) {
        r.stop.store(true, Ordering::Relaxed);
        if let Some(h) = r.handle.take() {
            let _ = h.join();
        }
    }
}

#[no_mangle]
pub extern "C" fn stop_all_solana_logs_subscriptions() {
    let ids: Vec<u32> = RUNNERS.lock().keys().cloned().collect();
    for id in ids {
        stop_solana_logs_subscription(id);
    }
}

/// Check if a Solana account is an Externally Owned Account (EOA/user wallet)
/// 
/// On Solana, all user wallets are owned by the System Program.
/// Program-controlled accounts (PDAs, smart contracts) are owned by their respective programs.
/// 
/// Returns:
/// - true if account is an EOA (owned by System Program) or doesn't exist yet (valid for new wallets)
/// - false if account is program-controlled or on error
/// 
/// # Safety
/// - `http_url` must be a valid null-terminated C string
/// - `account_address` must be a valid null-terminated C string containing a base58 Solana address
#[no_mangle]
pub extern "C" fn check_solana_account_is_eoa(
    http_url: *const c_char,
    account_address: *const c_char,
) -> bool {
    if http_url.is_null() || account_address.is_null() {
        eprintln!("check_solana_account_is_eoa: null pointer argument");
        return false;
    }

    let url = unsafe { CStr::from_ptr(http_url) }.to_string_lossy().to_string();
    let address_str = unsafe { CStr::from_ptr(account_address) }.to_string_lossy().to_string();

    // Parse the account address
    let pubkey = match address_str.parse::<Pubkey>() {
        Ok(pk) => pk,
        Err(e) => {
            eprintln!("check_solana_account_is_eoa: invalid address '{}': {}", address_str, e);
            return false;
        }
    };

    let client = RpcClient::new_with_commitment(url, CommitmentConfig::confirmed());

    match client.get_account(&pubkey) {
        Ok(account) => {
            // Check if the owner is the System Program
            if account.owner == system_program::ID {
                println!(
                    "Account {} is an EOA (owned by System Program)",
                    address_str
                );
                true
            } else {
                eprintln!(
                    "Account {} is NOT an EOA - owned by program: {}",
                    address_str, account.owner
                );
                eprintln!("This is a program-controlled account (PDA or program account)");
                eprintln!("Funds sent here may be permanently lost if the program cannot release them");
                false
            }
        }
        Err(e) => {
            // Check if the error is because the account doesn't exist
            let err_str = e.to_string();
            if err_str.contains("AccountNotFound") || err_str.contains("could not find account") {
                // Account doesn't exist on-chain yet - this is valid for a new EOA
                // New wallets don't have an account until they receive their first transaction
                // A non-existent account cannot be a program account, so it's safe to treat as EOA
                println!(
                    "Account {} does not exist on-chain (valid for new EOA)",
                    address_str
                );
                true
            } else {
                eprintln!(
                    "check_solana_account_is_eoa: RPC error for '{}': {}",
                    address_str, e
                );
                // On error, return false to be safe - better to reject than risk fund loss
                false
            }
        }
    }
}

/// Check if a Solana mint is a Token-2022 token.
/// Token-2022 mints are owned by TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb
/// Regular SPL mints are owned by TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA
#[no_mangle]
pub extern "C" fn check_is_token_2022(
    http_url: *const c_char,
    mint_address: *const c_char,
) -> bool {
    if http_url.is_null() || mint_address.is_null() {
        return false;
    }

    let url = unsafe { CStr::from_ptr(http_url) }.to_string_lossy().to_string();
    let mint_str = unsafe { CStr::from_ptr(mint_address) }.to_string_lossy().to_string();

    let pubkey = match mint_str.parse::<Pubkey>() {
        Ok(pk) => pk,
        Err(_) => return false,
    };

    let token_2022_program: Pubkey = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
        .parse()
        .unwrap();

    let client = RpcClient::new_with_commitment(url, CommitmentConfig::confirmed());

    match client.get_account(&pubkey) {
        Ok(account) => {
            let is_2022 = account.owner == token_2022_program;
            println!(
                "Mint {} owner: {} (is_token_2022={})",
                mint_str, account.owner, is_2022
            );
            is_2022
        }
        Err(e) => {
            eprintln!("check_is_token_2022: RPC error for '{}': {}", mint_str, e);
            false
        }
    }
}

#[no_mangle]
pub extern "C" fn derive_wrapped_mint_id(
    contract_id: *const c_char,
    out_buf: *mut c_char,
    out_buf_len: usize,
) -> bool {
    if contract_id.is_null() || out_buf.is_null() || out_buf_len == 0 {
        return false;
    }

    let contract_id_str = unsafe { CStr::from_ptr(contract_id) }.to_string_lossy();

    let token_bridge_program_id: Pubkey = std::env::var("TOKEN_PROGRAM_ID")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| "WrapZ8f88HR8waSp7wR8Vgc68z4hKj3p3i2b81oeSxR".parse().unwrap());

    let contract_id_hash = hashv(&[contract_id_str.as_bytes()]).to_bytes();
    let (wrapped_mint, _) =
        Pubkey::find_program_address(&[b"mint", &contract_id_hash], &token_bridge_program_id);

    let mint_str = wrapped_mint.to_string();
    if mint_str.len() + 1 > out_buf_len {
        return false;
    }

    let c_str = CString::new(mint_str).unwrap();
    unsafe {
        std::ptr::copy_nonoverlapping(c_str.as_ptr(), out_buf, c_str.as_bytes_with_nul().len());
    }
    true
}
