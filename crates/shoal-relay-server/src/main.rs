//! `shoal-relay-server` — run your own Shoal relay.
//!
//! A relay is a **Ciphra blind server**: it stores and serves sealed Shoal
//! envelopes and nothing else. It has no data keys, so it can neither read a
//! message nor tell who it is for or from — it only holds opaque bytes and
//! hands them back on request (ADR-0003). Put this on any host both
//! participants can reach (a VPS, a home server behind a forwarded port) and
//! point clients at it with `ShoalApp::create_with_relay("host:5077")`.
//!
//! ```text
//! shoal-relay-server                 # 0.0.0.0:5077, data in ./shoal-relay-data
//! shoal-relay-server -l 0.0.0.0:5077 -d /var/lib/shoal-relay
//! ```
//!
//! The relay keeps a static transport identity in `<data>/relay_key` (created
//! on first run). Its public half is printed on startup; clients can **pin** it
//! to defeat a first-connection MITM. Delete the file only if you intend to
//! rotate the relay's identity (every pinning client must re-pin).

use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use ciphra_crypto::ServerIdentity;
use ciphra_net::{serve, SharedStorage};
use ciphra_storage::Storage;
use shoal_mix::{DirectoryState, MailboxDeliver, MixService, NodeDescriptor};
use shoal_net::MixNode;
use shoal_relay::CiphraStore;

const DEFAULT_LISTEN: &str = "0.0.0.0:5077";
const DEFAULT_DATA_DIR: &str = "./shoal-relay-data";
const IDENTITY_FILE: &str = "relay_key";
const MIX_KEY_FILE: &str = "mix_key";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("shoal-relay-server: error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut listen = DEFAULT_LISTEN.to_string();
    let mut data_dir = DEFAULT_DATA_DIR.to_string();
    let mut mix_listen: Option<String> = None;
    let mut advertise_mix: Option<String> = None;
    let mut advertise_provider: Option<String> = None;
    let mut bootstrap: Vec<String> = Vec::new();
    // Auto-clean: delete a stored message this many seconds after it arrives, so
    // the mailbox self-cleans and can't grow without bound. Recipients poll
    // continuously and fetch within seconds; 0 keeps messages forever.
    let mut ttl_secs: u64 = 600;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--message-ttl-secs" => {
                ttl_secs = args
                    .next()
                    .ok_or("--message-ttl-secs requires a number (0 = keep forever)")?
                    .parse()
                    .map_err(|_| "--message-ttl-secs must be a number")?;
            }
            "--listen" | "-l" => {
                listen = args
                    .next()
                    .ok_or("--listen requires an address, e.g. 0.0.0.0:5077")?;
            }
            "--data" | "-d" => {
                data_dir = args.next().ok_or("--data requires a directory")?;
            }
            "--mix" | "-m" => {
                mix_listen = Some(
                    args.next()
                        .ok_or("--mix requires an address, e.g. 0.0.0.0:5078")?,
                );
            }
            "--advertise-mix" => {
                advertise_mix = Some(args.next().ok_or("--advertise-mix requires host:port")?);
            }
            "--advertise-provider" => {
                advertise_provider = Some(
                    args.next()
                        .ok_or("--advertise-provider requires host:port")?,
                );
            }
            "--bootstrap" | "-b" => {
                bootstrap.push(args.next().ok_or("--bootstrap requires a node address")?);
            }
            "--help" | "-h" => {
                print_help();
                return Ok(());
            }
            other => return Err(format!("unknown argument: {other} (try --help)")),
        }
    }

    let storage = Storage::open(&data_dir).map_err(|e| e.to_string())?;
    let (secret, public) = load_or_create_identity(&data_dir)?;
    let listener = TcpListener::bind(&listen).map_err(|e| format!("cannot bind {listen}: {e}"))?;
    let shared = SharedStorage::new(storage);

    println!("Shoal relay — a blind server that stores sealed envelopes it cannot read.");
    println!("  listening on : {listen}");
    println!("  data dir     : {data_dir}");
    println!("  transport    : hybrid X25519 + ML-KEM-768 (post-quantum)");
    println!();
    println!("To defeat a first-connection MITM, pin this relay key on clients:");
    println!("  {}", hex(&public));

    println!();
    println!("This process holds no data keys; every byte it stores or serves is ciphertext.");

    let Some(mix_addr) = mix_listen else {
        println!();
        println!("Run with --mix <addr> to also serve as a mixnet node (recommended).");
        return serve(listener, shared, secret).map_err(|e| e.to_string());
    };

    // Node mode: serve the mailbox on a background thread, then bring up the mix
    // (which connects back to the mailbox over loopback), and park.
    let mailbox_thread = thread::spawn(move || serve(listener, shared, secret));
    start_mix_node(
        &data_dir,
        &listen,
        &mix_addr,
        advertise_mix,
        advertise_provider,
        &bootstrap,
        ttl_secs,
    )?;
    // Block on the mailbox server; the mix + gossip run on their own threads.
    match mailbox_thread.join() {
        Ok(r) => r.map_err(|e| e.to_string()),
        Err(_) => Err("mailbox server thread panicked".into()),
    }
}

/// Bring up the mix + directory node alongside the mailbox: bind the mix
/// listener, learn the network from `bootstrap`, announce this node, and forward
/// + gossip on background threads. Deliveries go into the local mailbox.
fn start_mix_node(
    data_dir: &str,
    listen: &str,
    mix_listen: &str,
    advertise_mix: Option<String>,
    advertise_provider: Option<String>,
    bootstrap: &[String],
    ttl_secs: u64,
) -> Result<(), String> {
    let seed = load_or_create_mix_key(data_dir)?;
    let node = MixNode::from_seed(&seed);

    let mix_listener =
        TcpListener::bind(mix_listen).map_err(|e| format!("cannot bind mix {mix_listen}: {e}"))?;
    let mix_bound = mix_listener.local_addr().map_err(|e| e.to_string())?;

    // Addresses other nodes/clients use to reach us (public host, not 0.0.0.0).
    let mix_public: SocketAddr = advertise_mix
        .as_deref()
        .unwrap_or(mix_listen)
        .parse()
        .map_err(|_| "--advertise-mix must be host:port".to_string())?;
    let provider_public: SocketAddr = advertise_provider
        .as_deref()
        .unwrap_or(listen)
        .parse()
        .map_err(|_| "--advertise-provider must be host:port".to_string())?;

    let desc = NodeDescriptor::new(node.public_hop(), mix_public, Some(provider_public));

    // The mix stores deliveries in our own mailbox over loopback.
    let loopback = format!("127.0.0.1:{}", provider_public.port());
    // Ciphra needs the server up first; give it a moment.
    thread::sleep(Duration::from_millis(200));
    let mailbox = CiphraStore::connect(loopback.as_str(), None)
        .map_err(|e| format!("mix cannot reach local mailbox: {e}"))?;

    // Seed the directory with our own descriptor and START SERVING the mix port
    // BEFORE discovering peers. The bootstrap list can include our own address
    // (a lone seed node bootstraps from itself); if we discovered first, we'd
    // connect to our own not-yet-served mix port and block on the read forever,
    // so the mix service would never start and clients would hang on discovery.
    let directory = DirectoryState::new();
    directory.merge(std::slice::from_ref(&desc));

    println!();
    println!("Mix node — carries onion traffic and serves the directory.");
    println!("  mix listening: {mix_bound}");
    println!("  advertised   : mix {mix_public}  ·  provider {provider_public}");
    println!("  node id      : {}", hex(&desc.id));
    println!("  bootstrap    : {}", bootstrap.join(", "));
    println!(
        "  message TTL  : {}",
        if ttl_secs == 0 {
            "kept forever".to_string()
        } else {
            format!("{ttl_secs}s (mailbox self-cleans)")
        }
    );

    let mailbox = Arc::new(Mutex::new(mailbox));
    // Self-cleaning: periodically delete messages older than the TTL, so the
    // mailbox can't grow without bound (a full disk silently breaks delivery).
    if ttl_secs > 0 {
        let sweeper = mailbox.clone();
        let ttl_ms = ttl_secs.saturating_mul(1000);
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(60));
            let deleted = match sweeper.lock() {
                Ok(store) => store.sweep(ttl_ms),
                Err(_) => continue,
            };
            match deleted {
                Ok(n) if n > 0 => println!("mailbox: swept {n} expired message(s)"),
                Err(e) => eprintln!("mailbox: sweep error: {e}"),
                _ => {}
            }
        });
    }

    let deliver = MailboxDeliver(mailbox);
    let service = MixService::new(node, directory.clone(), deliver);
    thread::spawn(move || {
        let _ = service.serve(mix_listener);
    });

    // Now that our own directory is being served, learn any peers (self-bootstrap
    // included) and merge them in.
    for b in bootstrap {
        match shoal_mix::discover(b.as_str()) {
            Ok(nodes) => directory.merge(&nodes),
            Err(e) => eprintln!("warning: bootstrap {b} unreachable: {e}"),
        }
    }

    shoal_mix::run_gossip(directory, desc, Duration::from_secs(30));
    Ok(())
}

/// Load or create the node's Sphinx mix key (X25519), persisted in `<data>/mix_key`.
fn load_or_create_mix_key(data_dir: &str) -> Result<[u8; 32], String> {
    let path = Path::new(data_dir).join(MIX_KEY_FILE);
    if path.exists() {
        restrict_secret_key_permissions(&path)?;
        std::fs::read(&path)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| format!("{MIX_KEY_FILE} is not a 32-byte key"))
    } else {
        let mut seed = [0u8; 32];
        shoal_crypto::fill_random(&mut seed);
        write_secret_key(&path, &seed)?;
        Ok(seed)
    }
}

/// Load the relay's static transport key from `<data>/relay_key`, or create and
/// persist one on first run. Returns `(secret, public)`; only `public` is ever
/// shared (clients pin it).
fn load_or_create_identity(data_dir: &str) -> Result<([u8; 32], [u8; 32]), String> {
    let path = Path::new(data_dir).join(IDENTITY_FILE);
    let secret: [u8; 32] = if path.exists() {
        restrict_secret_key_permissions(&path)?;
        std::fs::read(&path)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| format!("{IDENTITY_FILE} is not a 32-byte key"))?
    } else {
        let secret = ServerIdentity::generate().secret_bytes();
        write_secret_key(&path, &secret)?;
        secret
    };
    let public = ServerIdentity::from_secret(secret).public;
    Ok((secret, public))
}

/// Write a secret key atomically: sibling temp file, fsync, then rename.
/// On Unix the file is created `0600` so other local users cannot read it.
fn write_secret_key(path: &Path, secret: &[u8]) -> Result<(), String> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("cannot write {}: path has no file name", path.display()))?;
    let mut nonce = [0u8; 8];
    shoal_crypto::fill_random(&mut nonce);
    let tmp_path = dir.join(format!(
        ".{}.{}.{}.tmp",
        file_name.to_string_lossy(),
        std::process::id(),
        u64::from_le_bytes(nonce)
    ));

    if let Err(e) = write_secret_key_tmp(&tmp_path, secret) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("cannot write {}: {e}", path.display()));
    }

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("cannot write {}: {e}", path.display()));
    }

    restrict_secret_key_permissions(path)
}

fn write_secret_key_tmp(tmp_path: &Path, secret: &[u8]) -> Result<(), std::io::Error> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    let mut file = opts.open(tmp_path)?;
    file.write_all(secret)?;
    file.sync_all()?;
    Ok(())
}

/// Existing key files may have inherited the process umask (`0644`). Tighten
/// them to owner-only on Unix so a later start does not leave the secret
/// world-readable.
fn restrict_secret_key_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let meta =
            std::fs::metadata(path).map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            eprintln!(
                "warning: {} has permissions {mode:04o}; tightening to 0600",
                path.display()
            );
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("cannot set permissions on {}: {e}", path.display()))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn print_help() {
    println!(
        "shoal-relay-server — run your own Shoal node (blind mailbox + mixnet)

USAGE:
    shoal-relay-server [--listen <ADDR>] [--data <DIR>]
    shoal-relay-server --mix <ADDR> --advertise-mix <HOST:PORT> \\
        --advertise-provider <HOST:PORT> [--bootstrap <ADDR>]...

OPTIONS:
    -l, --listen <ADDR>            Mailbox bind address (default: {DEFAULT_LISTEN})
    -d, --data <DIR>               Data directory (default: {DEFAULT_DATA_DIR})
    -m, --mix <ADDR>               Also run a mixnet node, binding this address
        --advertise-mix <H:P>      Public mix address others route to
        --advertise-provider <H:P> Public mailbox address clients poll
    -b, --bootstrap <ADDR>         A known node to learn the network from (repeatable)
        --message-ttl-secs <N>     Delete a stored message N seconds after it
                                   arrives (default 600; 0 = keep forever). The
                                   mailbox self-cleans so it can't fill the disk.
    -h, --help                     Show this help

Without --mix it is a blind mailbox only. With --mix the same process is a full
node: it stores sealed envelopes it cannot read AND forwards onion traffic +
serves the gossiped directory, so clients auto-discover the network from it."
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn temp_data_dir() -> PathBuf {
        let mut rand = [0u8; 8];
        shoal_crypto::fill_random(&mut rand);
        let dir =
            std::env::temp_dir().join(format!("shoal-relay-key-{}", u64::from_le_bytes(rand)));
        std::fs::create_dir_all(&dir).expect("create temp data dir");
        dir
    }

    #[cfg(unix)]
    fn unix_mode(path: &Path) -> u32 {
        std::fs::metadata(path)
            .expect("stat key file")
            .permissions()
            .mode()
            & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn newly_created_key_files_are_mode_0600() {
        let dir = temp_data_dir();
        let dir_str = dir.to_str().expect("utf-8 temp path");

        load_or_create_mix_key(dir_str).expect("create mix key");
        load_or_create_identity(dir_str).expect("create relay key");

        assert_eq!(unix_mode(&dir.join(MIX_KEY_FILE)), 0o600);
        assert_eq!(unix_mode(&dir.join(IDENTITY_FILE)), 0o600);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn overly_permissive_existing_key_files_are_tightened() {
        let dir = temp_data_dir();
        let dir_str = dir.to_str().expect("utf-8 temp path");
        let mix_path = dir.join(MIX_KEY_FILE);
        let relay_path = dir.join(IDENTITY_FILE);

        let mix_seed = [0x11u8; 32];
        let relay_seed = [0x22u8; 32];
        std::fs::write(&mix_path, mix_seed).expect("write mix key");
        std::fs::write(&relay_path, relay_seed).expect("write relay key");
        std::fs::set_permissions(&mix_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod mix key");
        std::fs::set_permissions(&relay_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod relay key");
        assert_eq!(unix_mode(&mix_path), 0o644);
        assert_eq!(unix_mode(&relay_path), 0o644);

        let loaded_mix = load_or_create_mix_key(dir_str).expect("load mix key");
        let (loaded_relay, _) = load_or_create_identity(dir_str).expect("load relay key");

        assert_eq!(loaded_mix, mix_seed);
        assert_eq!(loaded_relay, relay_seed);
        assert_eq!(unix_mode(&mix_path), 0o600);
        assert_eq!(unix_mode(&relay_path), 0o600);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
