//! Process and relay-database helpers for the standalone driver.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::sleep;

static NYARL_BINARY: OnceLock<PathBuf> = OnceLock::new();

fn project_root() -> Result<&'static Path, String> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| "driver manifest is not nested under <project>/tests/driver".to_owned())
}

pub(crate) fn ensure_current_nyarl_binary() -> Result<PathBuf, String> {
    if let Some(path) = NYARL_BINARY.get() {
        return Ok(path.clone());
    }

    let binary = match std::env::var_os("NYARL_BIN") {
        Some(configured) => {
            let path = PathBuf::from(configured);
            if !path.is_file() {
                return Err(format!(
                    "NYARL_BIN does not point to a file: {}",
                    path.display()
                ));
            }
            path.canonicalize()
                .map_err(|error| format!("canonicalize NYARL_BIN: {error}"))?
        }
        None => build_project_binary()?,
    };

    let _ = NYARL_BINARY.set(binary.clone());
    Ok(NYARL_BINARY.get().cloned().unwrap_or(binary))
}

fn build_project_binary() -> Result<PathBuf, String> {
    let root = project_root()?;
    let manifest = root.join("Cargo.toml");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(cargo)
        .args([
            "build",
            "--locked",
            "--bin",
            "nyarl-relay",
            "--manifest-path",
        ])
        .arg(&manifest)
        .current_dir(root)
        .status()
        .map_err(|error| format!("run cargo build for nyarl-relay: {error}"))?;
    if !status.success() {
        return Err(format!("cargo build for nyarl-relay failed with {status}"));
    }

    let path =
        root.join("target")
            .join("debug")
            .join(if cfg!(windows) {
                "nyarl-relay.exe"
            } else {
                "nyarl-relay"
            });
    if !path.is_file() {
        return Err(format!(
            "cargo build succeeded but binary is missing: {}",
            path.display()
        ));
    }
    path.canonicalize()
        .map_err(|error| format!("canonicalize built nyarl-relay binary: {error}"))
}

pub(crate) fn nyarl_bin_path() -> String {
    NYARL_BINARY
        .get()
        .expect("driver must call ensure_current_nyarl_binary before scenarios")
        .to_string_lossy()
        .into_owned()
}

/// Wait for a TCP port to accept connections.
pub async fn wait_for_port(host: &str, port: u16, timeout_secs: u64) -> bool {
    let deadline = Duration::from_secs(timeout_secs);
    let start = std::time::Instant::now();
    while start.elapsed() < deadline {
        if TcpStream::connect(format!("{host}:{port}")).await.is_ok() {
            return true;
        }
        sleep(Duration::from_millis(100)).await;
    }
    false
}

pub const CMD_ROOM_CREATE: u8 = 0x10;
pub const CMD_ROOM_JOIN: u8 = 0x11;
pub const CMD_ROOM_MSG: u8 = 0x12;
pub const CMD_FILE_UPLOAD_INIT: u8 = 0x13;
pub const CMD_FILE_UPLOAD_DATA: u8 = 0x14;
pub const CMD_FILE_UPLOAD_DONE: u8 = 0x15;
pub const CMD_FILE_LIST: u8 = 0x16;
pub const CMD_FILE_DOWNLOAD: u8 = 0x17;
pub const CMD_CONFIG_UPDATE: u8 = 0x1A;
pub const CMD_FILE_RESUME: u8 = 0x1B;
pub const CMD_FILE_DELETE: u8 = 0x1C;
pub const CMD_INVITE_GEN: u8 = 0x1D;
pub const CMD_INVITE_REVOKE: u8 = 0x1E;

pub const STATUS_OK: u8 = 0x00;
pub const STATUS_ERR: u8 = 0x01;
pub const STATUS_NOT_FOUND: u8 = 0x02;

pub(crate) fn open_relay_db(dir: &str) -> Result<RelayDb, String> {
    std::fs::create_dir_all(dir).map_err(|error| format!("mkdir: {error}"))?;
    RelayDb::open(Path::new(dir).join("fjall_db").to_str().unwrap_or(dir))
}

pub(crate) struct RelayDb {
    db: fjall::OptimisticTxDatabase,
    ks: fjall::OptimisticTxKeyspace,
}

impl RelayDb {
    pub(crate) fn open(path: &str) -> Result<Self, String> {
        let db = fjall::OptimisticTxDatabase::builder(Path::new(path))
            .open()
            .map_err(|error| format!("fjall open: {error}"))?;
        let ks = db
            .keyspace("relay", fjall::KeyspaceCreateOptions::default)
            .map_err(|error| format!("keyspace: {error}"))?;
        Ok(Self { db, ks })
    }

    pub(crate) fn insert(&self, key: &[u8], value: &[u8]) -> Result<(), String> {
        let mut transaction = self.db.write_tx().map_err(|error| format!("tx: {error}"))?;
        transaction.insert(&self.ks, key, value);
        transaction
            .commit()
            .map_err(|error| format!("commit: {error}"))?
            .map_err(|error| format!("conflict: {error:?}"))
    }
}
