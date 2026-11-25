//! Production-path relay integration tests.

use nyarl::crypto::identity::Identity;
use nyarl::network::relay::crypto::RelayDb;
use nyarl::network::tls::{
    fingerprint_from_certificate_der, FingerprintAlgorithm, FingerprintSet, TlsCertIdentity,
};
use nyarl::room_protocol::{
    DevelopmentCreateCapabilityRecord, DevelopmentRoomCreateCapability,
    DevelopmentRoomGenesisCore, SignedDevelopmentRoomGenesis,
    DEVELOPMENT_CREATE_CAPABILITY_TTL_MS,
};
use nyarl::store::config::TransportPolicy;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const SCENARIO_TIMEOUT: Duration = Duration::from_secs(35);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

struct ProcessTree {
    child: Child,
    stopped: bool,
}

impl ProcessTree {
    fn spawn(mut command: Command) -> Result<Self, String> {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            command.process_group(0);
        }

        command
            .spawn()
            .map(|child| Self {
                child,
                stopped: false,
            })
            .map_err(|error| format!("spawn relay manager: {error}"))
    }

    fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        let pid = self.child.id();

        #[cfg(windows)]
        {
            let _ = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        #[cfg(unix)]
        {
            let process_group = i32::try_from(pid).unwrap_or(i32::MAX).saturating_neg();
            // SAFETY: the manager was placed in its own process group before spawn.
            unsafe {
                libc::kill(process_group, libc::SIGKILL);
            }
        }

        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ProcessTree {
    fn drop(&mut self) {
        self.stop();
    }
}

fn available_manager_port() -> Result<u16, String> {
    for _ in 0..32 {
        let manager = std::net::TcpListener::bind(("127.0.0.1", 0))
            .map_err(|error| format!("reserve manager port: {error}"))?;
        let manager_port = manager
            .local_addr()
            .map_err(|error| format!("read manager port: {error}"))?
            .port();
        let room_port = 10_000u16.saturating_add((manager_port % 3000).saturating_mul(16));
        if let Ok(room) = std::net::TcpListener::bind(("127.0.0.1", room_port)) {
            drop(room);
            drop(manager);
            return Ok(manager_port);
        }
    }

    Err("could not reserve manager and room ports".to_owned())
}

async fn wait_for_file(path: &Path) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + STARTUP_TIMEOUT;
    loop {
        if path.is_file() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for {}", path.display()));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn read_log(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| format!("<cannot read log: {error}>"))
}

fn test_genesis(
    room_id: [u8; 32],
    fingerprint: [u8; 32],
    relay_signing_public_key: [u8; 32],
) -> SignedDevelopmentRoomGenesis {
    let signer = ed25519_dalek::SigningKey::from_bytes(&[0x61; 32]);
    let core = DevelopmentRoomGenesisCore::new(
        room_id,
        fingerprint,
        relay_signing_public_key,
        TransportPolicy::DirectLocalOnly,
        signer.verifying_key().to_bytes(),
    )
    .expect("test genesis core");
    SignedDevelopmentRoomGenesis::sign(core, &signer).expect("sign test genesis")
}

async fn run_relay_scenario(
    root: &Path,
    manager_port: u16,
    capability: DevelopmentRoomCreateCapability,
    relay_signing_public_key: [u8; 32],
) -> Result<(), String> {
    let cert_path = root.join("relay-manager-data/tls-cert.der");
    wait_for_file(&cert_path).await?;

    let certificate =
        std::fs::read(&cert_path).map_err(|error| format!("read relay certificate: {error}"))?;
    let fingerprint = fingerprint_from_certificate_der(&certificate, FingerprintAlgorithm::Sha256);
    let mut wrong_fingerprint = fingerprint;
    wrong_fingerprint[0] ^= 0xff;

    let identity = Identity::generate();
    let my_id = identity.peer_id();
    let identity_pk = *identity.verifying_key.as_bytes();
    let room_id = rand::random::<[u8; 32]>();
    let relay_addr = format!("127.0.0.1:{manager_port}");
    let room_genesis = test_genesis(room_id, fingerprint, relay_signing_public_key);

    let wrong_pin = tokio::time::timeout(
        Duration::from_secs(5),
        nyarl::network::relay::relay_create_room(
            &relay_addr,
            FingerprintSet::single(wrong_fingerprint),
            &my_id,
            &room_id,
            &identity_pk,
            &capability,
            &identity,
            &room_genesis,
        ),
    )
    .await
    .map_err(|_| "wrong-fingerprint request timed out".to_owned())?;
    if wrong_pin.is_ok() {
        return Err("relay accepted an incorrect TLS fingerprint".to_owned());
    }

    let (stream, history, endpoint, _tk, _announced) = tokio::time::timeout(
        Duration::from_secs(20),
        nyarl::network::relay::relay_create_room(
            &relay_addr,
            FingerprintSet::single(fingerprint),
            &my_id,
            &room_id,
            &identity_pk,
            &capability,
            &identity,
            &room_genesis,
        ),
    )
    .await
    .map_err(|_| "authorized room creation timed out".to_owned())??;
    if !history.is_empty() {
        return Err("new room unexpectedly returned history".to_owned());
    }
    if endpoint.is_empty() {
        return Err("manager returned an empty room endpoint".to_owned());
    }
    drop(stream);

    let second_room_id = rand::random::<[u8; 32]>();
    let second_genesis = test_genesis(second_room_id, fingerprint, relay_signing_public_key);
    let reused_token = tokio::time::timeout(
        Duration::from_secs(5),
        nyarl::network::relay::relay_create_room(
            &relay_addr,
            FingerprintSet::single(fingerprint),
            &my_id,
            &second_room_id,
            &identity_pk,
            &capability,
            &identity,
            &second_genesis,
        ),
    )
    .await
    .map_err(|_| "reused-token request timed out".to_owned())?;
    if reused_token.is_ok() {
        return Err("relay accepted a consumed room-creation token".to_owned());
    }

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manager_uses_pinned_tls_and_authorized_room_creation() {
    let _ = rustls::crypto::CryptoProvider::install_default(
        rustls::crypto::aws_lc_rs::default_provider(),
    );
    let temp = tempfile::tempdir().expect("create integration tempdir");
    let root = temp.path();
    let manager_port = available_manager_port().expect("reserve test ports");

    let tls_identity = TlsCertIdentity::load_or_generate(
        root.join("relay-manager-data/tls-cert.der"),
        root.join("relay-manager-data/tls-key.der"),
        vec!["localhost".to_owned(), "127.0.0.1".to_owned(), "::1".to_owned()],
        FingerprintAlgorithm::Sha256,
    )
    .expect("create relay TLS identity");
    let create_token = [0x42; 16];
    // 预置中继长期签名密钥：capability 必须携带它的公钥，manager 只读取不重生成。
    let signing_seed = [0x5a_u8; 32];
    let signing_dir = root.join("relay-manager-data");
    std::fs::create_dir_all(&signing_dir).expect("create relay data dir");
    std::fs::write(signing_dir.join("relay-signing-key.bin"), signing_seed)
        .expect("seed relay signing key");
    let relay_signing_public_key = ed25519_dalek::SigningKey::from_bytes(&signing_seed)
        .verifying_key()
        .to_bytes();
    let issued_at_ms = nyarl::room_protocol::unix_time_ms().expect("read wall clock");
    let capability = DevelopmentRoomCreateCapability {
        relay_host: "127.0.0.1".to_owned(),
        relay_port: manager_port,
        relay_tls_fingerprints: FingerprintSet::single(tls_identity.fingerprint()),
        transport_policy: TransportPolicy::DirectLocalOnly,
        relay_signing_public_key,
        issued_at_ms,
        expires_at_ms: issued_at_ms + DEVELOPMENT_CREATE_CAPABILITY_TTL_MS,
        token: create_token,
    };
    let record = DevelopmentCreateCapabilityRecord {
        capability: capability.clone(),
        consumed: false,
    };
    let db_path = root.join("relay-manager-data/fjall_db");
    let db = RelayDb::open(&db_path.to_string_lossy()).expect("open relay manager db");
    db.insert(
        format!("relay:create_token:{}", hex::encode(create_token)).as_bytes(),
        &record.encode().expect("encode room creation capability"),
    )
    .expect("seed room creation token");
    drop(db);

    let log_path: PathBuf = root.join("relay-manager.log");
    let log = std::fs::File::create(&log_path).expect("create relay log");
    let stderr = log.try_clone().expect("clone relay log");
    let mut command = Command::new(env!("CARGO_BIN_EXE_nyarl-relay"));
    command
        .current_dir(root)
        // relay 二进制的监听端口只认 --port；配置文件里的 port 它不读。
        .arg("--port")
        .arg(manager_port.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(stderr));
    let mut manager = ProcessTree::spawn(command).expect("start relay manager");

    let result =
        tokio::time::timeout(
            SCENARIO_TIMEOUT,
            run_relay_scenario(root, manager_port, capability, relay_signing_public_key),
        )
        .await;
    manager.stop();

    match result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => panic!("{error}\nrelay log:\n{}", read_log(&log_path)),
        Err(_) => panic!(
            "relay integration scenario exceeded {SCENARIO_TIMEOUT:?}\nrelay log:\n{}",
            read_log(&log_path)
        ),
    }
}
