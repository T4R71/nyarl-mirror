use crate::error::PqcError;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use crate::network::endpoint::AsyncStream;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use blake2::{Blake2b512, Digest as BlakeDigest};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use rcgen::generate_simple_self_signed;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use rustls::crypto::aws_lc_rs::default_provider;
#[cfg(any(target_os = "android", target_os = "ios"))]
use rustls::crypto::ring::default_provider;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use rustls::ServerConfig;
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use sha2::Digest as ShaDigest;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::fs;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::path::Path;
use std::sync::Arc;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::sync::OnceLock;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use tokio_rustls::TlsAcceptor;
use tokio_rustls::TlsConnector;

pub const FINGERPRINT_LEN: usize = 32;

pub type Fingerprint = [u8; FINGERPRINT_LEN];

/// 一个中继最多固定两张证书：当前生效 + 下一张（续期备用）。
pub const MAX_PINNED_FINGERPRINTS: usize = 2;

/// 载荷里固定预留的指纹槽：主指纹 + 备用位（备用位全零表示未设置）。
pub const FINGERPRINT_SET_SLOT_LEN: usize = FINGERPRINT_LEN * MAX_PINNED_FINGERPRINTS;

/// 可接受的中继证书指纹集合：1–2 个，任一匹配即通过。
///
/// `primary` 是当前生效证书的指纹，`backup` 是下一张证书（续期）的指纹。
/// 备用位只由中继签名通告写入；匹配走常量时间，不因命中位置不同而提前返回。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FingerprintSet {
    primary: Fingerprint,
    backup: Option<Fingerprint>,
}

impl FingerprintSet {
    /// # Errors
    ///
    /// 主指纹或备用指纹全零时返回 [`PqcError::Format`]。
    pub fn new(primary: Fingerprint, backup: Option<Fingerprint>) -> Result<Self, PqcError> {
        if primary.iter().all(|byte| *byte == 0) {
            return Err(PqcError::Format(
                "relay TLS fingerprint must not be all zero".into(),
            ));
        }
        let backup = match backup {
            // 备用位与主指纹相同视为未设置：同一张证书只有一种表达。
            Some(backup) if backup == primary => None,
            Some(backup) => {
                if backup.iter().all(|byte| *byte == 0) {
                    return Err(PqcError::Format(
                        "relay backup TLS fingerprint must not be all zero".into(),
                    ));
                }
                Some(backup)
            }
            None => None,
        };
        Ok(Self { primary, backup })
    }

    /// 单指纹集合。调用方负责保证 `primary` 非全零。
    #[must_use]
    pub const fn single(primary: Fingerprint) -> Self {
        Self {
            primary,
            backup: None,
        }
    }

    #[must_use]
    pub const fn primary(&self) -> Fingerprint {
        self.primary
    }

    #[must_use]
    pub const fn backup(&self) -> Option<Fingerprint> {
        self.backup
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        if self.backup.is_some() {
            2
        } else {
            1
        }
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// 依次给出主指纹与（若存在）备用指纹。
    pub fn fingerprints(&self) -> impl Iterator<Item = Fingerprint> + '_ {
        std::iter::once(self.primary).chain(self.backup)
    }

    /// 常量时间成员判定：两个槽都参与比较，命中位置不影响耗时。
    #[must_use]
    pub fn matches(&self, candidate: &Fingerprint) -> bool {
        use subtle::ConstantTimeEq as _;
        let backup_slot = self.backup.unwrap_or([0u8; FINGERPRINT_LEN]);
        let primary_hit = candidate.ct_eq(&self.primary);
        // 备用位未设置时按「不命中」计算，但比较本身照常执行。
        let backup_hit =
            candidate.ct_eq(&backup_slot) & subtle::Choice::from(u8::from(self.backup.is_some()));
        bool::from(primary_hit | backup_hit)
    }

    /// 固定长度槽：主指纹 + 备用位（全零表示无备用）。
    #[must_use]
    pub fn encode_slot(&self) -> [u8; FINGERPRINT_SET_SLOT_LEN] {
        let mut slot = [0u8; FINGERPRINT_SET_SLOT_LEN];
        slot[..FINGERPRINT_LEN].copy_from_slice(&self.primary);
        if let Some(backup) = self.backup {
            slot[FINGERPRINT_LEN..].copy_from_slice(&backup);
        }
        slot
    }

    /// # Errors
    ///
    /// 槽长度不符、主指纹全零或备用位格式非法时返回错误。
    pub fn decode_slot(slot: &[u8]) -> Result<Self, PqcError> {
        if slot.len() != FINGERPRINT_SET_SLOT_LEN {
            return Err(PqcError::Format(format!(
                "relay TLS fingerprint slot must be {FINGERPRINT_SET_SLOT_LEN} bytes"
            )));
        }
        let mut primary = [0u8; FINGERPRINT_LEN];
        primary.copy_from_slice(&slot[..FINGERPRINT_LEN]);
        let rest = &slot[FINGERPRINT_LEN..];
        let backup = if rest.iter().all(|byte| *byte == 0) {
            None
        } else {
            let mut backup = [0u8; FINGERPRINT_LEN];
            backup.copy_from_slice(rest);
            Some(backup)
        };
        Self::new(primary, backup)
    }

    /// `主指纹` 或 `主指纹,备用指纹`，均为 64 位 hex。
    #[must_use]
    pub fn format_hex(&self) -> String {
        match self.backup {
            Some(backup) => format!("{},{}", hex::encode(self.primary), hex::encode(backup)),
            None => hex::encode(self.primary),
        }
    }

    /// # Errors
    ///
    /// hex 长度不合法或条目超过两条时返回错误。
    pub fn parse_hex(input: &str) -> Result<Self, PqcError> {
        let mut parts = input.split(',');
        let primary = parse_fingerprint_hex(parts.next().unwrap_or_default())?;
        let backup = match parts.next() {
            Some(backup) => Some(parse_fingerprint_hex(backup)?),
            None => None,
        };
        if parts.next().is_some() {
            return Err(PqcError::Format(
                "relay TLS fingerprint list carries more than two entries".into(),
            ));
        }
        Self::new(primary, backup)
    }
}

impl From<Fingerprint> for FingerprintSet {
    fn from(fingerprint: Fingerprint) -> Self {
        Self::single(fingerprint)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FingerprintAlgorithm {
    #[default]
    Sha256,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Blake2b256,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Clone)]
pub struct TlsCertIdentity {
    server_config: Arc<ServerConfig>,
    leaf_cert_der: Vec<u8>,
    private_key_der: Vec<u8>,
    fingerprint: Fingerprint,
    algorithm: FingerprintAlgorithm,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl TlsCertIdentity {
    #[cfg(test)]
    pub(crate) fn generate_self_signed(subject_alt_names: Vec<String>) -> Result<Self, PqcError> {
        Self::generate_self_signed_with_algorithm(subject_alt_names, FingerprintAlgorithm::Sha256)
    }

    pub fn generate_self_signed_with_algorithm(
        subject_alt_names: Vec<String>,
        algorithm: FingerprintAlgorithm,
    ) -> Result<Self, PqcError> {
        let certified = generate_simple_self_signed(subject_alt_names)
            .map_err(|e| PqcError::Crypto(format!("TLS 自签证书生成失败: {e}")))?;
        let cert_der = certified.cert.der().to_vec();
        let key_der = certified.signing_key.serialize_der();
        Self::from_der(cert_der, key_der, algorithm)
    }

    pub fn from_der(
        cert_der: Vec<u8>,
        key_der: Vec<u8>,
        algorithm: FingerprintAlgorithm,
    ) -> Result<Self, PqcError> {
        ensure_crypto_provider()?;
        let cert = CertificateDer::from(cert_der.clone());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.clone()));
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .map_err(|e| PqcError::Crypto(format!("TLS 服务端配置失败: {e}")))?;
        let fingerprint = fingerprint_from_certificate_der(cert.as_ref(), algorithm);
        Ok(Self {
            server_config: Arc::new(server_config),
            leaf_cert_der: cert_der,
            private_key_der: key_der,
            fingerprint,
            algorithm,
        })
    }

    pub fn load_or_generate<P: AsRef<Path>>(
        cert_path: P,
        key_path: P,
        subject_alt_names: Vec<String>,
        algorithm: FingerprintAlgorithm,
    ) -> Result<Self, PqcError> {
        let cert_path = cert_path.as_ref();
        let key_path = key_path.as_ref();
        match (fs::read(cert_path), fs::read(key_path)) {
            (Ok(cert_der), Ok(key_der)) => {
                // 已有的私钥若被放宽到组/其他人可读，就地收回 0600 再继续；只有「改不动」
                // 才算错，且外部工具生成的只读私钥只警告不失败。
                ensure_private_key_owner_only(key_path)?;
                Self::from_der(cert_der, key_der, algorithm)
            }
            (Err(cert), Err(key))
                if cert.kind() == std::io::ErrorKind::NotFound
                    && key.kind() == std::io::ErrorKind::NotFound =>
            {
                let identity =
                    Self::generate_self_signed_with_algorithm(subject_alt_names, algorithm)?;
                if let Some(parent) = cert_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                if let Some(parent) = key_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                use std::io::Write as _;
                // Write private bytes to a private temporary file. Never overwrite an
                // identity installed by a concurrent process or an incomplete restore.
                let mut key_file =
                    tempfile::NamedTempFile::new_in(key_path.parent().unwrap_or(Path::new(".")))?;
                crate::file_permissions::restrict_to_owner(key_file.path())
                    .map_err(std::io::Error::other)?;
                let secret = zeroize::Zeroizing::new(identity.private_key_der());
                key_file.write_all(&secret)?;
                key_file.as_file().sync_all()?;
                key_file.persist_noclobber(key_path).map_err(|e| e.error)?;
                let mut cert_file =
                    tempfile::NamedTempFile::new_in(cert_path.parent().unwrap_or(Path::new(".")))?;
                cert_file.write_all(identity.certificate_der())?;
                cert_file.as_file().sync_all()?;
                cert_file
                    .persist_noclobber(cert_path)
                    .map_err(|e| e.error)?;
                Ok(identity)
            }
            (Err(e), _) | (_, Err(e)) => Err(PqcError::Io(e)),
        }
    }

    pub fn server_config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.server_config)
    }

    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    pub fn algorithm(&self) -> FingerprintAlgorithm {
        self.algorithm
    }

    pub fn certificate_der(&self) -> &[u8] {
        &self.leaf_cert_der
    }

    pub fn private_key_der(&self) -> Vec<u8> {
        self.private_key_der.clone()
    }
}

/// 私钥文件只许属主可读写。
///
/// 启动时不因为权限宽松就拒绝启动（那会让升级当场把服务或客户端卡死），而是把
/// 组/其他人的位收回 0600 后继续。两种例外：
///
/// - 私钥本身只读（多半是外部工具生成、或从备份还原时套了只读）：跳过重写并只警告
///   一次，仍然继续启动；
/// - 重写失败：报错。此时权限仍是宽的，继续启动等于假装收紧了。
///
/// 非 Unix 上不在这里动手：Windows 的私钥在创建时就套了只授所有者的 DACL。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn ensure_private_key_owner_only(path: &Path) -> Result<(), PqcError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let metadata = fs::metadata(path)?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 == 0 {
            return Ok(());
        }
        if mode & 0o200 == 0 {
            warn_private_key_once(format!(
                "TLS 私钥 {} 的权限是 {mode:o}（组/其他可读），文件只读，跳过收紧",
                path.display()
            ));
            return Ok(());
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|error| {
            PqcError::Crypto(format!(
                "TLS 私钥 {} 的权限是 {mode:o}，改为 0600 失败: {error}",
                path.display()
            ))
        })?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// 每次启动都会走到权限检查，警告只留一条就够。
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[cfg(unix)]
fn warn_private_key_once(message: String) {
    static WARNED: OnceLock<()> = OnceLock::new();
    if WARNED.set(()).is_ok() {
        eprintln!("{message}");
        crate::dlog!("[tls] {message}");
    }
}

#[derive(Debug)]
struct PinnedFingerprintVerifier {
    expected_fingerprints: FingerprintSet,
    algorithm: FingerprintAlgorithm,
}

impl PinnedFingerprintVerifier {
    fn new(expected_fingerprints: FingerprintSet, algorithm: FingerprintAlgorithm) -> Self {
        Self {
            expected_fingerprints,
            algorithm,
        }
    }
}

impl ServerCertVerifier for PinnedFingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = fingerprint_from_certificate_der(end_entity.as_ref(), self.algorithm);
        if !self.expected_fingerprints.matches(&actual) {
            return Err(rustls::Error::General(
                "TLS pinned fingerprint mismatch".into(),
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub async fn accept_tls_server<S>(
    stream: S,
    cert_identity: &TlsCertIdentity,
) -> Result<tokio_rustls::server::TlsStream<S>, PqcError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    TlsAcceptor::from(cert_identity.server_config())
        .accept(stream)
        .await
        .map_err(|e| PqcError::Network(format!("TLS 服务端握手失败: {e}")))
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) async fn accept_relay_tls(
    stream: tokio::net::TcpStream,
    cert_identity: &TlsCertIdentity,
) -> Result<Box<dyn AsyncStream>, String> {
    accept_tls_server(stream, cert_identity)
        .await
        .map(|stream| {
            let stream: Box<dyn AsyncStream> = Box::new(stream);
            stream
        })
        .map_err(|e| format!("relay tls accept: {e}"))
}

/// 用 1–2 个固定指纹建立客户端 TLS 连接；任一指纹匹配即通过。
pub async fn connect_tls_pinned_set<S>(
    stream: S,
    host: &str,
    expected_fingerprints: Option<FingerprintSet>,
) -> Result<tokio_rustls::client::TlsStream<S>, PqcError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let expected = expected_fingerprints
        .ok_or_else(|| PqcError::Network("TLS 连接缺少固定指纹 生产路径默认拒绝".into()))?;
    let verifier = Arc::new(PinnedFingerprintVerifier::new(
        expected,
        FingerprintAlgorithm::Sha256,
    ));
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|e| PqcError::Network(format!("TLS 主机名无效: {e}")))?;
    TlsConnector::from(Arc::new(config))
        .connect(server_name, stream)
        .await
        .map_err(|e| PqcError::Network(format!("TLS 客户端握手失败: {e}")))
}

pub fn fingerprint_from_certificate_der(
    cert_der: &[u8],
    algorithm: FingerprintAlgorithm,
) -> Fingerprint {
    match algorithm {
        FingerprintAlgorithm::Sha256 => {
            let mut hasher = sha2::Sha256::new();
            hasher.update(cert_der);
            let digest = hasher.finalize();
            let mut out = [0u8; FINGERPRINT_LEN];
            out.copy_from_slice(&digest);
            out
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        FingerprintAlgorithm::Blake2b256 => {
            let mut hasher = Blake2b512::new();
            hasher.update(cert_der);
            let digest = hasher.finalize();
            let mut out = [0u8; FINGERPRINT_LEN];
            for (dst, src) in out.iter_mut().zip(digest.iter()) {
                *dst = *src;
            }
            out
        }
    }
}

#[cfg(test)]
pub(crate) fn format_fingerprint_hex(fingerprint: &Fingerprint) -> String {
    hex::encode(fingerprint)
}

pub fn parse_fingerprint_hex(input: &str) -> Result<Fingerprint, PqcError> {
    if input.len() != FINGERPRINT_LEN * 2 {
        return Err(PqcError::Format("TLS 指纹长度无效 必须为 64 位 hex".into()));
    }
    let decoded =
        hex::decode(input).map_err(|e| PqcError::Format(format!("TLS 指纹 hex 解析失败: {e}")))?;
    let mut out = [0u8; FINGERPRINT_LEN];
    out.copy_from_slice(&decoded);
    Ok(out)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn ensure_crypto_provider() -> Result<(), PqcError> {
    static INIT: OnceLock<Result<(), String>> = OnceLock::new();
    let result = INIT.get_or_init(|| {
        // rustls 在只启用一个 provider feature 时，ClientConfig::builder() 会自己装上默认 provider。
        // 若这里还把「已经装过」当错误，就会把 install_default 的 Err 缓存下来，后续全部失败。
        if CryptoProvider::get_default().is_some() {
            return Ok(());
        }
        match CryptoProvider::install_default(default_provider()) {
            // Err 只表示已被并发安装，同一件事已达成
            Ok(()) | Err(_) => Ok(()),
        }
    });
    result
        .as_ref()
        .map(|_| ())
        .map_err(|e| PqcError::Crypto(e.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 权限位；非 Unix 上没有可断言的 POSIX 位。
    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// 正常路径：没有私钥时生成一对，私钥落盘即 0600，再次加载用的是同一张证书。
    #[test]
    fn load_or_generate_reuses_the_identity_it_wrote() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("relay.crt");
        let key = dir.path().join("relay.key");
        let names = vec!["localhost".to_owned()];
        let identity = TlsCertIdentity::load_or_generate(
            &cert,
            &key,
            names.clone(),
            FingerprintAlgorithm::Sha256,
        )
        .unwrap();
        assert!(cert.is_file());
        assert!(key.is_file());
        let reloaded =
            TlsCertIdentity::load_or_generate(&cert, &key, names, FingerprintAlgorithm::Sha256)
                .unwrap();
        assert_eq!(reloaded.fingerprint(), identity.fingerprint());
        #[cfg(unix)]
        assert_eq!(mode_of(&key), 0o600, "私钥必须是 0600");
    }

    /// 放宽到 0644 的私钥：仍然启动，但写回 0600，私钥字节不变。
    #[cfg(unix)]
    #[test]
    fn load_or_generate_tightens_a_world_readable_private_key() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("relay.crt");
        let key = dir.path().join("relay.key");
        let names = vec!["localhost".to_owned()];
        let identity = TlsCertIdentity::load_or_generate(
            &cert,
            &key,
            names.clone(),
            FingerprintAlgorithm::Sha256,
        )
        .unwrap();
        let before = fs::read(&key).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();

        let reloaded =
            TlsCertIdentity::load_or_generate(&cert, &key, names, FingerprintAlgorithm::Sha256)
                .expect("权限宽松不能拒绝启动");
        assert_eq!(reloaded.fingerprint(), identity.fingerprint());
        assert_eq!(mode_of(&key), 0o600, "组/其他人的位必须被收回");
        assert_eq!(fs::read(&key).unwrap(), before, "私钥内容不能变");
    }

    /// 外部工具生成的只读私钥（0444）：跳过重写、不失败，权限保持原样。
    #[cfg(unix)]
    #[test]
    fn load_or_generate_keeps_a_read_only_private_key() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("relay.crt");
        let key = dir.path().join("relay.key");
        let names = vec!["localhost".to_owned()];
        TlsCertIdentity::load_or_generate(&cert, &key, names.clone(), FingerprintAlgorithm::Sha256)
            .unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o444)).unwrap();

        TlsCertIdentity::load_or_generate(&cert, &key, names, FingerprintAlgorithm::Sha256)
            .expect("只读私钥不能挡住启动");
        assert_eq!(mode_of(&key), 0o444, "只读私钥不该被改写权限");
    }

    #[test]
    fn fingerprint_hex_roundtrip() {
        let fp = [0xabu8; FINGERPRINT_LEN];
        let hex = format_fingerprint_hex(&fp);
        let parsed = parse_fingerprint_hex(&hex).unwrap();
        assert_eq!(parsed, fp);
    }

    #[test]
    fn fingerprint_hex_rejects_invalid_length() {
        let err = parse_fingerprint_hex("abcd").unwrap_err();
        assert!(matches!(err, PqcError::Format(_)));
    }

    #[test]
    fn certificate_fingerprint_is_stable() {
        let identity = TlsCertIdentity::generate_self_signed(vec!["localhost".to_owned()]).unwrap();
        let a = fingerprint_from_certificate_der(
            identity.certificate_der(),
            FingerprintAlgorithm::Sha256,
        );
        let b = fingerprint_from_certificate_der(
            identity.certificate_der(),
            FingerprintAlgorithm::Sha256,
        );
        assert_eq!(a, b);
        assert_eq!(a, identity.fingerprint());
    }

    fn verify_with_set(
        identity: &TlsCertIdentity,
        set: FingerprintSet,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verifier = PinnedFingerprintVerifier::new(set, FingerprintAlgorithm::Sha256);
        let cert = CertificateDer::from(identity.certificate_der().to_vec());
        verifier.verify_server_cert(
            &cert,
            &[],
            &ServerName::try_from("localhost").unwrap(),
            &[],
            UnixTime::now(),
        )
    }

    #[test]
    fn fingerprint_set_accepts_either_pinned_certificate() {
        let identity = TlsCertIdentity::generate_self_signed(vec!["localhost".to_owned()]).unwrap();
        let live = identity.fingerprint();
        let next = [0x22u8; FINGERPRINT_LEN];
        // 主指纹命中
        let set = FingerprintSet::new(live, Some(next)).unwrap();
        assert_eq!(set.len(), 2);
        assert!(verify_with_set(&identity, set).is_ok());
        // 备用位命中（中继已换到下一张证书）
        let set = FingerprintSet::new(next, Some(live)).unwrap();
        assert!(verify_with_set(&identity, set).is_ok());
        // 单元素集合仍然可用
        assert!(verify_with_set(&identity, FingerprintSet::single(live)).is_ok());
    }

    #[test]
    fn fingerprint_set_rejects_unpinned_certificate() {
        let identity = TlsCertIdentity::generate_self_signed(vec!["localhost".to_owned()]).unwrap();
        let mut other = identity.fingerprint();
        other[0] ^= 0xff;
        let set = FingerprintSet::new(other, Some([0x33u8; FINGERPRINT_LEN])).unwrap();
        assert!(verify_with_set(&identity, set).is_err());
        let single = FingerprintSet::single(other);
        assert!(verify_with_set(&identity, single).is_err());
    }

    #[test]
    fn fingerprint_set_slot_roundtrips_and_rejects_bad_input() {
        let primary = [0x11u8; FINGERPRINT_LEN];
        let backup = [0x22u8; FINGERPRINT_LEN];
        let set = FingerprintSet::new(primary, Some(backup)).unwrap();
        let slot = set.encode_slot();
        assert_eq!(slot.len(), FINGERPRINT_SET_SLOT_LEN);
        assert_eq!(FingerprintSet::decode_slot(&slot).unwrap(), set);
        assert_eq!(
            FingerprintSet::decode_slot(&slot).unwrap().backup(),
            Some(backup)
        );

        // 备用位全零 → 单元素集合
        let single = FingerprintSet::single(primary);
        let slot = single.encode_slot();
        assert_eq!(&slot[FINGERPRINT_LEN..], &[0u8; FINGERPRINT_LEN]);
        assert_eq!(FingerprintSet::decode_slot(&slot).unwrap(), single);
        assert!(FingerprintSet::decode_slot(&slot[..FINGERPRINT_LEN]).is_err());

        // 主指纹全零、备用指纹全零、与主指纹重复都按既定语义处理
        assert!(FingerprintSet::new([0u8; FINGERPRINT_LEN], None).is_err());
        assert!(FingerprintSet::new(primary, Some([0u8; FINGERPRINT_LEN])).is_err());
        assert_eq!(FingerprintSet::new(primary, Some(primary)).unwrap(), single);
        assert!(FingerprintSet::decode_slot(&[0u8; FINGERPRINT_SET_SLOT_LEN]).is_err());
    }

    #[test]
    fn fingerprint_set_hex_carries_primary_and_backup() {
        let primary = [0x11u8; FINGERPRINT_LEN];
        let backup = [0x22u8; FINGERPRINT_LEN];
        let set = FingerprintSet::new(primary, Some(backup)).unwrap();
        assert_eq!(FingerprintSet::parse_hex(&set.format_hex()).unwrap(), set);
        assert_eq!(
            FingerprintSet::parse_hex(&hex::encode(primary)).unwrap(),
            FingerprintSet::single(primary)
        );
        let three = format!(
            "{},{},{}",
            hex::encode(primary),
            hex::encode(backup),
            hex::encode([0x33u8; FINGERPRINT_LEN])
        );
        assert!(FingerprintSet::parse_hex(&three).is_err());
    }
}
