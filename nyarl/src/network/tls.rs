use crate::error::PqcError;
use blake2::{Blake2b512, Digest as BlakeDigest};
use rcgen::generate_simple_self_signed;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use sha2::Digest as ShaDigest;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::OnceLock;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub const FINGERPRINT_LEN: usize = 32;

pub type Fingerprint = [u8; FINGERPRINT_LEN];

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum FingerprintAlgorithm {
    #[default]
    Sha256,
    Blake2b256,
}

#[derive(Clone)]
pub struct TlsCertIdentity {
    server_config: Arc<ServerConfig>,
    leaf_cert_der: Vec<u8>,
    private_key_der: Vec<u8>,
    fingerprint: Fingerprint,
    algorithm: FingerprintAlgorithm,
}

impl TlsCertIdentity {
    pub fn generate_self_signed(subject_alt_names: Vec<String>) -> Result<Self, PqcError> {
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
        eprintln!(
            "[TLS] from_der enter cert_len={} key_len={}",
            cert_der.len(),
            key_der.len()
        );
        ensure_crypto_provider()?;
        eprintln!("[TLS] provider ready");
        let cert = CertificateDer::from(cert_der.clone());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.clone()));
        let server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .map_err(|e| PqcError::Crypto(format!("TLS 服务端配置失败: {e}")))?;
        eprintln!("[TLS] server config ready");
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
        eprintln!(
            "[TLS] load_or_generate cert={} key={}",
            cert_path.display(),
            key_path.display()
        );
        match (fs::read(cert_path), fs::read(key_path)) {
            (Ok(cert_der), Ok(key_der)) => Self::from_der(cert_der, key_der, algorithm),
            (Err(e), Err(_)) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("[TLS] cert/key missing generate new identity");
                let identity =
                    Self::generate_self_signed_with_algorithm(subject_alt_names, algorithm)?;
                if let Some(parent) = cert_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                if let Some(parent) = key_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(cert_path, identity.certificate_der())?;
                fs::write(key_path, identity.private_key_der())?;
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

#[derive(Debug)]
struct PinnedFingerprintVerifier {
    expected_fingerprint: Fingerprint,
    algorithm: FingerprintAlgorithm,
}

impl PinnedFingerprintVerifier {
    fn new(expected_fingerprint: Fingerprint, algorithm: FingerprintAlgorithm) -> Self {
        Self {
            expected_fingerprint,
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
        if actual != self.expected_fingerprint {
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
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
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
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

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

pub async fn connect_tls_pinned<S>(
    stream: S,
    host: &str,
    expected_fingerprint: Option<Fingerprint>,
) -> Result<tokio_rustls::client::TlsStream<S>, PqcError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let expected = expected_fingerprint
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

pub async fn connect_tls_insecure_for_local<S>(
    stream: S,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<S>, PqcError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let verifier = Arc::new(NoVerification);
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|e| PqcError::Network(format!("TLS 主机名无效: {e}")))?;
    TlsConnector::from(Arc::new(config))
        .connect(server_name, stream)
        .await
        .map_err(|e| PqcError::Network(format!("TLS 本地兼容握手失败: {e}")))
}

#[derive(Debug)]
struct NoVerification;

impl ServerCertVerifier for NoVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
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
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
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
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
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

pub fn format_fingerprint_hex(fingerprint: &Fingerprint) -> String {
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

fn ensure_crypto_provider() -> Result<(), PqcError> {
    static INIT: OnceLock<Result<(), String>> = OnceLock::new();
    let result = INIT.get_or_init(|| {
        eprintln!("[TLS] install default crypto provider");
        CryptoProvider::install_default(rustls::crypto::aws_lc_rs::default_provider())
            .map_err(|e| format!("TLS CryptoProvider 安装失败: {e:?}"))
    });
    result
        .as_ref()
        .map(|_| ())
        .map_err(|e| PqcError::Crypto(e.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
