pub mod identity;
pub mod prekey;
pub mod handshake;
pub mod ratchet;
pub mod message;
pub mod mls_group;
pub mod sealed_box;
pub mod kdf;
pub mod pq_kem;
pub mod file_integrity;

use rand::RngCore as _;
use zeroize::Zeroizing;

/// 生成 X25519 标量（已 clamp）
///
/// # Panics
///
/// 当标量数组索引越界时 panic（32 字节固定长度，实际上不会发生）。
pub fn random_x25519_scalar() -> Zeroizing<[u8; 32]> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut *bytes);
    *bytes.first_mut().expect("X25519 scalar always 32 bytes") &= 0b1111_1000;
    *bytes.get_mut(31).expect("X25519 scalar always 32 bytes") &= 0b0111_1111;
    *bytes.get_mut(31).expect("X25519 scalar always 32 bytes") |= 0b0100_0000;
    bytes
}

/// 从 X25519 私钥计算公钥
pub fn x25519_pk_from_sk(sk: &[u8; 32]) -> [u8; 32] {
    let mut bp = [0u8; 32];
    bp[0] = 9;
    x25519_dalek::x25519(*sk, bp)
}

/// 生成 X25519 临时密钥对，返回 (sk, pk)
pub fn random_x25519_keypair() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let sk = random_x25519_scalar();
    let pk = x25519_pk_from_sk(&sk);
    (sk, pk)
}
