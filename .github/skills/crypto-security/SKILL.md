---
name: crypto-security
description: '**SECURITY SKILL** — 在编辑 crypto/ 或 auth/ 模块时自动加载，防止密码学误用。USE FOR: 修改加密代码、密钥派生、加解密、握手/棘轮、序列化、预密钥、MLS群组加密、文件完整性校验、口令管理。COVERS: sealed_box 统一加密封装、kdf 统一密钥派生、Zeroizing 敏感数据擦除、HKDF info 唯一性、Nonce 不可复用、常量时间比较、重放保护、Ed25519与X25519密钥分离。TRIGGERS: crypto, encryption, 加密, 安全, 密钥, KDF, HKDF, sealed_box, ratchet, handshake, prekey, MLS, Nonce, Zeroizing, Argon2id, passphrase, 口令.'
argument-hint: '[crypto 安全审查]'
user-invocable: true
---

# Crypto Security — PQCrypt 加密安全守则

修改 `src/crypto/` 或 `src/auth/` 下的任何文件时，必须遵守以下规则。违反任一条都可能导致严重安全漏洞。

---

## 一、加密封装统一入口

### ✅ 必须用 `sealed_box` 模块

所有 XChaCha20-Poly1305 加解密 **必须** 经过 `src/crypto/sealed_box.rs`：

```rust
use crate::crypto::sealed_box;
let ct = sealed_box::seal(&key, plaintext);   // 正确
let pt = sealed_box::open(&key, &ct)?;         // 正确
```

### ❌ 禁止

- 禁止内联 `DryocSecretBox::encrypt_to_vecbox` / `decrypt_to_vec` 调用
- 禁止手写 `[nonce:24][ct]` 打包逻辑

**原因**：2026-07 重构已统一 5 处重复实现，再次分散会导致 nonce 管理不一致。

---

## 二、KDF 统一入口

### ✅ 必须用 `kdf` 模块

所有 HKDF-SHA256 / BLAKE2b 密钥派生 **必须** 经过 `src/crypto/kdf.rs`：

| 用途 | 函数 |
|------|------|
| 通用扩展 | `kdf::hkdf_expand(master, info, len)` |
| 32B 固定扩展 | `kdf::hkdf_expand_32(master, info)` |
| 传输层密钥 | `kdf::derive_transport_key(shared_secret)` |
| Peer ID 计算 | `kdf::peer_id_from_pk(pk)` |
| 握手派生 | `kdf::derive_root_and_chain_keys(combined)` |

### ❌ 禁止

- 禁止手写 `Hkdf::<Sha256>::new(None, ...)` — 用 `kdf::hkdf_expand`
- 禁止手写 `Blake2b512::digest(...)` 取前 32 字节 — 用 `kdf::peer_id_from_pk`
- 禁止内联 `"pqcrypt-*"` info 字符串 — 统一在 kdf 模块内管理

**原因**：2026-07 重构已统一 ≥6 处重复，每个 info 标签必须全局唯一。

---

## 三、敏感数据必须 Zeroizing

### ✅ 必须

以下类型的数据 **必须** 包裹在 `zeroize::Zeroizing<T>` 中：

- Ed25519 种子 / 签名私钥
- X25519 标量 / 临时私钥
- ML-KEM-1024 私钥
- 所有共享密钥（ss1, ss2, combined, root_key, chain_key）
- Argon2id 派生密钥（data_key）
- 文件加密 file_key
- 聊天历史加密密钥

### ❌ 禁止

- 禁止裸 `[u8; 32]` 存密钥 — Drop 后残留在栈上
- 禁止密钥材料用 `Vec<u8>` — 不会自动清零

**模式**：
```rust
use zeroize::Zeroizing;
let sk = Zeroizing::new([0u8; 32]);  // drop 时自动清零
```

---

## 四、HKDF info 字符串全局唯一

每个 `hkdf_expand` 调用的 `info` 参数 **必须** 在全局范围内唯一，用于域分离。

**已有标签（禁止复用）**：
- `pqcrypt-chat-root-key-v1`
- `pqcrypt-chat-chain-key-v1`
- `pqcrypt-chain-send-v3`
- `pqcrypt-chain-recv-v3`
- `pqcrypt-chain-sym-next-v3`
- `nyarl-transport-v1`
- `pqcrypt-chat-msg-key-v1`
- `pqcrypt-dh-ratchet-v1`

**新增标签规范**：`pqcrypt-{domain}-{purpose}-{version}`

---

## 五、Nonce 绝不复用

`sealed_box::seal` 内部每次调用 `Nonce::generate()`，保证随机。如果需要确定性 nonce（如计数器派生），必须显式评审。

### ❌ 禁止

- 禁止固定 nonce（如 `[0u8; 24]`）
- 禁止复用 nonce — XChaCha20-Poly1305 下 nonce 复用 = 丧失机密性

---

## 六、禁止 unwrap / expect

加密路径中 **禁止** `unwrap()` 和 `expect()`。所有错误必须通过 `PqcError::Crypto` 传播：

```rust
// ✅ 正确
some_crypto_op().map_err(|e| PqcError::Crypto(format!("描述: {:?}", e)))?;

// ❌ 错误
some_crypto_op().unwrap();
some_crypto_op().expect("不会失败");
```

---

## 七、预密钥 Bundle 签名不可省略

`handshake.rs` 中发起握手前 **必须** 验证 Bundle 签名：

1. 用对端 Ed25519 公钥验签
2. 签名载荷包含 `identity_pk` — 防止跨用户混淆攻击
3. 验证 nonce + expires_at 防重放
4. 系统时间不可用时允许跳过过期检查（记录警告），但不能跳过签名验证

---

## 八、常量时间比较

密码、Token、验证码比对 **必须** 用 `subtle::ConstantTimeEq`：

```rust
use subtle::ConstantTimeEq;
if input_password.ct_eq(&stored_password).into() { ... }
```

禁止用 `==` 或 `!=` 比较敏感值 — 时序侧信道泄露。

---

## 九、DH 公钥哨兵检查

`ratchet.rs` 中 `peer_dh_known: bool` 字段替代了旧的全零哨兵。禁止回退到 `peer_dh_pk == [0u8; 32]` 检查 — 攻击者可伪造全零公钥绕过。

---

## 十、重放保护窗口

`RatchetState` 维护 `seen_msg_ids: VecDeque<u64>` + `seen_set: HashSet<u64>`：

- `MAX_SEEN_IDS = 1000`
- 超出时裁剪到 `TRIM_SEEN_IDS = 500`
- 每条入站消息先检查 `send_msg_id` 是否在 `seen_set` 中
- 禁止移除此检查或以简单计数器替代

---

## 十一、种子用完即毁

`identity.rs` 中 `Identity::generate()` 和 `from_seed()` 模式：

```rust
let mut seed = [0u8; 32];
rand::rng().fill_bytes(&mut seed);
let signing_key = SigningKey::from_bytes(&seed);
seed.zeroize();  // ← 必须立刻销毁
```

从 sled 加载种子同理：`to_seed()` 返回 `Zeroizing<[u8; 32]>`，用完即毁。

---

## 十二、Ed25519 ≠ X25519

- **Ed25519** 用于签名（`SigningKey` / `VerifyingKey`）
- **X25519** 用于 ECDH 密钥协商（`x25519_dalek::x25519`）
- 两者密钥格式不兼容，**禁止**直接转换
- DH 棘轮用 X25519 临时密钥对，身份签名用 Ed25519
- 种子各自独立生成

---

## 十三、PQ 棘轮策略

`ratchet.rs` 中 `PQ_INTERVAL = 10`：

- 每 10 条消息做一次 ML-KEM-1024 封装
- 降低 CPU 开销同时保持后量子前向安全
- 修改此值需评估：更大 → 更弱 PQ 安全，更小 → 更高 CPU
- 禁止移除 PQ 棘轮层

---

## 十四、MLS 群组双层加密

`mls_group.rs` 中群聊加密为双层结构：
- **内层**：`PqRoomKey` 通过 1v1 PQ 三棘轮分发
- **外层**：MLS (RFC 9420) 协议封装
- 禁止移除任一层 — 即使 MLS 被量子破解，PqRoomKey 内层仍保护消息

---

## 十五、Argon2id 参数不可降低

`auth/passphrase.rs` 中：
- `ARGON2_MEM = 65536`（64 MiB）
- `ARGON2_OPS = 6`
- 修改这些值必须评审：降低参数 → 弱化暴力破解抗性
- 密码最小长度 `MIN_PASSWORD_LEN = 10`

---

## 相关信息

### 加密数据流（全局）
```
[用户输入] → Argon2id(passphrase) → data_key (HKDF)
     ├─ seed_key → Ed25519 身份种子（sled 加密）
     ├─ config_key → AppConfig（sled 加密）
     ├─ contact_key → 联系人（sled 加密）
     └─ history_key → 聊天历史（sled 加密）

[P2P 连接]
     TCP: X25519(临时) → transport_key (BLAKE2b) → sealed_box
     Handshake: PreKeyBundle(ML-KEM+DH) → shared_secret → HKDF → root/chain
     Ratchet: 对称棘轮 + DH棘轮(每消息) + PQ棘轮(每10消息)
     MLS: PqRoomKey 内层 + MLS 外层 → 群聊加密
```

### 相关文件
- `src/crypto/sealed_box.rs` — 统一加密封装
- `src/crypto/kdf.rs` — 统一密钥派生
- `src/crypto/identity.rs` — Ed25519 身份
- `src/crypto/prekey.rs` — 预密钥池
- `src/crypto/handshake.rs` — 双密钥协商握手
- `src/crypto/ratchet.rs` — 三层棘轮
- `src/crypto/message.rs` — 有线消息序列化
- `src/crypto/mls_group.rs` — MLS 群组加密
- `src/crypto/pq_kem.rs` — ML-KEM-1024 封装
- `src/crypto/file_integrity.rs` — 文件完整性
- `src/auth/passphrase.rs` — Argon2id 口令管理
- `src/error.rs` — PqcError 枚举
