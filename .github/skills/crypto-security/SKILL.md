---
name: crypto-security
description: '**SECURITY SKILL** — 在编辑 crypto/ 或 auth/ 模块时自动加载，防止密码学误用。USE FOR: 修改加密代码、密钥派生、加解密、握手/棘轮、序列化、预密钥、MLS群组加密、文件完整性校验、口令管理。COVERS: sealed_box 统一加密封装、kdf 统一密钥派生、Zeroizing 敏感数据擦除、HKDF info 唯一性、Nonce 不可复用、常量时间比较、重放保护、Ed25519与X25519密钥分离。TRIGGERS: crypto, encryption, 加密, 安全, 密钥, KDF, HKDF, sealed_box, ratchet, handshake, prekey, MLS, Nonce, Zeroizing, Argon2id, passphrase, 口令.'
argument-hint: '[crypto 安全审查]'
user-invocable: true
---

# Crypto Security — Nyarl 加密安全守则

修改 `src/crypto/` 或 `src/auth/` 下的任何文件时，必须遵守以下规则。违反任一条都可能导致严重安全漏洞。

---

## 一、加密封装统一入口

### ✅ 必须用 `sealed_box` 模块

所有 XChaCha20-Poly1305 加解密 **必须** 经过 `src/crypto/sealed_box.rs`：

| 用途 | 函数 |
|------|------|
| 随机 Nonce 加密 | `sealed_box::seal(&key, plaintext)` |
| 随机 Nonce 解密 | `sealed_box::open(&key, &ct)?` |
| 确定性 Nonce 加密 | `sealed_box::seal_with_nonce(&key, &nonce, plaintext)` |
| 确定性 Nonce 解密 | `sealed_box::open_with_nonce(&key, &nonce_bytes, ct)?` |

- `seal` / `open` — 通用场景，内部 `Nonce::generate()`
- `seal_with_nonce` / `open_with_nonce` — **仅棘轮使用**，调用方必须保证 Nonce 唯一性

### ❌ 禁止

- 禁止内联 `DryocSecretBox::encrypt_to_vecbox` / `decrypt_to_vec` 调用
- 禁止手写 `[nonce:24][ct]` 打包逻辑

### 🟡 合法例外

`src/network/transport.rs` — 流传输帧格式 `[nonce:24][len:4][ct]` 与 sealed_box 的 `[nonce:24][ct]` 不同，因为它是网络流帧而非存储。**此例外不允许扩散到其他模块。**

`src/auth/passphrase.rs` 锁定数据 `_argon2` 变体 — 内嵌 Argon2id 密钥派生 + `[salt:16][nonce:24][ct]` 格式，与 sealed_box 模式本质不同，已评审通过。

---

## 二、KDF 统一入口

### ✅ 必须用 `kdf` 模块

所有 HKDF-SHA256 / BLAKE2b 密钥派生 **必须** 经过 `src/crypto/kdf.rs`：

| 用途 | 函数 |
|------|------|
| 通用扩展（动态长度） | `kdf::hkdf_expand(master, info, len) -> Result<Zeroizing<Vec<u8>>>` |
| 32B 固定扩展 | `kdf::hkdf_expand_32(master, info) -> Result<[u8; 32]>` |
| 写入预分配缓冲区 | `kdf::hkdf_expand_into(master, info, &mut output) -> Result<()>` |
| 带盐写入预分配缓冲区 | `kdf::hkdf_expand_salted_into(master, salt, info, &mut output) -> Result<()>` |
| 传输层密钥 | `kdf::derive_transport_key(shared_secret) -> [u8; 32]` |
| Peer ID 计算 | `kdf::peer_id_from_pk(pk) -> [u8; 32]` |
| 握手双密钥派生 | `kdf::derive_root_and_chain_keys(combined) -> Result<RootAndChainKeys>` |

### ❌ 禁止

- 禁止内联 `Hkdf::<Sha256>::new(...)` — 用 `kdf::hkdf_expand_into` 族函数
- 禁止内联 `"nyarl-*"` info 字符串 — 统一在 kdf 模块内管理
- 禁止使用 `_ = hkdf.expand(...)` 吞错误 — kdf 函数均返回 `Result`

**注意**：`RatchetState::new()` 返回 `Result<Self, PqcError>`（因内部调用了 kdf），调用方必须处理错误。

---

## 三、敏感数据必须 Zeroizing

（同前，无变更）

### ✅ 必须

- Ed25519 种子 / 签名私钥
- X25519 标量 / 临时私钥
- ML-KEM-1024 私钥
- 所有共享密钥（ss1, ss2, combined, root_key, chain_key）
- Argon2id 派生密钥（data_key）
- 文件加密 file_key
- 聊天历史加密密钥

全部包裹在 `zeroize::Zeroizing<T>` 中。

### ❌ 禁止

- 禁止裸 `[u8; 32]` 存密钥 — Drop 后残留在栈上
- 禁止密钥材料用 `Vec<u8>` — 不会自动清零

---

## 四、HKDF info 字符串全局唯一

每个 `hkdf_expand` 调用的 `info` 参数 **必须** 在全局范围内唯一，用于域分离。

**已有重要标签（禁止复用 维护时重新 grep `nyarl-`）**：

| info 标签 | 位置 | 用途 |
|-----------|------|------|
| `nyarl-chat-root-key-v1` | kdf.rs | 握手 root_key |
| `nyarl-chat-chain-key-v1` | kdf.rs | 握手 chain_key |
| `nyarl-chain-send-v3` | ratchet.rs | 发送链密钥分离 |
| `nyarl-chain-recv-v3` | ratchet.rs | 接收链密钥分离 |
| `nyarl-chain-sym-next-v3` | ratchet.rs | 对称棘轮自推进 |
| `nyarl-msg-key-v3` | ratchet.rs | 消息加密密钥 |
| `nyarl-nonce-v3` | ratchet.rs | 消息 Nonce 派生 |
| `nyarl-pq-ratchet-v3` | ratchet.rs | PQ 棘轮 root 更新 |
| `nyarl-pq-ss-v3` | ratchet.rs | PQ 棘轮共享密钥更新 |
| `nyarl-ratchet-root-v3` | ratchet.rs | DH 混合 root_key |
| `nyarl-ratchet-chain-v3` | ratchet.rs | DH 混合 chain_key |
| `nyarl-transport-v1` | kdf.rs | 传输层密钥 (BLAKE2b) |
| `nyarl-pass-verify-v1` | passphrase.rs | 口令验证哈希 |
| `nyarl-pass-data-v1` | passphrase.rs | 口令派生 data_key |
| `nyarl-epoch-room-key-v1` | mls_group.rs | MLS epoch 密钥 |
| `nyarl-rooms-v1:{room_id}` | mls_group.rs | 房间持久化密钥(动态) |
| `nyarl-lockout-device-v2` | passphrase.rs | 设备锁定密钥 |
| `nyarl-data-key-v3` | passphrase.rs/helpers.rs/cli.rs | 数据密钥派生 |
| `nyarl-device-lock-v1` | passphrase.rs | device lock 绑定 |
| `nyarl-pin-v2` | passphrase.rs | PIN 哈希前缀 |
| `nyarl-relay-v1:{host}` | relay/crypto.rs | 中继主密钥(动态) |
| `nyarl-relay-machine-v3` | relay/crypto.rs | relay 机器绑定 |
| `nyarl-relay-room-storage-v1:{room_id_hex}` | relay/room.rs | relay 房间存储域分离 |
| `nyarl-invite-format-key-v2` | format.rs | 邀请码密钥主标签 |
| `nyarl-config-v4:{host}` | store/config.rs | 配置加密域分离 |
| `nyarl-msgs-v3:{room_id_hex}` | store/history.rs | 历史消息密钥 |
| `nyarl-notes-v2` | store/history.rs | 备注密钥 |
| `nyarl-room-msg-v1` | kdf.rs | 房间消息派生 |
| `nyarl-room-ratchet-v1` | kdf.rs | 房间棘轮派生 |

**新增标签规范**：`nyarl-{domain}-{purpose}-{version}`

---

## 五、Nonce 绝不复用

`sealed_box::seal` 内部每次 `Nonce::generate()`，保证随机。

确定性 Nonce 场景（`seal_with_nonce`）：
- **仅限 `ratchet.rs`** 的 `encrypt` / `decrypt`
- Nonce 由 `HKDF(chain_key, counter, "nyarl-nonce-v3")` 派生
- Counter 单调递增，永不重复
- 禁止在 ratchet 之外使用确定性 Nonce

禁止固定 nonce（如 `[0u8; 24]`）— XChaCha20-Poly1305 下 nonce 复用 = 丧失机密性。

---

## 六、禁止 unwrap / expect

加密路径中 **禁止** `unwrap()` 和 `expect()`。所有错误必须通过 `PqcError::Crypto` 传播。

测试代码中的 `.unwrap()` 允许（`#[cfg(test)]` 块内）。

---

## 七、预密钥 Bundle 签名不可省略

（同前，无变更）

---

## 八、常量时间比较

（同前，无变更）

---

## 九、DH 公钥哨兵检查

`ratchet.rs` 中 `peer_dh_known: bool` 字段替代了旧的全零哨兵。禁止回退到 `peer_dh_pk == [0u8; 32]` 检查。

---

## 十、重放保护窗口

（同前，无变更）

---

## 十一、种子用完即毁

（同前，无变更）

---

## 十二、Ed25519 ≠ X25519

（同前，无变更）

---

## 十三、PQ 棘轮策略

（同前，无变更）

---

## 十四、MLS 群组双层加密

（同前，无变更）

---

## 十五、Argon2id 参数不可降低

（同前，无变更）

---

## 十六、Relay TLS pinned 约束

- relay 客户端必须通过 `connect_tls_pinned`
- 生产路径必须提供期望指纹 不允许 `None`
- relay 服务端必须通过 `accept_tls_server` 或 `TlsAcceptor`
- 不要引入绕过 pinned verifier 的新连接路径
- 创建码/邀请码必须包含 `tls-<64hex>`

`connect_tls_insecure_for_local` 仅限本地兼容路径 审查时默认视为高风险入口。

---

## 十七、Machine Bind Key（中继密钥防移植）

`relay/crypto.rs` 中 `machine_bind_key()` 用 hostname + OS + MachineGuid 绑定中继种子密钥：

```
machine_bind_key() = BLAKE2s256("nyarl-relay-machine-v3" || hostname || OS || machine_id)
```

- 中继密钥文件 `relay-key.bin` 被 machine_bind_key 加密
- 即使文件被复制到其他机器，无法解密 → 中继不可克隆
- 修改此绑定逻辑需显式评审

---

## 十八、Seed Integrity Check（中继密钥防篡改）

`relay/crypto.rs` 中 `store_seed_with_integrity()` 存储种子时附带校验码：

```
blob = [seed:32][BLAKE2s256(seed):32]
stored = DryocSecretBox(nonce, machine_bind_key(), blob)
```

加载时验证校验码 → 不匹配则日志告警 + 重新生成。防止密钥文件损坏或篡改导致中继静默异常。

---

## 十九、Atomic Write（文件原子写入）

`file_integrity.rs` 中 begin → write → commit 流程：

1. `begin_write(dir, total_chunks, root_hash)` → 创建 `.pending` 标文件
2. 逐 chunk 写入
3. `commit_write(dir)` → 写入 meta，删除 `.pending`
4. `abort_write(dir)` → 删除 `.pending` + 已写 chunk
5. `scan_orphans(root_dir)` → 启动时清理残留 `.pending` 文件

禁止绕过此流程直接写文件 — 截断写入会导致解密失败且不可恢复。

---

## 二十、Key Rewrap（PQ 密钥轮转时重包裹文件密钥）

`relay/crypto.rs` 中 `rewrap_all_wrapped_keys()` 在 PQ 房间密钥轮转时：

1. 用旧 `pq_room_key` 解密所有文件的 `wrapped_key`
2. 用新 `pq_room_key` 重新包裹
3. 更新 Fjall 中的 `FileMeta`

禁止在密钥轮转时跳过此步骤 — 否则旧文件无法解密。

---

## 相关信息

### 加密数据流（全局）

```
[用户输入] → Argon2id(passphrase) → data_key (HKDF)
     ├─ seed_key → Ed25519 身份种子（Fjall auth keyspace 加密封装）
     ├─ config_key → AppConfig（Fjall config keyspace 加密封装）
     └─ history_key → 聊天历史（Fjall history/notes keyspace 加密封装）

[P2P 连接]
     TCP: X25519(临时) → transport_key (BLAKE2b) → transport::send/recv
     Handshake: PreKeyBundle(ML-KEM+DH) → shared_secret → HKDF → root/chain
     Ratchet: 对称棘轮 + DH棘轮(每消息) + PQ棘轮(每10消息)
     MLS: PqRoomKey 内层 + MLS 外层 → 群聊加密

[中继安全]
     TLS pinned: connect_tls_pinned(host, expected_fp) 必须提供期望指纹
     relay-key.bin: machine_bind_key() 加密 + BLAKE2s 完整性校验
     RelayDb: Fjall keyspace `relay`
     PQ 密钥轮转: rewrap_all_wrapped_keys() 重包裹全部文件密钥
```

### 相关文件
- `src/crypto/sealed_box.rs` — 统一加密封装（seal/open/with_nonce）
- `src/crypto/kdf.rs` — 统一密钥派生（expand/expand_into/salted_into）
- `src/crypto/identity.rs` — Ed25519 身份
- `src/crypto/prekey.rs` — 预密钥池
- `src/crypto/handshake.rs` — 双密钥协商握手
- `src/crypto/ratchet.rs` — 三层棘轮（对称+DH+PQ）
- `src/crypto/message.rs` — 有线消息序列化
- `src/crypto/file_integrity.rs` — 原子写入 + Merkle 树
- `src/crypto/pq_kem.rs` — ML-KEM-1024 封装/解封
- `src/network/transport.rs` — 流传输加密（⚠️ 合法例外，非 sealed_box）
- `src/network/tls.rs` — TLS pinned 指纹校验与服务端 TLS
- `src/network/relay/crypto.rs` — 中继密钥管理 + machine_bind + 完整性校验
- `src/store/storage.rs` — Fjall `OptimisticTxDatabase` 与 keyspace 打开
- `src/auth/passphrase.rs` — Argon2id 口令管理
- `src/auth/recovery.rs` — BIP39 恢复与恢复口令路径
- `src/auth/time.rs` — 可信时间验证
- `src/app/lock.rs` — 应用锁定入口与状态衔接
- `src/crypto/mls_group.rs` — MLS 群组加密
- `src/crypto/pq_kem.rs` — ML-KEM-1024 封装
- `src/crypto/file_integrity.rs` — 文件完整性
- `src/error.rs` — PqcError 枚举
