# Nyarl 私人加密通讯工具：协议与状态机规范

## 文档状态

- 日期：2026-07-28。
- 阶段：阶段 1，威胁模型与协议规范。
- 状态：目标协议草案已收敛；混合/PQ MLS 发布条件、单恶意 Relay 下的销毁可见性、云 Relay 硬件资格和无可信外部 UTC 时的 RTC-only 到期边界仍待重大确认，候选特定物理 TPM 锚实机可行性仍是技术发布阻断项。
- 关联文档：`20260728-private-secure-communication-product-plan.md`、`20260728-private-secure-communication-threat-model.md`。
- 本文定义目标行为，不表示当前源码已经实现。

本文使用“必须”“不得”“应当”作为发布约束。任何校验、版本、状态、时间、配额或存储结果不确定时必须失败关闭，不得自动修复、忽略错误、回退旧协议或继续使用可能不一致的状态。

## 一、协议原则

1. OpenMLS 是唯一群组密码状态机，不在 MLS 外叠加共享房间密钥、自定义群组棘轮或自定义消息计数器加密层。
2. 每个房间固定一个精确的协议 Profile；不在线协商“最接近”的套件，不允许静默降级。
3. Relay 是完全恶意的投递和存储服务，只能看到完成路由、配额和授权所需的房间作用域元数据。
4. 长期身份、房间 Relay 身份和 MLS 凭证身份分层；Relay 不得看到长期身份。
5. 每个持久化业务操作具有随机幂等 ID、明确线性化点和崩溃恢复规则。
6. 密钥状态推进、业务记录、游标和清理动作必须原子提交。
7. 时间驱动删除依赖客户端保守时间状态；Relay 单方面声称到期不能诱导客户端提前擦除。
8. 受控销毁以不可重新派生的随机包装密钥删除为核心，物理文件清理为后续步骤。
9. 旧协议、旧邀请、未知 Profile、未知信任根和低于本地版本下限的发行物一律拒绝。

## 二、编码、域分离和通用字段

### 2.1 在线协议编码

在线网络对象使用 TLS Presentation Language 的确定性编码，并由 `tls_codec` 或等价经过测试的结构化实现生成和解析。禁止手工拼接可变长字段。

- 整数使用明确的无符号大端类型。
- TLS Presentation Language 的固定数组 `T[N]` 和 `opaque[N]` 必须恰好编码 `N` 个元素或字节，且不携带长度前缀；尖括号 `T<a..b>` 和 `opaque<a..b>` 只用于真正的变长向量并携带规范长度前缀。固定数组和变长向量不得互换编码。
- 所有变长向量在类型中声明协议硬上限。
- TLS Presentation Language 中 `T<a..b>` 和 `opaque<a..b>` 的上下界一律表示该向量的规范编码字节数，不得解释为元素数量。按元素计数的列表必须先编码固定宽度 `count`，再紧跟恰好 `count` 个可自定界元素；计数、实际解码项数、剩余字节和对象级预算必须同时一致。
- 不接受重复字段、尾随字节、非规范长度、未知必需字段或无限长度结构。
- 协议对象先完成长度和预算检查，再分配内存或执行密码操作。

### 2.2 离线可传递对象

设备请求码、邀请码、销毁码、DestroyProof、`.nyarl-bridge` 和发行清单使用 RFC 8949 确定性 CBOR。所有 map 只允许各节注册的非负整数 key，使用确定长度，按整数 key 的规范顺序编码；禁止 indefinite-length、重复/未知/缺失 key、tag、float、文本 key、尾随项或宽松重编码。TLS core/wire 和签名字节在 CBOR 中一律作为 `bstr` 原样承载，打开端必须解码 TLS 后再规范重编码并逐字节等于原 `bstr`。

设备请求码和邀请码使用第 8 节域分离 TLS transcript 上的 raw Ed25519 证据签名；DestroyProof 使用第 14.3 节能力签名；销毁码是持有 32 字节 seed 的无签名 bearer 容器。它们不使用 COSE，避免把 raw transcript 签名与 COSE `Sig_structure` 混为一谈。只有 `.nyarl-bridge` 和发行清单使用 RFC 9052 `COSE_Sign1`；其算法固定为 RFC 9053 `EdDSA`（值 `-8`）和 Ed25519，不得协商其他算法。

Nyarl COSE Profile 的 protected header 必须包含：`alg=-8`、16 字节 `kid` 和固定 content type。`kid` 为 `SHA-256(规范 COSE_Key)` 的前 16 字节。对象使用内嵌 payload、空 external AAD，不允许 detached payload；`crit` 必须缺省，任何未知 protected/unprotected header、算法不匹配、重复 key 或未知关键字段均拒绝。固定 content type 只包括：

- `application/nyarl-bridge+cbor`
- `application/nyarl-release-manifest+cbor`

`.nyarl-bridge` 使用由发布根签署的 Ed25519 委托证书。离线发布设备必须支持该固定项目签名 Profile；Windows Authenticode 是独立的平台签名层。

### 2.3 通用绑定字段

所有认证网络命令至少绑定：

- `protocol_profile_id`
- `relay_instance_id`
- `relay_identity_hash`
- `room_id`
- `room_genesis_hash`
- `membership_version`
- `control_version`
- `authorization_version`
- `sender_slot_id`
- `sender_incarnation`
- `sender_room_member_id`
- `operation_id`
- `command_type`
- 完整规范编码请求体的哈希

不适用于特定阶段的字段使用协议定义的全零值，不得从签名输入中省略。

除非具体对象另有更窄定义，首版通用在线类型固定如下：`protocol_profile_id`、`installation_id`、`relay_instance_id`、`relay_identity_hash`、`room_id`、`room_genesis_hash`、`room_member_id`、`operation_id`、`message_id`、`file_id`、`upload_id`、`notice_id` 和所有域分离哈希均为 `opaque[32]`；`slot_id` 为 `u8`；`incarnation`、`membership_version`、`authorization_version`、`control_version`、`mls_epoch`、`room_event_seq`、所有高水位和 Unix epoch 毫秒时间均为 `u64`。Ed25519/X25519 原始公钥均为规范 32 字节，Ed25519 签名为 64 字节。任何对象不得按实现平台字宽、主机字节序或可选字段省略重新解释这些类型。

### 2.4 域分离

哈希、签名、KDF、AEAD AAD 和业务 transcript 标签均以 ASCII 常量 `nyarl-v1/` 开头，并包含对象用途。不同用途不得复用标签。协议规范冻结前必须形成集中注册表和重复标签测试。

TLS 通道绑定是例外：必须严格使用 RFC 9266 `tls-exporter`，标签固定为 `EXPORTER-Channel-Binding`、context 为空、输出 32 字节；`nyarl-v1/...` 标签放入随后被房间密钥签名的业务 transcript，不得改写标准 exporter 标签。

首版域标签集中注册如下；表中 ASCII 字节串必须逐字节使用，不得追加 NUL、大小写归一化、实现命名空间或本地版本后缀。同一标签不得用于表外用途：

| 域标签 | 唯一用途 |
| --- | --- |
| `nyarl-v1/protocol-profile/v1` | 冻结协议 Profile Core 的标识 |
| `nyarl-v1/relay-identity/v1` | Relay 实例、稳定签名公钥和 TLS SPKI 的不可变身份摘要 |
| `nyarl-v1/protocol-limit-set/v1` | Profile 全部协议硬上限集合摘要 |
| `nyarl-v1/release-root-set/v1` | Profile 允许的离线发布根集合摘要 |
| `nyarl-v1/relay-endpoint-set/v1` | Relay 稳定身份签署的可更新规范 endpoint 集合 |
| `nyarl-v1/mls-leaf-credential/v1` | 创世或 Add 前可计算的 MLS leaf credential 承诺 |
| `nyarl-v1/mls-genesis-context/v1` | 不依赖房间创世摘要的初始 MLS GroupContext 承诺 |
| `nyarl-v1/room-genesis/v1` | 无循环 RoomGenesisCore 摘要 |
| `nyarl-v1/room-create-authorization/v1` | 创建者房间身份对完整建房请求的授权签名 |
| `nyarl-v1/room-create-request/v1` | 完整建房请求及创建者签名摘要 |
| `nyarl-v1/root-key-commitment/v1` | 本地根包装密钥承诺 |
| `nyarl-v1/state-candidate-payload/v1` | 不含未来 envelope 的候选 payload 摘要 |
| `nyarl-v1/state-candidate/v1` | 候选特定 TPM NV Extend 输入承诺 |
| `nyarl-v1/room-auth-command/v1` | 绑定 TLS exporter 的房间网络命令签名 |
| `nyarl-v1/control-authorization/v1` | 成员对完整预提交 ControlAction 哈希的端到端授权签名 |
| `nyarl-v1/relay-receipt/v1` | Relay 线性化/CAS 收据签名 |
| `nyarl-v1/invite-request-identity/v1` | 设备请求材料的长期身份签名与完整请求摘要 |
| `nyarl-v1/invite-request-possession/v1` | 加入设备对一次性请求签名私钥的在线持有证明 |
| `nyarl-v1/invite-request-binding/v1` | Relay 可验证但不暴露长期身份的设备请求公开绑定 |
| `nyarl-v1/invite-key-package-ref/v1` | 邀请请求内 MLS KeyPackage 规范字节引用 |
| `nyarl-v1/invite-author-signature/v1` | 邀请者长期身份对邀请明文的签名 |
| `nyarl-v1/invite-room-signature/v1` | 邀请者房间身份对邀请明文的签名 |
| `nyarl-v1/invite-envelope/v1` | 邀请 HPKE info |
| `nyarl-v1/invite-envelope-commitment/v1` | Relay 存储的一次性邀请 envelope 完整承诺 |
| `nyarl-v1/invite-reservation-receipt/v1` | Relay 对 PendingAdmission 临时槽分配的签名收据 |
| `nyarl-v1/local-admission-binding/v1` | 当前本地 admission 与创世/Add 后连续性锚的固定承诺 |
| `nyarl-v1/target-payload-commitment/v1` | 每目标端到端 payload commitment |
| `nyarl-v1/target-descriptor-list/v1` | 规范目标描述符列表摘要 |
| `nyarl-v1/control-payload/v1` | 不含最终控制对象的预生成非 MLS-Commit 控制 payload |
| `nyarl-v1/mls-commit-ref/v1` | 完整规范 MLS Commit wire 的房间绑定引用 |
| `nyarl-v1/mls-epoch-authenticator/v1` | MLS epoch authenticator 的房间和 epoch 绑定摘要 |
| `nyarl-v1/control-action/v1` | 成员在 Relay 线性化前固定的控制动作摘要 |
| `nyarl-v1/control-record/v1` | Relay 线性化后的完整控制记录哈希 |
| `nyarl-v1/room-state/v1` | ControlRecord 所绑定规范房间后状态摘要 |
| `nyarl-v1/room-configuration/v1` | 规范房间配置完整后状态摘要 |
| `nyarl-v1/member-slot-table/v1` | 固定 32 项成员槽完整后状态摘要 |
| `nyarl-v1/activity-record/v1` | 会延长房间活动期限的成员认证记录签名 |
| `nyarl-v1/activity-subject/v1` | ActivityRecord 所绑定规范对象的固定承诺 |
| `nyarl-v1/event-header/v1` | 不可变事件头哈希 |
| `nyarl-v1/stored-ack/v1` | 目标安全落盘 Ack 签名 |
| `nyarl-v1/rejected-ack/v1` | 目标确定性业务拒绝 Ack 签名 |
| `nyarl-v1/checkpoint-ack/v1` | 成员检查点确认签名 |
| `nyarl-v1/removal-notice-envelope/v1` | 移除通知 HPKE info 与 AAD |
| `nyarl-v1/removal-notice-hpke-key/v1` | 房间作用域移除通知 HPKE 公钥承诺 |
| `nyarl-v1/removal-notice-auth-key/v1` | 房间作用域移除通知认证公钥承诺 |
| `nyarl-v1/removal-notice-member/v1` | 移除通知外层的目标房间成员 ID 承诺 |
| `nyarl-v1/removal-notice-ciphertext/v1` | 移除通知密文承诺 |
| `nyarl-v1/removal-control-proof/v1` | 移除通知连续控制证明字节承诺 |
| `nyarl-v1/removal-notice-row/v1` | 移除通知不可变外层记录哈希 |
| `nyarl-v1/removal-notice-relay-signature/v1` | Relay 对移除通知不可变外层的稳定身份签名 |
| `nyarl-v1/removal-notice-auth/v1` | 终态通道领取证明签名 |
| `nyarl-v1/removal-notice-ack/v1` | 移除通知清理 Ack 签名 |
| `nyarl-v1/checkpoint/event-headers-empty/v1` | 事件头链空值 |
| `nyarl-v1/checkpoint/event-headers-step/v1` | 事件头链步骤 |
| `nyarl-v1/checkpoint/delivery-results-empty/v1` | 投递终态链空值 |
| `nyarl-v1/checkpoint/delivery-results-step/v1` | 投递终态链步骤 |
| `nyarl-v1/checkpoint/gap-results-empty/v1` | 缺口链空值 |
| `nyarl-v1/checkpoint/gap-results-step/v1` | 缺口链步骤 |
| `nyarl-v1/checkpoint/file-state-empty/v1` | 文件可用/删除状态链空值 |
| `nyarl-v1/checkpoint/file-state-step/v1` | 文件可用/删除状态链步骤 |
| `nyarl-v1/event-checkpoint/v1` | EventCheckpoint 哈希 |
| `nyarl-v1/checkpoint-relay-signature/v1` | Relay 对 EventCheckpoint 的稳定身份签名 |
| `nyarl-v1/checkpoint/rolling-empty/v1` | 滚动检查点空值 |
| `nyarl-v1/checkpoint/rolling-step/v1` | 滚动检查点步骤 |
| `nyarl-v1/file/recipient-set/v1` | 文件加密前固定的成员三元组接收集合摘要 |
| `nyarl-v1/file/upload-init-authorization/v1` | 文件上传初始化的持久成员授权签名 |
| `nyarl-v1/file/upload-init/v1` | 完整文件上传初始化 wire 摘要 |
| `nyarl-v1/file/salt/v1` | 文件 HKDF-Extract salt |
| `nyarl-v1/file/chunk-key/v1` | 文件块密钥 HKDF info |
| `nyarl-v1/file/manifest-key/v1` | manifest 密钥 HKDF info |
| `nyarl-v1/file/integrity-key/v1` | 文件完整性密钥 HKDF info |
| `nyarl-v1/file/content-integrity/v1` | 流式完整文件 HMAC 的固定前缀和文件字节绑定 |
| `nyarl-v1/file/chunk-aad/v1` | 文件块 AES-GCM-SIV 的完整规范 AAD |
| `nyarl-v1/file/chunk-ciphertext/v1` | 固定大小文件块密文及索引绑定摘要 |
| `nyarl-v1/file/manifest-nonce/v1` | manifest nonce 摘要 |
| `nyarl-v1/file/manifest-commitment/v1` | 规范加密 manifest wire 承诺 |
| `nyarl-v1/file/deletion-tombstone/v1` | 文件授权删除终态承诺 |
| `nyarl-v1/local-membership-retirement-empty/v1` | 本地 admission 退役承诺空值 |
| `nyarl-v1/local-membership-retirement-evidence/v1` | 本地 admission 退役原因的规范证据摘要 |
| `nyarl-v1/local-membership-retirement-step/v1` | 本地 admission 退役承诺步骤 |
| `nyarl-v1/destroy-capability-checksum/v1` | 离线销毁码字段和 seed 的录入校验摘要 |
| `nyarl-v1/destroy-room/v1` | 紧急销毁证明动作 transcript |
| `nyarl-v1/destroy-proof/v1` | 完整 DestroyProof Core 与能力签名摘要 |
| `nyarl-v1/deadline-termination-proof/v1` | Relay 期限终止证明签名 |
| `nyarl-v1/terminal-core/v1` | 房间终止核心状态摘要 |
| `nyarl-v1/room-terminal-tombstone/v1` | RoomTerminal 墓碑承诺 |
| `nyarl-v1/termination-evidence/v1` | 完整终止证据字节承诺 |
| `nyarl-v1/relay-finalization-record/v1` | Relay 实例销毁末阶段硬件承诺 |
| `nyarl-v1/relay-instance-terminal/v1` | Relay 实例整体销毁终态标记 |

所有在线签名必须把对应表项作为 transcript 第一个字段，并继续绑定第 2.3 节通用字段和对象正文；动作枚举或 COSE content type 不能替代域标签。标准 MLS/HPKE/TLS 内部标签保持其标准定义，不重复套用本表标签。

## 三、目标密码 Profile

### 3.1 固定算法边界

| 用途 | 目标方案 |
| --- | --- |
| 群组状态和消息 | RFC 9420 MLS，OpenMLS，PrivateMessage-only |
| MLS KEM | 最终化且由上游完整支持的经典 + 后量子混合 MLS KEM Profile |
| MLS 签名 | 首版允许 Ed25519；后量子承诺限定为“现在收集、未来解密”的内容机密性 |
| Relay 传输 | TLS 1.3 only，固定稳定 Relay SPKI/身份 |
| 房间 Relay 认证 | 每房间 Ed25519 密钥，绑定 TLS exporter |
| 邀请加密 | RFC 9180 base mode：DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + ChaCha20Poly1305 |
| 本地和文件 AEAD | RFC 8452 AES-256-GCM-SIV |
| KDF | HKDF-SHA-256，强制域分离 |
| 口令 KDF | Argon2id v1.3，运行时校准且不低于发布最小参数 |
| 文件完整性 | 文件独立派生密钥下的 HMAC-SHA-256 |
| 销毁能力 | 独立 Ed25519 能力签名密钥 |
| 随机数 | Windows 系统 CSPRNG，经单一封装调用 |

`ProtocolProfileCore` 的确定性 TLS 字段依次为 `profile_schema: u16`、`nyarl_wire_schema: u16`、`mls_protocol_version: u16`、`mls_cipher_suite: u16`、`mls_credential_type: u16`、`mls_required_extension_count: u16`、随后恰好该数量且严格递增不重复的 `mls_required_extension_type: u16`、`mls_content_policy: u8`、邀请 HPKE 的 `kem_id/kdf_id/aead_id: u16`、Nyarl 固定枚举 `storage_aead_id: u16`、`hash_id: u16`、`hkdf_id: u16`、`room_signature_scheme: u16`、`destroy_signature_scheme: u16`、`limit_set_id: opaque[32]` 和 `release_root_set_hash: opaque[32]`。`mls_required_extension_count` 必须在 `0..64`，并与完整解码项数精确相等；正式 Profile 必须公布精确列表，不能由 Provider 默认补项。首版 `profile_schema=1`、`nyarl_wire_schema=1`、`mls_protocol_version=1`、`mls_credential_type=1` 表示 RFC 9420 BasicCredential、`mls_content_policy=1` 表示 MLS 应用消息和 Commit 只使用 PrivateMessage；HPKE 三项固定为 `0x0020/0x0001/0x0003`，Nyarl 枚举固定 `storage_aead_id=1` 表示 AES-256-GCM-SIV、`hash_id=1` 表示 SHA-256、`hkdf_id=1` 表示 HKDF-SHA-256，两个签名 scheme 固定为 TLS SignatureScheme `ed25519=0x0807`。这些 Nyarl 枚举不是 TLS/IANA AEAD 或 HashAlgorithm 值，未知值必须拒绝。

`LimitSetCore` 按第 15 节首版注册表的 `limit_code` 严格递增编码；每项固定为 `limit_code:u16/value:u64`。首版 `limit_count=72`，code、value、顺序和实际解码项数必须与注册表逐项相等，不允许缺项、重复、未知项或实现默认补项；`limit_set_id = SHA-256(TLS-Encode("nyarl-v1/protocol-limit-set/v1", limit_count: u16, exactly limit_count LimitEntry))`。`ReleaseRootSetCore` 为 `root_count:u16` 后跟恰好该数量、按原始 32 字节公钥排序且不重复的 Ed25519 发布根；`root_count` 必须在 `1..16`。`release_root_set_hash = SHA-256(TLS-Encode("nyarl-v1/release-root-set/v1", ReleaseRootSetCore))`。两份完整 Core 都必须进入发行清单和测试向量，不能只发布摘要；Provider 名称、库版本和 SBOM 不进入 wire Profile。

`protocol_profile_id = SHA-256(TLS-Encode("nyarl-v1/protocol-profile/v1", ProtocolProfileCore))`。正式发行必须在发行清单、客户端 allowlist 和跨实现测试向量中逐字节公布唯一 `ProtocolProfileCore` 及该摘要；开发用经典 MLS Profile 必须使用不同 Core/ID，正式构建不得 allowlist。任何字段、必需扩展顺序、算法 ID、上限集合或发布根集合变化都产生新 Profile 和新房间，不允许把同一 ID 重新解释为不同配置。

当前 `DryocSecretBox` 的原语和接口不符合目标的 RFC 8452 AEAD Profile，不能继续用于目标协议或新存储格式。

### 3.2 MLS 发布阻断

当前代码的经典 MLS 加自定义 `PqRoomKey` 方案必须删除。正式发布只能选择满足以下全部条件的 Profile：

- 对应已经正式发布的 IETF 混合 MLS 标准；采用工作草案、纯经典或纯 PQ KEM 均属于产品安全目标变更，不能作为实现豁免。
- OpenMLS 和选定 Provider 完整实现，不存在 `unimplemented!`、项目私有算法拼装或未审查 fork 逻辑。
- 通过上游 KAT、项目跨成员测试、崩溃恢复测试和独立协议审查。
- 房间创建时固定精确 wire Profile、MLS 套件、必需扩展和 Profile ID。具体 Provider 及版本固定在发行清单和 SBOM，不进入房间 wire 状态，以允许不改变协议的安全修复升级。

截至 2026-07-28，`draft-ietf-mls-pq-ciphersuites-06` 仍为工作草案，当前 `openmls_rust_crypto` 未完整支持目标混合 KEM，因此本项尚未满足。经典 RFC 9420 Profile 可以作为开发和互操作测试工具，但不能在不改变产品安全目标的情况下标记为正式发布 Profile。

### 3.3 Profile 迁移

- 房间的 Profile 在创世后不可原地更改。
- 新算法、编码或信任根需要建立新房间和新创世状态。
- 不迁移旧 MLS 状态、旧历史或旧文件密钥。
- 旧 Profile 客户端不得尝试解析或回退处理新 Profile 消息。

## 四、实体和标识

| 实体 | 核心字段 |
| --- | --- |
| `DeviceIdentity` | 长期身份密钥、设备根密钥、本地存储根密钥、安装实例 ID |
| `RelayIdentity` | 稳定签名公钥、TLS SPKI、Relay 实例 ID |
| `RelayEndpointSet` | Relay 稳定身份签署的可更新 endpoint revision、有效期和规范地址集合 |
| `RoomGenesis` | Profile、Relay 绑定、房间 ID、创建者房间身份、销毁公钥、传输策略、初始版本和摘要 |
| `RoomMember` | 槽位/incarnation、随机成员 ID、房间认证公钥、MLS 凭证、移除通知公钥、角色、长期身份的端到端绑定 |
| `InviteRequest` | 一次性请求 ID、邀请签名/HPKE 公钥、移除通知 HPKE/认证公钥、MLS KeyPackage、设备身份绑定签名 |
| `Invite` | 邀请 ID、请求承诺、房间和 Relay 绑定、期限、版本、授权材料 |
| `EventHeader` | 不可变事件序号、前序哈希、事件类别、操作 ID、发送者、MLS/成员/控制版本、目标描述符承诺、签发时间、Relay 线性化时间、投递截止时间和事件哈希 |
| `ActivityRecord` | 可选的房间成员签名期限效果，绑定活动类别、操作、发送者、版本、对象/密文承诺、签发时间和唯一新期限 |
| `TargetDeliveryRow` | 事件序号、目标成员、目标 payload commitment、密文引用、投递状态和终态证据 |
| `RemovalNotice` | 目标成员和本地 membership incarnation、Remove 控制记录/Commit、终止期限、Relay 收据和目标确认状态 |
| `EventCheckpoint` | 连续事件范围、事件累加器、投递结果累加器、控制/文件状态摘要、成员高水位、前序检查点和成员确认 |
| `ControlRecord` | 控制版本、前序摘要、MLS epoch、成员版本、动作和授权签名 |
| `FileObject` | 随机文件 ID、上传 ID、成员版本、目标快照、块数、状态、到期 |
| `DestroyCapability` | 离线私密种子和创世状态中的验证公钥 |

`RelayIdentityCore` 的确定性 TLS 字段依次为 `identity_schema: u16`、`relay_instance_id: opaque[32]`、`stable_signing_public_key: opaque[32]` 和 `canonical_tls_spki_der: opaque<1..65535>`。`identity_schema=1`，`relay_tls_spki_hash = SHA-256(canonical_tls_spki_der)`，`relay_identity_hash = SHA-256(TLS-Encode("nyarl-v1/relay-identity/v1", RelayIdentityCore))`。稳定签名密钥、TLS SPKI 或实例 ID 任一变化都产生新 Relay 身份和新房间，不能由 endpoint 更新替代。

可更新连接地址使用独立 `RelayEndpointSetCore`：`endpoint_schema: u16=1`、`relay_instance_id`、`relay_identity_hash`、`endpoint_revision: u64`、`not_before/expires_at: u64`、`endpoint_count: u8`，随后恰好 `1..16` 个按完整规范字节排序且不重复的 `RelayEndpoint`。每项依次为 `endpoint_kind: u8`、`port: u16` 和 `host_bytes: opaque<1..253>`：`TorV3=1` 要求 56 字节小写 ASCII v3 onion label且不带 `.onion`；`IPv4=2` 要求 4 个网络序地址字节；`IPv6=3` 要求 16 个网络序地址字节且首版禁止 link-local 和任何 scope/zone ID；`DnsAName=4` 要求经 IDNA2008/STD3 转成小写 ASCII A-label、无尾随点、总长不超过 253且每 label 为 1..63。port 必须非 0；显示文本、证书链、Windows interface index、区域 ID、原始 DNS 大小写和解析结果不得进入 wire。稳定 Relay key 签署 `TLS-Encode("nyarl-v1/relay-endpoint-set/v1", purpose: u8=1, RelayEndpointSetCore)`；wire 在 core 后追加 `relay_signature: opaque[64]`，`relay_endpoint_set_hash = SHA-256(TLS-Encode("nyarl-v1/relay-endpoint-set/v1", purpose: u8=2, RelayEndpointSetCore, relay_signature))`，其他 purpose 非法。初始 revision 必须大于 0；更新不要求逐号连续，但必须严格大于本机已接受高水位。时间窗必须满足 `not_before < expires_at`，连接时本机 `effective_now` 必须落在窗内。签名错误、revision 未提高、过期或 endpoint 不满足第 17 节对应传输策略时拒绝。房间创世绑定初始 set hash/revision；以后只接受同一 Relay 身份签署、更高 revision 且未过期的集合，不能借更新改变 TLS SPKI或传输策略。集合可经当前认证连接或任意离线渠道分发，因为签名提供真实性；客户端不做网络发现、TOFU、DNS SRV、公共目录查询或旧地址直连回退。接受更高 revision 必须与房间状态一起做候选特定防回滚持久化；同时失去全部已签端点时只能显式导入更新集合。

随机标识长度：

- `room_id`、`operation_id`、`invite_request_id`、`invite_id`、`file_id`、`upload_id` 和 `message_id` 均为 256 位随机值。
- `room_member_id` 为 256 位随机值。
- 标识不得由长期公钥、用户名、机器 ID、文件内容或其他房间状态确定性派生。

## 五、本机身份和密钥状态机

状态：

`Uninitialized -> Provisioning -> Locked <-> Unlocked -> Destroying -> Destroyed`

### 5.1 初始化

1. 验证 Windows 11 x64、物理 TPM 2.0、Secure Boot 和所需平台能力；同时要求系统卷及 Nyarl 安装、状态、临时文件所在全部卷已由 BitLocker 全卷加密、`ProtectionStatus=On`、未 suspended，页面文件、休眠文件和崩溃转储不得落到未保护卷。不满足或状态不可证明时停止正式初始化/解锁，不提供软件降级。
2. 用户设置不可为空的独立应用解锁秘密。
3. 固定不可原地改变的 `installation_role = ClientInteractive` 和对应 `root_unseal_profile_id`，生成设备根密钥、长期身份密钥、本地存储根密钥和 IPC 认证材料，并在物理 TPM 2.0 中预配安装实例独占的 SHA-256 `TPMA_NV_EXTEND` 候选摘要锚和两个持久状态槽；单独的 NV counter 不符合要求。
4. 应用解锁秘密经 Argon2id 派生口令因子；设备因子由 TPM 2.0 非导出密钥保护。
5. 解封本地根密钥必须同时满足设备因子和口令因子。
6. 所有密钥、KDF 参数、数据库版本、TPM Name、初始代次和初始化完成标记在同一事务提交。
7. 任何步骤失败，删除临时材料并回到 `Uninitialized`。

不生成助记词、恢复码或可导出身份文件。Windows 会话解锁不能自动解锁 Nyarl。

### 5.2 TPM 防回滚代次与崩溃安全切换

`installation_role` 在线编码固定为 `u8`：`ClientInteractive=1`、`RelayUnattended=2`；`root_unseal_profile_id` 固定为 `u16`：`ClientTpmArgon2idV1=1`、`RelayTpmServiceV1=2`。仅允许对应的 `(1,1)` 和 `(2,2)` 组合，零值、未知值、交叉组合和原地变化均在解封前拒绝。

每个安装实例必须在物理 TPM 2.0 中拥有独占的 SHA-256 `TPMA_NV_EXTEND` 硬件锚 `A`，或经实机证明能够以一次不可回滚硬件操作同时承诺顺序和候选摘要的等强机制。逻辑代次 `G` 仍单调递增，但单独的 `TPMA_NV_COUNTER` 不够：它只能证明“第几代”，不能阻止同一代的另一个自洽候选被磁盘回滚替换。NV index 的 TPM Name、授权策略、安装实例 ID、不可变 `installation_role`、`root_unseal_profile_id` 和非导出设备密钥 Name 固定于初始化状态；删除、重建、替换、回退、角色转换或无法读取均失败关闭。不得使用注册表、文件、数据库序号、Windows 凭据或网络声明降级。可由虚拟化管理员连同磁盘一起回滚的 vTPM 不满足首版要求。

每一代使用新的随机本地根包装密钥 `K_root[G]`。先计算 `root_key_commitment = SHA-256(TLS-Encode("nyarl-v1/root-key-commitment/v1", opaque[32](K_root[G+1])))` 和 `candidate_payload_digest = SHA-256(TLS-Encode("nyarl-v1/state-candidate-payload/v1", CanonicalCandidatePayloadWithoutFutureEnvelopes))`。后者只覆盖未来逻辑状态、保留子密钥的明文标识/承诺、tombstone 和清理计划，明确排除候选头、`C`、`A_next` 以及任何依赖未来 `PolicyNV` 的 TPM envelope 字节；该本地结构也必须使用版本化确定性 TLS 编码并有测试向量。候选承诺固定为 `C = SHA-256(TLS-Encode("nyarl-v1/state-candidate/v1", installation_id, installation_role, root_unseal_profile_id, G+1, A_current, slot_id, transition_id, transition_type, evidence_hash, root_key_commitment, candidate_payload_digest))`；对 SHA-256 NV Extend index 执行输入 `C` 后，期望硬件值按 TPM 规范精确为 `A_next = SHA-256(A_current || C)`，其中两项均为固定 32 字节。随后才创建要求 `PolicyNV(A == A_next)` 的 `K_root[G+1]` TPM envelope；其认证附加数据绑定 `C`、`A_next`、`root_key_commitment`、`installation_role`、`root_unseal_profile_id`、TPM key/index Name、存储格式版本和前一状态摘要。解封后必须重新计算根密钥承诺并验证。`ClientInteractive` 候选仍须让用户输入的应用解锁秘密派生因子同时参与解封；`RelayUnattended` 只能按第 6.1 节专用 Profile 自动解封，二者不得共用 envelope 或互相转换。只绑定数值 `G`、只把候选摘要写进磁盘，或用两个不能原子提交的独立 NV index，均不构成候选特定防回滚。

所有不可逆安全转换使用两个持久状态槽和以下固定顺序：

1. 独占转换锁，读取 TPM 当前 `A_current`，验证恰有一个完整、认证且候选承诺与该硬件值匹配的活动槽，并取得其逻辑代次 `G`；歧义或不匹配立即失败关闭。
2. 在内存中构造唯一候选 `S[G+1]`、完整承诺 `C` 和 `A_next`：生成新的 `K_root[G+1]`，按固定 `root_unseal_profile_id` 以 `PolicyNV(A == A_next)` 加客户端口令/设备因子或 Relay TPM 服务密钥授权创建未来锚封装，重新封装所有保留子密钥，并写入转换类型、证据摘要、前一状态摘要和 tombstone；待销毁的房间、MLS、文件或身份密钥不得进入候选槽。
3. 把绑定 `(A_current, C, A_next, transition_id, target_slot)` 的转换意图写入独立 sidecar；sidecar 由当前 `K_root[G]` 认证，但不属于已经由 `A_current` 承诺的活动槽 payload。再完整写入候选槽、文件及目录元数据，分别执行持久化刷新，重新读取并验证字节和认证摘要。意图与候选不匹配时失败关闭；验证前不得改变 TPM 锚或报告成功。NV Extend 前恢复更旧磁盘快照可以丢失该未线性化意图，这是允许的，因为调用者尚未收到成功。
4. 同一有效 sidecar 只能指向一个候选。NV Extend 前候选丢失或损坏时删除该 sidecar、保持旧锚并把操作报告为未提交；不得声称销毁或状态推进已经完成。NV Extend 后只能接受硬件已承诺的唯一候选。
5. 对唯一 NV Extend index 执行一次 `TPM2_NV_Extend(C)` 并重新读取。只有观察到精确 `A_next` 才是不可逆转换的线性化点；响应丢失时以重新读取值为准，仍为 `A_current` 表示未提交，任何其他值都表示状态损坏并失败关闭。
6. 锚推进后立即清除内存中的 `K_root[G]` 和被销毁子密钥。启动和运行时只能选择候选承诺精确导出当前硬件锚且摘要有效的槽；旧槽或同代不同候选即使自洽也不得解封或作为恢复来源。
7. 验证新槽可重新打开后，才异步删除旧 envelope、旧槽、目标密文、缓存和临时文件。清理可以重试，但不得回到旧锚。成功响应只能在线性化完成、旧秘密已从内存清除且新槽可重新打开后返回。

崩溃结果固定如下：

- 候选槽持久化前或 NV Extend 前崩溃时，硬件仍为 `A_current`，旧槽仍是唯一可解封状态。存在完整且匹配的 sidecar/候选时，启动必须在暴露旧密钥前恢复并完成该同一 `C`；sidecar 缺失或候选无效表示转换未线性化，恢复旧活动槽并向重试方报告未提交，不能报告此前操作成功。
- NV Extend 后崩溃时，启动只能选择导出当前硬件锚的 `S[G+1]` 并继续清理。
- 硬件已为 `A_next` 但候选槽丢失或损坏时永久失败关闭并接受数据丢失；不得接受旧槽、同代另一候选或重建旧根密钥。
- 恢复旧磁盘快照或同代候选时，其候选承诺无法导出当前 TPM 锚，必须在解封前拒绝；不得自动初始化、复制旧数据、根据修改时间选槽或允许用户跳过。
- TPM Clear、主板或 TPM 更换、NV index 被删除或重定义、NV 空间/写入寿命耗尽及设备密钥不可用均造成不可恢复的数据丢失。只允许显式清空本机后重新初始化，不能导入旧状态。

至少本机销毁、房间/成员/文件密钥不可逆删除、防复活 tombstone、发布版本下限推进，以及任何会因回滚导致密钥或 nonce 重用的密码状态提交，都必须受该候选特定硬件链或经独立审查的等强机制保护。仅在销毁时更新锚不能提供全面协议状态防回滚。真实硬件的 NV Extend 频率、寿命、限流、未来锚 `PolicyNV` 和断电行为未通过原型验证前，正式发布保持阻断；不得改用软件计数器、单独 NV counter 或缩小实现后仍保留原安全承诺。

### 5.3 候选状态并发门禁与启动认证顺序

每个安装实例必须维护一个进程级公平读写锁 `candidate_state_lock`。任何读取当前代次、使用当前 `K_root` 或其子密钥、修改由当前根认证的数据库状态、生成收据或固定网络响应字节的普通事务，都必须从读取活动代次之前到本地事务提交、持久化刷新及响应字节固定完成为止持有共享锁；不得跨等待远端输入或实际网络写入持锁。

第 5.2 节候选转换、`TimeUncertain`/`RelayTimeUncertain` 的进入与解除、房间终止、Relay 实例销毁、版本下限推进及其他硬件锚转换必须持有排他锁。固定锁序为 `candidate_state_lock -> room_lock -> object_lock`，禁止反向取锁。进入排他转换前先停止接纳新的普通事务，再等待既有共享事务提交或中止；取得排他锁后必须重新读取时间、硬件锚和全部业务前置条件。转换线性化后不得再出现使用旧根、旧代次或旧房间状态提交的事务。

启动时只能在解封前检查签名发行清单、可公开的不可变槽头、预期安装角色、TPM key/index Name、NV 定义、Secure Boot 状态和当前硬件锚。读取当前锚后，只允许尝试其 TPM envelope policy 精确绑定该锚的唯一槽；随后通过该槽固定的解封 Profile 取得当前 `K_root`，再使用该根认证槽 payload、版本下限、sidecar、候选和数据库状态。若硬件仍为 `A_current`，只有经当前根认证且与唯一候选完全匹配的 sidecar 才允许恢复并完成同一 `C`；不存在有效 sidecar 时旧槽保持活动，冲突、多个候选或任何歧义均失败关闭。若硬件已经为 `A_next`，只能解封并认证承诺该锚的新槽，随后继续清理。不得在取得当前根之前声称 sidecar、候选或数据库已经完成认证。

### 5.4 自动锁定

系统锁定、休眠或连续 5 分钟闲置时：

- 清除解密后的设备根、身份、MLS、房间和文件密钥。
- 断开 GUI 的明文会话和房间网络会话。
- 停止或隔离不再需要的 Tor/预览子进程。
- 保留加密 outbox 和最小非秘密状态。

锁定、休眠和关机不暂停任何期限，但此时也不要求在没有应用解锁秘密的情况下构造新的根密钥候选。用户下次输入解锁秘密后，核心可以仅在内部解封当前槽以执行时间、连续性和期限检查；在检查及任何必要的第 5.2 节不可逆转换完成前，GUI、通知、预览、导出和应用 payload 密钥始终保持封锁。若转换不能完成，则保持全局锁定并失败关闭，不能先显示旧内容。锁定期间检测到的时间异常只可作为非权威提示保存，不得据此授予恢复预算；一次性恢复预算只能在解锁后把对应 incident 以候选特定硬件转换持久化以后开始。

### 5.5 本机销毁

1. 必须处于 `Unlocked`，重新验证应用解锁秘密并完成明确确认。
2. 先停止网络、IPC、Tor、预览和后台任务，再按 5.2 节准备不含任何身份、房间、MLS 或文件密钥的新代状态。
3. TPM NV 成功推进是本机密码学销毁的线性化点；推进前不得报告完成，推进后旧磁盘快照不能重新解封旧 envelope。
4. 清理身份、MLS 状态、历史、文件库、缓存、通知和临时数据，并撤销或删除 TPM 中的安装设备密钥及 NV 授权材料。
5. 清理失败时保持 `Destroying`；重启只能继续清理，不能重新解锁。任何 TPM 操作失败都保持全局锁定，不得以软件删除代替硬件防回滚保证。
6. 本机销毁不发送房间销毁、离开或所有权转让事件。

错误口令尝试不得自动触发不可恢复销毁。

## 六、Relay 创建能力和房间创建

Relay 正式安全 Profile 在初始化任何房间前必须验证本机具备第 5.2 节候选特定、不可随磁盘快照回滚的物理 TPM/等强硬件锚，并把 Relay 生命周期房间表、存储根密钥和期限终态纳入该链。普通可由平台管理员连同磁盘克隆或回滚的 vTPM 云 VM 不合格，必须拒绝初始化；相同 Relay 二进制只可在经实机证明满足该硬件条件的专用云实例上进入正式 Profile。

### 6.1 Relay 实例状态机与无人值守解封

Relay 持久生命周期固定为 `RelayUninitialized -> RelayProvisioning -> RelayOperational -> RelayDestroying -> RelayDestroyed`；`RelayOperational` 内的服务运行态为 `Stopped -> Starting -> Ready`，异常退出回到 `Stopped` 并由 Windows 服务管理器按受限退避重启。完整性失败派生为 `IntegrityFailed`，时间状态独立为 `RelayTimeTrusted | RelayTimeUncertain`，两者都不能被自动重启清除。

`RelayProvisioning` 只能通过本机认证管理 IPC 执行一次：固定 `installation_role = RelayUnattended` 和不可变 `root_unseal_profile_id`，验证 Windows 11 x64、物理 TPM 2.0、Secure Boot、上述全部相关卷 BitLocker 保护处于 On 且未 suspended、服务 SID 和版本下限，创建安装实例独占的 NV Extend index、非导出 TPM 服务密钥、Relay 稳定签名/TLS 密钥、随机存储根密钥及双状态槽。Relay 不设置或保存应用解锁口令；根 envelope 必须同时要求当前候选 `PolicyNV` 和安装实例独占 TPM 服务密钥的授权。服务 SID、文件 ACL、BitLocker 和启动时 Secure Boot 检查属于分层本机门禁，不构成抵抗已取得 BitLocker 恢复材料、本地管理员或已控制内核的独立密码因子，也不得在配置、参数、环境变量或脚本中保存一个等价自动解锁秘密。

Provisioning 还必须为该安装实例固定 NV handle/Name 和 TPM 服务密钥 persistent handle/Name，并预配一个不依赖 `K_root`、临时清理根、Relay 稳定身份密钥或待删除服务密钥的独立末阶段授权路径。该路径只能在提升后的本机服务上下文中删除这两个固定 Name 精确匹配的对象，可以使用经目标实机验证的 TPM hierarchy 授权或等强的受限机制；不得接受磁盘提供的任意 handle、任意 Name 或任意命令。目标 Windows/TPM 栈不能可靠提供并验证该路径时，正式 Relay Profile 必须拒绝初始化，不能把无法崩溃恢复的“尽力删除”作为替代。

每次 `Starting` 必须先只读查询安装时固定的 NV handle 和 TPM 服务密钥 persistent handle，再按以下互斥分支恢复：

- NV 存在且存在 policy 精确绑定当前锚的唯一 envelope：按第 5.3 节固定顺序验证签名发行版本、公开不可变槽头、不可变 Relay role、TPM key/index Name、NV 定义和 Secure Boot，只尝试该唯一槽并使用 TPM 服务密钥解封当前 Relay 根；随后认证活动槽、版本下限、sidecar、候选和数据库。
- NV 存在、没有当前锚 envelope，但磁盘上的唯一 `RelayFinalizationRecord` 能按下文重新计算出当前 NV 值：不得尝试解封，直接进入 `RelayDestroyingFinalizationAnchored`，且只允许删除记录中与实机 Name 精确相等的固定服务密钥及最后 undefine 该 NV index。
- NV 存在但 record 不能导出当前锚，或出现多个 record/候选：进入 `IntegrityFailed`，不得删除任何 TPM 对象或开放网络。
- NV 已不存在：terminal marker 不得授权任何删除。服务密钥也不存在时判定 `RelayDestroyed`；服务密钥仍存在时进入永久无网络的 `IntegrityFailedAfterAnchorLoss`，只允许人工检查，不得自动删除。
- 服务密钥不存在但 NV 仍存在：只有由当前 NV 值验证成功的 finalization record 才可使用独立末阶段授权 undefine 该固定 NV；否则失败关闭。

普通根状态恢复完成后初始化第 13.1 节 Relay 时间状态，完成已经线性化但未清理的房间或实例销毁，并处理所有可确定已到期状态；最后才进入 `Ready` 并开放普通监听。任一完整性或硬件检查失败时不得开放任何网络入口；只有纯 `RelayTimeUncertain` 可以开放第 13.1 节限定的销毁证明入口。停止服务时清除内存根密钥和派生密钥。

TPM/主板更换、TPM Clear、服务密钥或候选损坏、角色/Profile 不匹配均永久失败关闭，只能销毁残留并初始化全新 Relay 身份；没有恢复、迁移或导出路径。Relay 管理 CLI 不得取得根密钥、TLS 私钥或 TPM 服务密钥。该自动解封只定义合规实例的静态保护、启动顺序和防回滚；已控制的 Relay 管理员或运行时仍按完全恶意 Relay 处理，客户端固定 Relay 身份但不获得其硬件状态的远程证明。

`RelayOperational -> RelayDestroying` 只能由提升后的本机管理员通过认证管理 IPC 显式触发；命令必须绑定当前 Relay 实例 ID、随机 256 位销毁 transaction ID，并要求再次输入完整实例 ID 确认。接受命令后立即关闭全部网络入口，停止接纳并排空或中止既有业务事务，禁止新的建房、投递、证明领取和管理能力；Windows 服务恢复策略仍可重启进程，但重启只能继续销毁，不能回到 `Ready`。

实例销毁持有 `candidate_state_lock` 排他锁，并分成两个不可逆硬件阶段：

1. `RelayDestroyingWithCleanupRoot`：按第 5.2 节执行普通候选转换。新候选固定包含销毁 transaction ID、旧 Relay 实例 ID 和稳定身份摘要、前一硬件锚、固定 TPM 对象 Name 及从固定安装根推导的有界清理计划；不得包含任何房间、文件、队列、TLS、稳定签名、管理或业务存储包装密钥，只可保留完成本机文件清理所需的临时清理根。候选摘要的 NV Extend 是全部 Relay 业务密钥不可恢复销毁的线性化点。锚推进后立即清除旧内存业务密钥，并幂等删除数据库、密文、日志引用、证书、服务秘密及全部安装目录内容；失败或崩溃继续从当前候选解封清理根重试，绝不开放网络。
2. `RelayDestroyingFinalizationAnchored`：只有固定安装边界内的全部文件清理已经重新枚举确认完成后，才构造公开、非秘密的 `RelayFinalizationRecord`。其确定性 TLS 字段依次为 `format_version: u16`、`installation_id: opaque[32]`、`relay_instance_id: opaque[32]`、`relay_identity_hash: opaque[32]`、`destroy_transaction_id: opaque[32]`、当前销毁候选锚 `A_destroy: opaque[32]`、固定 `nv_handle: u32`、规范 `nv_name: opaque<0..2^16-1>`、固定 `service_key_handle: u32`、规范 `service_key_name: opaque<0..2^16-1>` 和 `cleanup_target_list_digest: opaque[32]`。`format_version=1`；record 不得包含可执行路径、任意 TPM handle、密钥或授权秘密，实现必须从固定安装根重新推导清理目标并验证其摘要相等。

令 `F = SHA-256(TLS-Encode("nyarl-v1/relay-finalization-record/v1", RelayFinalizationRecord))`、`A_final = SHA-256(A_destroy || F)`。先以 create-new 语义写入唯一 record，刷新文件和父目录并重新读取逐字节验证，再执行一次 `TPM2_NV_Extend(F)`；只有重新读取 NV 得到精确 `A_final` 才进入 `RelayDestroyingFinalizationAnchored`。响应丢失时读到 `A_destroy` 表示尚未提交并只可重试同一 `F`，读到 `A_final` 表示已提交，其他值立即 `IntegrityFailed`。该最终 Extend 是第 5.2 节未来根 envelope 规则的唯一终末例外：不得为 `A_final` 创建新根 envelope。锚到达 `A_final` 后，仍绑定 `A_destroy` 的临时清理根永久不可解封；实现清除其内存副本并删除固定位置的 envelope 字节。

随后先读取固定 persistent handle 的对象 Name；对象不存在视为服务密钥删除已完成，Name 不同则进入 `IntegrityFailed` 且绝不得删除，Name 相同才可使用 Provisioning 固定的独立末阶段授权删除并重新读取确认不存在。最后以相同的 handle/Name 精确匹配和独立授权 undefine NV index；NV 必须是最后删除的硬件对象。最终 Extend 前崩溃继续普通候选清理；最终 Extend 后、服务密钥删除前或删除后/NV undefine 前崩溃，都由仍存在的 NV 值验证 record 后继续；NV undefine 后没有任何后续 TPM 删除动作。

只有服务密钥和 NV index 均经重新读取确认不存在时才进入 `RelayDestroyed`。允许保留不含密钥的诊断标记 `SHA-256(TLS-Encode("nyarl-v1/relay-instance-terminal/v1", installation_id, relay_instance_id, relay_identity_hash, destroy_transaction_id, F))`；标记损坏、缺失或伪造最多影响诊断，绝不参与 TPM 对象选择、删除授权或恢复判定。任何步骤失败都保持无网络终态或失败关闭；再次部署必须显式创建全新的安装实例 ID、TPM key/index、Relay 身份和房间。

### 6.2 房间创建能力

Relay 不提供公共注册或匿名无限建房。Relay 管理 CLI 签发一次性、30 分钟有效的 `RoomCreateCapability`，绑定 Relay 实例、允许的初始配额 Profile 和随机能力 ID。能力不得包含管理密钥，并在成功创建后消费。

该步骤属于 Relay 管理者的部署职责，不影响普通受邀成员的零配置加入。

### 6.3 创建状态

客户端：

`Draft -> AwaitingDestroyCodeConfirmation -> Creating -> Active`

Relay：

`Absent -> Creating -> Active`

### 6.4 创建流程

创世前可计算的两个 MLS 承诺固定为：

- `creator_mls_leaf_credential_commitment = SHA-256(TLS-Encode("nyarl-v1/mls-leaf-credential/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_id, creator_slot_id: u8=0, creator_incarnation: u64=1, creator_room_member_id: opaque[32], canonical_leaf_credential_bytes: opaque<1..65535>))`。
- `initial_mls_group_context_commitment = SHA-256(TLS-Encode("nyarl-v1/mls-genesis-context/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_id, canonical_initial_group_context_bytes: opaque<1..65535>))`。GroupContext 的 group ID 必须逐字节等于 `room_id`，epoch 必须为 0，必需扩展必须与 `ProtocolProfileCore` 精确一致。

`RoomGenesisCore` 的确定性 TLS 字段依次为 `genesis_schema: u16`、`protocol_profile_id: opaque[32]`、`relay_instance_id: opaque[32]`、`relay_identity_hash: opaque[32]`、`initial_relay_endpoint_revision: u64`、`initial_relay_endpoint_set_hash: opaque[32]`、`room_id: opaque[32]`、`transport_policy: u8`、固定创建者 `slot_id: u8/incarnation: u64/room_member_id: opaque[32]`、`creator_room_auth_public_key: opaque[32]`、`creator_mls_leaf_credential_commitment: opaque[32]`、实际 `creator_notification_hpke_public_key: opaque[32]`、实际 `creator_notification_auth_public_key: opaque[32]`、`destroy_verification_public_key: opaque[32]`、完整初始 `RoomConfigurationV1`、`initial_membership_version/initial_authorization_version/initial_control_version/initial_mls_epoch: u64`、`initial_mls_group_context_commitment: opaque[32]`、`owner_generation: u64`、`created_at: u64`、`activity_deadline: u64` 和 `owner_deadline: u64`。首版 `genesis_schema=1`，创建者槽固定为 `0/1`，四个初始版本和 `owner_generation` 均为 0，角色固定 Owner 且 `can_invite=1`；两个 deadline 必须都精确等于检查溢出的 `created_at + 2,592,000,000` 毫秒，配置内 transport policy 必须逐字节相等。endpoint set 必须是已验证且在 `created_at` 有效的同一 Relay 身份签名集合。`RoomConfigurationV1.encrypted_display_configuration_commitment` 必须在创世前固定且不得直接或间接依赖 genesis。该 core 严禁包含 `room_genesis_hash`、任何依赖它的通知/配置/epoch/成员表承诺、任何签名、Relay 时间/收据或 resulting state hash。

`room_genesis_hash = SHA-256(TLS-Encode("nyarl-v1/room-genesis/v1", RoomGenesisCore))`。此后才按第 10.2 节计算两项房间绑定通知公钥承诺、按第 9 节计算 `room_configuration_hash`、按第 9 节公式计算初始 `mls_epoch_authenticator_hash`，并按第 14.6 节构造仅槽 0 活动的完整 32 项 `MemberSlotTable` 及其哈希。`RoomCreateRequestCore` 依次包含完整已签 `RelayEndpointSet`、完整 `RoomGenesisCore`、`room_genesis_hash`、随机 `operation_id: opaque[32]`、一次性 `room_create_capability_id: opaque[32]`、上述两项通知承诺、`room_configuration_hash`、`initial_mls_epoch_authenticator_hash` 和 `initial_member_slot_table_hash`；endpoint set 完整 wire 不得超过 16 KiB，revision/hash 必须逐字段等于 genesis。创建者房间认证私钥签署 `TLS-Encode("nyarl-v1/room-create-authorization/v1", RoomCreateRequestCore)`；wire 在 core 后追加 `creator_room_signature: opaque[64]`，`room_create_request_hash = SHA-256(TLS-Encode("nyarl-v1/room-create-request/v1", RoomCreateRequestCore, creator_room_signature))`。长期身份和销毁私密种子不得进入请求或 Relay。

创建顺序固定为：

1. 客户端生成房间 ID、MLS 创世组、创建者房间/MLS/通知密钥、随机房间存储密钥和销毁能力密钥对，并准备本地 admission serial 1；先验证 RelayIdentityCore、Profile 和全部本地对象边界。
2. 构造并哈希唯一 `RoomGenesisCore`，再编码包含该 `room_genesis_hash` 的离线销毁码。客户端展示销毁码并要求创建者确认已离线保存；确认后立即删除销毁私密种子，只保留验证公钥。未确认时不得发送建房请求；确认后若建房失败，只能以新房间 ID 和新销毁能力重新开始，不能恢复已删除种子。
3. 计算所有创世后承诺，形成并持久化唯一签名 `RoomCreateRequest`。Relay 和创建者客户端只可在正常 10 分钟时钟偏差内接受 `created_at`，不能由 Relay 自行选择更晚的两个期限。
4. 房间创建只能在 `RelayTimeTrusted` 下执行。Relay 验证完整 request、创建者签名和一次性能力后，在单一候选事务中消费能力、检查 room ID/创世/lifecycle 表冲突、预留生命周期槽，并固定 `creation_linearized_at = max(relay_effective_now, created_at)`。随后以 `ResultingRoomStateCore` 精确构造初始状态：四个版本和 `owner_generation` 均为 0、使用请求内初始 MLS/成员表/配置哈希、所有者为槽 `0/1`、两个期限来自 genesis、`dissolution_deadline_present=0/dissolution_deadline=0`、生命周期 Active、latches/termination 为 0、`final_room_event_seq=0`、`final_room_linearization_high_water=creation_linearized_at`；其哈希固定命名为 `initial_room_state_hash`。初始 `last_activity_event_hash`、`last_owner_control_hash`、`final_control_hash` 和 `final_event_hash` 均以 `room_genesis_hash` 为唯一哨兵；`last_dissolution_control_hash_present=0` 且 hash 全零。
5. 初始 MemberSlotTable 必须固定为槽 0 `retired_through=0/active_present=1/active_incarnation=1/Owner/can_invite=1` 并携带请求中实际公钥及承诺，槽 1..31 全部 `retired_through=0/active_present=0` 且无尾随字段。Relay 在候选构造阶段先形成并签署唯一 `RoomCreateReceipt`：字段依次为 `receipt_kind: u8=3`、`protocol_profile_id: opaque[32]`、`relay_instance_id: opaque[32]`、`relay_identity_hash: opaque[32]`、`room_id: opaque[32]`、`room_genesis_hash: opaque[32]`、`room_create_request_hash: opaque[32]`、`operation_id: opaque[32]`、`room_create_capability_id: opaque[32]`、创建者 `slot_id: u8/incarnation: u64/room_member_id: opaque[32]`、`creation_linearized_at: u64`、`membership_version/authorization_version/control_version/mls_epoch: u64`、`owner_generation: u64`、`activity_deadline: u64`、`owner_deadline: u64`、`removal_notice_hpke_key_commitment: opaque[32]`、`removal_notice_auth_key_commitment: opaque[32]`、`initial_mls_epoch_authenticator_hash: opaque[32]`、`initial_member_slot_table_hash: opaque[32]`、`room_configuration_hash: opaque[32]`、`initial_room_state_hash: opaque[32]` 和 `relay_signature: opaque[64]`。稳定 Relay 身份签署除签名外的 `TLS-Encode("nyarl-v1/relay-receipt/v1", ...)`。同一候选原子承诺创世、初始成员槽、ACL、期限、配额、随机存储包装密钥、初始状态、high-water 以及这份精确 receipt bytes/hash；NV Extend 成功后才发布原字节。Extend 后、发布前崩溃只能恢复并发布同一收据，不得事后重签。
6. 客户端逐字段重算创世、请求、初始状态和收据，并确认 Relay 返回的实际初始槽/公钥与本机材料逐字节相同；全部通过后才以候选特定硬件转换提交第 14.6 节创建者 `LocalAdmissionBindingCore` 和 MLS 状态并进入 `Active`。
7. 响应丢失时只按原 `operation_id` 查询并接受逐字节相同的 request/receipt；不得创建第二个房间或重新签署不同请求。

## 七、房间身份与 Relay 连接认证

每台设备在每个房间随机生成：

- `room_member_id`
- `room_auth_signing_key`
- MLS 凭证签名密钥

长期身份签署上述房间身份的端到端绑定记录；绑定记录只通过 MLS 内容传给房间成员。

连接流程：

1. 载入本机已接受 revision 最高且当前有效的完整 `RelayEndpointSet`，逐字段验证其实例、身份哈希、签名、时间窗和房间固定传输策略；没有有效集合时失败关闭。
2. 只在该集合中根据房间固定策略选择 Tor 或明确允许的本地直连；解析和连接后 peer 复核遵守第 17 节，任一 endpoint 失败不得放宽策略或尝试集合外地址。
3. 建立 TLS 1.3，验证 `RelayIdentityCore` 固定的 Relay 稳定身份/SPKI；不使用 TOFU，endpoint 签名不能替代 TLS SPKI 验证。
4. 双方从 TLS exporter 导出本连接的通道绑定值。
5. 客户端使用房间认证密钥签署挑战、通道绑定、房间、`slot_id`、`incarnation` 和会话序号。
6. Relay 只根据房间作用域公钥和 ACL 授权。

同一房间每条连接使用随机会话 ID和严格递增帧序号。会话序号不作为持久业务幂等依据。

`request_body_hash = SHA-256(TLS-Encode("nyarl-v1/room-auth-command/v1", purpose: u8=1, command_type: u16, canonical_request_body: opaque<0..2^20-1>))`。每个已认证网络命令都携带 `RoomAuthCommand`，其确定性 TLS 字段依次为 `protocol_profile_id: opaque[32]`、`relay_instance_id: opaque[32]`、`relay_identity_hash: opaque[32]`、`room_id: opaque[32]`、`room_genesis_hash: opaque[32]`、`session_id: opaque[32]`、`server_challenge: opaque[32]`、`tls_exporter: opaque[32]`、发送者 `slot_id: u8/incarnation: u64/room_member_id: opaque[32]`、`session_sequence: u64`、`operation_id: opaque[32]`、`command_type: u16`、`request_body_hash: opaque[32]` 和 `room_auth_signature: opaque[64]`。房间认证密钥签署前述字段但不含签名的 `TLS-Encode("nyarl-v1/room-auth-command/v1", purpose: u8=2, ...)`，purpose 的其他值非法。challenge 每次握手随机生成并只属于该 session，session sequence 从 0 开始严格加一；exporter、房间、三元组、operation、命令或正文哈希任一不等都拒绝。Relay 保存业务对象时必须同时保存可复核该对象的 action/authorization，而不依赖稍后无法重建的连接 challenge 作为唯一持久授权证据。

## 八、两步设备绑定邀请

### 8.1 设备请求码

待加入设备生成：

- 256 位请求 ID。
- 一次性签名密钥对。
- 一次性 RFC 9180 HPKE 接收密钥对，KEM 固定为 `DHKEM(X25519, HKDF-SHA256)`（`0x0020`）。
- 房间作用域、只用于最终移除通知的 X25519 HPKE 接收密钥对和 Ed25519 通知认证密钥对；它们不能认证普通房间操作。
- 房间专用随机成员标识和认证公钥。
- 新鲜、单次使用且有有效期的 MLS KeyPackage。
- 长期身份对上述材料和请求上下文的签名。

`key_package_ref = SHA-256(TLS-Encode("nyarl-v1/invite-key-package-ref/v1", protocol_profile_id, canonical_key_package_bytes: opaque<1..2^16-1>))`。`InviteRequestCore` 的确定性 TLS 字段依次为 `protocol_profile_id: opaque[32]`、`invite_request_id: opaque[32]`、`request_signing_public_key: opaque[32]`、`request_hpke_public_key: opaque[32]`、`notification_hpke_public_key: opaque[32]`、`notification_auth_public_key: opaque[32]`、`proposed_room_member_id: opaque[32]`、`proposed_room_auth_public_key: opaque[32]`、`key_package_ref: opaque[32]`、`key_package_not_before: u64`、`key_package_not_after: u64`、`request_created_at: u64`、`request_expires_at: u64` 和 `request_context: opaque<0..2^14-1>`。`request_expires_at` 必须精确等于检查溢出的 `request_created_at + 1,800,000` 毫秒且不得晚于 KeyPackage 截止；所有时间必须通过创建端的检查溢出验证。

长期 Ed25519 身份签署 `TLS-Encode("nyarl-v1/invite-request-identity/v1", purpose: u8=1, InviteRequestCore)`。`invite_request_hash = SHA-256(TLS-Encode("nyarl-v1/invite-request-identity/v1", purpose: u8=2, InviteRequestCore, identity_public_key: opaque[32], identity_signature: opaque[64]))`；purpose 的其他值非法。另定义不含长期身份的 `invite_request_public_binding_hash = SHA-256(TLS-Encode("nyarl-v1/invite-request-binding/v1", InviteRequestCore))`。

`InviteRequestCode` 是键集合必须精确为 `0..5` 的确定性 CBOR map：key `0`=`container_schema` uint，固定 1；key `1`=`object_type` uint，固定 `InviteRequest=1`；key `2`=`invite_request_core_tls` bstr；key `3`=`identity_public_key` bstr，恰好 32 字节；key `4`=`identity_signature` bstr，恰好 64 字节；key `5`=`canonical_key_package_bytes` bstr，长度 `1..65535`。core bstr 必须解码为上述唯一 Core 并规范重编码相等；完整 CBOR 不得超过 131,072 字节。打开端必须重算 KeyPackage ref、公开绑定和请求哈希，验证 raw identity signature，并通过独立可信渠道核对长期身份指纹。一次性请求签名私钥只用于后续证明同一请求设备仍持有私钥，不替代长期身份签名。

请求状态：

`RequestReady -> InviteBound -> Used | Cancelled | Expired`

请求码通过独立可信渠道直接交给邀请者，不经过 Nyarl Relay 自动发现。邀请者本地保存请求中的完整 KeyPackage，Relay 永远不接收其明文。请求取消、过期或加入失败终止时，双方删除一次性邀请签名/HPKE 私钥、通知私钥和未使用 KeyPackage；加入成功时只删除一次性邀请密钥，通知私钥原子转入该 membership 的活动状态并在其退役时销毁。

### 8.2 邀请生成

邀请者必须是所有者或当前具有邀请权限的成员。邀请绑定：

- 精确协议 Profile。
- Relay 实例、稳定身份和端点。
- 房间 ID与创世摘要。
- 传输策略。
- 请求码哈希和目标一次性公钥。
- 当前 `membership_version`、`control_version` 和邀请权限版本。
- 目标角色固定为无管理员、无邀请委派能力的普通成员；邀请本身不能携带角色提升。
- 邀请 ID、签发时间和固定 30 分钟截止时间。

邀请加密固定使用 RFC 9180 base mode（`mode=0x00`）：KEM `DHKEM(X25519, HKDF-SHA256)`（`0x0020`）、KDF `HKDF-SHA256`（`0x0001`）、AEAD `ChaCha20Poly1305`（`0x0003`）。不得协商或替换套件。

`InviteCore` 的确定性 TLS 字段依次为 `protocol_profile_id: opaque[32]`、`relay_instance_id: opaque[32]`、`relay_identity_hash: opaque[32]`、`relay_endpoint_revision: u64`、`relay_endpoint_set_hash: opaque[32]`、`room_id: opaque[32]`、`room_genesis_hash: opaque[32]`、`transport_policy: u8`、邀请者 `author_slot_id: u8/author_incarnation: u64/author_room_member_id: opaque[32]`、`invite_request_id: opaque[32]`、`invite_request_hash: opaque[32]`、`invite_request_public_binding_hash: opaque[32]`、`request_signing_public_key: opaque[32]`、`request_hpke_public_key: opaque[32]`、`key_package_ref: opaque[32]`、`membership_version: u64`、`control_version: u64`、`authorization_version: u64`、固定 `target_role: u8`、固定 `target_can_invite: u8`、`invite_id: opaque[32]`、`issued_at: u64` 和 `expires_at: u64`。endpoint set 必须由同一 Relay 稳定身份签署、revision 不低于 RoomGenesis 初始值、在邀请码整个有效期内不过期且每项满足 transport policy。首版 target role 必须为 `Ordinary=1` 且 can-invite 为 0，`expires_at` 必须精确等于检查溢出的 `issued_at + 1,800,000` 毫秒。

邀请者长期身份签署 `TLS-Encode("nyarl-v1/invite-author-signature/v1", InviteCore)`，其 InviteCore 指定三元组的当前房间认证密钥签署 `TLS-Encode("nyarl-v1/invite-room-signature/v1", InviteCore)`。HPKE plaintext 依次为完整 InviteCore、`author_identity_public_key: opaque[32]`、`author_identity_signature: opaque[64]` 和 `author_room_signature: opaque[64]`。`info = TLS-Encode("nyarl-v1/invite-envelope/v1", purpose: u8=1, protocol_profile_id, invite_request_id, request_hpke_public_key)`；AAD 固定为 `TLS-Encode("nyarl-v1/invite-envelope/v1", purpose: u8=2, relay_instance_id, relay_identity_hash, room_id, room_genesis_hash, invite_id, expires_at, invite_request_hash)`，purpose 的其他值非法。

`InviteCode` 是键集合必须精确为 `0..7` 的确定性 CBOR map：key `0`=`container_schema` uint，固定 1；key `1`=`object_type` uint，固定 `Invite=2`；key `2`=`relay_endpoint_set_wire` bstr；key `3`=`invite_core_tls` bstr；key `4`=`author_room_signature` bstr，恰好 64 字节；key `5`=`hpke_enc` bstr，恰好 32 字节；key `6`=`hpke_ciphertext` bstr，长度 `1..1048575`；key `7`=`invite_envelope_commitment` bstr，恰好 32 字节。完整 CBOR 不得超过 2,097,152 字节。endpoint set wire 最多 16 KiB，Joiner 必须先验证其规范编码、Relay 签名、revision/hash/期限和 transport policy，再尝试任何网络连接；解密后所得 InviteCore 和 room signature 必须分别与 map key 3/4 逐字节相等。一次性接收私钥只允许成功打开一个与请求 ID匹配的邀请；打开失败不回退为明文解析、其他 CBOR schema 或旧格式。

`invite_envelope_commitment = SHA-256(TLS-Encode("nyarl-v1/invite-envelope-commitment/v1", InviteCore, author_room_signature: opaque[64], hpke_enc: opaque[32], ciphertext: opaque<1..2^20-1>))`。邀请者通过已认证房间命令把 InviteCore、房间签名、HPKE enc/ciphertext 和 commitment 原子登记为 `InviteEnvelopeRow`；Relay 必须验证邀请者三元组/房间签名、当前邀请权限、三个版本、固定普通角色、30 分钟期限、commitment 和 invite ID 唯一性后才进入 `Unused`。Relay 不接收 `InviteRequestCore` 的长期身份公钥/签名或 KeyPackage 明文。row 状态变化不得改写这些不可变字节。

邀请的长期身份签名由双方的独立可信渠道确认其指纹；邀请者当前是否仍有邀请权限，不由 Joiner 单独相信 Relay 证明，而由现有房间成员在 MLS Add 前根据当前控制链再次验证。邀请码截获者没有一次性私钥时不能解密或使用。经典 HPKE 只保护当前邀请机密性，不属于房间“现在收集、未来解密”的内容保证；邀请最多 30 分钟有效且不承载历史或房间内容密钥。

邀请状态：

`Unused -> Reserved -> Consumed`

旁路终态：

`Expired | Revoked | InvalidatedByVersion`

任何成员、角色、邀请权限或关键房间配置变化，使基于旧版本的未消费邀请失效。

### 8.3 加入流程

1. Joiner 使用一次性 HPKE 私钥打开邀请，验证 Profile、Relay 固定身份、房间创世、Tor 策略、期限、请求承诺、KeyPackage 引用、邀请者双重签名和通过可信渠道确认的邀请者长期身份指纹。
2. Joiner 连接 Relay，提交邀请 ID、`invite_envelope_commitment`、完整 `InviteRequestCore`、一次性设备持有证明，以及打开邀请后按房间公式计算的两项通知公钥承诺；Relay 不接收长期身份公钥/签名或 KeyPackage 明文。一次性请求签名私钥必须签署 `TLS-Encode("nyarl-v1/invite-request-possession/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_genesis_hash, invite_id, invite_request_hash, invite_request_public_binding_hash, server_nonce: opaque[32], tls_exporter: opaque[32])`。Relay 必须从不可变 InviteEnvelopeRow 取得 InviteCore，重新验证 envelope commitment/房间签名/当前状态，并用其中 request signing public key 验证持有证明；随后重算提交 core 的公开绑定，逐字段确认 request ID、两把一次性公钥、KeyPackage ref、room member ID、房间认证公钥和实际通知公钥都与 InviteCore/公开绑定一致，再验证房间绑定通知公钥承诺。任一不一致统一失败且不建立 reservation。
3. Relay 在一个 CAS 中建立短期 `PendingAdmission`、邀请码 reservation，并临时锁定一个当前空闲且未被其他 admission reservation 锁定的 `slot_id` 及 `proposed_incarnation = retired_through + 1`。`reservation_expires_at` 必须精确等于 `min(invite.expires_at, checked(candidate_linearized_at + 300,000))`，且必须严格晚于当前 Relay 有效时间。`AdmissionReservationReceipt` 依次包含 `protocol_profile_id`、`relay_instance_id`、`relay_identity_hash`、`room_genesis_hash`、`invite_id`、`invite_request_hash`、`operation_id`、目标 `room_member_id`、房间认证/通知两项公钥承诺、`reserved_slot_id: u8`、`proposed_incarnation: u64`、当前 `membership_version/authorization_version/control_version/mls_epoch: u64`、`expected_prev_control_hash: opaque[32]`、`reservation_expires_at: u64` 和 `relay_signature: opaque[64]`；稳定 Relay 身份签署前述字段但不含签名的 `TLS-Encode("nyarl-v1/invite-reservation-receipt/v1", ...)`。该步骤不设置 `active_present`、不修改 `retired_through`、不消耗 incarnation，也不让 Joiner 取得普通 ACL；超时或取消只释放临时锁定。同一 invite 只能存在一个未过期 reservation；相同 operation 重试返回原 receipt，不同 operation 并发只能有一个 CAS 成功。
4. 邀请者必须在线并解锁，验证 reservation receipt 和当前状态，从本地请求取得 KeyPackage，再根据当前 `membership_version`、`authorization_version`、邀请权限和邀请期限重新验证。随后生成只加入普通成员的完整 MLS Add Commit、Welcome，以及把 reservation 中精确 slot/incarnation、目标三元组、房间认证公钥、KeyPackage ref 和两把通知公钥承诺写入正文的 Add `ControlAction`/授权；不得让 Relay 在签名后替换分配结果。
5. Relay 以 reservation 中全部前置值和 `membership_version` CAS 原子完成：消费邀请，把临时分配的 `proposed_incarnation` 设置为该槽 active incarnation、写入完全相同的目标三元组/实际公钥/承诺/普通角色、追加 Add 控制事件、递增成员版本并中止旧版本上传。reservation、实际公钥、承诺、Add 动作、Commit、版本、槽 `retired_through` 或槽锁任一不一致时全部失败。只有该 CAS 成功才消费 incarnation；失败或过期仍不得推进 `retired_through`。
6. Commit 发起者收到逐字节固定的 Add ControlRecord、ControlRelayReceipt、ControlBarrier EventHeader 和 EventRelayReceipt 后才合并本地 pending commit。
7. Joiner 验证上述四个对象、Welcome、group context、成员槽/incarnation 绑定、epoch authenticator，并逐字节确认 Add ControlAction、授权记录和 MemberSlot 绑定的两把实际通知公钥/承诺精确等于自身请求码材料；任一不一致时不得进入成员状态。全部通过后才形成下述 `LocalAdmissionBindingCore`，以候选特定硬件转换分配新的本地 admission serial、保存通知私钥、MLS 状态和 replay base 并进入 `Active`。
8. Joiner 不取得加入前消息、文件或控制历史；应用 payload 游标从 Add ControlBarrier 之后开始，但它已经验证的检查点可见范围从 Add ControlBarrier 自身的 `room_event_seq` 开始。创建者的可见范围从事件 1 开始。

`LocalAdmissionBindingCore` 的确定性 TLS 字段依次为 `protocol_profile_id: opaque[32]`、`relay_instance_id: opaque[32]`、`relay_identity_hash: opaque[32]`、`room_id: opaque[32]`、`room_genesis_hash: opaque[32]`、`admission_serial: u64`、当前 `slot_id: u8/incarnation: u64/room_member_id: opaque[32]`、`anchor_kind: u8`、`anchor_control_version: u64`、`anchor_control_hash: opaque[32]`、`anchor_room_state_hash: opaque[32]`、`anchor_room_event_seq: u64`、`anchor_event_hash: opaque[32]`、`anchor_membership_version/anchor_authorization_version/anchor_mls_epoch: u64`、`anchor_mls_epoch_authenticator_hash: opaque[32]`、`anchor_member_slot_table_hash: opaque[32]`、`first_visible_room_event_seq: u64` 和 `anchor_receipt_hash: opaque[32]`。`anchor_kind=Genesis=1` 只用于创建者：控制/事件版本为 0，两个 hash 为 `room_genesis_hash`，room state/MLS/member table 来自创建收据，first-visible 为 1。`anchor_kind=AdmissionAdd=2` 用于受邀成员：控制/事件/hash/state/版本必须逐字段来自其已验证 Add ControlRecord/EventHeader 和两个 Relay receipt，first-visible 必须等于 Add 的 `room_event_seq`。`anchor_receipt_hash = SHA-256(TLS-Encode("nyarl-v1/local-admission-binding/v1", purpose: u8=1, canonical_control_or_create_receipt_bytes: opaque<1..2048>, canonical_event_receipt_bytes: opaque<0..1024>))`；Genesis 的 event receipt vector 必须为空，AdmissionAdd 必须非空。purpose 其他值非法。

`local_admission_binding_commitment = SHA-256(TLS-Encode("nyarl-v1/local-admission-binding/v1", purpose: u8=2, LocalAdmissionBindingCore))`。本机必须同时保留能从该锚重放后续控制的 `AdmissionReplayBase`：完整已验证的 MLS epoch 状态、`ResultingRoomStateCore`、完整 MemberSlotTable 和锚对象。Genesis base 携带 RoomGenesis、建房请求/收据和初始状态；AdmissionAdd base 携带 Add ControlRecord、ControlRelayReceipt、ControlBarrier EventHeader 和 EventRelayReceipt。它在当前 incarnation 首次签署并持久化更晚 `CheckpointAck` 前不得裁剪；Ack 发送前必须先用候选特定硬件转换把 base 原子替换为该检查点范围末端的完整 MLS/state/member table、EventCheckpoint、Relay 签名和本机 Ack。不能只保留 hash、使用跨 incarnation base 或依赖 Relay 日后补发加入前材料。

Joiner 在 MLS Add 完成前只能验证邀请来源和目标绑定，不能独立证明 Relay 展示的是全局唯一最新分支。被移除邀请者或恶意 Relay 不能在当前诚实分支完成 Add；若 Relay 永久隔离旧分支，适用单 Relay 分叉的既定边界。

`Reserved` 不是加入成功。reservation 超时允许同一目标重试；邀请码只在 MLS Add 完成时 `Consumed`。并发使用时只有一个 reservation/commit 成功。

## 九、房间控制链和角色

房间维护：

- `membership_version`
- `authorization_version`
- `control_version`
- `room_event_seq`
- `room_linearization_high_water: u64`，只约束本房间 EventHeader、ControlRecord 和 Relay 收据的非递减线性化顺序，不参与 UTC、期限或其他房间的判定
- `mls_epoch`
- `mls_epoch_authenticator_hash`
- `member_slot_table_hash`
- `owner_generation`
- `activity_deadline`
- `owner_deadline`
- `dissolution_deadline`，未发起正常解散时为空
- `transport_policy`
- `room_lifecycle` 和正交 `deadline_latches`
- `room_configuration_hash`
- `termination_reason`，终止线性化后不可修改
- `state_generation`，绑定本机或 Relay 的硬件防回滚代次

每个控制操作先固定不含 Relay 分配值的 `ControlAction`。其确定性 TLS 字段顺序为：`protocol_profile_id: opaque[32]`、`relay_instance_id: opaque[32]`、`relay_identity_hash: opaque[32]`、`room_id: opaque[32]`、`room_genesis_hash: opaque[32]`、`operation_id: opaque[32]`、`command_type: u16`、发送者 `slot_id: u8`、`incarnation: u64`、`room_member_id: opaque[32]`、`expected_membership_version: u64`、`expected_authorization_version: u64`、`expected_control_version: u64`、`expected_mls_epoch: u64`、`expected_prev_control_hash: opaque[32]`、`proposed_membership_version: u64`、`proposed_authorization_version: u64`、`proposed_control_version: u64`、`proposed_mls_epoch: u64`、`proposed_mls_epoch_authenticator_hash: opaque[32]`、`mls_commit_hash: opaque[32]`、`target_descriptor_list_digest: opaque[32]`、`issued_at: u64` 和 `canonical_action_body: opaque<0..14336>`。完整规范 `ControlAction` 不得超过 16 KiB；未知 `command_type`、正文尾随字节、版本溢出或不符合下表唯一版本变化的 proposed 值全部拒绝。

存在 MLS Commit 时，`mls_commit_hash = SHA-256(TLS-Encode("nyarl-v1/mls-commit-ref/v1", protocol_profile_id, room_genesis_hash, canonical_mls_commit_bytes: opaque<1..524288>))`，`proposed_mls_epoch_authenticator_hash = SHA-256(TLS-Encode("nyarl-v1/mls-epoch-authenticator/v1", protocol_profile_id, room_genesis_hash, proposed_mls_epoch: u64, mls_epoch_authenticator: opaque<1..2^16-1>))`，且 `proposed_mls_epoch = expected_mls_epoch + 1`。没有 Commit 时这两个哈希均为全零 32 字节，`proposed_mls_epoch = expected_mls_epoch`；最终 ControlRecord 的 epoch authenticator hash 则保持前状态当前值。`control_action_hash = SHA-256(TLS-Encode("nyarl-v1/control-action/v1", ControlAction))`。

`ControlAuthorization` 是在 `ControlAction` 完成后生成的独立对象，确定性 TLS 字段依次为 `authorization_kind: u8`、签名者 `slot_id: u8/incarnation: u64/room_member_id: opaque[32]`、`signer_authorization_version: u64`、`control_action_hash: opaque[32]` 和 `signature: opaque[64]`。`authorization_kind=1` 表示命令主授权者，`authorization_kind=2` 只表示所有权转让目标接受者，零值和未知值非法。签名 transcript 固定为 `TLS-Encode("nyarl-v1/control-authorization/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_genesis_hash, authorization_kind, signer_slot_id, signer_incarnation, signer_room_member_id, signer_authorization_version, control_action_hash)`。除所有权转让必须恰有按 `(authorization_kind, slot_id, incarnation, room_member_id)` 排序且不重复的两项外，其余操作必须恰有一项主授权；命令语义仍须根据签名前状态验证签名者角色。授权对象不进入 `ControlAction`，因此不存在动作哈希依赖其自身签名的问题。

`RoomConfigurationV1` 的确定性 TLS 字段依次为 `configuration_schema: u16`、`transport_policy: u8`、`quota_profile_id: opaque[32]`、`max_pending_messages_per_member: u32`、`max_pending_message_bytes_per_member: u64`、`max_pending_messages_per_room: u32`、`max_pending_message_bytes_per_room: u64`、`max_file_ciphertext_bytes_per_member: u64`、`max_file_ciphertext_bytes_per_room: u64`、`max_single_file_ciphertext_bytes: u64` 和 `encrypted_display_configuration_commitment: opaque[32]`。首版 schema 必须为 1；七项 quota 上限必须分别不超过第 15 节注册表 `0x0037`、`0x0038`、`0x0039`、`0x003A`、`0x003B`、`0x003C`、`0x0034`，并同时不超过 Relay 签名 quota profile；实际强制值取房间值与部署值较小者，部署者不能在同一 `quota_profile_id` 下改变公开定义。`room_configuration_hash = SHA-256(TLS-Encode("nyarl-v1/room-configuration/v1", protocol_profile_id, room_genesis_hash, RoomConfigurationV1))`。配置控制动作的 `canonical_action_body` 必须携带完整 proposed `RoomConfigurationV1` 而不是补丁；ResultingRoomStateCore 的 transport policy 必须与该配置逐字节一致。传输策略只允许原地加强，未知字段、实现私有尾随字节或从相同前状态导出多个后状态都拒绝。成员可见展示内容仍只在 MLS ciphertext 中，Relay 只取得其固定 commitment。

`ResultingRoomStateCore` 依次包含：`protocol_profile_id`、`relay_instance_id`、`relay_identity_hash`、`room_id`、`room_genesis_hash`、最终 `membership_version/authorization_version/control_version/mls_epoch: u64`、`final_mls_epoch_authenticator_hash: opaque[32]`、`member_slot_table_hash: opaque[32]`、所有者 `slot_id: u8/incarnation: u64/room_member_id: opaque[32]`、`owner_generation: u64`、`activity_deadline: u64`、`owner_deadline: u64`、`dissolution_deadline_present: u8`、`dissolution_deadline: u64`、`transport_policy: u8`、`relay_room_lifecycle: u8`、`deadline_latches: u8`、`termination_reason: u8`、`room_configuration_hash: opaque[32]`、`final_room_event_seq: u64` 和 `final_room_linearization_high_water: u64`。presence 只能为 0 或 1；为空时 deadline 必须为 0。`transport_policy` 固定 `TorRequired=1/DirectLocalOnly=2`；`relay_room_lifecycle` 固定 `Active=1/Destroying=2/RoomTerminal=3`；`deadline_latches` 仅 bit 0=`OwnerSoftExpired`、bit 1=`DissolutionPending` 可置位；非终止控制记录的 `termination_reason` 必须为 0。`resulting_room_state_hash = SHA-256(TLS-Encode("nyarl-v1/room-state/v1", ResultingRoomStateCore))`。该 core 明确不含 `control_record_hash`、当前 `event_hash`、`last_activity_event_hash`、`last_owner_control_hash` 或 `last_dissolution_control_hash`；这些指针按控制链/事件链在本记录哈希形成后更新，禁止把本次记录自身反向纳入其输入。

Relay CAS 成功后形成 `ControlRecord`，确定性 TLS 字段顺序为：完整 `ControlAction`、`control_action_hash: opaque[32]`、`authorization_count: u8`、随后恰好该数量的完整 `ControlAuthorization`、`activity_record_present: u8`、存在时的完整 `ActivityRecord`、最终 `room_event_seq: u64`、`prev_event_hash: opaque[32]`、`linearized_at: u64`、最终 `membership_version/authorization_version/control_version/mls_epoch: u64`、`final_mls_epoch_authenticator_hash: opaque[32]`、完整 `ResultingRoomStateCore` 和 `resulting_room_state_hash: opaque[32]`。authorization count 只能为 1 或 2并满足上段的精确项数和排序；presence 只能为 0 或 1，缺省时不得携带尾随 ActivityRecord。内嵌 core 必须重编码后得到给定 state hash，且其版本、epoch、event seq 和 linearization high-water 必须逐字段等于记录结果。`control_record_hash = SHA-256(TLS-Encode("nyarl-v1/control-record/v1", ControlRecord))`。`ControlRelayReceipt` 依次包含固定 `receipt_kind: u8=1`、`protocol_profile_id`、`relay_instance_id`、`relay_identity_hash`、`room_genesis_hash`、`operation_id`、`expected_control_version: u64`、`expected_prev_control_hash: opaque[32]`、`control_record_hash: opaque[32]`、`linearized_at: u64` 和 `relay_signature: opaque[64]`；稳定 Relay 身份签署前述字段但不含签名的 `TLS-Encode("nyarl-v1/relay-receipt/v1", ...)`。收据不属于 `ControlRecord`，因此不形成自引用。完整在线连续性验证必须逐字节重算 action/record/state 哈希，验证每项授权和 ActivityRecord 都绑定内嵌的同一个 `control_action_hash`，并从全部事件和控制唯一重算最终状态；第 10.2 节缩减的移除证明只验证其中明确列出的控制投影，不得把缺失的普通事件解释为已重验。

控制对象的可构造顺序固定且不得重排：

1. 对 Add、Remove、Leave、重新加入和 MLS Update，先生成并持久化不含任何 Nyarl `ControlAction`、`ControlAuthorization`、`ActivityRecord`、`ControlRecord`、Relay 收据或目标摘要的完整规范 MLS Commit/Welcome；目标 `target_payload_bytes` 只使用该既有 MLS wire。对不改变 MLS 的控制，先生成 `TLS-Encode("nyarl-v1/control-payload/v1", protocol_profile_id, room_genesis_hash, operation_id, command_type, sender_slot_id, sender_incarnation, sender_room_member_id, expected_membership_version, expected_authorization_version, expected_control_version, expected_mls_epoch, expected_prev_control_hash, proposed_membership_version, proposed_authorization_version, proposed_control_version, proposed_mls_epoch, issued_at, canonical_action_body)`，再把这些字节作为 MLS PrivateMessage 的应用明文；该 plaintext 同样不得包含目标摘要或任何后续控制对象。`KeepRoom` 不产生控制 payload，使用规范空目标列表。
2. 对步骤 1 已经固定并持久化的每目标 wire 计算 `payload_commitment`、规范排序 `TargetDescriptor` 和 `target_descriptor_list_digest`；此后不得重新加密或改变目标集合。
3. 用步骤 1 的 Commit 哈希/epoch 结果和步骤 2 的目标摘要形成完整 `ControlAction` 及 `control_action_hash`，再生成所需 `ControlAuthorization`；任何授权记录都不得被塞回步骤 1 的 ciphertext。
4. 需要延长期限时才生成绑定同一 action hash 和同一目标摘要的 `ActivityRecord`。Relay 最后分配 `linearized_at`/事件序号，计算无自引用的房间后状态并形成 `ControlRecord` 和收据。

客户端必须按同一顺序验证：MLS Commit 操作验证完整 Commit 与动作声明一致；非 Commit 控制解密 `CanonicalControlPayload` 并逐字段等于动作中除目标摘要和 Commit 派生字段外的对应值；随后才验证授权、ActivityRecord、最终状态和 Relay 收据。任何后生成对象出现在前置 payload、任何字段不等或任何尝试通过重新加密“修正”摘要都属于协议错误。

只有改变 MLS 群组密码状态的操作携带 MLS Commit；不得为普通角色或期限变化伪造一个“对应 Commit”。版本规则固定如下：

| 操作 | MLS Commit | `membership_version` | `control_version` | `authorization_version` |
| --- | --- | --- | --- | --- |
| Add、Remove、Leave、重新加入 | 必须 | `+1` | `+1` | `+1` |
| MLS 密钥 Update | 必须 | `+1` | `+1` | 不变 |
| 授予/撤销管理员或邀请权限 | 不需要 | 不变 | `+1` | `+1` |
| 所有权转让 | 不需要 | 不变 | `+1` | `+1`，并递增 `owner_generation` |
| 影响邀请安全的房间配置 | 不需要 | 不变 | `+1` | `+1` |
| 不影响邀请的配额/展示配置 | 不需要 | 不变 | `+1` | 不变 |
| 所有者续期、显式 KeepRoom | 不需要 | 不变 | `+1` | 不变 |
| 正常解散发起/取消 | 不需要 | 不变 | `+1` | `+1` |
| 文件授权删除 | 不需要 | 不变 | `+1` | 不变 |

`membership_version` 是所有 MLS Commit 的单调群组版本，即使成员集合未变化的 MLS Update 也递增；文件上传绑定该版本。邀请绑定 `membership_version` 和 `authorization_version`，不会仅因所有者自动续期而失效。

角色规则：

- 所有者可授予或撤销管理员和邀请权限，移除任何非所有者成员并修改房间配置。
- 管理员可移除普通成员和修改允许的房间配置，但不能移除所有者或其他管理员。
- 所有者和具有邀请权限的成员可邀请。
- 邀请权限只允许创建普通成员，不能委派管理员或邀请权限。任何管理员/邀请权限授予都必须是独立的所有者签名控制事务；即使与 Add 紧邻也不得把邀请者权限隐式复制给新成员。
- 管理员角色本身不具有销毁权限。

所有权转让使用两方确认：所有者发起，目标成员在有效期内接受。目标接受对象包含签发时间；双方签名、控制记录、Relay ACL、`owner_generation`、新 `owner_deadline = acceptance_issued_at + 30 天` 和版本变化在一个 Relay CAS 事务中提交，并作为 MLS PrivateMessage 供全体成员验证。接受时间必须通过通常的未来偏差和本地截止检查；转让作为成员/配置活动另行按同一签发时间推进 `activity_deadline`。该操作本身不创建 MLS Commit。代次递增后，旧所有者或旧 `owner_generation` 签发的任何续期永久拒绝。所有者随后离开时，Leave Commit 必须与已经生效的所有权状态相匹配，或先进入正常解散流程。

## 十、MLS Commit 和并发

成员端状态：

`Synced -> CommitPrepared -> AwaitingRelayCommit -> Synced`

接收端状态：

`Synced -> CatchingUp -> Synced`

规则：

- Add、Remove、Leave、重新加入和密码学 Update 均递增 `membership_version` 并产生新 MLS epoch。
- Relay 只校验 Commit 外层的房间签名、角色、成员版本、控制前序、Commit 哈希和 CAS 条件；Relay 没有 MLS secrets，不能验证 Commit 的 MLS 语义。当前成员必须在合并前验证完整 MLS Commit、提案、epoch authenticator 和端到端授权记录。
- Relay 只允许一个基于当前成员版本和控制前序的 Commit 外层事务成功；恶意 Relay 分叉适用既定分叉边界。
- 并发失败方必须丢弃 pending commit、同步后重新生成；不得隐式 rebase、拼接或在旧状态继续发送。
- 发起者只有在收到 Relay 已提交收据后才合并本地 pending commit。
- 接收端把 MLS 新状态、成员映射、控制游标、权限和清理动作放在同一本地事务提交。
- 应用消息和文件操作绑定当前成员版本；落后客户端必须先处理控制事件。

### 10.1 成员移除线性化点

Remove 请求必须先形成第 9 节固定的 `ControlAction`；其 `canonical_action_body` 只依次包含目标 `slot_id: u8`、`incarnation: u64`、`room_member_id: opaque[32]`、目标通知 HPKE 公钥承诺、目标通知认证公钥承诺和随机 `notice_id: opaque[32]`。完整 MLS Remove Commit 哈希只出现于 `ControlAction.mls_commit_hash`，授权只出现于动作形成后签署该 action hash 的 `ControlAuthorization` vector；正文严禁再次包含授权记录哈希、目标描述符摘要、ActivityRecord、最终 ControlRecord、Relay 收据、notice deadline、检查点或其他 Relay 提交后字段。对应 `ActivityRecord` 的 `MemberOrConfigChanged` subject 绑定该 `control_action_hash`。

Relay 在持有 `candidate_state_lock` 共享锁和房间锁的一个 CAS 事务中：

1. 验证 Remove 动作的全部 `ControlAuthorization`、角色、目标当前三元组、前序版本、完整 Commit 哈希、幂等性和第 11.2 节期限条件；动作中的两项通知公钥承诺必须分别等于按第 10.2 节公式对活动槽内实际 HPKE/Ed25519 公钥重新计算的承诺。目标三元组、成员 ID 承诺、两把实际公钥及承诺在 AAD、Plaintext 和 RemovalNoticeCore 中都只能从同一活动槽复制，不得使用 Remove 请求额外提供的替代值。任一不一致时在改变 ACL 前失败；MLS Commit 语义由成员验证。
2. 计算最终 `candidate_linearized_at`，形成完整 `ControlRecord`、`control_record_hash`、Relay CAS 收据和 `removal_notice_deadline = candidate_linearized_at + 30 天`。这些对象不得承诺尚未生成的 notice ciphertext 或 `removal_notice_hash`。
3. Relay 使用目标专用通知 HPKE 公钥和第 8.2 节相同套件加密规范 `RemovalNoticePlaintext`，再构造并签署第 10.2 节不可变外层。Relay 执行加密是为了让合规 Relay 能验证并持久化精确通知；明文只包含 Relay 已经收到的控制密文/承诺和最终公开收据，不赋予 Relay 解密 MLS 内容的能力。
4. 先把完整 notice、共享连续证明引用和 `Pending` 状态写入独立终态通知池，再标记目标 `Removed`、删除其普通待投递消息/文件授权/未完成加入、递增成员版本并追加 Remove 控制事件、把旧成员版本上传置为 `Aborting`。
5. 关闭目标普通会话并拒绝后续业务请求；仅保留下面定义的最终移除通道。notice 持久化、ACL 撤销、控制记录、收据、版本、期限和新的 `room_linearization_high_water` 必须原子提交；任何一步失败都不得改变 ACL。

若消息先提交，它属于移除前内容；若 Remove 先提交，旧 epoch 消息拒绝并由发送端在新状态下明确重发。

移除只对验证并合并 Commit 后的诚实新分支提供未来机密性。Relay 必须撤销未来路由/下载能力并删除普通未投递行，但无法收回目标已经取得的旧消息、文件密钥、密文或明文；恶意 Relay 还可以压住 Commit 或继续展示旧分支。

被移除目标不恢复普通 ACL。它只能通过固定的 `RemovalFinalize` 入口，以专用通知认证密钥对自身已知的房间、旧成员三元组、通知认证公钥承诺、server nonce 和 TLS exporter 生成一次性 probe；probe 不要求尚未取得的 notice ID/hash。Relay 只能返回与该三元组和通知公钥唯一匹配的单个 `RemovalNotice`，不得列举房间、读取其他控制记录、下载业务 payload 或建立普通会话。目标取得后验证 row/hash、解密 notice 及连续控制证明，在不可逆本地转换前生成绑定 notice 哈希的通知密钥签名 `RemovalAck`，只在线性化完成后发送；Ack 仅用于 Relay 清理，不构成对恶意客户端确已删除明文的证明。Relay 保存 notice 到有效 Ack 或其固定期限，以先到者为准，随后只保留检查点承诺。合规客户端若一直离线到 notice 过期，其此前已知活动期限也已到达，下一次解锁必须在显示内容前按第 13 节保守销毁旧 membership。

每房间固定 `occupied_notice_count + active_member_count + pending_admission_count <= 256`，并同时维持 `active_member_count + pending_slot_reservation_count <= 32`；每个 PendingAdmission 恰有一个槽 reservation。Add/reservation 在增加后会违反任一不变量时拒绝；Remove 把一个活跃成员原子转换为一个 notice，不增加总数且释放 active 槽，因此不得因 notice 容量拒绝安全移除。该结构使离线最终通知和临时槽锁都有界；重复移除/重入不能产生无界队列。

目标客户端收到并验证针对自身的 Remove 后，必须在同一候选特定不可逆本地转换中删除旧 MLS、房间、消息历史及受管理文件包装密钥，并把当前本地 admission serial 归入第 14.6 节固定滚动退役承诺。旧成员记录、旧 MLS leaf、旧角色、旧待投递数据和旧文件授权永久拒绝。若房间仍然有效，之后重新加入只能使用新的设备请求、目标绑定邀请、更大的本地 admission serial，以及由 Relay 槽位高水位另行分配的新 incarnation、全新房间成员 ID、房间认证密钥、KeyPackage、MLS leaf 和 Add Commit；它是没有加入前历史的新成员，不是旧状态恢复。

`RoomTerminal` 与本地 `MembershipTerminal` 不同。它由有效 `DestroyProof` 或经过认证的 Relay 期限终止证明产生，永久拒绝同一 `RoomGenesis` 的旧状态、旧邀请和任何重新加入；继续通信必须创建具有全新创世摘要的新房间。

### 10.2 移除通知格式与界限

房间绑定通知公钥承诺固定为：

- `removal_notice_hpke_key_commitment = SHA-256(TLS-Encode("nyarl-v1/removal-notice-hpke-key/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_genesis_hash, notification_hpke_public_key: opaque[32]))`
- `removal_notice_auth_key_commitment = SHA-256(TLS-Encode("nyarl-v1/removal-notice-auth-key/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_genesis_hash, notification_auth_public_key: opaque[32]))`

Joiner 打开房间绑定邀请后才计算并提交这两项承诺；创建者在 RoomGenesis 固定后计算。Add/创建事务必须逐字节验证实际 X25519/Ed25519 公钥的规范 32 字节编码与承诺，并原子写入成员槽。公钥不得跨房间或 incarnation 复用。目标外层成员承诺固定为 `target_room_member_id_commitment = SHA-256(TLS-Encode("nyarl-v1/removal-notice-member/v1", protocol_profile_id, room_genesis_hash, target_slot_id: u8, target_incarnation: u64, target_room_member_id: opaque[32]))`。

移除证明锚使用固定判别值 `Genesis=1`、`AdmissionAdd=2`、`CheckpointAck=3`。Genesis 只允许创建者当前 incarnation 且从未签署检查点时使用：`proof_anchor_checkpoint_hash=room_genesis_hash`、`proof_anchor_control_version=0`、`proof_anchor_control_hash=room_genesis_hash`。AdmissionAdd 只允许受邀成员尚未签署后续检查点时使用：checkpoint hash 必须全零，control version/hash 必须逐字节等于 Relay 持久 Add ControlRecord 和目标本机 `LocalAdmissionBindingCore` 的锚。CheckpointAck 必须选择目标当前 incarnation 已签署的最高 checkpoint index，checkpoint hash 及 control version/hash 必须等于该 EventCheckpointCore；Ack 在本机 replay base 持久化后才可发送，因此 Relay 不得降回较早锚。其他组合、跨 incarnation Ack、AdmissionAdd 回退 Genesis 或仅由 Relay 声称的新检查点均拒绝。

`proof_start_control_version` 必须精确等于检查溢出的 `proof_anchor_control_version + 1`，`proof_end_control_version` 必须等于 Remove 的最终控制版本。连续控制证明的规范 wire 先编码 `proof_entry_count: u16`，随后紧跟恰好该数量的自定界 `ControlProofEntry`，不得再把 count 上限写成 TLS 字节向量上限。每项依次包含 `control_version: u64`、`control_record_bytes: opaque<1..16384>`、`mls_commit_present: u8`、`mls_commit_bytes: opaque<0..524288>` 和 `control_relay_receipt_bytes: opaque<1..1024>`。count 必须在 `1..4096`，并精确等于检查溢出的 `proof_end_control_version - proof_start_control_version + 1`；各项 control version 从 start 严格逐一递增到 end，不得缺项、重复或尾随字节。presence 只能为 0 或 1，并且必须精确等于内嵌 ControlAction 的 `mls_commit_hash` 是否非零；为 0 时 Commit bytes 必须为空，为 1 时必须非空并按 `nyarl-v1/mls-commit-ref/v1` 公式与 action 精确相等。三类嵌套对象都必须解码后按规范重编码为原字节。

令 `canonical_control_proof_bytes` 为上述 count 与全部 entry 的连续规范编码，`proof_byte_length: u32` 为其精确字节数且不得超过 `MAX_REMOVAL_PROOF_BYTES = 100,663,296`。承诺固定为 `removal_control_proof_commitment = SHA-256(TLS-Encode("nyarl-v1/removal-control-proof/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_genesis_hash, proof_anchor_kind: u8, proof_anchor_checkpoint_hash: opaque[32], proof_anchor_control_version: u64, proof_anchor_control_hash: opaque[32], proof_start_control_version: u64, proof_end_control_version: u64, proof_entry_count: u16, proof_byte_length: u32, opaque<0..100663296>(canonical_control_proof_bytes)))`。终态通道按这些精确字节流式发送；客户端必须在解析或应用任何条目前先以有界临时文件完整校验长度、外层 count、内层 count 和承诺。

该证明的安全语义严格限于从本机锚开始的连续授权控制链。客户端逐项验证 expected/proposed control version、前序 control hash、ControlAction 哈希、全部成员授权、控制拥有的 membership/authorization/MLS/member-slot/owner/owner-deadline/dissolution/transport/config 字段转换、内嵌 ResultingRoomStateCore 的规范编码、ControlRecord 哈希和 ControlRelayReceipt；存在 Commit 时还必须从锚 MLS 状态顺序验证完整标准 MLS Commit、epoch 和动作语义。证明不携带也不重新验证普通 EventHeader、EventRelayReceipt、TargetDescriptor、逐目标投递、应用 ciphertext 或非 Commit `CanonicalControlPayload`，因此不得用它证明普通事件连续性、完整 activity deadline、投递结果或 Relay 未压制事件。ResultingRoomStateCore 中 `activity_deadline`、`final_room_event_seq`、`final_room_linearization_high_water` 及任何依赖缺失普通事件前缀的状态只能做语法/哈希链检查，目标不得据此更新期限、事件游标、检查点或形成 `RoomTerminal`；该证明只授权验证目标 incarnation 的 Remove 并触发本地 `MembershipTerminal`。非 Commit 控制在正常在线路径收到 ciphertext 时仍必须按第 9 节逐字段匹配 Action；终态证明中该 ciphertext 可以省略，因为已签名 ControlAction 是控制语义的权威对象。ActivityRecord 可验证其签名和与 Action 的绑定，但若缺少普通事件前缀，不得据此声称重算了完整活动期限。

证明最后一项必须是本 notice 的 Remove：其 `control_record_bytes`、`mls_commit_bytes` 和 `control_relay_receipt_bytes` 必须分别与 `RemovalNoticePlaintext` 中重复携带的三个对象逐字节相等；其 action hash、最终 control version、record/Commit hash 必须等于外层 core，Remove action body 的目标三元组、两项通知承诺和 `notice_id` 必须等于同一活动槽/core。任一不一致均在本地销毁前拒绝，禁止把两条分别有效的控制链和 notice 拼接。

`RemovalNoticePlaintext` 的确定性 TLS 字段依次为 `protocol_profile_id`、`relay_instance_id`、`relay_identity_hash`、`room_id`、`room_genesis_hash`、从活动槽复制的目标 `slot_id: u8/incarnation: u64/room_member_id: opaque[32]`、两把实际通知公钥及各自承诺、`notice_id: opaque[32]`、完整 `ControlRecord`、完整 MLS Remove Commit 规范字节、完整 `ControlRelayReceipt`、`proof_anchor_kind: u8`、`proof_anchor_checkpoint_hash: opaque[32]`、`proof_anchor_control_version: u64`、`proof_anchor_control_hash: opaque[32]`、`proof_start_control_version: u64`、`proof_end_control_version: u64`、`proof_entry_count: u16`、`proof_byte_length: u32`、`removal_control_proof_commitment: opaque[32]`、`expires_at: u64` 和固定 `retirement_action: u8`。`retirement_action=1` 表示 `RetireIncarnation`，其他值非法。ControlRecord 内已包含完整 ControlAction、authorization count/vector、ActivityRecord 和 ResultingRoomStateCore，不得在 plaintext 中再携带第二份可能不一致的副本。notice plaintext 最多 1 MiB，单个 ControlAction/ControlRecord 最多 16 KiB，单个 MLS Commit 最多 512 KiB；超限必须在改变 ACL 前失败，不能截断。

HPKE `info = TLS-Encode("nyarl-v1/removal-notice-envelope/v1", purpose: u8=1, protocol_profile_id, relay_instance_id, relay_identity_hash, room_id, room_genesis_hash, target_slot_id, target_incarnation, target_room_member_id_commitment, notice_id, control_action_hash)`。AAD 固定为 `TLS-Encode("nyarl-v1/removal-notice-envelope/v1", purpose: u8=2, protocol_profile_id, relay_instance_id, relay_identity_hash, room_id, room_genesis_hash, target_slot_id, target_incarnation, target_room_member_id_commitment, removal_notice_hpke_key_commitment, removal_notice_auth_key_commitment, notice_id, control_action_hash, final_control_version, control_record_hash, mls_commit_hash, proof_anchor_kind, proof_anchor_checkpoint_hash, proof_anchor_control_version, proof_anchor_control_hash, proof_start_control_version, proof_end_control_version, proof_entry_count, proof_byte_length, removal_control_proof_commitment, expires_at)`；purpose 的其他值非法。所有 target/key 字段必须逐字节来自 Remove 线性化前的同一个活动成员槽。RFC 9180 X25519 `hpke_enc` 固定 32 字节，ciphertext 最多 1 MiB。

`removal_notice_ciphertext_commitment = SHA-256(TLS-Encode("nyarl-v1/removal-notice-ciphertext/v1", protocol_profile_id, relay_instance_id, room_genesis_hash, target_slot_id, target_incarnation, target_room_member_id_commitment, notice_id, hpke_enc: opaque[32], ciphertext: opaque<0..1048576>))`。不可变 `RemovalNoticeCore` 的确定性 TLS 字段依次为 `protocol_profile_id: opaque[32]`、`relay_instance_id: opaque[32]`、`relay_identity_hash: opaque[32]`、`room_id: opaque[32]`、`room_genesis_hash: opaque[32]`、`target_slot_id: u8`、`target_incarnation: u64`、`target_room_member_id_commitment: opaque[32]`、从活动槽复制的 `notification_hpke_public_key: opaque[32]`、`removal_notice_hpke_key_commitment: opaque[32]`、`notification_auth_public_key: opaque[32]`、`removal_notice_auth_key_commitment: opaque[32]`、`notice_id: opaque[32]`、`control_action_hash: opaque[32]`、`final_control_version: u64`、`control_record_hash: opaque[32]`、`mls_commit_hash: opaque[32]`、完整 `ControlRelayReceipt`、`proof_anchor_kind: u8`、`proof_anchor_checkpoint_hash: opaque[32]`、`proof_anchor_control_version: u64`、`proof_anchor_control_hash: opaque[32]`、`proof_start_control_version: u64`、`proof_end_control_version: u64`、`proof_entry_count: u16`、`proof_byte_length: u32`、`removal_control_proof_commitment: opaque[32]`、`removal_notice_ciphertext_commitment: opaque[32]` 和 `expires_at: u64`。

`removal_notice_hash = SHA-256(TLS-Encode("nyarl-v1/removal-notice-row/v1", RemovalNoticeCore))`。Relay 稳定身份签署 `TLS-Encode("nyarl-v1/removal-notice-relay-signature/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_genesis_hash, removal_notice_hash)`。`RemovalNoticeRow` 依次存储 core、`relay_signature: opaque[64]`、`hpke_enc: opaque[32]`、ciphertext、以 proof commitment 为键的共享只读证明引用和可变状态 `Pending=1/Acknowledged=2/Expired=3`；状态和物理引用不进入不可变哈希，引用解析出的字节必须重新满足 core 承诺。Relay 可在不返回给网络的受保护索引中保存原始 `room_member_id` 作为 lookup，但每次使用都必须按 core 重新计算 target commitment，且索引值不得影响任何签名或允许替换 core。对外层不得返回显示名、长期身份、原始 member ID 或明文移除原因。

`RemovalFinalizeProbe` 由旧 notification auth 私钥签署 `TLS-Encode("nyarl-v1/removal-notice-auth/v1", purpose: u8=1, protocol_profile_id, relay_instance_id, relay_identity_hash, room_genesis_hash, target_slot_id, target_incarnation, target_room_member_id, removal_notice_auth_key_commitment, server_nonce: opaque[32], tls_exporter: opaque[32])`。Relay 必须先验证签名公钥的房间承诺，再以 `(room_genesis_hash, slot_id, incarnation, target_room_member_id_commitment, removal_notice_auth_key_commitment)` 查找恰好一个未过期 row；零项、多项、承诺不等或状态非法都使用同一失败形态。成功响应只返回该 row、其共享证明和新的固定响应 nonce，不允许客户端选择 notice ID/hash。

客户端验证并解密响应后，在不可逆本地候选转换前生成并随候选保存 `TLS-Encode("nyarl-v1/removal-notice-ack/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_genesis_hash, target_slot_id, target_incarnation, target_room_member_id, removal_notice_hash)` 的通知认证密钥签名，转换线性化后只发送已保存的原签名；不得为了 Ack 保留通知私钥。`nyarl-v1/removal-notice-auth/v1` 的 purpose 其他值非法，notice hash 首次只出现在 Relay 已返回并签名的 row 和后续 Ack 中，不得作为取得该 row 的前置条件。

终态通道从上述唯一锚流式附带到 Remove 的完整连续授权控制链证明，最多 4,096 条控制记录和 96 MiB 规范编码；不得为每个 notice 复制整条控制链，也不得以目标未签名的新检查点跳过控制历史。第 15 节的普通 64 MiB 证明预算和独立 32 MiB 安全字节分区只按该缩减控制证明的实际规范字节计费，并保证任何可达安全 Remove 可完成控制链验证；它不为普通事件、期限重算或 payload 提供 96 MiB 保证。证明范围在 notice Ack、到期或房间销毁前不得裁剪；达到普通预算时必须拒绝普通控制操作，而不能要求离线目标先确认检查点或让其恢复普通同步权限。

## 十一、消息与固定长度档位

### 11.1 内容容器

文本和控制内容在 MLS 加密前填充到以下固定明文容器档位之一：

- 2 KiB
- 8 KiB
- 32 KiB
- 128 KiB
- 512 KiB

容器内部加密字段记录真实长度；其余空间使用系统 CSPRNG 随机填充。单条文本按 UTF-8 编码后硬上限 64 KiB，因此最多进入 128 KiB 档位。超过 512 KiB 的非文件控制对象拒绝并要求拆分为协议定义的多个对象，不得任意分片。

首版不发送持续掩护流量，也不人为延迟真实消息。Relay 可以观察档位、在线状态和发生时间。

### 11.2 不可变事件与逐目标投递行

Relay 在房间锁内接受业务操作前必须先执行期限判定。没有 `ActivityRecord` 时固定 `candidate_linearized_at = max(room_linearization_high_water, relay_effective_now)`；携带有效 `ActivityRecord` 时固定 `candidate_linearized_at = max(room_linearization_high_water, relay_effective_now, ActivityRecord.issued_at)`。成员可控的签发时间只能在通过 10 分钟未来偏差检查后推进本房间顺序，绝不得影响其他房间或可信 UTC。一个操作同时产生 EventHeader 和 ControlRecord 时，两者必须使用同一个 `candidate_linearized_at`。

Relay 必须在同一房间 CAS 中写入不可变 `EventHeader`、规范排序的 `TargetDescriptor` 列表、每个目标的 `TargetDeliveryRow`、可选 ControlRecord 和全部对应收据，并原子设置 `linearized_at = candidate_linearized_at`、`room_linearization_high_water = candidate_linearized_at`。该高水位不得跨房间共享，不得从其他房间、可疑 UTC 或未接受的成员签发时间初始化或推进。字段缺失、降低、溢出，或低于本房间任一保留事件、控制记录或最终检查点的 `linearized_at` 时进入 `IntegrityFailed`。它不要求逐事件 NV Extend，不提供可信 UTC，也不提供恶意 Relay 下的防分叉保证。由于有效活动还必须满足下面的旧期限 CAS，任何先前已接受活动的截止都不晚于该房间后来活动的 `linearized_at + 30 天`。

外层事件类别只允许协议固定的粗粒度 `Application`、`ControlBarrier` 和 `FileState`，用于顺序与授权。正文子类型、文本语义、文件名和不必要的操作细节留在 MLS 或文件元数据密文中，不得借事件头扩展 Relay 元数据。

外层类别在线编码固定 `Application=1`、`ControlBarrier=2`、`FileState=3`，零值和未知值非法。`EventHeaderCore` 的确定性 TLS 字段依次为 `protocol_profile_id: opaque[32]`、`relay_instance_id: opaque[32]`、`relay_identity_hash: opaque[32]`、`room_id: opaque[32]`、`room_genesis_hash: opaque[32]`、`room_event_seq: u64`、`prev_event_hash: opaque[32]`、`outer_event_category: u8`、`operation_id: opaque[32]`、发送者 `slot_id: u8/incarnation: u64/room_member_id: opaque[32]`、`membership_version: u64`、`authorization_version: u64`、`control_version: u64`、`mls_epoch: u64`、`target_descriptor_list_digest: opaque[32]`、`activity_record_present: u8`、存在时的完整 `ActivityRecord`、`control_record_present: u8`、存在时的 `control_record_hash: opaque[32]`、`sender_issued_at: u64`、`linearized_at: u64` 和 `delivery_deadline: u64`。两个 presence 只能为 0 或 1，缺省时不得携带尾随对象；`ControlBarrier` 必须携带 control record，其他类别不得携带。ControlBarrier 的 sender time 必须等于内嵌 `ControlAction.issued_at`；存在 ActivityRecord 时还必须等于其 issued_at；其他类别必须等于对应端到端发送对象的认证 issued_at。存在目标时 delivery deadline 必须精确等于检查溢出的 `linearized_at + 2,592,000,000` 毫秒，规范空目标列表时必须为 0。

`event_hash = SHA-256(TLS-Encode("nyarl-v1/event-header/v1", EventHeaderCore))`。`EventRelayReceipt` 依次包含固定 `receipt_kind: u8=2`、`protocol_profile_id`、`relay_instance_id`、`relay_identity_hash`、`room_genesis_hash`、`operation_id`、`room_event_seq: u64`、`prev_event_hash: opaque[32]`、`event_hash: opaque[32]`、`linearized_at: u64` 和 `relay_signature: opaque[64]`；稳定 Relay 身份签署前述字段但不含签名的 `TLS-Encode("nyarl-v1/relay-receipt/v1", ...)`。`receipt_kind` 只允许 Control=1、Event=2、RoomCreate=3；三类不得互换、改写或用同一签名字节跨类型验证。

`TargetDescriptor` 的确定性 TLS 字段顺序固定为 `slot_id: u8`、`incarnation: u64`、`room_member_id: opaque[32]`、`payload_commitment: opaque[32]`、`length_bucket: u8`。长度档位在线值固定为 `2KiB=1`、`8KiB=2`、`32KiB=3`、`128KiB=4`、`512KiB=5`，零值和未知值非法。列表规范编码先写 `target_count: u8`，再紧跟恰好该数量的 descriptor；count 只能为 `0..32`，元素按 `(slot_id, incarnation, room_member_id)` 的无符号词典序排序且不得重复，空列表只编码 count=0。`target_descriptor_list_digest = SHA-256(TLS-Encode("nyarl-v1/target-descriptor-list/v1", target_count, exactly target_count TargetDescriptor))`。发送者描述符同样绑定其当前三元组。EventRelayReceipt 的时间约束合规 Relay 的期限 CAS，但对客户端只证明所收到分支中的声明，不能把恶意 Relay 变成可信时间源。

只有精确类别 `TextCommitted=1 | FileAvailable=2 | MemberOrConfigChanged=3 | KeepRoom=4` 可以携带 `ActivityRecord`，在线编码为 `u8`，零值和其他值非法。记录由当前发送者的房间认证密钥签署规范 transcript：`TLS-Encode("nyarl-v1/activity-record/v1", protocol_profile_id, room_genesis_hash, operation_id, activity_kind, sender_slot_id, sender_incarnation, sender_room_member_id, membership_version, control_version, mls_epoch, subject_id, subject_commitment, target_descriptor_list_digest, issued_at, proposed_activity_deadline)`；`subject_id`、`subject_commitment` 和 `target_descriptor_list_digest` 均固定 32 字节，两个时间字段为 `u64` 毫秒，签名为固定 64 字节 Ed25519。`proposed_activity_deadline` 必须精确等于检查溢出的 `issued_at + 2,592,000,000` 毫秒。

`CanonicalActivitySubject` 不含可选字段、实现标签或尾随字节，所有成员字段均为固定 `opaque[32]`，映射如下：

- `TextCommitted=1`：`subject_id = message_id`；subject 依次为 `message_id, target_descriptor_list_digest`。
- `FileAvailable=2`：`subject_id = file_id`；subject 依次为 `file_id, upload_id, file_recipient_set_digest, encrypted_manifest_commitment`。ActivityRecord transcript 已另行绑定同一 `target_descriptor_list_digest`；目标描述符的 payload commitment 必须承诺对应规范加密 `FileAvailable` envelope。所有成员可从公开承诺验证活动语义，不需要打开文件密钥或 manifest。
- `MemberOrConfigChanged=3`：`subject_id = control_action_hash`；subject 依次为 `control_action_hash, target_descriptor_list_digest`。不得绑定 Relay 提交后才产生的 ControlRecord 哈希。
- `KeepRoom=4`：`subject_id = control_action_hash`；subject 依次为 `control_action_hash, target_descriptor_list_digest`，外层 kind 提供用途分离，不得另用实现自选正文编码。

`subject_commitment = SHA-256(TLS-Encode("nyarl-v1/activity-subject/v1", uint8(activity_kind), CanonicalActivitySubject))`。任何 subject ID、字段顺序、目标摘要、ControlAction 哈希或 EventHeader 绑定不一致均拒绝；不得使用明文、明文哈希、文件名或可变 Relay 字段。

Relay 只能在同一房间 CAS 中验证签名、当前成员三元组、权限、版本、对象状态、未来偏差、operation 幂等性及全部承诺匹配，并同时满足 `relay_effective_now < old_activity_deadline`、`candidate_linearized_at < old_activity_deadline`、`issued_at < old_activity_deadline` 和 `proposed_activity_deadline > old_activity_deadline`，随后才可接受 `ActivityRecord`，并原子提交事件、原旧期限、唯一新期限和新的 `room_linearization_high_water`。任一条件失败均不得刷新期限。`KeepRoom` 还必须至少延长 24 小时；`FileAvailable` 记录只能与 `Uploading -> Available` 原子转换一起接受；控制活动只能与内嵌相同 ControlAction 的 ControlRecord 一起接受。任何其他事件必须使用空记录且不得改变 `activity_deadline`。恶意 Relay 可以压制有效记录，但不能为不存在的成员活动伪造签名；合法成员本来就可通过 `KeepRoom` 延长房间，因此其签署无内容活动造成的续期不扩大权限。

`target_payload_bytes` 固定为发送者首次网络写入前已经持久化、供该目标最终验证和保存的规范端到端 payload envelope 完整字节。对应用消息是规范 MLS ciphertext；对 MLS Commit 控制屏障只允许第 9 节步骤 1 已生成且不含任何 Nyarl 后续控制对象的规范 MLS Commit wire；对非 Commit 控制屏障是加密第 9 节 `CanonicalControlPayload` 的规范 MLS PrivateMessage；对文件状态是规范加密文件状态 envelope。它包含协议自身的密文、认证标签和填充，但排除 TLS/QUIC 帧、Relay 数据库字段、ControlAction/授权/ActivityRecord/最终 ControlRecord、Relay 收据和其他可变传输封装。`payload_commitment = SHA-256(TLS-Encode("nyarl-v1/target-payload-commitment/v1", protocol_profile_id, room_genesis_hash, operation_id, outer_event_category, target_slot_id, target_incarnation, target_room_member_id, length_bucket, opaque<0..2^32-1>(target_payload_bytes)))`；Relay 后续把该 commitment 绑定进唯一 `room_event_seq` 的 EventHeader。不得承诺明文、明文哈希、解密后的真实长度或会在重试时改变的封装；同一目标的重试必须逐字节复用这份 payload 和 commitment。

`room_event_seq` 一经分配永不复用。事件头、目标集合、payload commitment、截止时间和前序哈希均不可修改。密文、Ack 或投递状态被清理时，不得重写事件头，也不得在原序号创建 `Gap`、`Expired` 或其他替代事件。

### 11.3 投递状态闭包

逐目标状态机固定为：

`Pending -> Stored | Rejected | Expired | Removed`

四个右侧状态均为不可逆终态，终态之间不得转换：

- `Stored` 只由目标成员签署的有效 `StoredAck` 产生。
- `Rejected` 只由目标成员签署的有效 `RejectedAck` 产生。
- `Expired` 只在事件头固定截止时间到达后产生；客户端必须以自身保守时间验证，Relay 的提前声明不具安全意义。
- `Removed` 只由覆盖该目标的有效 Remove/Leave 控制记录产生；被移除目标不再阻塞密文或元数据清理。

发送端聚合状态由逐目标行推导，不单独维护可漂移的权威值：存在 `Pending` 时为 `RelayAccepted/PartiallyResolved`；全部目标均为 `Stored` 时才是 `Delivered`；无 `Pending` 且至少存在一个 `Rejected/Expired/Removed` 时为 `CompletedWithGaps`。后者必须明确显示缺口，不得显示为已安全投递。

`StoredAck` 和 `RejectedAck` 必须由目标房间认证密钥签署，并精确绑定 Profile、Relay/房间创世、事件序号、`event_hash`、目标 `slot_id/incarnation/member_id`、目标 payload commitment、MLS epoch、成员版本、控制检查点和 Ack 类型。`RejectedAck` 还必须绑定固定枚举错误码，不得包含自由文本。

`StoredAck` 签名 transcript 固定为 `TLS-Encode("nyarl-v1/stored-ack/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_genesis_hash, room_event_seq: u64, event_hash: opaque[32], target_slot_id: u8, target_incarnation: u64, target_room_member_id: opaque[32], payload_commitment: opaque[32], mls_epoch: u64, membership_version: u64, control_version: u64, control_checkpoint_hash: opaque[32])`。`RejectedAck` 使用完全相同顺序并在末尾追加 `rejection_code: u16`，签名 transcript 标签改为 `nyarl-v1/rejected-ack/v1`。两种 Ack wire 都在 transcript 字段后追加固定 64 字节房间认证签名；未知错误码、目标三元组不是当前事件目标、checkpoint 低于应用该事件所需控制版本或任一字段不匹配都拒绝。

只有事件链、目标描述符、payload commitment 和 MLS 认证均已成功，且解密后的业务载荷违反确定性编码或业务约束时，才允许 `RejectedAck`。payload commitment 不匹配、Relay 头错误、MLS 解密或认证失败、epoch/控制状态不匹配、同一 ID 不同内容及控制事件验证失败均不得签发任何 Ack，必须按安全失败处理。重复收到已经持久化的同一 payload 时重发原 `StoredAck`。

逐目标行进入任一终态后立即删除其密文引用；共享密文仅在不存在任何 `Pending` 引用后删除。终态证据保留到安全检查点裁剪。本地未被 Relay 接受的 outbox 最长保留 30 天；重试不延长期限。

任何 MLS 文本或控制发送在第一次网络写入前，必须把 `operation_id`、步骤 1 的完整 MLS wire、每目标 payload commitment、发送后 MLS 状态和 outbox 状态放入同一候选特定硬件锚定事务；控制操作随后形成的 Action/授权/ActivityRecord 也必须在首个网络字节前加入同一候选，不能回写或重新生成既有 ciphertext。持久化或锚推进失败时不得发送任何字节；响应丢失或重连只可重发原 wire 和原控制对象。内容、AAD、目标集合、MLS epoch 或成员/控制版本改变时必须中止原操作，使用新的 operation/message ID 在新状态下重新排队，不能在已经消费 sender generation 后再次加密同一操作。

### 11.4 顺序与控制屏障

事件头必须严格按 `room_event_seq` 连续验证；仅 payload 处理允许乱序。所有 `ControlRecord`、MLS Commit、成员/权限/房间状态变化及文件授权删除均为 `ControlBarrier`。

同一控制屏障区间内，仅当事件具有完全相同的 MLS epoch、`membership_version` 和 `control_version` 时，应用 payload 才可在已验证事件头之后有界乱序处理。首版固定最多领先连续投递高水位 256 个事件，且每房间乱序密文最多 64 MiB；超过任一限制的 payload 不持久化、不 Ack，先请求较低序号。

客户端不得越过未应用的控制屏障。应用屏障前，必须已经连续验证至该事件头并应用所有更早控制记录，但不得让被 Relay 压住的普通 payload 阻塞 Remove、Destroy、期限或其他控制状态推进。前一屏障区间仍为 `Pending` 的 payload 保持绑定旧 epoch；客户端最多保留 32 个过去 MLS epoch 且不超过原 30 天投递期限，超过任一界限后不再为该 payload 保留解密状态并等待其目标行按到期或移除终结。屏障之后的应用消息必须等待屏障原子验证、合并和持久化完成。

### 11.5 高水位、缺口、检查点与裁剪

每个成员分别维护 `verified_header_high_water`、`resolved_delivery_high_water`、`applied_control_version` 和 `finalized_checkpoint_count`；count=0 表示尚无最终检查点，count=n 表示最高最终 index 为 n-1，从而不复用 index 0。临时缺失的事件头是 `HeaderHole`，不是投递缺口；它不得被跳过或转换成 tombstone。

投递缺口只表示目标行以 `Rejected/Expired/Removed` 结束。未检查点范围内按成员保存规范排序、不重叠的 `GapInterval`；每项绑定序号范围、终态原因和对各事件 `(seq,event_hash,payload_commitment,state,evidence_hash)` 的顺序累加器。相邻同原因区间可以合并，但不得丢失累加器承诺。每 4096 个事件形成一个固定检查点段；区间碎片超过 256 项时改用该段固定大小的 3-bit-per-sequence 结果向量，不允许无界列表。

本节所有“顺序累加器”统一使用以下不可协商的 SHA-256 域分离哈希链，不得替换成 XOR、加法、可交换集合哈希或实现自选 Merkle 规则。每种链固定一对 ASCII `empty_domain`/`step_domain` 和规范 `context`。设元素序列为 `E[0..n-1]`，则 `H[0] = SHA-256(TLS-Encode(empty_domain, protocol_profile_id, room_genesis_hash, segment_index, segment_start_seq, segment_end_seq, opaque<0..2^16-1>(context)))`，`H[i+1] = SHA-256(TLS-Encode(step_domain, H[i], uint32(i), opaque<0..2^32-1>(E[i])))`，最终值为 `H[n]`。所有整数使用 TLS 网络字节序，所有变长字段使用 TLS 长度前缀，域标签必须以 `/v1` 结尾。

`room_event_seq` 在创世为 0，第一个事件为 1；普通 `EventCheckpoint` 段 `k` 只能在完整覆盖 `[4096*k + 1, 4096*(k+1)]` 后形成，`checkpoint_index=k`，不得为同一 index 形成较短、重叠或按重启重新切分的段。未满 4096 个事件时不形成普通检查点；房间终止仍由 TerminalCore 的最终 event/control 字段覆盖尾段，不伪造部分 EventCheckpoint。事件头链使用 `nyarl-v1/checkpoint/event-headers-empty/v1` 和 `nyarl-v1/checkpoint/event-headers-step/v1`、空 context，恰好 4096 个元素按序号递增编码为 `TLS-Encode(room_event_seq, event_hash)`。投递终态链使用 `nyarl-v1/checkpoint/delivery-results-empty/v1` 和 `nyarl-v1/checkpoint/delivery-results-step/v1`、空 context，元素按 `(room_event_seq, slot_id, incarnation, room_member_id)` 词典序编码为 `TLS-Encode(room_event_seq, slot_id, incarnation, room_member_id, event_hash, payload_commitment, uint8(terminal_state), evidence_hash)`。`GapInterval` 使用相同元素编码和顺序、域 `nyarl-v1/checkpoint/gap-results-empty/v1`/`nyarl-v1/checkpoint/gap-results-step/v1`，context 固定为 `TLS-Encode(slot_id, incarnation, room_member_id, uint8(terminal_state))`。

文件状态链不是当前文件全集或可由 Welcome 继承的认证映射，而只覆盖该检查点范围内已经由事件链认证的文件状态转换。允许 `Available=1` 和 `DeletedTombstone=2`；元素按 `(room_event_seq, file_id, upload_id)` 排序，编码为 `TLS-Encode(room_event_seq: u64, event_hash: opaque[32], file_id: opaque[32], upload_id: opaque[32], file_state: u8, membership_version: u64, file_recipient_set_digest: opaque[32], target_descriptor_list_digest: opaque[32], encrypted_manifest_commitment: opaque[32], state_time: u64, expires_at: u64, deletion_tombstone_hash: opaque[32])`。Available 必须对应同序号 `FileState` EventHeader 和其 `FileAvailable` ActivityRecord，所有 commitment 必须逐字段相等，`state_time=EventHeader.linearized_at`、`expires_at=checked(state_time + 2,592,000,000)`，tombstone hash 必须全零。DeletedTombstone 必须对应同序号的文件授权删除 ControlBarrier；字段必须逐字节来自其 ControlAction body 所引用的原 Available 记录，`state_time=ControlRecord.linearized_at`，保持原 manifest commitment/原 expires_at，且 tombstone hash 必须按第 12.8 节公式重算。自然到期不创建伪事件或第三种链状态；其逻辑失效由已认证 `expires_at` 确定。同一 file/upload 可以先 Available 后 Delete，但同一 `(seq,file,upload)` 不得重复，逆序、未知状态、缺少对应事件或第 12 节状态机不允许的转换均拒绝。该链使用 `nyarl-v1/checkpoint/file-state-empty/v1`/`nyarl-v1/checkpoint/file-state-step/v1` 和空 context；没有文件转换时使用规范 empty 值。

`MemberCheckpointState` 的确定性 TLS 字段依次为范围末端活动成员 `slot_id: u8/incarnation: u64/room_member_id: opaque[32]`、`visible_range_start: u64`、`verified_header_high_water: u64`、`resolved_delivery_high_water: u64`、`applied_control_version: u64`、`finalized_checkpoint_count: u64`、`rejected_gap_hash: opaque[32]`、`expired_gap_hash: opaque[32]` 和 `removed_gap_hash: opaque[32]`。三项 gap hash 分别使用本节 gap 链及对应固定 terminal-state context 计算；没有条目时使用其规范 empty 值。成员项按三元组排序且不重复，必须与范围末端 MemberSlotTable 的活动集合精确一致。`visible_range_start` 对创建者为 range start，对中途加入者为 `max(range_start, LocalAdmissionBindingCore.first_visible_room_event_seq)`；verified/resolved high-water 必须在该可见范围内，applied control version 不得超过范围末端 control version，`finalized_checkpoint_count` 不得超过当前 `checkpoint_index`。

`EventCheckpointCore` 的确定性 TLS 字段依次为 `protocol_profile_id: opaque[32]`、`relay_instance_id: opaque[32]`、`relay_identity_hash: opaque[32]`、`room_id: opaque[32]`、`room_genesis_hash: opaque[32]`、`checkpoint_index: u64`、`range_start: u64`、`range_end: u64`、`previous_checkpoint_hash: opaque[32]`、`range_end_event_hash: opaque[32]`、`event_header_count: u16`、`delivery_result_count: u32`、`file_state_event_count: u16`、`event_headers_accumulator: opaque[32]`、`delivery_results_accumulator: opaque[32]`、`file_state_event_accumulator: opaque[32]`、`final_control_version: u64`、`final_control_hash: opaque[32]`、完整范围末端 `ResultingRoomStateCore`、`current_room_state_hash: opaque[32]`、`last_activity_event_hash: opaque[32]`、`last_owner_control_hash: opaque[32]`、`last_dissolution_control_hash_present: u8`、`last_dissolution_control_hash: opaque[32]`、`member_state_count: u8`，随后恰好该数量的 `MemberCheckpointState`。event count 必须为 4096，delivery count 必须等于该范围全部 TargetDescriptor 数量之和且不超过 131,072，file count 必须等于对应状态转换事件数且不超过 4096，member count 必须在 `1..32` 并等于范围末端活动成员数；任何 count 与实际规范输入不等都拒绝。

`checkpoint_hash = SHA-256(TLS-Encode("nyarl-v1/event-checkpoint/v1", EventCheckpointCore))`。`EventCheckpoint` wire 在 core 后追加 `relay_signature: opaque[64]`，稳定 Relay 身份签署 `TLS-Encode("nyarl-v1/checkpoint-relay-signature/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_genesis_hash, checkpoint_hash)`。index 0 的 previous hash 固定为 room genesis hash；后续 index 必须严格加一并引用前一个 checkpoint hash。范围内每个目标行必须已经进入唯一终态后才可形成这份不可变 checkpoint；Pending 快照不得签名或稍后改写。`final_control_version` 必须等于内嵌 range-end state 的 control version；范围末端尚无控制记录时固定 version=0/hash=`room_genesis_hash`，否则 hash 必须是末端之前最近 ControlRecord。`current_room_state_hash` 必须按内嵌完整 `ResultingRoomStateCore` 重新计算；该 core 是重放到 `range_end` 紧后得到的新快照，`final_room_event_seq=range_end`、`final_room_linearization_high_water` 必须等于 range-end EventHeader 的 linearized_at。它只有在范围末端恰好是相同 ControlBarrier 时才会等于该 ControlRecord 的 resulting hash，普通事件之后不得复用旧 control state hash。

`last_dissolution_control_hash_present` 只能为 0 或 1；为 0 只表示该分支从未出现解散发起或取消，hash 必须全零。发起后再取消时 room state 的 dissolution deadline presence 为 0/deadline 为 0，但 last-control presence 仍必须为 1并指向取消记录。last activity/owner/dissolution 指针必须分别指向导致 range-end deadline/owner state/最后解散状态的已验证事件或控制记录；创世哨兵只允许 `last_activity_event_hash=last_owner_control_hash=room_genesis_hash`，不得由 Relay 任意选择。

滚动检查点累加器初值为 `SHA-256(TLS-Encode("nyarl-v1/checkpoint/rolling-empty/v1", protocol_profile_id, room_genesis_hash))`；每个最终检查点按 `checkpoint_index` 递增更新为 `SHA-256(TLS-Encode("nyarl-v1/checkpoint/rolling-step/v1", previous_rolling, checkpoint_index, range_start, range_end, checkpoint_hash))`。段边界、空值、元素编码、排序和滚动值必须进入跨实现测试向量；任何一项不匹配都视为协议错误而不是兼容差异。

成员只可在验证并持久化自身可见范围和该范围末端 replay base 后签署 `CheckpointAck`，且签名精确绑定检查点哈希和其证明的起止序号。加入中途的成员从自身已验证 Add ControlBarrier 开始证明可见后缀，不验证或取得加入前历史；同一 checkpoint 的更早前缀必须由当时可见该前缀的其他成员确认。成员后续被有效 Remove/Leave 时，该控制记录可替代其尚缺的检查点确认。

`CheckpointAck` 签名 transcript 固定为 `TLS-Encode("nyarl-v1/checkpoint-ack/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_genesis_hash, checkpoint_index: u64, checkpoint_hash: opaque[32], checkpoint_range_start: u64, checkpoint_range_end: u64, visible_range_start: u64, visible_range_end: u64, signer_slot_id: u8, signer_incarnation: u64, signer_room_member_id: opaque[32], applied_control_version: u64)`，wire 在末尾追加 `signature: opaque[64]`。可见范围必须是检查点范围的非空连续子区间；创建者必须覆盖整个范围，中途加入成员的 start 必须等于 `max(range_start, Add ControlBarrier room_event_seq)`，end 必须等于检查点范围末端。签名、三元组、控制版本或范围不一致时不得计入 Finalized 条件；Ack 发送前必须已经用候选特定硬件转换把该 checkpoint 的完整 replay base 替换为当前移除证明锚。

只有相关成员均已确认其可见范围，或已经由后续有效 Remove/Leave 覆盖后，检查点才为 `Finalized`。Relay 只能裁剪被最终检查点覆盖的连续前缀，不得裁剪中间区间。检查点、Ack、GapInterval 和投递状态不占用也不复用 `room_event_seq`。

同一前序检查点或同一范围出现不同检查点哈希，或客户端被要求对同一范围签署第二个不同检查点时，必须进入 `ForkDetected`。Relay 签名本身不足以使检查点可信；检查点只压缩已经验证的分支，不提供恶意 Relay 下的全局共识。

最终检查点后可删除普通事件头、逐目标终态行和 Ack 原文，只保留最近两个 Finalized EventCheckpoint、最后事件哈希及滚动检查点累加器。控制记录不适用 30 天 TTL；完整控制记录只能在更晚的 Finalized EventCheckpoint 已承诺其控制后状态并满足成员确认条件后裁剪，且始终保留最近两个覆盖控制版本的 Finalized EventCheckpoint 及其后的全部控制记录。文件删除 tombstone 采用相同规则，不得仅按时间删除。

## 十二、文件协议

### 12.1 固定参数

- 单文件协议硬上限：1 TiB。
- Relay 默认单文件上限：100 GiB，可配置但不得超过协议上限。
- 固定明文分块：4 MiB。
- 最大块数：262,144。
- 长度字段：`u64`；块索引：`u32`。
- 每次上传使用新的随机文件 ID、上传 ID、256 位文件主密钥和 32 位随机 nonce 前缀。

文件密钥层次固定为：

- `file_prk = HKDF-Extract(SHA-256(TLS-Encode("nyarl-v1/file/salt/v1", room_id, file_id, upload_id)), file_master_key)`
- `chunk_key = HKDF-Expand(file_prk, "nyarl-v1/file/chunk-key/v1", 32)`
- `manifest_key = HKDF-Expand(file_prk, "nyarl-v1/file/manifest-key/v1", 32)`
- `integrity_key = HKDF-Expand(file_prk, "nyarl-v1/file/integrity-key/v1", 32)`

文件加密前先固定 `recipient_count: u8` 和恰好该数量的 `FileRecipient`；每项只含活动成员 `slot_id: u8/incarnation: u64/room_member_id: opaque[32]`，按三元组无符号词典序排列且不重复，count 必须在 `1..32`。首版房间文件是群组内容，recipient 集合必须与该 `membership_version` 的完整活动 MemberSlot 集合精确相等，不能选择子集或加入非活动三元组。`file_recipient_set_digest = SHA-256(TLS-Encode("nyarl-v1/file/recipient-set/v1", protocol_profile_id, room_genesis_hash, membership_version: u64, recipient_count, exactly recipient_count FileRecipient))`。它不含随后才生成的 ciphertext、payload commitment 或 `target_descriptor_list_digest`，从而不存在摘要自引用；成员版本变化后不得复用。

每个 AES-256-GCM-SIV 文件块的 96 位 nonce 精确编码为 `[upload_nonce_prefix:4][chunk_index_be:8]`。`chunk_index` 从 0 开始且必须小于 `total_chunk_count`。`chunk_aad = TLS-Encode("nyarl-v1/file/chunk-aad/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_id, room_genesis_hash, file_id, upload_id, uploader_slot_id: u8, uploader_incarnation: u64, uploader_room_member_id: opaque[32], membership_version: u64, file_recipient_set_digest: opaque[32], plaintext_length: u64, chunk_index: u32, total_chunk_count: u32)`；不得绑定后生成的 TargetDescriptor 摘要。非末块明文恰好是下一段 4 MiB 原文件字节；末块是剩余原文件字节后接一次生成的系统 CSPRNG padding，恰好补到 4 MiB，零字节文件则整块为 padding。padding、nonce 和密文只生成一次；首次网络写入前持久化完整密文和 hash，重试只复用原字节。

`EncryptedChunkWire` 的确定性 TLS 字段依次为 `chunk_schema: u16=1`、`file_id: opaque[32]`、`upload_id: opaque[32]`、`chunk_index: u32`、固定 `chunk_ciphertext: opaque[4194320]` 和 `chunk_ciphertext_hash: opaque[32]`；4,194,320 字节等于 4 MiB 明文加 16 字节 AES-GCM-SIV tag，完整 wire 固定为 `2 + 32 + 32 + 4 + 4,194,320 + 32 = 4,194,422` 字节。`chunk_ciphertext_hash = SHA-256(TLS-Encode("nyarl-v1/file/chunk-ciphertext/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_id, room_genesis_hash, file_id, upload_id, membership_version, file_recipient_set_digest, chunk_index, total_chunk_count, chunk_ciphertext: opaque[4194320]))`。Relay 必须使用上传初始化时持久化的成员版本、recipient digest 和总块数，在分配或写盘前检查固定 wire 长度、`chunk_index < total_chunk_count` 和 hash；接收者取得 manifest 后重建 nonce/AAD、验证 AEAD，再按 `plaintext_length` 丢弃且绝不展示最后块 padding。

manifest 使用独立 `manifest_key` 和 `SHA-256(TLS-Encode("nyarl-v1/file/manifest-nonce/v1", file_id, upload_id))` 的前 12 字节作为 nonce。

`file_content_mac = HMAC-SHA-256(integrity_key, TLS-Encode("nyarl-v1/file/content-integrity/v1", protocol_profile_id, room_genesis_hash, file_id, upload_id, plaintext_length: u64) || exact_unpadded_file_bytes)`，后半段必须以流式 HMAC 输入原文件字节，不能先载入内存或替换为无密钥明文摘要。`total_chunk_count = max(1, ceil(plaintext_length / 4,194,304))`，必须在 `1..262144`；零字节文件仍产生一个全填充块。

`FileManifestPlaintext` 的确定性 TLS 字段依次为 `manifest_plaintext_schema: u16=1`、`manifest_bucket: u8`、`upload_nonce_prefix: opaque[4]`、`total_chunk_count: u32`、`plaintext_length: u64`、`file_content_mac: opaque[32]`、规范 UTF-8 `display_file_name: opaque<1..4096>`、小写 ASCII `media_type: opaque<0..255>`、规范 UTF-8 `note: opaque<0..16384>` 和 CSPRNG `padding: opaque<0..32768>`。bucket 固定 `2KiB=1/8KiB=2/32KiB=3`；必须选择能容纳非 padding 字段的最小档位，并使整个 `FileManifestPlaintext` 规范编码长度恰好等于该档位。字符串必须拒绝非法 UTF-8、NUL 和平台路径分隔歧义；发送方本机原始路径绝不进入 wire。文件内容内嵌的 EXIF、文档属性等不做自动清除，属于用户选择发送的文件字节。

`EncryptedManifestWire` 的确定性 TLS 字段依次为 `manifest_schema: u16=1`、`protocol_profile_id: opaque[32]`、`relay_instance_id: opaque[32]`、`relay_identity_hash: opaque[32]`、`room_id: opaque[32]`、`room_genesis_hash: opaque[32]`、`file_id: opaque[32]`、`upload_id: opaque[32]`、上传者 `slot_id: u8/incarnation: u64/room_member_id: opaque[32]`、`membership_version: u64`、`file_recipient_set_digest: opaque[32]`、`total_chunk_count: u32`、`manifest_nonce: opaque[12]` 和 `manifest_ciphertext: opaque<2064..32784>`。nonce 必须逐字节等于上述派生值；AEAD AAD 是 wire 中 ciphertext 之前全部字段的规范编码。解密后 plaintext 档位、nonce prefix、块数、长度和 MAC 必须与外层总块数及实际块流逐字段一致，不包含 per-chunk 无界列表。`encrypted_manifest_commitment = SHA-256(TLS-Encode("nyarl-v1/file/manifest-commitment/v1", EncryptedManifestWire))`。wire、nonce、AAD、ciphertext 或 commitment 任一不一致均拒绝，完整 wire 不得超过 512 KiB。

`FileAvailableEnvelopePlaintext` 的确定性 TLS 字段依次为 `envelope_schema: u16=1`、`protocol_profile_id: opaque[32]`、`relay_instance_id: opaque[32]`、`relay_identity_hash: opaque[32]`、`room_id: opaque[32]`、`room_genesis_hash: opaque[32]`、`operation_id: opaque[32]`、`file_id: opaque[32]`、`upload_id: opaque[32]`、上传者 `slot_id: u8/incarnation: u64/room_member_id: opaque[32]`、`membership_version: u64`、`file_recipient_set_digest: opaque[32]`、`encrypted_manifest_commitment: opaque[32]` 和 `file_master_key: opaque[32]`。它作为一个规范 MLS Application PrivateMessage 的明文，在任何 TargetDescriptor、ActivityRecord、EventHeader 或 Relay 收据形成前只生成一次；不得包含后生成的 target digest、available/expires time 或 event hash。完整 MLS wire 对该版本全部活动成员相同，TargetDescriptor 必须与 FileRecipient 一一对应且无其他目标，`target_count=recipient_count`；每目标 payload commitment 仍按目标三元组分别计算。接收者验证 MLS、envelope 和两个集合一致后，才用 file master key 打开从 Relay 取得且 commitment 相等的 manifest。

客户端在第一次网络发送前必须把该块的完整密文和哈希持久化。断点续传只允许重发这份完全相同的密文；不得在相同文件 ID、上传 ID、密钥、nonce 前缀和块索引下重新读取源文件并再次加密。源文件内容、大小、标识、AAD 或上传状态发生任何变化时，必须中止整个上传，删除临时状态，并使用新的文件 ID、上传 ID、文件主密钥和 nonce 前缀重新开始。

最后一块填充到完整 4 MiB。精确大小、文件名、MIME、备注和带密钥完整性摘要只存在于端到端加密 manifest；原始本机路径不发送。

### 12.2 上传状态

认证状态：`PreparedLocal -> Reserved -> Uploading -> CommitValidating -> Available`；授权删除时为 `Available -> DeletedTombstone`。自然到期不改变该认证状态，因此到期后仍可由有权限成员形成 Delete tombstone，要求成员清理合法本地副本。

物理密文状态与认证状态正交：`Reserved/Present -> Cleaning -> Absent`。异常上传使用：

`Aborting -> Deleted`

派生下载状态在 `effective_now >= expires_at` 时确定性变为 `Expired` 并推进物理状态到 `Cleaning/Absent`，但不伪造新的 EventHeader、ControlRecord 或检查点转换，也不把认证状态从 Available 改写为另一值。房间销毁为 `RoomDestroyed`。物理或下载状态一旦为 `Expired/Absent/RoomDestroyed` 不得恢复服务；认证 `DeletedTombstone` 同样不可回退。

### 12.3 上传初始化

`FileUploadInitCore` 是上传初始化的唯一持久授权正文，确定性 TLS 字段依次为 `upload_init_schema: u16=1`、`protocol_profile_id: opaque[32]`、`relay_instance_id: opaque[32]`、`relay_identity_hash: opaque[32]`、`room_id: opaque[32]`、`room_genesis_hash: opaque[32]`、`operation_id: opaque[32]`、上传者 `slot_id: u8/incarnation: u64/room_member_id: opaque[32]`、`expected_membership_version/expected_authorization_version/expected_control_version/expected_mls_epoch: u64`、`expected_prev_control_hash: opaque[32]`、`file_id: opaque[32]`、`upload_id: opaque[32]`、`recipient_count: u8`、随后恰好该数量的规范 `FileRecipient`、`file_recipient_set_digest: opaque[32]` 和 `total_chunk_count: u32`。count 必须在 `1..32`，总块数必须在 `1..262144`；recipient 列表必须与 expected membership version 的完整活动 MemberSlot 集合精确相等并按第 12.1 节重算摘要。

上传者当前房间认证私钥签署 `TLS-Encode("nyarl-v1/file/upload-init-authorization/v1", FileUploadInitCore)`，完整 `FileUploadInitWire` 为 core 后追加 `uploader_room_signature: opaque[64]`；`file_upload_init_hash = SHA-256(TLS-Encode("nyarl-v1/file/upload-init/v1", FileUploadInitCore, uploader_room_signature))`。该完整 wire 是 `RoomAuthCommand` 的 canonical request body，固定 `command_type: u16=0x0201` 表示 `FileUploadInit`；wrapper 的 profile/Relay/房间/operation/发送者三元组必须与 core 逐字节相等，成员签名必须按 expected authorization state 验证。schema、前序版本/hash、身份、三元组、operation、file/upload ID、排序后的 recipient 集合、digest、块数或两层授权任一不一致都在预留前拒绝。精确 `plaintext_length`、nonce prefix、文件名、MIME、备注和内容 MAC 不进入 init，继续只存在于端到端加密 manifest；Relay 不得要求这些字段来换取可实现性。

Relay 在房间锁和单一事务中：

- 验证房间 `Active`、当前成员版本、上传权限和目标集合。
- 逐字节重算 recipient 集合摘要，并检查协议上限、部署上限、全局/房间/成员配额。
- 计算 `reserved_ciphertext_bytes = checked(total_chunk_count * 4,194,320 + 524,288)`；该配额只计算固定 chunk ciphertext 和最大 manifest wire，不把 102 字节 chunk framing 重复计入协议的 ciphertext 配额。预留完整数值及存储安全余量；空间不足则不开始上传。
- 原子持久化完整 `FileUploadInitWire` 原字节及 hash、其 `RoomAuthCommand.request_body_hash`、core 全部前序字段、recipient 列表/digest、`total_chunk_count`、`reserved_ciphertext_bytes`、不超过 30 天的 `incomplete_upload_expires_at`、状态和固定大小块位图。重启、续传和完成提交只能重新验证并使用这些已认证值，不得依赖旧 TLS exporter/challenge、从加密 manifest 猜测或由后续请求改写。
- 相同 operation ID 与相同 init wire/hash 的重试返回原 reservation；同 operation ID 不同 wire/hash、重复 file/upload ID 或任一持久字段冲突均拒绝，不创建第二份临时对象。

### 12.4 分块写入

- 支持乱序并行和断点续传。
- 每块先检查索引、长度、密文哈希和幂等状态，再写临时文件、刷新到磁盘并原子公布。
- 同索引、同哈希重试返回原结果；同索引、不同内容拒绝并把上传置为冲突/中止。
- Relay 不接收明文文件哈希，也不进行跨房间或全局内容去重。

### 12.5 完成提交

在同一房间 CAS 事务中：

1. 确认房间仍为 `Active`，成员版本和目标集合未变化。
2. 依据持久化 `FileUploadInitWire` 确认索引 `0..total_chunk_count-1` 的全部固定 `EncryptedChunkWire` 恰好存在、没有越界或额外块，并重新验证每块 wire 长度和 hash；规范 `EncryptedManifestWire` 的外层 profile/Relay/房间/file/upload/上传者/成员版本/recipient digest/total chunk count 必须逐字段等于 init，Relay 重算 manifest nonce、AAD 和 `encrypted_manifest_commitment`。Relay 没有 manifest key，因此不得声称验证其中的 `plaintext_length`、nonce prefix 或内容 MAC；每个接收者解密后必须要求 plaintext 总块数等于外层值和实际索引集合、`total_chunk_count = max(1, ceil(plaintext_length / 4,194,304))`，并完成第 12.1 节全部 AEAD/MAC 检查，任一不一致则拒绝文件。
3. 将预留配额转为正式占用。
4. 上传者先生成唯一规范 `FileAvailableEnvelopePlaintext` 和 MLS wire，再为固定 recipient 集合形成逐目标 TargetDescriptor 列表以及绑定同一 manifest/recipient commitment 的 ActivityRecord；TargetDescriptor 三元组集合与 FileRecipient 任一缺失、增加或错配均拒绝。Relay 原子执行 `Uploading -> Available`，生成外层 `FileState` EventHeader 并刷新活动期限。`available_at` 固定为该 EventHeader 的 `linearized_at`，`expires_at=checked(available_at + 2,592,000,000)`，两者不得由上传者另选。

只有事务提交后文件才可列表或下载。`Available` 但物理块不完整属于存储损坏，必须隔离并拒绝下载。

### 12.6 成员变化竞争

成员变化、MLS Update、进入只读或销毁与文件完成共享同一成员版本 CAS。

- 文件先完成：固定提交时目标集合；之后新增成员无权访问。成员移除后撤销未来列表、分块和文件密钥封装下载，但不能收回已经交付的文件密钥、密文或导出明文。
- 成员变化先完成：旧版本所有 `Uploading` 原子转为 `Aborting`，后续块和完成请求拒绝。
- 客户端必须用新文件 ID、新密钥和新成员版本从头上传。
- `Aborting` 先撤销写能力，再异步删块；物理删除完成前仍计入配额。

### 12.7 下载和本地文件库

下载状态：

`NotStarted -> ReservingLocalSpace -> Downloading -> Verifying -> Stored`

终态：

`Deleted | Revoked | RoomDestroyed`

- 只有文件提交时目标集合中的当前有效成员可下载。
- 下载前预留完整本地空间；块验证后写入加密临时对象并持久化位图。
- 完整 manifest、精确长度和内容摘要验证通过后，文件密钥、库元数据和最终对象原子可见。
- 完成本地事务前不发送下载完成收据。
- Relay 从完整上传成功起固定保存 30 天；下载不延长期限，全部成员下载后也不提前删除。到达已认证 `expires_at` 时先原子撤销列表/新分块授权并以候选特定转换销毁该对象随机存储包装密钥，再异步清理 manifest 和块；清理完成前仍计入配额，失败保持 `Cleaning` 且不得恢复访问。
- Relay 自然到期只删除 Relay 副本，不删除合法成员本地库副本。

### 12.8 授权删除

上传者可删除自己的文件；所有者和管理员可删除任意房间文件。

认证状态只允许 `Available -> DeletedTombstone`；`Deleting/Cleaning` 仅是已经撤销访问后的物理清理状态，不得作为可回退的认证中间态。

- 文件删除 `ControlAction.canonical_action_body` 必须依次包含 `file_id: opaque[32]`、`upload_id: opaque[32]`、原上传者 `slot_id: u8/incarnation: u64/room_member_id: opaque[32]`、原 `membership_version: u64`、`file_recipient_set_digest: opaque[32]`、原 `target_descriptor_list_digest: opaque[32]`、`encrypted_manifest_commitment: opaque[32]`、`available_at: u64` 和原 `expires_at: u64`；这些字段必须逐字节等于当前唯一 Available 记录。权限、版本和对象状态验证完成后先形成 `control_action_hash`，再计算 `deletion_tombstone_hash = SHA-256(TLS-Encode("nyarl-v1/file/deletion-tombstone/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_id, room_genesis_hash, control_action_hash, file_id, upload_id, original_membership_version, file_recipient_set_digest, original_target_descriptor_list_digest, encrypted_manifest_commitment, available_at, expires_at))`。该公式不含后生成的 ControlRecord/EventHeader/hash，禁止自引用。
- Relay 在同一 CAS 中原子撤销列表和新下载能力、提交该文件授权删除 ControlBarrier 及 tombstone，然后以候选特定转换销毁对象随机存储包装密钥，再异步清理 manifest 和块。删除状态进入 `DeletedTombstone` 后不因物理清理失败而恢复；未清理字节继续计入配额。
- 客户端优先处理删除事件：原子删除文件密钥并记录撤销，再清理受管理密文、预览和临时数据。
- 导出明文不在保证范围。
- 删除 tombstone 保留到所有相关当前成员确认、成员被移除或房间销毁。

## 十三、房间活动、所有者续期和只读

### 13.1 时间规则

- 截止区间为半开区间；`now == deadline` 视为已过期。
- 所有协议 UTC 时间固定编码为自 Unix epoch 起的 `u64` 毫秒，使用检查溢出的整数运算；30 天固定为 `2,592,000,000` 毫秒，72 小时固定为 `259,200,000` 毫秒。
- 认证事件包含签发时间和固定截止时间，Relay 延迟投递不能重新起算。
- 正常允许的未来时钟偏差为 10 分钟，超过则拒绝事件。

客户端分别维护硬件已承诺高水位 `H_hw` 和当前候选根认证的崩溃持久时间日志高水位 `H_journal`。解锁检查开始时读取 `GetSystemTimePreciseAsFileTime` 并规范转换为 UTC 毫秒 `U_boot`，同时读取包含休眠经过时间的 `QueryInterruptTimePrecise` 单调值 `M_boot`，令 `H_floor = max(H_hw, H_journal)`。`U_boot` 可读且 `U_boot >= H_floor` 时令 `session_time_base = U_boot`；否则令 `session_time_base = H_floor` 并进入 `TimeUncertain`。同一解锁会话中每次判定读取 `U_now` 和 `M_now`，固定计算 `monotonic_utc_lower_bound = session_time_base + (M_now - M_boot)`、`reliable_time_lower_bound = max(H_hw, H_journal, monotonic_utc_lower_bound)`。只有 `U_boot/U_now` 均可读且下面的时间一致性检查全部通过时，`effective_now = max(reliable_time_lower_bound, U_now)` 才有定义；任何正常期限判断和事件未来偏差检查都只能使用该 `effective_now`，不得直接使用 Relay 时间。

`H_journal = max(H_journal, effective_now)` 必须在解锁开放内容前、至少每 60 秒、系统锁定/休眠/干净退出前，以及接受会延长期限的事件或发送其 Ack 的同一本地事务中写入认证日志并刷新。每次本来就需要第 5.2 节候选特定硬件转换时，把最新 `H_journal` 合并进新的 `H_hw`。60 秒复核和普通 journal 刷新本身不得执行 TPM NV Extend 或全量根密钥重封；否则高频写入会使 TPM 寿命和性能不可接受。恢复旧 journal 但保持当前硬件候选时，安全性依赖下面的 Windows UTC 假设来重新推进；不得把普通 journal 宣称为独立防回滚锚。

TPM NV 和 TPM clock 只提供顺序，不提供可信 UTC。冷启动必须先验证候选特定硬件锚。Windows UTC 不可读、`U_boot < H_floor`、`U_now <` 本会话此前观察值、单调值倒退，或在两次 UTC 均可读时 `abs((U_now - U_boot) - (M_now - M_boot)) > 10 分钟`，均进入 `TimeUncertain`，且不得把可疑 `U_boot/U_now` 用作 deadline 输入；此时只可用 `reliable_time_lower_bound` 判断一个期限是否已经无可争议地到达。Relay 声明的时间不能解除该状态、延长期限或单独触发提前删除。

Relay 独立维护候选硬件已承诺 UTC 下界 `R_hw` 和当前候选根认证且已刷盘的 `R_journal`；各房间只用于收据排序的 `room_linearization_high_water` 与二者严格分离，绝不得参与回拨检测或期限判定。服务启动读取 `R_utc_boot`、`R_mono_boot` 并令 `R_floor = max(R_hw, R_journal)`；`R_utc_boot` 可读且 `R_utc_boot >= R_floor` 时令 `R_session_base = R_utc_boot`，否则令 `R_session_base = R_floor` 并进入 `RelayTimeUncertain`。每次判定读取 `R_utc_now/R_mono_now`，固定计算 `relay_monotonic_utc_lower_bound = R_session_base + (R_mono_now - R_mono_boot)`、`relay_reliable_time_lower_bound = max(R_hw, R_journal, relay_monotonic_utc_lower_bound)`；只有 `R_utc_boot/R_utc_now` 均可读、UTC 未倒退、单调值未倒退且 `abs((R_utc_now - R_utc_boot) - (R_mono_now - R_mono_boot)) <= 10 分钟` 时，`relay_effective_now = max(relay_reliable_time_lower_bound, R_utc_now)` 才有定义。

定义始终有值的 `relay_journal_now`：`RelayTimeTrusted` 时取 `relay_effective_now`，`RelayTimeUncertain` 时取 `relay_reliable_time_lower_bound`；可疑 UTC 永不进入该值。`R_journal = max(R_journal, relay_journal_now)` 必须在开放任何当前允许的网络入口前、至少每 60 秒、干净停止/休眠前，以及接受 `ActivityRecord`、改变任一期限、生成相关 Relay 收据、进入/解除时间 incident 或线性化期限终止的同一本地事务中写入认证日志并刷新；返回成功前必须完成。不确定状态不得停止可靠下界的 journal 推进。每次本来就需要第 5.2 节候选转换时把最新 `R_journal` 合并进新的 `R_hw`。普通 journal 刷新不得执行 NV Extend 或全量重封，且不得把可回滚 journal 宣称为硬件 UTC 锚。

`RelayTimeUncertain` 是实例级持久闩锁。检测后先停止接纳普通事务，等待既有共享事务提交或中止，再取得 `candidate_state_lock` 排他锁并重新采样；随后通过第 5.2 节候选转换写入随机 `relay_time_incident_id`、进入下界、`unresolved=true` 和 `RelayTimeUncertain`。进入下界取当前 `relay_reliable_time_lower_bound`；若当前单调样本本身无效，则取最后一个有效可靠下界与 `max(R_hw,R_journal)` 的较大值。该候选线性化前不得开放任何网络入口，失败时保持完全关闭。线性化后仍停止普通监听、业务读写、投递、Ack、建房、邀请、续期及任何期限延长；只允许本机固定诊断、严格限流的有效 `DestroyProof` 入口，以及可靠下界已经单向证明到期的清理。

运营者纠正 Windows UTC 并重启后，取得两个至少相隔 60 秒且与单调时钟一致的样本，要求首个 UTC 不低于当前可靠下界，并计算 `relay_recovered_now = max(relay_reliable_time_lower_bound, R_utc_recovery_1)`。普通监听保持关闭，先处理截至该值已经成熟的全部期限；任一处理失败均保持 unresolved。随后构造解除候选，原子设置 `R_hw = relay_recovered_now`、`R_journal = relay_recovered_now`、`unresolved=false` 和 `RelayTimeTrusted`。

解除候选完整持久化并复核后、紧邻 NV Extend 前必须再取一致的 UTC/单调样本并计算 `relay_recovery_guard_now`。若该值使任何尚未终止的房间新达到 deadline，则丢弃未线性化解除候选，先处理截至 guard 的全部成熟期限，再以新时间重建；循环直到最终 guard 没有遗漏期限。通过 guard 后不得再执行数据库、网络或其他无界工作，只可立即发出同一候选的 NV Extend。锚推进后先把 guard 值写入 `R_journal`，以最终样本开始新的会话基准，再开放普通监听。该流程不引入人工解锁秘密，也不能把 Relay 时间变成客户端可信时间。

上述客户端和 Relay 模型都明确依赖“在没有本地管理员、内核、固件或 RTC 级时间操纵时，Windows UTC 基本正确”的端点假设。设备关机跨过真实 deadline 后，仅控制 RTC/Windows UTC、把冷启动时间设置为不低于已保存高水位但仍早于真实时间/期限，就可能通过一致性检查并延迟本地到期；不需要同时回滚磁盘。相反，冷启动时间被大幅前调时无法与真实长时间停机区分，可能提前删除。除非引入受信外部时间源、具可信断电计时能力的硬件或等强方案，否则无法消除此边界。实现和产品文案不得声称抵抗该攻击或同时保证绝不提前删除与绝不逾期保留。

### 13.2 本地期限推进和离线连续链

后台加密核心必须在启动、解锁、系统恢复、窗口重新显示、通知或预览生成、消息或文件解密、文件导出，以及任何 MLS、房间、文件或身份密钥使用之前，在房间锁内原子执行 `AdvanceDeadlineState`。运行期间按最早截止时间设置单调计时器，并且至少每 60 秒复核一次；休眠恢复后先推进期限，后恢复 GUI、网络和密钥。检查和随后的密钥使用不得被并发状态转换穿插。进入不确定或终止状态时立即撤销明文视图、预览、导出句柄和缓存的解密会话。

客户端必须在最早终止期限前主动保持连续性；当距离本地已知终止期限不超过 5 分钟、到达所有者软期限，或启动/恢复发现存在未同步区间时，发送 `ContinuityRequest`。请求绑定房间创世摘要、本地最后检查点 `(control_version, control_hash, room_event_seq, event_hash, membership_version, mls_epoch_authenticator_hash)`、本地期限摘要、随机 nonce 和当前 RFC 9266 通道绑定。

`ContinuityBundle` 必须从该检查点的精确后继开始，包含锚点之后每一个尚未被最终检查点压缩的不可变 `EventHeader`、对应 `EventRelayReceipt`，并完整携带其中任何 `ActivityRecord`；只有与状态恢复无关的普通应用 payload 可以省略。每个 ControlBarrier 必须携带完整 ControlRecord、ControlRelayReceipt 和存在时的完整 MLS Commit；ControlRecord 已包含签署 Action 的全部 authorization 和 ResultingRoomStateCore。非 Commit `CanonicalControlPayload` 若在线已领取仍必须与 Action 逐字段匹配，但 Bundle 可以省略它，客户端以已签名 Action 作为控制状态 replay 的权威语义；缺失的用户可见加密配置正文只能作为普通 payload gap 单独补取，不能阻止安全控制状态推进或被伪装为已验证内容。TargetDescriptor/逐目标材料只在重算相应 EventHeader、ActivityRecord 或投递状态所必需时携带，不能因省略普通 payload 而省略其认证 commitment。压缩只能使用第 11.5 节定义且已经绑定最终期限状态的最终检查点，不能以 Relay 的“没有更多事件”声明替代缺失记录。客户端必须重放验证签名、授权、版本、前序摘要、事件序号、MLS epoch、活动记录和两类收据，自行计算新期限和 range-end room state；Bundle 直接声明的最终状态和 Relay 时间均不可信。锚点不存在、存在头缺口、低于本地版本、同序号不同哈希或分支不兼容时进入 `ForkDetected`，且 `ForkDetected` 不暂停终止期限。

活动事件只有同时满足以下条件才可延长客户端先前已知的 `activity_deadline`：

- `EventHeader` 携带与其类别、对象和密文承诺精确匹配的有效成员签名 `ActivityRecord`；不得通过解密应用 payload 推断期限效果。
- 事件在当时的成员和权限版本下有效。
- `issued_at <` 旧 `activity_deadline`。
- Relay CAS 线性化收据把它置于旧期限前，且它位于从本地检查点连续可验证的唯一后继链中。
- `issued_at + 30 天` 必须严格大于旧 `activity_deadline`；新期限仍按该原始值计算，不按迟到投递时间重新起算。
- 客户端必须在最终原子持久化事务内重新计算 `validation_now`：`Trusted` 状态使用新鲜 `effective_now`，`TimeUncertain` 恢复使用下文定义的新鲜 `recovery_decision_now`。只有 `validation_now <` 旧 `activity_deadline` 时才可提交事件、检查点和新期限；验证开始时或较早样本得到的时间不得复用为最终提交时间，Relay 的 `linearized_at` 也不能替代该本地条件。

到达活动期限、所有者硬期限或正常解散期限后才送达、验证或持久化的事件不得复活该客户端的旧成员状态，即使其 `issued_at` 或恶意 Relay 声明的 `linearized_at` 早于截止。仅在本地签名、停留于 outbox、截止后才被 Relay 接受或无法接入连续链的事件同样无效。所有者软期限不是终止期限：`OwnerRenewal` 可在本地所有者硬期限前验证并持久化后恢复，但不能越过硬期限；正常解散取消必须在本地 `effective_now < dissolution_deadline` 时完成验证和持久化。

首版固定 `EXPIRY_SYNC_BUDGET = 5 分钟`，按当前进程单调时钟计算，且每个期限只允许一次。终止期限的实际同步预算为 5 分钟与剩余时间中的较小值，不得越过截止形成额外宽限。开始同步前必须把“本次预算已消费”、随机 attempt ID 和开始高水位通过第 5.2 节候选特定硬件转换持久化；重启、重连或切换网络不得重置。Bundle 只有在预算内且终止期限前完整落盘并验证后才可延长状态。Relay 不可达、响应不完整、验证失败、预算耗尽，或进程在原子提交前退出时：所有者软期限场景进入 `OwnerExpiredReadOnly`；到达任一终止期限时立即进入 `LocallyDestroying`。若启动或解锁时本地终止期限已经到达且没有此前持久化的有效延长，则不得先开放新的网络同步窗口或内容访问。

`TimeUncertain` 是设备级失败关闭状态。检测后先撤销全部内容访问；`reliable_time_lower_bound` 已到达终止期限的 membership 立即保守销毁。对其余 membership，在允许任何校时或连续性请求前，必须以第 5.2 节候选特定硬件转换写入随机 `time_incident_id`、进入高水位、`recovery_budget_consumed = true` 和 `unresolved = true`。该转换失败时只可保持全局锁定，不开放窗口。首版每个 incident 只允许一次 5 分钟前台校时窗口：取得首个可读且 `U_recovery_0 >= reliable_time_lower_bound` 的样本时同时记录 `M_recovery_0`；至少 60 秒后取得 `U_recovery_1/M_recovery_1`，要求 UTC 和单调值均不倒退且 `abs((U_recovery_1-U_recovery_0)-(M_recovery_1-M_recovery_0)) <= 10 分钟`。

稳定样本只证明墙钟已经恢复一致，不冻结期限判定时间。完成连续链的纯验证后，核心取得 `candidate_state_lock` 排他锁，在应用任何期限效果前读取 `U_commit/M_commit`，要求 UTC 与单调值自第二个稳定样本起均不倒退且增量差不超过 10 分钟，并固定 `recovery_decision_now = max(reliable_time_lower_bound_at_commit, U_commit, U_recovery_1 + (M_commit - M_recovery_1))`。随后使用同一个新鲜值重新执行全部房间期限状态机；它已经达到旧终止期限的 membership 必须进入销毁，任何 ActivityRecord 都不得复活或延长该状态。验证阶段的逐房间结果只是暂存，不能单独提交。

构造最终候选前必须再次读取 UTC/单调时间并更新可靠下界；若最新 `recovery_decision_now` 跨过任何本候选曾视为未到期的期限，则丢弃未线性化候选并按新时间重建。候选原子设置 `H_hw = H_journal = recovery_decision_now`、提交全部期限结果、清除 incident，并保存新的 `Trusted` 会话基准。

候选完整持久化并复核后、紧邻 NV Extend 前必须再取一致的 UTC/单调样本并计算 `recovery_guard_now`。若 guard 已达到任何被本候选 ActivityRecord 延长前的旧终止期限，或使其他期限状态发生变化，则丢弃候选并以 guard 时间重新执行全部房间状态机；不得接受迟到活动。通过 guard 后不得再执行数据库、网络或其他无界工作，只可立即发出同一候选的 NV Extend。采样失败、时间不一致、窗口耗尽、任何验证失败或无法在旧期限前完成候选持久化与硬件线性化时，incident 保持 unresolved，下一次输入解锁秘密后不得重开窗口。

未解决的 `TimeUncertain` 必须销毁本安装实例的全部 `MembershipLive` 房间成员状态，而不是任意挑选“受影响房间”。每个房间使用原因 `LocalTimeUncertain` 进入 `LocallyDestroying`，删除本地 MLS、历史和文件包装密钥，并写入第 14.6 节固定成员退役承诺；没有可接受的同一创世终止证据时只能形成 `MembershipTerminal`，不能形成 `RoomTerminal`。若某房间同时已有有效 `DestroyProof`，或由本机对同一分支完整连续链、相同 deadline 和自身 `decision_now` 共同验证的 Relay 期限终止证明，则本机为该房间形成 `RoomTerminal`。该规则允许尚存的诚实房间以后通过全新邀请接纳新的无历史 incarnation，但绝不恢复旧 membership。

### 13.3 有效业务活动

只包括携带第 11.2 节有效 `ActivityRecord` 并由 Relay 在同一 CAS 中接受的以下动作：

- 首次成功提交的文本消息。
- 文件从上传状态原子提交为 `Available`。
- Add、Remove、Leave、重新加入、角色/邀请权限变化、所有权转让，以及成员显式提交的房间配置变化。
- 成员显式执行 `KeepRoom`。

不包括连接、心跳、轮询、重试、Ack、下载、邀请生成、上传分块、失败请求、文件删除、单独 MLS 密钥 Update、自动所有者续期，以及正常解散的发起或取消。上述排除动作即使产生 `ControlRecord` 也必须省略 `ActivityRecord`，不得间接续期。

每次有效活动把 `activity_deadline` 设置为 `max(old_activity_deadline, ActivityRecord.proposed_activity_deadline)`；后者必须精确等于该认证记录签发时间加 30 天。只能取更大的已验证截止值，重放不刷新。客户端在期限恢复中只验证记录、连续头链、相关控制材料和密文承诺，不需要也不得解密文本、文件元数据或其他应用 payload。

### 13.4 所有者续期

所有者签署 `OwnerRenewal`，绑定当前创世、控制摘要、所有者 generation、签发时间和不超过 30 天的截止时间。客户端可在所有者正常打开并解锁时自动提交，但自动续期本身不计为房间业务活动。

### 13.5 统一状态机和期限优先级

客户端状态不是一个会互相覆盖的扁平枚举，而是以下正交持久状态：

- 本地成员生命周期 `local_membership_lifecycle = MembershipLive | LocallyDestroying | MembershipTerminal | RoomTerminal`。`MembershipTerminal` 只终止旧本地 admission，允许全新无历史重入；`RoomTerminal` 永久终止同一创世。
- 期限只读原因集合 `deadline_latches = {ExpiryCheck, OwnerSoftExpired, DissolutionPending}`；同一时刻可以有多个原因。
- 设备时间闩锁 `device_time_state = Trusted | TimeUncertain`。
- 分叉闩锁 `fork_state = Clear | ForkDetected`。
- 网络闩锁 `network_state = Reachable | TemporarilyUnavailable | RelayOrphaned`。

面向用户和权限检查的派生状态按以下顺序取最严格结果：`RoomTerminal`、`MembershipTerminal`、`LocallyDestroying`、`TimeUncertain`、`ForkDetected`、`ExpiryCheckReadOnly`、`DissolutionPendingReadOnly`、`OwnerExpiredReadOnly`、`RelayOrphaned`、`Active`。`DissolutionPending` 与 `OwnerSoftExpired` 同时存在时显示前者，但两项都保留。网络闩锁只限制联网，不得解除其他只读或终止状态。

`TimeUncertain` 只能按 13.2 节稳定采样和连续链条件解除；Relay 时间声明不能解除。`ForkDetected` 不得自动解除，只能保持失败关闭直至房间销毁、该成员状态被不可逆清理，或用户通过全新邀请加入允许重入的有效房间；不得在原状态上选支。`RelayOrphaned` 只有重新连接同一固定 Relay 身份并验证从本地检查点开始的连续链后才能回到 `Reachable`。`AdvanceDeadlineState` 只能更新生命周期和期限闩锁，绝不能清除时间、分叉或网络闩锁。

Relay 在房间锁内、客户端在每次 `AdvanceDeadlineState` 中使用同一期限判定算法；该算法的结果再与上述闩锁合成：

1. Relay 房间生命周期已处于 `Destroying/RoomTerminal`，或客户端生命周期为 `LocallyDestroying/MembershipTerminal/RoomTerminal` 时保持终止状态，普通操作幂等拒绝；仅客户端 `MembershipTerminal` 可以进入全新的目标绑定邀请流程。
2. 有效 `DestroyProof` 立即销毁，优先于全部时间状态。
3. 计算 `terminal_deadline = min(activity_deadline, owner_deadline + 72h, dissolution_deadline)`，其中未发起解散时忽略 `dissolution_deadline`。
4. `decision_now >= terminal_deadline` 时进入销毁；客户端在 `Trusted` 时间状态下使用第 13.1 节 `effective_now`，在 `TimeUncertain` 下只能使用 `reliable_time_lower_bound` 单向判定“期限已经到达”，不得据此延长任何期限或恢复内容访问。Relay 使用第 13.1 节定义的 `relay_effective_now`；进入 `RelayTimeUncertain` 时同样只可用 `relay_reliable_time_lower_bound` 单向判定到期。最早的终止期限决定原因，同一时刻并列时按“无活动、所有者硬期限、正常解散”排序。终止原因线性化后不可被后续请求改写。
5. 尚未终止时，按当前状态设置或清除 `DissolutionPending` 和 `OwnerSoftExpired` 期限闩锁。
6. 只有客户端生命周期为 `MembershipLive`、时间和分叉闩锁均清除、没有期限只读原因且网络允许当前操作时，普通命令才可执行。

客户端必须在第 4 步终止期限到达前按 13.2 节完成唯一有界连续性验证；第 4 步一旦为真就立即进入 `LocallyDestroying`，不得再用迟到事件恢复。所有者软期限不是终止点；将要设置 `OwnerSoftExpired` 时，客户端可以先设置 `ExpiryCheck` 使用剩余预算，失败后派生为 `OwnerExpiredReadOnly`。Relay 自身不增加同步窗口。终止线性化点必须执行第 5.2 节的候选特定硬件切换；新候选包含第 14.6 节相应终态/退役承诺且不包含被销毁的房间、MLS 或文件包装密钥。

`OwnerExpiredReadOnly -> Active` 只允许所有者在固定硬期限前签署并线性化有效续期；任何终止期限先到都永久拒绝续期。

`LocallyDestroying` 完成后必须区分证据范围：只有有效 `DestroyProof`，或完整连续链中的 Relay `DeadlineTerminationProof` 已被客户端验证且其自身第 4 步 `decision_now` 也已到达所绑定期限时，才进入 `RoomTerminal` 并永久拒绝同一创世。仅因本地期限到达、连续链缺失、Remove 或 `LocalTimeUncertain` 而保守销毁时进入 `MembershipTerminal`，永久拒绝旧本地 admission；若 Relay 上房间实际仍有效，可以通过全新目标绑定邀请作为无历史的新成员加入。两者均不得恢复旧密钥、旧角色、旧队列、旧文件授权或旧历史。

仅 `OwnerExpiredReadOnly` 和 `DissolutionPendingReadOnly` 允许以下普通只读操作：

- 领取和下载只读前已经存在的数据。
- 投递、删除和缺口确认。
- 同步控制事件。
- 所有者签名续期。
- 未认证身份的有效销毁证明。

这两个状态禁止发送新消息、上传、邀请、加入、成员/配置变化和新的文件操作。进入时中止未完成邀请、加入和上传。所有者续期只能清除所有者软期限原因；随后必须重新运行完整判定算法，结果可能仍是 `DissolutionPendingReadOnly`，也可能因其他终止期限进入销毁。任何已中止操作均不得复活。所有者硬截止固定为原 `owner_deadline + 72h`，不得按发现时间重新计时。

`ExpiryCheckReadOnly` 和 `TimeUncertain` 只允许各自的连续性/校时恢复、有效 `DestroyProof` 和显式本机销毁，不得读取、下载、投递、签发应用 Ack、预览、导出或使用应用 exporter/文件密钥。隔离的加密核心可以仅在内存中解封验证 MLS PrivateMessage 控制记录、Commit、epoch authenticator、成员房间认证签名、`ActivityRecord` 和相关密文承诺所必需的最小控制状态；该权限不能解密或显示应用 payload，不能派生应用 exporter，不能打开文件密钥，不能写回普通消息历史，并在验证完成或失败后立即清除。`ForkDetected` 只允许取得和保留分叉证据、验证 `DestroyProof` 及显式本机销毁，不得自动选支、合并控制状态或继续内容访问。`RelayOrphaned` 只允许在期限检查通过后查看已经本地持久化的历史和提前本机清理，不允许新建 outbox 或接受不同 Relay 身份。

## 十四、正常解散与紧急销毁

### 14.1 正常解散

只有所有者可发起正常解散；管理员不能发起或取消。

状态：

`Active -> DissolutionPendingReadOnly -> Destroying -> RoomTerminal`

规则：

- 发起后立即进入只读，固定等待 72 小时。
- 所有者可在截止前明确取消。取消在同一 CAS 事务中清除 `dissolution_deadline`，随后必须重新运行 13.5 节完整判定算法；结果可以是 `Active`、`OwnerExpiredReadOnly` 或 `Destroying`，绝不能固定恢复为 `Active`。
- 截止时不可取消地进入 `Destroying`。
- 等待期间有效销毁证明仍立即销毁。
- 发起和取消解散均不刷新 `activity_deadline`；需要保留房间时必须另行执行有效 `KeepRoom`。
- 等待期间允许所有者续期，但续期只更新所有者期限，不取消解散；已中止的上传、邀请、加入和其他写操作在取消或续期后都不得复活。

### 14.2 销毁码格式

房间创建时用系统 CSPRNG 生成 32 字节 Ed25519 seed，并按 RFC 8032 的 Ed25519 seed 展开和公钥派生算法唯一得到 `destroy_verification_public_key`；该公钥必须逐字节等于 RoomGenesis 中的字段。`destroy_capability_checksum` 固定为 `first_16_bytes(SHA-256(TLS-Encode("nyarl-v1/destroy-capability-checksum/v1", protocol_profile_id, relay_instance_id, relay_identity_hash, room_id, room_genesis_hash, destroy_seed: opaque[32], destroy_verification_public_key: opaque[32])))`。校验值只用于录入错误检测，不提供认证，也不能替代后续签名验证。

`DestroyCapabilityCode` 是键集合必须精确为 `0..9` 的确定性 CBOR map：key `0`=`container_schema` uint，固定 1；key `1`=`object_type` uint，固定 `DestroyCapability=3`；key `2`=`protocol_profile_id` bstr[32]；key `3`=`relay_instance_id` bstr[32]；key `4`=`relay_identity_hash` bstr[32]；key `5`=`room_id` bstr[32]；key `6`=`room_genesis_hash` bstr[32]；key `7`=`destroy_seed` bstr[32]；key `8`=`destroy_verification_public_key` bstr[32]；key `9`=`destroy_capability_checksum` bstr[16]。完整 CBOR 不得超过 1,024 字节；禁止 COSE、口令包装、恢复提示、实现私有字段或多 seed。应用只在第 6.4 节确认流程中临时持有该 map；确认离线保存后删除 seed 和完整码，只保留验证公钥及非秘密房间状态。

销毁码不绑定成员、角色或设备。成员移除、所有权转让和权限变化不轮换或废止销毁码。

### 14.3 DestroyProof

`DestroyProofCore` 的确定性 TLS 字段依次为 `destroy_schema: u16=1`、`protocol_profile_id: opaque[32]`、`relay_instance_id: opaque[32]`、`relay_identity_hash: opaque[32]`、`room_id: opaque[32]`、`room_genesis_hash: opaque[32]`、`destroy_verification_public_key: opaque[32]`、`action: u8` 和随机 `request_id: opaque[32]`。`action=DestroyImmediately=1`，零值和其他值非法。持码者必须先重算 seed 对应 Ed25519 公钥并确认与 core/RoomGenesis 相等，再用该 seed 签署 `TLS-Encode("nyarl-v1/destroy-room/v1", DestroyProofCore)`；签名固定 64 字节。`destroy_proof_hash = SHA-256(TLS-Encode("nyarl-v1/destroy-proof/v1", DestroyProofCore, capability_signature: opaque[64]))`。

`DestroyProof` 是键集合必须精确为 `0..4` 的确定性 CBOR map：key `0`=`container_schema` uint，固定 1；key `1`=`object_type` uint，固定 `DestroyProof=4`；key `2`=`destroy_proof_core_tls` bstr；key `3`=`capability_signature` bstr[64]；key `4`=`destroy_proof_hash` bstr[32]。完整 CBOR 不得超过 1,024 字节。Relay 必须先执行确定性 CBOR/TLS 长度和规范编码检查，再重算 proof hash、按 RoomGenesis 公钥验证能力签名和全部房间绑定；未知/缺失字段、尾随字节、错误 schema/action、全零或非 32 字节 request ID 均拒绝。对象不包含提交者身份，任何网络客户端均可经受限入口提交。

`request_id` 是销毁事务的幂等键并在 EmergencyDestroy 时逐字节成为 `TerminalCore.termination_transaction_id`。同一 `(room_genesis_hash, request_id)` 和同一 proof hash 的重试必须返回原终止结果；同一 request ID 不同 proof hash 永久拒绝。不同有效 proof 并发时只有首个房间 CAS 成功，后续只可取得相同 `RoomTerminal` 证据，不重复生成 tombstone、重签收据或重新执行清理。Relay 必须把已接受 proof 的规范 CBOR 原字节和 hash 纳入销毁候选；重启后只能恢复同一字节。统一大小档位、解析预算和响应形态不得泄露未知房间是否存在。

### 14.4 终止核心、墓碑与证明 wire

终止原因在线编码固定为 `u8`：`EmergencyDestroy=1`、`ActivityExpired=2`、`OwnerHardExpired=3`、`DissolutionExpired=4`；零值和未知值非法。`EmergencyDestroy` 的 `deadline` 固定为 0，其余原因必须携带由第 13.5 节唯一重算得到的实际 deadline。

`TerminalCore` 使用确定性 TLS 编码并依次包含：`protocol_profile_id`、`relay_instance_id`、`relay_identity_hash`、`room_id`、`room_genesis_hash`、`terminal_reason: u8`、`deadline: u64`、`final_control_version: u64`、`final_control_hash: opaque[32]`、`final_room_event_seq: u64`、`final_event_hash: opaque[32]`、`final_checkpoint_hash: opaque[32]`、`final_membership_version: u64`、`final_mls_epoch_authenticator_hash: opaque[32]` 和 `termination_transaction_id: opaque[32]`。房间没有控制记录时固定 `final_control_version=0` 且 `final_control_hash=room_genesis_hash`；没有事件时固定 `final_room_event_seq=0` 且 `final_event_hash=room_genesis_hash`；没有最终检查点时固定 `final_checkpoint_hash=room_genesis_hash`。MLS 创世 epoch authenticator 始终存在，不得使用哨兵；所有字段都不得省略。`terminal_core_hash = SHA-256(TLS-Encode("nyarl-v1/terminal-core/v1", TerminalCore))`。

`tombstone_commitment = SHA-256(TLS-Encode("nyarl-v1/room-terminal-tombstone/v1", protocol_profile_id, relay_instance_id, room_genesis_hash, terminal_core_hash))`。该承诺不得包含 Relay 签名、证明哈希、候选 `C` 或 `A_next`，从而避免循环依赖。

`DeadlineTerminationProof` wire 固定为完整 `TerminalCore`、`tombstone_commitment: opaque[32]` 和 `relay_signature: opaque[64]`。稳定 Relay Ed25519 身份密钥签署 `TLS-Encode("nyarl-v1/deadline-termination-proof/v1", TerminalCore, tombstone_commitment)`；每房间认证密钥不得用于该证明。`termination_evidence_hash = SHA-256(TLS-Encode("nyarl-v1/termination-evidence/v1", evidence_type: u8, opaque<0..2^32-1>(canonical_evidence_bytes)))`，其中 `evidence_type=1` 表示完整规范 DestroyProof 字节，`evidence_type=2` 表示完整 DeadlineTerminationProof wire，其他值非法。

### 14.5 销毁线性化

验证成功与 `Active/ReadOnly/DissolutionPending -> Destroying` 必须在同一房间事务完成。Relay 的逻辑销毁顺序：

1. 拒绝普通写入并关闭房间会话。
2. 固定 `TerminalCore`、`terminal_core_hash`、`tombstone_commitment` 和完整规范终止证据字节；期限终止时使用稳定 Relay 身份生成完整签名 `DeadlineTerminationProof`，但暂不向网络发布。紧急路径保留提交者的完整规范 DestroyProof 字节。
3. 按第 5.2 节构造唯一 Relay 候选：包含 `RoomTerminal`、上述全部终态字段、`termination_evidence_hash`、完整 `canonical_evidence_bytes`、已撤销的成员/邀请/上传/下载/管理能力和清理计划，明确不包含该房间、文件或队列的任何随机包装密钥；候选摘要及 `evidence_hash` 必须承诺这些精确字节，随后完整刷新并重新验证候选和 sidecar。
4. 对候选摘要执行 NV Extend。观察到精确未来锚才是 Relay 房间终止的不可逆线性化点；此前不得返回成功、发布期限证明或报告密钥已经销毁，崩溃恢复只能继续同一候选或报告未提交。
5. 清除旧内存包装密钥，从已承诺候选逐字节发布原 `canonical_evidence_bytes` 并返回统一幂等响应；此后旧槽、旧快照或旧房间事务不得重新开放。NV Extend 后、证明发布前崩溃时只能恢复并发布相同字节，不得重新选择终止原因、检查点、transaction ID、重新签署不同证明或只凭墓碑构造替代证明。
6. 异步清理密文、目录、索引、日志引用和临时数据；清理失败只重试，不改变 `RoomTerminal`。

客户端收到并验证证明后按第 5.2 节准备不含本地房间、MLS 和文件包装密钥的新候选状态；候选摘要 NV Extend 是本地不可恢复销毁线性化点，之后再清理历史、预览和缓存。推进前不得报告完成，推进后不得接受旧槽或旧快照。

恶意 Relay 可以拒绝执行或压住证明。因此“立即销毁”精确定义为：所有收到有效证明的合规组件立即进入不可恢复销毁；不承诺单恶意 Relay 能让永久离线或被隔离客户端即时获知。

Relay 因无活动、所有者硬期限或正常解散期限进入销毁时，`DeadlineTerminationProof` 必须绑定 Profile、房间创世摘要、不可变终止原因、精确 deadline、最后控制/事件检查点、终止 transaction ID 和最终 tombstone commitment，并按上述硬件候选顺序承诺。客户端只有在从自身检查点验证同一分支的完整连续链、重新计算出相同 deadline，并且第 13.5 节自身 `decision_now >= deadline` 后，才可把该证明作为本机同一创世的 `RoomTerminal` 证据。它只证明固定 Relay 身份在该已验证分支上签署了终止声明；不证明其他分支、其他客户端、恶意 Relay 私留副本或服务器硬件实际合规。Relay 签名或时间声明单独不足以让客户端提前销毁。

### 14.6 防复活终态与固定退役承诺

Relay 和曾加入客户端保留最小墓碑，内容只包括受保护的房间创世摘要承诺、终止范围、终止原因和证明/截止摘要。墓碑不含名称、成员、内容或解密密钥，不能恢复房间。收到旧状态、旧邀请或旧数据库时，墓碑使其失败关闭。

每个客户端安装实例和 Relay 实例最多记录 65,536 个生命周期房间创世承诺。该精确表同时记录现存房间和 `RoomTerminal`；首次创建或加入未知创世时占用一个永不复用的槽，收到可接受的同一创世终止证据只把原槽转换为 `RoomTerminal`。达到上限后拒绝创建或加入此前未知房间，既有房间仍可运行和销毁。表、已用计数和终态转换必须纳入候选特定硬件链；升级不得重置计数。禁止用可能产生假阴性的 Bloom filter、简单 TTL 或可删除记录代替该精确表。

Relay 对每个非终止房间固定保存 32 项 `MemberSlotTable`，按 `slot_id=0..31` 严格排列且不得缺项。每项的规范 TLS 编码依次为 `slot_id: u8`、`retired_through: u64`、`active_present: u8`；presence 只能为 0 或 1。为空时不得有尾随字段；活动时继续依次编码 `active_incarnation: u64`、`active_member_id: opaque[32]`、`room_auth_public_key: opaque[32]`、`mls_leaf_credential_commitment: opaque[32]`、实际房间作用域 `notification_hpke_public_key: opaque[32]`、`removal_notice_hpke_key_commitment: opaque[32]`、实际 `notification_auth_public_key: opaque[32]`、`removal_notice_auth_key_commitment: opaque[32]`、`member_role: u8` 和 `can_invite: u8`。角色固定 `Ordinary=1/Administrator=2/Owner=3`，邀请位只能为 0 或 1，未知值拒绝；恰有一个活动槽必须为 Owner，且必须与房间状态中的所有者三元组一致。

`member_slot_table_hash = SHA-256(TLS-Encode("nyarl-v1/member-slot-table/v1", protocol_profile_id, room_genesis_hash, MemberSlot[32]))`。首次使用某槽时 incarnation 为 1；PendingAdmission 可以按第 8.3 节临时锁定一个空槽和 `retired_through + 1`，但只有 Add 线性化才设置 active incarnation，reservation 超时不消耗 incarnation。Remove 必须用槽内实际 HPKE 公钥生成 notice，并在清空 active 字段前把目标三元组、两把实际通知公钥及承诺复制到不可变 `RemovalNoticeCore`；Leave 没有目标通知时直接清空。notice 的认证公钥保留到 Ack/到期，之后随行清理。所有请求、事件、Ack、文件授权、控制记录和 MLS 成员绑定都必须包含 `(slot_id, incarnation, room_member_id)`；不等于当前 active 三元组或 `incarnation <= retired_through` 时永久拒绝。`retired_through == u64::MAX` 时该槽永久退役且不得回绕。客户端与 Relay 必须从相同 32 项规范表逐字节重算摘要；完整表摘要进入每个控制后状态和最终检查点。

客户端对每个房间只保留一个固定大小的 `LocalAdmissionState` 头和至多一个当前 admission payload。头包含 `protocol_profile_id`、`room_genesis_hash`、`admission_high_water: u64`、`current_admission_present: u8`、存在时的 `current_admission_serial: u64/current_binding_commitment: opaque[32]`，以及固定 32 字节 `retirement_accumulator`；presence 只能为 0 或 1，不存在时不得有当前字段。当前 payload 必须恰好是承诺对应的完整 `LocalAdmissionBindingCore`、通知/房间私钥、MLS 状态和 `AdmissionReplayBase`，并与头一起进入候选特定硬件认证状态。创建者和首次 Joiner 都从 high-water 0 分配 serial 1；之后只有成功 Add 才可检查溢出地分配 `admission_high_water + 1`。

退役原因在线编码固定为 `admission_retirement_reason: u8`：`Removed=1`、`SelfLeave=2`、`LocalActivityExpired=3`、`LocalOwnerHardExpired=4`、`LocalDissolutionExpired=5`、`LocalTimeUncertain=6`、`LocalUserPurge=7`、`RoomTerminal=8`；零值和未知值非法。这里的原因只描述当前本地 admission 为什么永久失效，不得复用第 14.4 节房间终止原因编号。`LocalUserPurge` 是不向 Relay 发送 Leave 或销毁声明的显式本地成员清理：只能在已解锁状态重新验证应用解锁秘密并确认房间创世指纹，或在 `ForkDetected/RelayOrphaned` 下由隔离核心完成相同再认证和确认；它形成 `MembershipTerminal`，不宣称远端房间终止。第 5.5 节整机本机销毁不保留任何房间表或 `LocalAdmissionState`，因此不伪造逐房间退役步骤。

每次退役必须由实现内部从已验证对象和当前认证状态重算唯一 `evidence_hash`；网络或 UI 调用者不得直接提供该值。各原因的公式固定如下，所有未另行标注的摘要均为 `opaque[32]`：

- `Removed`：`SHA-256(TLS-Encode("nyarl-v1/local-membership-retirement-evidence/v1", admission_retirement_reason: u8=1, protocol_profile_id, room_genesis_hash, removal_notice_hash))`；notice 必须是第 10.2 节针对当前三元组并已完成连续授权控制链验证的完整对象。
- `SelfLeave`：`SHA-256(TLS-Encode("nyarl-v1/local-membership-retirement-evidence/v1", admission_retirement_reason: u8=2, protocol_profile_id, room_genesis_hash, control_record_hash, canonical_control_relay_receipt_bytes: opaque<1..1024>))`；记录必须是当前三元组的有效 Leave，Commit、ControlRecord 和收据均已验证并原子合并。其他成员的 Leave 不得退役本机 admission。
- `LocalActivityExpired/LocalOwnerHardExpired/LocalDissolutionExpired`：`SHA-256(TLS-Encode("nyarl-v1/local-membership-retirement-evidence/v1", admission_retirement_reason: u8, protocol_profile_id, room_genesis_hash, decision_time_source: u8, decision_now: u64, activity_deadline: u64, owner_deadline: u64, dissolution_deadline_present: u8, dissolution_deadline: u64, last_verified_control_version: u64, last_verified_control_hash, last_verified_room_event_seq: u64, last_verified_event_hash, last_finalized_checkpoint_hash))`。时间来源只允许 `TrustedEffectiveNow=1`、`ReliableLowerBound=2`、`RecoveryDecisionNow=3`；presence 和空值遵循第 9、11.5、13 节规则，没有最终检查点时 checkpoint hash 为 `room_genesis_hash`。实现必须按第 13.5 节从三个已认证 deadline 取最小值、按固定并列优先级选择与枚举相同的原因，并验证 `decision_now >= selected_deadline`；缺少连续状态时只能使用本机最后已验证锚和不会倒退的保守时间，不能由 Relay 声明填充。
- `LocalTimeUncertain`：`SHA-256(TLS-Encode("nyarl-v1/local-membership-retirement-evidence/v1", admission_retirement_reason: u8=6, protocol_profile_id, room_genesis_hash, time_incident_id: opaque[32], incident_entry_reliable_lower_bound: u64, final_reliable_time_lower_bound: u64, last_verified_control_version: u64, last_verified_control_hash, last_verified_room_event_seq: u64, last_verified_event_hash, last_finalized_checkpoint_hash))`；incident ID 必须非零，`final_reliable_time_lower_bound >= incident_entry_reliable_lower_bound`，且同一设备级 incident 已按第 13.2 节硬件提交、恢复预算已消费并保持 unresolved。已经由可靠下界证明某个期限成熟时必须使用对应的 3、4 或 5，而不是 6。
- `LocalUserPurge`：`SHA-256(TLS-Encode("nyarl-v1/local-membership-retirement-evidence/v1", admission_retirement_reason: u8=7, protocol_profile_id, room_genesis_hash, local_purge_transaction_id: opaque[32], last_verified_control_version: u64, last_verified_control_hash, last_verified_room_event_seq: u64, last_verified_event_hash, last_finalized_checkpoint_hash))`；transaction ID 必须为本机随机非零 32 字节并随确认意图进入同一候选，幂等重试只能复用原值。`ForkDetected/RelayOrphaned` 的主动放弃使用此原因；检测到这些状态本身不触发退役，也不能自动选支。
- `RoomTerminal`：`SHA-256(TLS-Encode("nyarl-v1/local-membership-retirement-evidence/v1", admission_retirement_reason: u8=8, protocol_profile_id, room_genesis_hash, termination_evidence_hash))`；终止证据必须满足第 14.4 至 14.5 节。若转换前仍有当前 admission，同一个候选先用该原因追加恰好一个退役步骤、清除当前 payload，再把生命周期表项转成 `RoomTerminal`，不得暴露中间 `MembershipTerminal`；若此前已经是 `MembershipTerminal` 且 presence=0，则保持原累加器并只转换房间终态，不能伪造新的 serial 或重复步骤。

退役累加器空值固定为 `SHA-256(TLS-Encode("nyarl-v1/local-membership-retirement-empty/v1", protocol_profile_id, room_genesis_hash))`；退役当前 admission 时更新为 `SHA-256(TLS-Encode("nyarl-v1/local-membership-retirement-step/v1", old_accumulator, current_admission_serial, current_binding_commitment, slot_id, incarnation, room_member_id, admission_retirement_reason: u8, evidence_hash: opaque[32]))`，随后在同一候选中删除当前 payload 并把 presence 置 0。`evidence_hash` 必须按上表重算且不得为全零；原因、对象类型、当前三元组、deadline 选择或证据字段任一不一致都失败关闭。只有 `current_admission_serial == admission_high_water`、完整 BindingCore 重算 commitment 相等且 replay base 与当前 incarnation/最高已签 CheckpointAck 精确一致的状态可用；serial 小于高水位、presence=0 却携带当前字段、同 serial 不同 binding、缺失/回退 replay base、跨 incarnation base、同 serial 第二次退役或未知原因均永久拒绝。`u64::MAX` 时拒绝同一创世的任何新 admission，但仍允许清理和形成 `RoomTerminal`。该固定高水位和滚动承诺替代逐次新增的成员墓碑行，重复移除/重入不会增长本地结构。

不得进入退役累加器的路径固定为：尚未形成 current admission 的 InviteRequest/Invite/PendingAdmission 过期、取消或 Add 失败；锁定、`OwnerSoftExpired`、`DissolutionPending`、`ForkDetected`、`RelayOrphaned` 或 `TimeUncertain` 的单纯进入；消息、文件或本地历史清理；已经提交退役后的异步清理重试；以及 TPM 丢失或状态损坏到无法认证当前 admission 的场景。后者只能失败关闭或按第 5.5 节销毁整个安装实例，不能凭未认证磁盘字段伪造退役证据。presence=0 后收到有效 RoomTerminal 只转换生命周期表项，不追加虚假 serial。

`MembershipTerminal` 允许验证全新目标绑定邀请并创建更大 admission serial，但不得使用旧 MLS、旧角色、旧队列、旧文件授权或旧历史。`RoomTerminal` 禁止同一创世的任何邀请、加入和重入；继续通信必须创建新的 `RoomGenesis`。两种转换及其计数/累加器都必须经过第 5.2 节候选特定硬件提交。

## 十五、正常消息 TTL、文件 TTL 和 tombstone

- 待投递消息密文：最长 30 天，全部目标安全落盘后立即删除。
- 本地未发送 outbox：最长 30 天。
- Relay 完整文件密文：从完成提交起固定 30 天，不因下载延长或提前删除。
- 未完成文件上传：最长 30 天，部署者可设置更短但必须通过已认证限制公开。
- 邀请：固定 30 分钟。
- 删除、缺口、销毁和防回滚 tombstone 不属于可恢复内容，可超过 30 天保存；只能按第 11.5 节最终检查点和第 14.6 节生命周期房间表规则裁剪，不能仅按 TTL 删除。

首版 `LimitSetCore` 注册表固定如下。count 类值以对象数量计，byte 类值按精确字节计，time 类值按毫秒计；code 是 wire 常量而不是展示序号。字段类型自身已经固定的公钥、签名和哈希数组长度不在本表重复注册。任何表项变化都必须生成新 `limit_set_id` 和新 `protocol_profile_id`：

| `limit_code` | 名称 | `value:u64` | 单位/语义 |
| --- | --- | ---: | --- |
| `0x0001` | `MAX_MLS_REQUIRED_EXTENSIONS` | 64 | 项 |
| `0x0002` | `MAX_RELEASE_ROOTS` | 16 | 项 |
| `0x0003` | `MAX_RELAY_ENDPOINTS` | 16 | 项 |
| `0x0004` | `MAX_RELAY_ENDPOINT_SET_WIRE_BYTES` | 16384 | byte |
| `0x0005` | `ROOM_CREATE_CAPABILITY_TTL_MS` | 1800000 | ms |
| `0x0006` | `INVITE_REQUEST_TTL_MS` | 1800000 | ms |
| `0x0007` | `INVITE_TTL_MS` | 1800000 | ms |
| `0x0008` | `ADMISSION_RESERVATION_MAX_MS` | 300000 | ms |
| `0x0009` | `MAX_FUTURE_CLOCK_SKEW_MS` | 600000 | ms |
| `0x000A` | `MAX_ACTIVE_MEMBERS` | 32 | 项 |
| `0x000B` | `MAX_TARGETS_PER_EVENT` | 32 | 项 |
| `0x000C` | `MESSAGE_DELIVERY_TTL_MS` | 2592000000 | ms |
| `0x000D` | `LOCAL_OUTBOX_TTL_MS` | 2592000000 | ms |
| `0x000E` | `MAX_TEXT_UTF8_BYTES` | 65536 | byte |
| `0x000F` | `MAX_NON_FILE_CONTAINER_BYTES` | 524288 | byte |
| `0x0010` | `MAX_CONTROL_ACTION_BYTES` | 16384 | byte |
| `0x0011` | `MAX_CONTROL_RECORD_BYTES` | 16384 | byte |
| `0x0012` | `MAX_MLS_COMMIT_BYTES` | 524288 | byte |
| `0x0013` | `MAX_CONTROL_RELAY_RECEIPT_BYTES` | 1024 | byte |
| `0x0014` | `MAX_REMOVAL_NOTICE_PLAINTEXT_BYTES` | 1048576 | byte |
| `0x0015` | `MAX_REMOVAL_NOTICE_CIPHERTEXT_BYTES` | 1048576 | byte |
| `0x0016` | `MAX_REMOVAL_PROOF_ENTRIES` | 4096 | 项 |
| `0x0017` | `EVENTS_PER_CHECKPOINT` | 4096 | 事件 |
| `0x0018` | `MAX_DELIVERY_RESULTS_PER_CHECKPOINT` | 131072 | 项 |
| `0x0019` | `MAX_FILE_STATE_EVENTS_PER_CHECKPOINT` | 4096 | 项 |
| `0x001A` | `MAX_GAP_INTERVALS_PER_MEMBER_SEGMENT` | 256 | 项 |
| `0x001B` | `MAX_UNFINALIZED_EVENT_HEADERS` | 65536 | 项 |
| `0x001C` | `MAX_ORDINARY_EVENT_HEADERS` | 65440 | 项 |
| `0x001D` | `MAX_UNFINALIZED_CONTROL_RECORDS` | 4096 | 项 |
| `0x001E` | `MAX_ORDINARY_CONTROL_RECORDS` | 4000 | 项 |
| `0x001F` | `TOTAL_SAFETY_CONTROL_UNITS` | 96 | unit |
| `0x0020` | `MEMBER_RETIREMENT_UNITS` | 32 | unit |
| `0x0021` | `PERMISSION_REVOCATION_UNITS` | 16 | unit |
| `0x0022` | `OWNER_RENEWAL_UNITS` | 16 | unit |
| `0x0023` | `OWNERSHIP_TRANSFER_UNITS` | 8 | unit |
| `0x0024` | `DISSOLUTION_UNITS` | 24 | unit |
| `0x0025` | `ORDINARY_UNFINALIZED_PROOF_BYTES` | 67108864 | byte |
| `0x0026` | `SAFETY_UNFINALIZED_PROOF_BYTES` | 33554432 | byte |
| `0x0027` | `MAX_REMOVAL_PROOF_BYTES` | 100663296 | byte |
| `0x0028` | `MEMBER_RETIREMENT_UNIT_BYTES` | 589824 | byte |
| `0x0029` | `OTHER_SAFETY_UNIT_BYTES` | 49152 | byte |
| `0x002A` | `MAX_REMOVAL_NOTICE_ROWS` | 256 | 行 |
| `0x002B` | `MAX_NOTICE_ACTIVE_PENDING_TOTAL` | 256 | 项 |
| `0x002C` | `REMOVAL_NOTICE_TTL_MS` | 2592000000 | ms |
| `0x002D` | `MAX_OUT_OF_ORDER_EVENTS` | 256 | 事件 |
| `0x002E` | `MAX_OUT_OF_ORDER_PAYLOAD_BYTES` | 67108864 | byte |
| `0x002F` | `MAX_PAST_MLS_EPOCHS` | 32 | epoch |
| `0x0030` | `MAX_FILE_PLAINTEXT_BYTES` | 1099511627776 | byte |
| `0x0031` | `FILE_CHUNK_PLAINTEXT_BYTES` | 4194304 | byte |
| `0x0032` | `MAX_FILE_CHUNKS` | 262144 | 块 |
| `0x0033` | `MAX_ENCRYPTED_MANIFEST_WIRE_BYTES` | 524288 | byte |
| `0x0034` | `MAX_SINGLE_FILE_CIPHERTEXT_BYTES` | 1099516346368 | byte |
| `0x0035` | `FILE_CIPHERTEXT_TTL_MS` | 2592000000 | ms |
| `0x0036` | `MAX_INCOMPLETE_UPLOAD_TTL_MS` | 2592000000 | ms |
| `0x0037` | `MAX_PENDING_MESSAGES_PER_MEMBER` | 65536 | 项 |
| `0x0038` | `MAX_PENDING_MESSAGE_BYTES_PER_MEMBER` | 68719476736 | byte |
| `0x0039` | `MAX_PENDING_MESSAGES_PER_ROOM` | 2097152 | 项 |
| `0x003A` | `MAX_PENDING_MESSAGE_BYTES_PER_ROOM` | 2199023255552 | byte |
| `0x003B` | `MAX_FILE_CIPHERTEXT_BYTES_PER_MEMBER` | 8796093022208 | byte |
| `0x003C` | `MAX_FILE_CIPHERTEXT_BYTES_PER_ROOM` | 35184372088832 | byte |
| `0x003D` | `ACTIVITY_TTL_MS` | 2592000000 | ms |
| `0x003E` | `OWNER_TTL_MS` | 2592000000 | ms |
| `0x003F` | `OWNER_GRACE_MS` | 259200000 | ms |
| `0x0040` | `DISSOLUTION_DELAY_MS` | 259200000 | ms |
| `0x0041` | `MIN_KEEP_OR_RENEW_EXTENSION_MS` | 86400000 | ms |
| `0x0042` | `CONTINUITY_SYNC_MAX_MS` | 300000 | ms |
| `0x0043` | `MAX_LIFECYCLE_ROOMS` | 65536 | 项 |
| `0x0044` | `BRIDGE_TTL_MS` | 7776000000 | ms |
| `0x0045` | `MAX_INVITE_REQUEST_CODE_BYTES` | 131072 | byte |
| `0x0046` | `MAX_INVITE_CODE_BYTES` | 2097152 | byte |
| `0x0047` | `MAX_DESTROY_CAPABILITY_CODE_BYTES` | 1024 | byte |
| `0x0048` | `MAX_DESTROY_PROOF_CBOR_BYTES` | 1024 | byte |

首版 Profile 的有界参数固定为：

- 每个事件检查点段最多 4096 个事件。
- 每房间最多保留 65,536 个尚未被最终检查点覆盖的事件头；普通操作最多使用前 65,440 个，最后 96 个与下述安全控制 unit 一一对应。
- 每房间最多保留 4096 个尚未被已 Finalized 且覆盖对应控制版本的 `EventCheckpoint` 覆盖的控制记录；普通操作最多使用前 4,000 个，最后 96 个 `ControlCapacityUnit` 各预留一个控制记录、一个 `ControlBarrier` 事件头和最多 32 个目标投递行。
- 96 个 unit 严格分区且不得借用：32 个 `MemberRetirementUnit` 只供 Remove/Leave；16 个只供一次性清空目标全部委派权限；16 个只供 `OwnerRenewal`；8 个只供所有权转让；24 个只供正常解散发起或取消。始终维持 `remaining_member_retirement_units >= active_member_count`：Add/重新加入在新增成员后会违反时拒绝，Remove/Leave 每消费一个 retirement unit 必须在同一事务把 active member count 减一。非退役操作绝不得消费 retirement unit。
- 每房间分别维护 ordinary lane 的控制记录数、事件数、`ordinary_unfinalized_control_proof_bytes`，以及各安全分区的 unit 占用和 `safety_unfinalized_control_proof_bytes`。令每个未裁剪控制项 `entry_len = len(TLS-Encode(ControlProofEntry))`，精确包含 `control_version:u64`、Commit presence 以及三个 `opaque<a..b>` 的 Presentation Language 长度前缀和实际字节。若未裁剪 proof entry 非空，`ordinary_unfinalized_control_proof_bytes = 2 + sum(entry_len for ordinary-lane entries)`，其中唯一 2 字节是 `proof_entry_count:u16`；空集时为 0。`safety_unfinalized_control_proof_bytes = sum(entry_len for safety-lane entries)`。不得再次把 ControlRecord 内授权/ActivityRecord、commitment 外层 opaque 前缀、TLS record/QUIC framing、非 Commit payload、普通 EventHeader/EventRelayReceipt、TargetDescriptor 或应用 ciphertext计费。ordinary lane 硬上限为 64 MiB；达到后即使尚未用满 4,000 条也必须拒绝普通控制操作。
- 每次操作在改变任何状态前必须完整选择一个 lane，记录、事件、目标行和实际规范证明字节全部计入同一 lane，不得拆分。安全操作只有在 ordinary lane 的记录、事件、目标行和实际字节四项都能完整容纳时才可使用 ordinary lane；否则只能完整使用自身安全分区。幂等重试复用原 lane 和 charge。
- 96 个安全 unit 另有不可借用的 32 MiB 字节分区。按第 10.2 节字段上限，含 Commit 的最大 entry 精确为 `8 + 2 + 16384 + 1 + 3 + 524288 + 2 + 1024 = 541712` 字节，小于 `MemberRetirementUnit=576 KiB=589824`，保留 48,112 字节安全余量；无 Commit 的最大 entry 精确为 `8 + 2 + 16384 + 1 + 3 + 0 + 2 + 1024 = 17424` 字节，小于其余每个 safety unit 的 48 KiB。静态断言必须验证这两个序列化公式及 `32 * 576 KiB + 64 * 48 KiB = 21 MiB < 32 MiB`。任一组成对象、entry 或 lane 合计超过上限时必须在 ACL/版本变化前失败。
- 固定 `unfinalized_control_proof_bytes = ordinary_unfinalized_control_proof_bytes + safety_unfinalized_control_proof_bytes <= 96 MiB`。因此任何可达未裁剪控制历史连同安全 Remove 的连续授权控制链证明都不超过 `MAX_REMOVAL_PROOF_BYTES = 96 MiB`。Relay 必须计算 `retention_floor_control_version`：取所有活动 admission 当前最高已签 CheckpointAck 锚（没有则取其 Genesis/AdmissionAdd 锚）与全部未 Ack、未到期 RemovalNotice 固定 proof anchor 的最小 control version。Finalized EventCheckpoint 只有在每个受影响 admission 已用候选特定转换推进 replay base，且裁剪不越过该 floor 时，才可删除连续前缀；每删一个 entry 按其原 lane 精确返还 `entry_len` 和对应 unit，只有 entry 集合变空时才返还 ordinary lane 的 2 字节 count。不得因 Relay 声称成员已同步、notice 共用引用或 checkpoint 已签名而提前返还。
- `KeepRoom`、Add/重新加入、角色授予、邀请、普通配置、消息、文件和文件删除只能使用普通容量，绝不能占安全分区。`KeepRoom` 只有在新 `activity_deadline` 至少比当前值增加 24 小时时才创建记录，同一 operation 重试复用原记录；普通容量耗尽时它明确失败且不刷新期限。`OwnerRenewal` 使用专用分区时同样必须至少延长 24 小时，避免重复打开客户端耗尽预留。
- 有效 `DestroyProof`、自动期限终止、终止后的本地/Relay 不可逆清理、`RemovalAck`/notice 到期和检查点维护不消费 `room_event_seq` 或 `ControlCapacityUnit`，始终可以执行。
- 每房间固定移除通知池最多 256 行，并维持 `occupied_notice_count + active_member_count + pending_admission_count <= 256` 及 `active_member_count + pending_slot_reservation_count <= 32`；每行密文最多 1 MiB、固定 TTL 30 天。通知引用的共享控制链范围在 Ack、到期或房间销毁前不得裁剪，但不得为每个 notice 复制控制链；终态流式证明受上述 96 MiB 硬上限约束。
- 每成员、每检查点段最多 256 个 `GapInterval`；超过时必须改用固定 3-bit-per-sequence 结果向量和顺序累加器，不得继续增长列表。
- 每房间乱序 payload 最多 256 个事件且总计 64 MiB。
- 为处理控制屏障前迟到 payload，每房间最多保留 32 个过去 MLS epoch，且任何旧 epoch 不超过原 30 天投递期限；控制状态推进不得等待普通 payload。
- 每个安装实例生命周期最多接触 65,536 个不同房间创世；现存状态和终止墓碑共同计数，槽位不得释放或复用。

达到普通事件或控制记录软上限时，拒绝新消息、文件、邀请、`KeepRoom` 和普通配置变化，不得通过静默淘汰、伪造 Ack、忽略离线成员或裁剪未确认记录释放空间。当前有效成员拒绝检查点确认可以造成有界容量耗尽和拒绝服务；只能通过其后续有效确认或由有权限成员使用对应预留执行 Remove/Leave 解除，不能为维持可用性降低裁剪条件。

## 十六、Relay 永久丢失

本节只改变第 13.5 节的正交网络闩锁：`Reachable -> TemporarilyUnavailable -> RelayOrphaned`。`RelayOrphaned` 不是房间生命周期，不能覆盖 `MembershipLive/LocallyDestroying/MembershipTerminal/RoomTerminal` 或任何期限、时间、分叉闩锁；生命周期和销毁结果完全按第 13.5 节推导。

- 网络失败只进入临时离线；本地 outbox 和全部期限继续流逝。
- 本地必须在已知终止期限前按 13.2 节使用唯一有界连续性检查；Relay 仍不可达或验证未完成时，按软期限进入所有者只读、在终止期限到达时执行本地不可恢复销毁，不能因断网暂停、越过或重置期限。启动时已经越过终止期限则在暴露内容或普通联网前直接销毁旧成员状态。
- 同一地址出现不同 Relay 身份时失败关闭，不提供“继续连接”。
- TLS 证书只允许在同一 TLS 私钥和逐字节相同 `canonical_tls_spki_der` 上续签或更换证书链；客户端仍按 RelayIdentityCore 固定 SPKI 验证。任何 TLS 私钥/SPKI 变化、稳定签名身份变化或持久状态丢失都必须建立新 Relay 身份和新房间，不能用 endpoint revision、证书链签名或运维声明原地迁移。
- 新 Relay 使用新实例、身份、房间 ID、MLS 状态、销毁码和邀请。
- 禁止从客户端 MLS 缓存、旧数据库或文件目录重建旧房间。
- 旧房间历史不得导入新房间；它按本地期限最终销毁，用户可以提前本机清理。
- Relay 存储损坏时隔离并拒绝业务，不能跳过验证恢复。

## 十七、Tor 与 obfs4

- 公网房间默认并可强制 `TorRequired`；本机或局域网房间只可在创世时明确选择 `DirectLocalOnly`。两种值进入 RoomGenesis、邀请和传输认证材料，未知值拒绝。
- endpoint kind 与策略组合固定：`TorRequired` 允许 `TorV3`、IPv4、IPv6 或 `DnsAName`，但每一项都只能作为 Tor SOCKS 目标；DNS 名称必须由 Tor 远端解析，IP literal 也不得由本机直连，Tor 失败时不能使用相同地址降级。`DirectLocalOnly` 只允许 IPv4、IPv6 或 `DnsAName` 并禁止 TorV3。允许普通 IP/DNS 作为 Tor 出口目标不等于允许 clearnet 连接；任何集合含有与策略不匹配的单项都使整个集合拒绝，不能忽略坏项后使用其余地址。
- `DirectLocalOnly` 在把 IPv4-mapped IPv6 先规范化为 IPv4 后，只允许单播 IPv4 `127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`，以及 IPv6 `::1/128`、`fc00::/7`。IPv4 link-local `169.254.0.0/16` 必须拒绝：该块含 `169.254.169.254` 这类实例元数据地址，放行会把「导入邀请码」变成访问该主机凭据。IPv6 link-local `fe80::/10` 同样拒绝：首版 transferable `RelayEndpointSet` 不编码 interface scope/zone ID，也不得以本机接口索引例外接受。未指定地址、广播、多播、CGNAT、文档/保留范围和全部公网地址拒绝。需要无路由本地部署时使用 loopback、RFC1918 或 IPv6 ULA。
- `DirectLocalOnly` 的 IP literal 在房间创建、邀请生成/导入和每次连接前都重新分类。其主机名或 `.local` 名称不能因名称本身被信任：上述三个阶段均解析全部 A/AAAA，结果必须非空且每一项都在允许集合；任一混合、公网或非法答案使整个 endpoint 失败关闭，不能挑选其中“看起来安全”的地址。连接只能使用本次已验证集合，建立后还必须把 `getpeername` 规范化并验证它属于该集合；DNS 重绑定到集合外、代理、重定向或地址族转换均立即断开。解析结果在允许集合内变化仍须通过固定 Relay TLS 身份校验。
- `TorRequired` 的 `DnsAName` 和 Tor v3 onion 名称只作为 SOCKS 域名目标交给 Tor，绝不得先由本机 DNS 解析；IPv4/IPv6 literal 也只交给 Tor SOCKS。`.onion` endpoint 只允许 `TorRequired`，不得进入本机 DNS 查询或直连尝试。所有 kind 最终都必须通过固定 Relay TLS 身份校验。
- 传输策略只允许原地加强。把 `TorRequired` 放宽为 `DirectLocalOnly` 必须建立新房间。
- Tor Expert Bundle 和 Lyrebird 由签名离线安装包固定摘要和版本，不从网络下载。
- Tor 按需启动，使用专用数据目录、受限令牌、Job Object 和认证 ControlPort。
- 以认证 ControlPort 状态判断就绪，不解析日志文本作为权威。
- 每房间使用独立 SOCKS 隔离凭据；凭据只用于流隔离，不视为本机访问控制。
- DNS 通过 Tor 远端解析；Tor 失败、代理退出或地址策略异常立即断开且不回退。
- `.nyarl-bridge` 使用确定性 CBOR + COSE Sign1，默认 90 天有效；桥材料不进入命令行、环境变量或普通日志。

## 十八、进程和 IPC 约束

- 后台加密核心是唯一持有长期身份、本地根密钥、MLS 状态和文件库解密能力的进程。
- GUI 不直接访问网络和数据库，只通过当前用户限定的认证命名管道请求必要数据。
- 图片预览在 AppContainer 或等效低权限、无网络进程中运行，只获得单个对象能力。
- Tor/Lyrebird 使用独立受限进程，不继承核心句柄、数据库权限或 IPC 凭据。
- Relay 使用独立受限服务账户；客户端和 Relay 同机运行时也不共享数据库或密钥。
- 安装/升级辅助程序可以提权，但不得加载用户身份、MLS 状态或明文历史。
- IPC 秘密、桥材料、销毁码和 Relay 房间启动授权不得通过命令行或环境变量传递。

## 十九、确定性并发结果

| 竞争 | 结果 |
| --- | --- |
| 普通操作与销毁证明 | 普通操作先提交则随后被销毁；销毁先提交则普通操作失败 |
| 所有者续期与 72h 截止 | 截止前续期先提交可恢复；截止转换先提交则永久拒绝 |
| 正常解散取消与截止 | 截止前取消先提交只清除解散期限并重新判定全部期限；截止转换先提交则不可取消 |
| 多个终止期限同时成熟 | 最早截止决定销毁时刻；同一时刻按无活动、所有者硬期限、正常解散确定不可变原因 |
| 文件完成与成员变化 | 文件先提交则固定旧目标；成员变化先提交则上传中止 |
| 消息与成员移除 | 消息先提交属于移除前；移除先提交则旧 epoch 消息拒绝 |
| 文件下载与删除 | 每块授权为线性化点；删除后不授权新块 |
| 两个 MLS Commit | 仅首个匹配当前版本者成功，另一个丢弃并重建 |
| 同一邀请并发使用 | 仅一个 reservation/Commit 成功 |
| 相同 operation ID | 同请求返回原结果；不同请求视为攻击并拒绝 |

## 二十、统一失败行为

- Relay 身份、Profile、版本、创世、成员版本或控制摘要不匹配：永久拒绝当前操作，不自动覆盖本地状态。
- MLS 解密、Commit、Welcome 或 epoch authenticator 校验失败：冻结房间并要求诊断，不跳过消息继续处理控制链。
- 状态回滚或分叉：进入 `ForkDetected` 只读，不自动选支。
- 时间回退或不确定：进入设备级 `TimeUncertain`，撤销全部内容密钥使用并执行 13.2 节一次性有界恢复；不得把它降格为仍可查看旧内容的普通只读。
- 本地存储事务失败：不发送 Ack，不推进 MLS 状态，不展示“已发送/已投递”。
- Relay 配额或磁盘不足：在预留前拒绝，不删除既有数据腾空间。
- `TorRequired` 路径失败：明确离线，不直连。
- 未知协议字段或消息类型：按 Profile 规则拒绝，不宽松忽略关键字段。
- 清理失败：保持不可逆 `Destroying/Deleting/Aborting` 状态，重启继续清理。
- BitLocker 保护被暂停、相关卷不再 FullyEncrypted/ProtectionOn，或页面文件/休眠文件迁移到未保护卷：客户端立即锁定且不再解封内容，Relay 停止普通监听；只有恢复并重新验证全部平台门禁后才可继续，不能以应用 AEAD 为由忽略卷保护失败。

错误响应使用少量固定长度档位和统一时间预算。未经认证请求不得通过差异响应枚举房间、成员、邀请或销毁公钥。

## 二十一、实现门禁

在进入源码架构整改前，必须把以下内容转换为可执行测试矩阵：

- TLS 固定数组与变长向量不得互换；ProtocolProfileCore、72 项完整 LimitSetCore、1..16 发布根、RelayIdentityCore/EndpointSet 和全部确定性 CBOR map 生成跨实现逐字节固定向量。覆盖 extensions `0/64/65`、LimitSet `71/72/73`、roots `0/16/17`、count 少一/多一、未知/重复 code、错误 value、非规范 CBOR、未知 key、把 raw transcript 签名当 COSE `Sig_structure`、固定数组加长度前缀和变长字段去掉长度前缀，并要求在按 count 分配前拒绝超限。
- 无自引用创世构造链覆盖 Profile、pre-genesis MLS commitments、RoomGenesis、房间绑定承诺、RoomCreateRequest/创建者签名、初始 32 槽/ResultingRoomStateCore 和 kind=3 receipt；主动把 genesis/request/receipt/hash 或后生成 endpoint/state 字段塞回前置对象并拒绝。覆盖候选签收据前后、NV Extend 前后、发布前后崩溃，恢复必须逐字节发布原 request/receipt。
- 两步邀请、普通成员固定角色、房间/Relay 绑定的实际通知 HPKE/认证公钥注册、reservation、MLS Add Commit 和无历史加入；覆盖原始公钥编码、承诺、请求、Add Action 和最终 MemberSlot 任一错配拒绝，非所有者角色委派在打开邀请、reservation 和 Add 三处均拒绝。reservation 还必须覆盖到期/取消释放、同 operation 幂等、不同 operation 并发唯一 CAS、错误 slot/incarnation/receipt、过期不推进 `retired_through` 和 Add 只消费原 reservation。
- 并发 Add/Remove/Update、Commit 丢失、重复和崩溃恢复；覆盖 32 项成员槽、incarnation/admission 高水位、旧三元组拒绝、`u64::MAX` 和重复重入。LocalAdmission 另覆盖 Genesis/Add receipt 的空/非空规则、头 serial 与 BindingCore 相等、binding commitment 错配、Ack 前 replay base 替换崩溃和旧/跨 incarnation base 拒绝；为 8 种 admission 退役原因生成跨实现固定向量，覆盖 deadline 三种时间来源/并列优先级、Remove/Leave 错对象、TimeUncertain 已成熟期限必须改用 3..5、零/未知原因、全零或错算 evidence、RoomTerminal 有/无当前 admission 及同 serial 重复步骤拒绝。
- 离线目标 `RemovalNotice`、只从活动槽复制目标/通知密钥、HPKE info/AAD、不可变 core/Relay 签名、终态认证通道、Ack/30 天到期、256 行池耗尽及恶意 Relay 压制；ciphertext vector 覆盖 1,048,575、恰等于 1,048,576 和 1,048,577 字节拒绝。Genesis、AdmissionAdd、CheckpointAck 三类锚分别覆盖允许/禁止回退和跨 incarnation 拒绝。连续授权控制链证明覆盖 entry count/版本算术、Commit presence、`96 MiB - 1`、恰等于 96 MiB 和加一字节拒绝、最后一项与 notice 重复对象逐字节相等，以及换尾、拼接、错目标、错 notice ID、commitment/长度/范围/嵌套规范编码任一攻击。测试必须确认该证明不能更新 activity deadline、普通事件游标或形成 RoomTerminal。
- 恶意 Relay 重放、乱序、分叉、压制事件和错误收据。
- 消息 at-least-once、签名 Ack、30 天缺口和幂等重试；首次发送前 ciphertext/发送后 MLS 状态原子硬件提交，响应丢失只重发相同字节。
- `Stored/Rejected/Expired/Removed` 逐目标终态、`Delivered/CompletedWithGaps` 聚合、控制屏障、有界乱序、检查点确认和容量耗尽。EventCheckpoint 固定 4096 事件，覆盖 event/delivery/file/member count 的 0/边界/错值、范围末端完整状态重算、无控制和 dissolution presence 零值、Add 处可见后缀、同范围不同 hash、目标未终结禁止签名，以及 Ack 前 replay base 原子持久化。
- 1 TiB 长度边界、262,144 块、配额预留、中途成员变化和磁盘故障；覆盖固定 4,194,320 字节 chunk ciphertext、固定 4,194,422 字节完整 `EncryptedChunkWire`、`FileUploadInitWire` 成员签名/hash/RoomAuthCommand 双重绑定、幂等冲突和重启复核、持久参数与后续块/manifest 外层总块数错配拒绝、nonce/AAD/hash、最后块一次性随机 padding、recipient 集合与活动 MemberSlot/TargetDescriptor 一一对应、manifest nonce/AAD/commitment、Relay 不解密 manifest 且接收者验证精确长度/块数、Available/DeletedTombstone 两类检查点转换、自然到期不伪造事件且到期后仍可授权删除、删除 action/tombstone 公式、对象包装密钥先销毁、物理清理失败不恢复访问。
- 所有者 30 天续期、3 天只读、30 天无活动、正常 72h 解散和紧急销毁竞争。
- 每个期限之前、恰等于和之后，Relay 在线/离线，截止前接受但截止后送达、截止后才接受、连续性同步中崩溃、时钟回退/前跳、休眠和重启先推进状态；覆盖 `effective_now`/可靠下界公式、journal 持久点、可疑墙钟排除、TimeUncertain incident 硬件提交和失败后全部 `MembershipLive` 退役。
- 覆盖关机跨 deadline 后仅把 RTC 设置为 `max(H_hw,H_journal)+epsilon` 的不可检测延迟边界，以及冷启动时间大幅前调造成的提前删除；若最终引入可信外部时间/硬件方案，必须以对应测试替换这项已声明边界。
- 覆盖 Relay `R_hw/R_journal`、收据顺序高水位分离、`RelayTimeUncertain` 进入/解除的硬件提交、客户端与 Relay 时间恢复候选在 NV Extend 紧邻前的最终 UTC/单调重采样、普通监听门序、受限 `DestroyProof` 入口及所有重启/崩溃点。
- 覆盖每种 `ActivityRecord` 的固定编码、签名、subject commitment、EventHeader/检查点/ContinuityBundle 绑定、重放/错类/错版本/错 payload commitment 拒绝，以及不解密应用 payload 仍能唯一重算期限。
- TPM + 口令组合、锁屏/休眠、错误口令、本机销毁续清理，以及候选写入前、刷新后、`TPM2_NV_Extend(C)` 响应丢失、锚推进后清理前的每个断电点。
- 旧磁盘快照、同代多候选、NV 删除或重定义、TPM Clear、设备/固件变化、NV Extend 寿命/限流和高频密码状态防回滚。
- BitLocker/Windows Device Encryption 覆盖系统、安装、状态、临时、pagefile、hiberfil 和 crash dump 所在卷；测试保护 On、suspended、解密中、恢复密钥/启动介质离线读取、休眠与崩溃转储。即使卷已解锁，应用 TPM+独立解锁秘密仍必须作为第二层生效。
- payload commitment、预生成 MLS Commit/`CanonicalControlPayload`、`ControlAction`、`ControlAuthorization`、ControlRecord、`ResultingRoomStateCore`、事件/投递/gap/file-state 有序哈希链和滚动检查点的跨实现固定测试向量，包括空值、TLS 编码、排序和 4096 事件段边界；构造测试必须主动尝试授权自指、target digest 自指、manifest/recipient digest 自指、把后生成对象塞回 ciphertext 和把当前 record/event hash 塞入结果状态并确认全部拒绝。
- 65,440 普通/96 安全事件容量、4,000 普通/96 安全控制容量及其 32/16/16/8/24 分区、普通 64 MiB/安全 32 MiB/总 96 MiB 证明字节各自 `-1/恰等于/+1`、最终裁剪按实际规范字节精确返还、256 gap 区间/乱序事件、64 MiB 乱序缓冲、32 个过去 MLS epoch 和 65,536 生命周期房间耗尽拒绝。
- Relay 在普通可回滚 vTPM 云 VM 上拒绝正式初始化，并在合格物理锚实例验证旧快照及 `RelayDestroyingWithCleanupRoot -> RelayDestroyingFinalizationAnchored -> RelayDestroyed`。覆盖 finalization record 写入/刷新、最终 Extend 响应丢失、record/Name/handle 错配、服务密钥删除前后、NV 最后 undefine 前后、NV 已失但服务密钥仍在和伪造 terminal marker；任何异常不得自动删除错误 TPM 对象或开放网络。
- Tor 失败关闭、远端 DNS、ControlPort、进程树清理和桥配置泄漏；覆盖 `TorRequired` 的 TorV3/IPv4/IPv6/DnsAName 全部只经 SOCKS、DNS 不触发本机解析、IP literal 不直连，以及同一 endpoint 在 Tor 失败后不得回退。覆盖 RelayEndpointSet count `0/16/17`、not-before 前/等于、expires-at 等于/后、排序/重复、revision 跳号前进/回滚/过期/离线导入、Genesis/Invite revision/hash 错配、同身份签名但错误 SPKI、证书同 SPKI 续签和 SPKI 变化强制新 Relay。`DirectLocalOnly` 覆盖全部允许/拒绝网段、IPv4-mapped IPv6、IPv4/IPv6 link-local 与 scope 明确拒绝、混合 DNS 答案、DNS 重绑定、连接后 peer 地址复核及公网地址拒绝。
- InviteRequestCode、InviteCode、DestroyCapabilityCode 和 DestroyProof 的整数 key、schema、大小和 raw 签名固定向量；覆盖 seed 到 Ed25519 公钥与 Genesis 错配、checksum 错误、request ID 幂等/同 ID 异 proof、并发 proof、候选/NV Extend 各崩溃点及未知房间统一响应。
- 安装包签名、防回滚、错误根、离线升级和可复现构建。

## 二十二、当前源码的主要阻断差距

- 当前 MLS 使用经典套件并叠加自定义 `PqRoomKey`；加成员流程未正确传播和合并 Commit。
- 当前 Relay 可见长期身份、公用稳定 peer ID、文件名、精确大小和明文摘要。
- 当前邀请仍是未绑定目标设备的短 token，期限和状态语义不符合规范。
- 当前加入者在 MLS Add 完成前可能进入正式成员并获得历史。
- 当前离线消息没有不可变事件头、闭合的逐目标投递行、精确绑定的签名 Ack、控制屏障、认证检查点和有界 30 天缺口语义。
- 当前文件上限、块数、目标成员快照、三级配额、原子提交和 30 天持久化均不符合规范。
- 当前房间存储密钥可从 Relay 根密钥确定性派生，删除后仍可能重建。
- 当前 TPM、设备密钥和口令存在回退关系，并保留恢复功能；没有候选摘要绑定的 TPM NV Extend 双槽、sidecar 崩溃安全切换或旧快照/同代候选失败关闭。
- 当前缺少活动期限、所有者续期、只读、正常解散、销毁能力和永久 tombstone。
- 当前公共时间/IP/STUN 联网、Tor 参数和调试日志违反最小联网与元数据边界。

## 二十三、阶段 1 结论

在不降低既定安全目标的前提下，目标架构已经足够明确，可以在重大边界确认后拆分实施批次。正式发布仍被混合/PQ MLS Profile 和 TPM 实机可行性阻断；单恶意 Relay 下销毁证明可被压制是单 Relay、无外部见证架构的不可消除边界，普通可回滚云 VM 也不满足正式 Relay Profile。
