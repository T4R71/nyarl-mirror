# `.plan` 索引

按文件名日期排序。状态栏只写能从代码里核到的事实，判不准的标「推断」。

| 文档 | 一句话 | 日期 | 状态 |
|---|---|---|---|
| `20260709-P0-TLS-E2E-hardening.md` | P0 整改方案：传输层改 rustls/TLS + 固定指纹、拒绝 TOFU，应用层保留 MLS/棘轮 | 2026-07-09 | 已实施（TLS 固定指纹与 E2E 在代码里；见下「核对点」1） |
| `20260709-remove-legacy-relay-key-tests.md` | 方案：删掉 relay 明文房间密钥分发与相关测试残留 | 2026-07-09 | 已实施（推断：relay 只存密文，见核对点 2） |
| `20260728-private-secure-communication-product-plan.md` | 产品需求基线：定位、边界、实施阶段、发布验收 | 2026-07-28 | 基线。文中「四个重大边界待确认」是当时状态 |
| `20260728-private-secure-communication-protocol-spec.md` | 协议与状态机目标规范（必须/不得/应当） | 2026-07-28 | 草案。文档自己声明「定义目标行为，不表示当前源码已经实现」 |
| `20260728-private-secure-communication-threat-model.md` | 威胁模型与残余风险 | 2026-07-28 | 草案。同上，描述目标系统 |
| `20261123-p0-1-invite-binding-design.md` | 设计：让恶意中继拿不到房间密钥（邀请绑定） | 2026-11-23 | 文档自称「设计草案，未实施」；现状看来已被房间创世 + capability 校验覆盖（推断，见核对点 3） |
| `20261124-product-architecture.md` | 产品形态与架构定稿：常驻 daemon + 可换前端、混合拓扑、24h 信箱、默认临时、伪装命名 | 2026-11-24 | 定稿，主体已落地（核对点 4） |
| `20261124-relay-deployment.md` | 中继部署与流量伪装：机器、反代、日志、残余风险 | 2026-11-24 | 待修订：第四节的启动参数与前置反代方案和当前二进制不一致（核对点 5） |

## 核对点

1. `src/network/tls.rs` 的 `FingerprintSet`（当前 + 备用两枚，常量时间比对）与
   `src/network/relay.rs` 的 `connect_relay_tls`/`accept_tls_server`：客户端连中继必须带期望
   指纹。旧 README 里「创建码与邀请码必须带 `tls-<64hex>` 指纹段」的说法在 `src/format.rs`
   里找不到依据（邀请码格式是 `sealed_box(InvitePayload)`，字段里没有指纹；房间码的 TLS
   指纹走房间创世状态）。
2. `src/network/relay/mailbox.rs` 只做「按键存字节/取字节/删字节」，键是
   `b"m1" ‖ bucket_le(8) ‖ tag(16) ‖ nonce(16)`，值是客户端密文，没有房间密钥分发的余地。
3. `src/network/relay/room.rs:328` 有 `room creation capability or genesis binding mismatch`，
   房间创世用 `SignedDevelopmentRoomGenesis` + capability；这与 `20261123` 文档的目标一致，
   但文档逐条要求未全部复核，故标推断。
4. 对照 `20261124-product-architecture.md` 的决策表：daemon + IPC（`src/daemon/`、`src/ipc/`）、
   单文件加密容器（`src/store/container.rs`）、假口令第二槽（`src/auth/passphrase.rs`）、
   24h 标签化信箱（`src/network/relay/mailbox.rs`）、固定房间才写历史
   （`src/service/room.rs:375`）、伪装命名（`src/brand.rs`）都能对上。
5. `20261124-relay-deployment.md:69` 写「只监听回环：启动参数 `--host 127.0.0.1 --port 9000`」，
   但 `src/bin/nyarl-relay.rs:47` 的用法串里没有 `--host`，`src/network/relay/manager.rs:161`
   与 `src/network/relay/room.rs:1130` 都 bind `0.0.0.0:<port>`；同文档第三节的 nginx
   前置 + `X-Sync-Proto: 2` 头在代码里也搜不到，中继是自己终结 TLS 并固定自签证书指纹。
   这两处属于文档滞后，改代码还是改文档需要先定，暂按「文档待修订」记着。

## 约定

- 这里的文档分三类：**方案/设计**（改什么、为什么）、**基线/规范**（目标行为，不保证已实现）、
  **定稿**（已确认的决策与部署方式）。判断当前行为一律以源码为准。
- 新文档用 `YYYYMMDD-主题.md` 命名，并回到本索引登记。
