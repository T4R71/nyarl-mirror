# P0-1 设计：让恶意中继拿不到房间密钥（邀请绑定）

状态：设计草案，未实施。日期：2026-11-23。

## 一、问题

当前加入链路：

1. 中继为房间签发邀请码，`invite_token` 由**中继**生成并写入邀请码（`src/network/relay/room.rs` 的 `handle_invite_gen`）。
2. 加入者向中继出示 `invite_token`，中继核销后推送 `RoomMemberJoined { peer_id, identity_pk }`（`src/network/relay/room.rs` → `src/network/node/room_reader.rs:198-202`）。
3. 创建者收到 `RoomMemberJoined` 后把 `(room_id, peer_id)` 记进 `authorized_mls_peers`（`src/app/events.rs:660-676`）。
4. 加入者通过 **1v1 会话**发 `UserMsg::KeyPackage`；创建者据此调 `try_issue_mls_welcome`，把 `MlsWelcome { welcome, ratchet_tree, pq_room_key }` 经 1v1 会话发回（`src/app/events.rs:87-146`）。

第 4 步走 1v1 是对的：Welcome 不会被中继看到。真正的缺口在第 1、2 步——**准入秘密由中继掌握**。恶意中继可以：

- 凭空推送一条 `RoomMemberJoined`，`peer_id` 取它自己新铸身份的哈希、`identity_pk` 取对应公钥；
- 用该身份向创建者发起 1v1 连接（`peer_id` 由握手出示的公钥算出，天然一致）；
- 发一个 KeyPackage，于是拿到 `pq_room_key` 与后续所有房间消息的解密能力。

注意：中继**不能**冒充任意既有成员（那需要找到哈希等于目标 peer id 的公钥），但「自铸一个新成员」已经足够。

## 二、目标与不变量

- I1：没有邀请码的人（含中继自己）无法让创建者发出 Welcome。
- I2：邀请码里的准入秘密对中继不可见。
- I3：一次性：同一份邀请被用掉或被伪造尝试消耗后不可再用；创建者要能区分「重放」与「新加入」。
- I4：不依赖中继的诚实性；中继只能做拒绝服务。

## 三、方案：客户端持有的 join_secret

### 3.1 邀请码里加一段中继看不见的秘密

邀请码是客户端自行编码的 payload（`src/format.rs` 用的是客户端静态密钥封装，中继只拿到它需要核销的 `invite_token`）。在 payload 里增加：

```
join_secret: [u8; 32]   // 客户端 CSPRNG 生成
```

`join_secret` **只出现在邀请码里**，不进入任何发给中继的信令。中继因此永远不知道它。

### 3.2 谁签发邀请，谁保存 secret

- 只允许**房间创建者**签发邀请（成员要邀请人时，先经 1v1 向创建者请求，创建者签发后把邀请码回传）。理由：secret 必须由最终校验方持有，否则还要多一条「secret 回传给创建者」的路径，攻击面更大。
- 创建者把 `(room_id, join_secret, 过期时间)` 落到加密存储，房间状态里维护一个待用集合；签发上线设上限（例如每房间 32 个未使用邀请），超过就拒绝签发。

### 3.3 加入者在 KeyPackage 请求里带上 secret

`UserMsg::KeyPackage` 增加 `join_secret: [u8; 32]`（线协议加新 type byte，不复用旧格式）。

创建者收到后：

1. 查 `(room_id, join_secret)` 是否在待用集合里；
2. 不在 → 记一条系统提示「拒绝未授权的加入请求」，**不发 Welcome**；
3. 在 → 从集合移除（一次性），再走现有 `try_issue_mls_welcome`。

### 3.4 中继还能做什么

- 丢弃 `RoomMemberJoined`：加入者拿不到 Welcome，等于拒绝服务（可接受，且用户能看到「等待创建者响应」）。
- 重放旧的 `RoomMemberJoined`：无害，secret 已核销或不存在。
- 伪造任意数量的加入请求：每个都被拒绝，且会消耗创建者的提示条数——加限速（每房间每分钟 N 条拒绝提示，超出只记 dlog）。

## 四、落地清单

| 文件 | 改动 |
|---|---|
| `src/format.rs` | 邀请 payload 增 `join_secret`，版本号 +1；旧版邀请码解析后标记为「不支持，需重新生成」 |
| `src/service/invite.rs` | 生成邀请码时生成 secret，并把它交给创建者状态保存 |
| `src/network/node/types.rs` | `UserMsg::KeyPackage` 增 `join_secret` |
| `src/network/node/wire.rs` | 新 type byte（0x08），读写与测试 |
| `src/app/events.rs` | `KeyPackageRx` 分支校验 secret，核销后再生效；`RoomMemberJoined` 不再单独构成授权 |
| `src/store` | 待用邀请集合的加密持久化（与房间状态同库） |
| `src/room_protocol.rs` | 只在开发命名空间里保留旧字段，正式版本禁用它 |

## 五、验收

1. 单测：无 secret、错误 secret、已核销 secret 三种请求都拿不到 Welcome。
2. 单测：正确 secret 只成功一次，第二次被拒。
3. 集成测试：模拟中继伪造 `RoomMemberJoined` + 自铸身份请求 KeyPackage → 创建者不发 Welcome。
4. 回归：正常邀请加入路径仍然成功。

## 六、为什么不在这一轮直接做

- 要动邀请码格式、生成流程、存储结构与线协议四处，且与正在实施的「成员移除/密钥轮换」共享 `app/events.rs` 与 `UserMsg`，并行改会互相踩。
- 轮换链路落地后，`RoomKeyUpdate` 已经提供「创建者 → 成员」的密钥分发通道，邀请绑定可以复用同一套状态机，改一次比改两次省事。
