# 修改方案：删除旧 relay 明文密钥逻辑与测试残留

## 需求概述
- 目标项目：`i:\K\nyarl`
- 本次仅产出方案报告，不修改任何源码、测试代码或配置文件。
- 已确认决策如下：
  - 旧创建码、邀请码格式不保留兼容。
  - relay 明文 `room key` 导出与广播逻辑直接删除。
  - 主程序与 `tests/driver` 均不保留旧安全模型残留。
  - 新增 TLS 指纹测试与 E2E 边界测试。
  - 旧 `pq_key` 非零断言删除或替换为新模型下有效断言。
- 目标是为后续执行阶段提供完整清理路径，确保 relay 不再承担任何明文房间密钥分发职责。

## 清理原则
- 安全优先：凡属旧 relay 明文密钥模型的生成、导出、广播、缓存、断言、测试夹具，全部移除。
- 不做兼容：旧邀请码、旧创建码、旧 room 加入流程、旧 driver 用例不保留兜底逻辑。
- 端到端优先：房间密钥仅允许存在于端侧 E2E 安全边界内，不再通过 relay 明文下发。
- 单向收敛：避免“新旧双轨”并存，防止代码路径、测试矩阵和状态存储继续引用旧模型。
- 测试同步：删除旧模型相关断言时，必须同步补上 TLS 指纹校验、建连拒绝、E2E 边界测试，避免测试空洞。
- 最小残留：不仅删除主链路逻辑，也清理注释、常量、错误文案、协议码、driver 脚本和测试数据中的旧术语与旧行为假设。

## 技术方案
### 1 业务与协议层清理
- 清点 relay 侧所有与明文 `room key` 相关的命令、字段、事件、存储项、协议常量。
- 删除 relay 向客户端导出 `room key` 的接口与消息处理分支。
- 删除 relay 向房间成员广播 `room key` 的逻辑与相关事件投递。
- 若当前邀请码、创建码、入会流程仍包含旧密钥分发前提，则整体切换到新格式，不保留解析兼容。

### 2 客户端与服务层收敛
- 清理客户端连接、入房、同步状态中依赖 relay 明文密钥下发的逻辑。
- 将房间可用性判断从“收到 relay 下发密钥”改为“端侧完成新模型下的密钥就绪”。
- 删除旧 `pq_key` 非零断言，避免继续把“存在某个 relay 传来的旧字段”当作安全成立条件。
- 若断言位置仍需要安全校验，替换为新模型下的有效断言，例如：TLS 指纹已匹配、E2E 密钥状态已建立、禁止出现旧广播命令。

### 3 测试体系重构
- 删除或改写所有以 relay 明文 `room key` 下发成功为前提的单元测试、集成测试、driver 测试。
- 补充 TLS 指纹测试：
  - 正确指纹可连接。
  - 错误指纹必须拒绝。
  - 缺失指纹或格式非法必须拒绝。
- 补充 E2E 边界测试：
  - relay 无法通过旧命令取得房间密钥。
  - 加入流程不再出现旧广播事件。
  - 房间建立后消息与文件路径仍按端到端模型工作。
- 对旧 `pq_key` 非零断言相关测试，改为验证“旧字段已移除或不再参与判定”。

### 4 存储与状态切断
- 若 relay 存储、房间状态、测试夹具中存在旧明文密钥字段，执行阶段应同步删除或废弃。
- 旧格式创建码、邀请码直接视为无效输入，不做迁移兼容。
- `tests/driver` 中如有预置房间状态、脚本常量、日志断言依赖旧模型，统一切换到新协议预期。

## 涉及文件清单
> 以下为预期清理范围，用于执行阶段定位；本次不修改这些文件。

### 协议与格式
- `nyarl/src/format.rs`
- `nyarl/src/network/relay/protocol.rs`
- `nyarl/src/network/relay/room.rs`
- `nyarl/src/network/relay/file.rs`

### relay 与网络链路
- `nyarl/src/network/relay.rs`
- `nyarl/src/network/relay/manager.rs`
- `nyarl/src/network/relay/crypto.rs`
- `nyarl/src/network/secure.rs`
- `nyarl/src/network/transport.rs`

### 服务与应用流程
- `nyarl/src/service/connect.rs`
- `nyarl/src/service/room.rs`
- `nyarl/src/service/invite.rs`
- `nyarl/src/app/commands.rs`
- `nyarl/src/app/runtime.rs`
- `nyarl/src/app/events.rs`

### 加密与断言收敛
- `nyarl/src/crypto/handshake.rs`
- `nyarl/src/crypto/message.rs`
- `nyarl/src/crypto/prekey.rs`
- `nyarl/src/crypto/mls_group.rs`
- `nyarl/src/crypto/sealed_box.rs`

### 存储与配置
- `nyarl/src/store/config.rs`
- `nyarl/src/store/storage.rs`
- `nyarl/src/store/history.rs`

### 测试与 driver
- `nyarl/tests/integration_full.rs`
- `nyarl/tests/external_cli_test.rs`
- `nyarl/tests/tui_render.rs`
- `nyarl/tests/driver/`
- `nyarl/tests/instances/`
- `nyarl/nyarl-crypto-test.txt`
- `nyarl/nyarl-e2e-test.txt`
- `nyarl/nyarl-relay-test.txt`
- `nyarl/nyarl-two-clients.txt`

## 执行步骤
1. 全量检索旧 relay 明文 `room key` 相关符号、协议码、日志文案、测试断言、driver 步骤。
2. 标记所有旧创建码、邀请码解析与生成路径，确认直接切断兼容，不保留 fallback。
3. 删除 relay 侧 `room key` 导出接口、广播命令、事件下发、状态缓存与关联错误处理。
4. 清理客户端与服务层对旧明文密钥流转的依赖，改为仅接受新模型下的端侧密钥就绪状态。
5. 删除或替换旧 `pq_key` 非零断言，统一为新安全边界断言。
6. 清理存储层、配置层、测试夹具中的旧字段与旧状态假设。
7. 重写 `tests/driver` 用例编排，确保不再模拟或验证 relay 明文密钥下发。
8. 新增 TLS 指纹正反向测试，覆盖正确指纹、错误指纹、缺失/非法指纹。
9. 新增 E2E 边界测试，验证 relay 侧不存在旧命令能力且消息/文件链路仍成立。
10. 执行静态检查、编译、测试，确认主程序与 `tests/driver` 对旧模型零残留。

## 测试更新矩阵
| 类别 | 旧测试/旧断言处理 | 新增或替换验证 |
| --- | --- | --- |
| 创建码/邀请码 | 删除旧格式兼容测试 | 新格式解析成功 旧格式拒绝 |
| relay room key 导出 | 删除成功导出断言 | 请求旧命令时返回拒绝或不存在 |
| relay room key 广播 | 删除广播成功断言 | 房间建立后不存在旧广播事件 |
| pq_key 非零断言 | 删除或替换 | 校验 TLS 指纹匹配与新 E2E 状态成立 |
| 客户端入房流程 | 删除依赖 relay 明文密钥到位的测试 | 端侧密钥就绪后可完成入房 |
| TLS 建连 | 旧测试若未覆盖则新增 | 正确指纹通过 错误指纹拒绝 缺失指纹拒绝 |
| 消息 E2E | 清理旧模型前提 | relay 无法取得明文且消息可正常收发 |
| 文件 E2E | 清理旧模型前提 | relay 无法取得文件明文且下载校验通过 |
| driver 自动化 | 删除旧脚本步骤 | 新脚本覆盖 TLS 指纹与 E2E 边界 |
| 回归测试 | 清理旧安全模型残留断言 | 检查源码和 driver 不含旧协议关键路径 |

## 回滚预案
- 以提交粒度回滚 删除旧逻辑过程中若出现大面积入房失败或测试体系失真 直接回退整组改动
- 若 TLS 指纹测试与 E2E 边界测试未补齐 不允许仅删除旧测试后合入
- 若执行中发现仍有模块依赖旧 `room key` 广播 执行回滚并重新梳理依赖图后再推进
- 若 `tests/driver` 重构后无法稳定复现新流程 回滚 driver 改动并拆分为独立修复批次
- 回滚后保留本方案文档 作为下一轮拆分执行依据

## 验收标准
- 源码中不再存在 relay 明文 `room key` 导出与广播主链路
- 旧创建码、邀请码格式不再被接受 不保留兼容解析
- 主程序与 `tests/driver` 不再引用旧安全模型关键路径、关键断言与关键测试夹具
- 旧 `pq_key` 非零断言已全部删除或替换为新模型有效断言
- TLS 指纹测试已覆盖成功与失败场景
- E2E 边界测试已覆盖消息与文件链路 且验证 relay 无法承担旧明文密钥职责
- 测试矩阵与文档能明确证明 旧 relay 明文密钥逻辑及测试残留已清理完成

## 2026-07-09 收尾结果
- K/L/M 当前已验证通过：K 6/6、L 2/2、M 4/4，总计 12/12
- `cargo check --bin nyarl` 通过
- `cd tests/driver; cargo check` 通过
- driver 收尾已保留 TLS pinned 约束 未恢复旧 room key 明文逻辑 未回退为明文 TLS 外链路
