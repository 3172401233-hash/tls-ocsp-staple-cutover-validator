# TLS OCSP Staple Cutover Validator

证书链轮换、委派 OCSP responder 切换和多区域边缘代理滚动升级同时发生时，
本项目用 Python 标准库实现一个确定性的握手安全校验器与事故验收器。它不是真实
TLS 协议栈，也不发起网络连接或加载真实证书；证书链、OCSP 响应、nonce、会话、
区域副本和等待队列都被建模为带签名完整性、代次围栏、虚拟时钟和硬内存上限的状态。

目标是把题目中的安全不变量变成可执行测试和一键验收：旧中间证书撤销后，旧 staple
不能建立新连接；新 OCSP 响应不能与旧链配对；缓存、跨区域副本、nonce 和会话恢复
都不能复活过期或撤销结果；must-staple 缺 staple 必须明确失败；任何验证失败都
fail-closed，不降级到无 OCSP/无当前撤销检查的连接。

## 运行

环境要求 Python 3.10+，仅使用标准库；当前容器使用 Python 3.14 验证。

```bash
# 编译、28 个 unittest、完整 80 集混沌和 12 项验收
./run_checks.sh

# 只运行完整验收并写 JSON 报告
python3 validate.py

# 快速验收（20 集混沌、较小基准）
python3 validate.py --quick

# 只运行测试
python3 -m unittest discover -s tests -v
```

完整报告默认写入 `artifacts/ocsp-cutover-report.json`，一键脚本日志写入
`artifacts/run-checks.log`。任何正确性、收敛、SLO 或内存上限检查失败时，
`validate.py` 返回非零退出码。

## 核心绑定

每次完整握手或会话恢复都必须通过同一个不可变代次元组：

```text
listener/SNI
+ certificate_chain.epoch
+ certificate_chain.digest
+ leaf.serial
+ intermediate.key_id / issuer binding
+ ocsp.responder_id
+ ocsp.responder.epoch
+ ocsp.response_id / signature
+ handshake client_nonce（当 ClientHello 携带 nonce 时）
```

校验顺序不是“缓存里有响应就新鲜”，而是：

1. 验证呈现链的角色顺序、主体/签发者链接、HMAC 签名、有效期和撤销状态。
2. 检查 OCSP 结果声明的链代次、链摘要、叶证书序列号和 issuer key 绑定。
3. 检查 OCSP responder ID/代次等于监听器当前激活 responder，并通过集群轮换围栏。
4. 验证 OCSP 签名、responder 证书委派链、responder 证书有效期和撤销状态。
5. 只使用 OCSP 响应自身的 `thisUpdate/nextUpdate` 判断时间窗；缓存写入时间、
   跨区域副本接收时间和 nonce 缓存都不能延长有效期。
6. 检查 OCSP 状态必须为 `GOOD`；`REVOKED`、`UNKNOWN` 和过期响应均拒绝。
7. 严格匹配当前 ClientHello nonce；nonce 首次通过校验后一次性消费，重放被拒绝。
8. 只有全部通过才创建完整握手会话；失败不写会话、不返回可继续的错误连接。

会话恢复不跳过当前撤销检查。会话记录绑定原始链摘要、链代次和 responder 代次；
恢复时重新验证当前链和撤销注册表，检查集群目标代次/退休 responder，并从精确
`(chain_digest, leaf_serial, responder_epoch)` 缓存键取得当前有效 OCSP 证明。
缓存 staple 缺失、过期或状态无效时，恢复同样被拒绝并要求完整握手。旧 G1 会话
遇到已撤销的 `INT-OLD-001` 时返回 `SESSION_REVOCATION` 和
`full_handshake_required=true`，客户端必须重新完整握手。

## 事故剧本

默认种子 `81802` 的世界包含 3 个区域、6 个 API 边缘节点，以及每个节点上的
`api.edge.test` 受影响监听器和 `console.edge.test` 未受影响监听器：

- G1：叶证书 `LEAF-OLD-001` + 旧中间证书 `INT-OLD-001` + 根 CA；
  responder `ocsp-api#1`，响应 `OCSP-OLD-GOOD-001`。
- G2：新叶证书 `LEAF-NEW-002` + 新中间证书 `INT-NEW-002` + 同一根 CA；
  responder `ocsp-api#2`，响应 `OCSP-NEW-GOOD-002`。
- Console：独立 `console.edge.test` 链和 responder，不参与本次 API 轮换。

虚拟时间线如下：

| 时间 (s) | 事件 | 守卫结果 |
|---:|---|---|
| 0.00 | 开启单调 cutover fence，目标 G2/R2，退休 R1 | 所有监听器记录围栏 |
| 0.10 | `edge-east-1` 原子升级到 G2/R2 | 旧会话被清理 |
| 0.15 | 新 R2 响应搭配旧 G1 链 | 拒绝代次/委派错配 |
| 0.20 | 撤销旧中间证书 `INT-OLD-001` | 撤销成为终态事实 |
| 0.20–0.25 | 升级节点的 nonce-bound 与缓存 staple 正常握手 | 接受并建立 G2 会话 |
| 0.35 | 晚升级节点 `edge-north-2` 返回旧 staple | `INTERMEDIATE_REVOKED` |
| 0.50–1.00 | `edge-east-2`、`edge-west-1` 滚动升级 | 状态切换 |
| 0.55 | `edge-west-1` 已取得新响应但仍用旧链 | 拒绝 `new response + old chain` |
| 0.80–1.10 | 跨区域副本写入 `nextUpdate=0.60` 的旧响应 | 1.10s 判定过期且 nonce 不对应 |
| 1.05 | 当前 G2/R2 响应超过 `nextUpdate=0.90` | `OCSP_EXPIRED` |
| 1.20–1.21 | normal client 的 nonce 被错配到另一响应 | 首次 `NONCE_MISMATCH`；同 nonce 精确重试成功 |
| 1.25–1.26 | 旧 G1 会话恢复及随后旧链完整握手 | 分别 `SESSION_REVOCATION`、`INTERMEDIATE_REVOKED` |
| 1.30–1.31 | must-staple 节点缺 staple，进入有界验证队列 | 明确 `MISSING_STAPLE`；队列处理后重试成功 |
| 1.40 | G2 会话执行当前检查后恢复 | `RESUMED` |
| 1.50–2.00 | `edge-west-2`、`edge-north-1` 升级；console 持续流量 | 全部成功 |
| 2.70 | 最后一个节点 `edge-north-2` 升级 | 收敛时间 2.70s |
| 2.75 | 之前失败的旧客户端在该节点重试 | G2/R2 接受 |
| 2.80–2.90 | console 恢复/流量，全舰队缓存与 nonce 批次 | 36 个 console 结果全部接受；最终 API 全部绑定 G2/R2 |

一次完整 `run_incident()` 记录 63 个握手结果：9 个攻击/缺证场景全部明确拒绝，
54 个合法结果接受；36 个 console 结果全部成功；内存违规为 0。`legacy.py`
中的无围栏旧语义对照使用相同输入，稳定复现 6 类错误接受：

- 撤销旧链仍接受旧 staple；
- 新响应配旧链仍接受；
- 过期跨区域副本被缓存接收时间“续命”；
- nonce 缓存交叉映射导致错误响应被接受；
- 撤销后旧会话跳过当前检查并恢复；
- must-staple 缺失时降级完成握手。

此外，`run_chaos_suite(80)` 使用固定种子随机排列撤销时间、节点升级时间、
旧/新 staple、链覆盖、nonce 和并发式握手变体；80/80 集安全收敛，最大收敛时间约
2.80s，且每集结束时所有内存容器都不超过硬上限。

## 内存上限

每个监听器独立拥有五类热路径状态，全部由 `BoundedLRU` 或 `BoundedQueue`
承载，同时限制 entry 数和规范化序列化字节数，并计入每项对象开销：

| 状态 | 默认 entry 上限 | 默认字节上限 | 溢出行为 |
|---|---:|---:|---|
| OCSP staple 缓存 | 512 | 512 KiB | LRU 淘汰；单值过大拒绝写入 |
| OCSP nonce 缓存 | 4096 | 512 KiB | TTL + LRU；已消费 nonce 重放拒绝 |
| 证书链缓存 | 128 | 512 KiB | LRU 淘汰旧代次 |
| TLS 会话缓存 | 2048 | 1 MiB | LRU 淘汰；会话记录自带过期时间 |
| 等待验证队列 | 512 | 128 KiB | 满时 `QueueFull`，背压并拒绝本次缺 staple 握手 |

另外还有 bounded responder 代次缓存和撤销墓碑表。`checks.memory_cap_probe()`
会主动验证 LRU entry/byte 双上限、超大值拒绝、队列 entry/byte 满拒绝；
`MemoryLimits.compact()` 用于并发和混沌压力测试。正式验收 JSON 的
`checks[9]` 包含事故舰队每个监听器的实际 `entries/used_bytes/max_*` 统计。

## SLO 验证方法与最近结果

`benchmark.py` 包含两部分：

- 真实 in-process 守卫探针：直接调用 `TlsListener.handle()`，测量真实 Python
  校验热路径吞吐和延迟；
- 种子确定的 SLO 配对模型：使用相同的网络/TLS 服务时间分布（18–24ms 基础网络
  加稀有后端尾延迟），叠加真实探针测得的守卫中位开销和封顶后的 P99 开销，
  比较基线 G1/R1 与轮换后 G2/R2。多轮交替种子和固定随机序列使结果可复现。

在当前容器执行 `./run_checks.sh` 的最近完整结果：

- 28 个 `unittest` 全部通过。
- 12 项验收全部 `PASS`，`validate.py` 退出码 0。
- 复合事故不变量违规 0；收敛时间 `2.700s <= 3.000s`。
- 80/80 随机混沌 episode 通过，最大恢复时间约 `2.800s`。
- SLO 模型吞吐比值中位数约 `0.987`、最差轮约 `0.987`，高于 `0.80`。
- SLO 模型 P99 比值中位数约 `1.011`、最差轮约 `1.014`，低于 `1.10`。
- 真实守卫探针在该次运行中约 `5.5k–7.4k handshake/s`；绝对数值随机器负载变化，
  报告 JSON 保留原始测量值，安全门限使用可复现的配对 SLO 模型。
- 内存探针全部通过；事故舰队 `memory_violations=[]`。

## 代码结构

| 文件 | 职责 |
|---|---|
| `ocsp_cutover/model.py` | 证书链、OCSP 结果、nonce、会话、验证任务、握手输入/输出和拒绝码 |
| `ocsp_cutover/bounded.py` | entry/byte 双上限 LRU、FIFO 队列和内存计量 |
| `ocsp_cutover/crypto.py` | 规范化 JSON、SHA-256 摘要和 HMAC-SHA256 签名/验证 |
| `ocsp_cutover/clock.py` | 可复现虚拟时钟 |
| `ocsp_cutover/pki.py` | 证书/链/OCSP 签发与验证、撤销注册表、轮换围栏 |
| `ocsp_cutover/guard.py` | 边缘监听器握手决策、代次绑定、nonce、会话复查和验证队列 |
| `ocsp_cutover/factory.py` | 三区域六节点、G1/G2、console 世界装配 |
| `ocsp_cutover/legacy.py` | 无围栏旧语义对照和六类事故症状复现 |
| `ocsp_cutover/scenario.py` | 复合事故时间线、不变量收集和 80 集混沌 |
| `ocsp_cutover/benchmark.py` | 真实守卫探针与配对 SLO 模型 |
| `ocsp_cutover/checks.py` | 内存硬上限主动探针 |
| `ocsp_cutover/acceptance.py` | 检查清单、JSON 报告和 CLI |
| `validate.py` | 根命令入口 |
| `tests/` | 有界结构、守卫绑定、事故剧本、混沌和 CLI 测试 |

## 接入真实边缘代理时的映射

将 `TlsListener` 的判定放在 TLS 握手发送 `CertificateStatus` 和创建/恢复会话
的权威决策点：

- 用真实 X.509 链和 OCSP 响应替换 `CertificateRecord/OcspResult`，但保留
  `(chain_epoch, chain_digest, leaf_serial, responder_epoch, nonce)` 的不可变
  绑定和校验顺序。
- 将 HMAC 完整性模型替换为真实 CA/OCSP responder 签名验证，并接入 CRL/OCSP
  撤销广播；撤销墓碑必须持久化且不可被缓存或副本覆盖。
- 将 `BoundedLRU/BoundedQueue` 换成带实际对象字节计量、TTL、LRU 和背压的
  生产缓存；队列满时对 must-staple 立即失败并触发异步刷新，而不是无限排队。
- 会话缓存条目必须保存链/responder 代次和撤销围栏版本；恢复时调用当前撤销
  视图，旧代次会话直接要求完整握手。
- 控制面使用单调 fence/版本号推送链、responder 和撤销；节点只有在全部绑定
  一致后才宣告收敛，验收器的 3 秒门限可替换为真实事件时间戳和多区域 ACK。
