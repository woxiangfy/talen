# require_e2e 端到端加密方案（定案）

> 状态：定案实施版（2026-12-19）。一个开关 `[e2e] require = true` 声明即用；**零持久化**——不落盘任何密钥/身份/信任状态、无证书、无信任库、无发卡绑定、无 SAS、无带外核对；全自动、无中心、与 access card 完全解耦；协议全 additive，与 legacy 完全兼容共存。
> 前置：P0 清理（整体删除上游 secure_mode 派生代码）后的 legacy 基线上实施。历史设计演进（已废弃）归档于 [docs/legacy/e2e-encryption-plan-history-2026-12-19.md](legacy/e2e-encryption-plan-history-2026-12-19.md)。

---

## 1. 目标与边界

### 1.1 目标

- **数据面 payload 的机密性、完整性与前向保密**：中继与同网成员（包括持有 `network_secret` 者）无法解密或篡改数据；防重放、注入、反射、跨 peer 重定向、协商降级。
- **声明即用**：节点配置 `require = true` 后，仅约束"以自己为端点"的双向数据交互；本地强制、fail-closed、不依赖中心服务或全网协调。未声明节点之间行为完全不变。
- **零持久化、零运维**：密钥每次协商临时生成、仅驻内存、用后 `zeroize`；新增/重启/重装节点不需要任何密钥分发、状态同步或人工操作。

### 1.2 安全边界（诚实声明）

| 防 | 不防（分层归位，非缺口） |
|---|---|
| 被动窃听（含持 `network_secret` 的观察者、诚实但好奇的中继）：无法解载荷 | **节点归属认证/防冒充（含协商时刻主动 MITM）**：属**组网层身份治理**职责，不在 E2E 范围——ID/IP 归属由组网层保证（现状为自报 ID + 网络内互信模型）；若未来要求防内鬼冒充，由组网层引入身份绑定并单独立项，不混入 E2E |
| 无 `network_secret` 攻击者的篡改/注入/重放/反射/降级（HMAC proof + transcript 绑定） | 元数据：PeerManagerHeader、包大小/时序对中继可见 |
| 特定触发面封堵：垃圾包打掉会话/触发重协商（本可被当 DoS 杠杆，已移除） | 一般 DoS/可用性（丢包、洪泛、路由篡改） |
| 算法降级、旧 generation 重放、跨 peer 会话错配 | legacy/未声明节点间流量（既有 network-key 模型） |

> 会话内来源真实性：会话建立后，包只能来自持有该会话密钥的端点（key confirmation + 内层回显绑定）。跨会话的节点归属认证不在本层职责（见上表）。

---

## 2. 机制总览

```text
声明（配置）          协商（peer RPC，1 RTT）        数据面（每包）
require = true   →   临时 X25519 ECDH + HMAC proof →  AEAD 封装整包 payload
features/路由通告     派生会话密钥（仅内存）           must_e2e 强制，fail-closed
```

- 每次协商（含 rekey）生成**新的**临时 X25519 密钥对；派生完成后立即 `zeroize` 临时私钥。前向保密：会话结束后任何密钥泄露（含 `network_secret`）不解历史载荷。
- 无身份密钥、无证书、无信任库、无 pin、无 SAS；"身份"只存在于会话生命周期内（会话密钥即凭证）。
- 控制面（HandShake/Ping/路由/卡认证/peer RPC 含协商本身）豁免，走原路径——协商必须在会话建立前可用。

---

## 3. 声明与传播

| 机制 | 改动 | 说明 |
|---|---|---|
| 能力串 | `HandShakeRequest.features` 无条件附加 `talen-e2e-v1` | 新节点无条件声明能力（旧节点忽略）；声明节点首轮即可判断对端是否支持 |
| 声明字段 | `peer_rpc.proto` `HandshakeRequest` 增 `optional bool e2e_required = 8;` | 动态策略（可热更新），不是能力；旧节点忽略 |
| 路由传播 | `common.proto` `PeerFeatureFlag` 增 `bool require_e2e = 13;`（`secure_mode = 12`、`is_credential_peer = 8` 置 reserved） | OSPF `RoutePeerInfo.feature_flag` 携带；供远端提前触发协商，**不是安全依据**（被剥离至多丢包） |
| 直连准入 | 本地声明且对端握手无 `talen-e2e-v1` → 拒绝连接 | 在卡认证/PeerMap 注册之前；客户端与服务端两条握手路径都检查，attached 豁免 |
| 热切换 | 更新 context 声明 + `sync_now` 立即路由同步 + 对已注册 peer 主动发起协商 | 已有连接不重握手；关闭声明不立即销毁 Active 会话（宽限 30–60s 覆盖对端未同步窗口） |

```text
must_e2e(peer) = local.require_e2e || advertised_require_e2e(peer)
```

`advertised_require_e2e` 来源按可信度合并：直连握手 `e2e_required`、路由 flag、**协商报文里被 HMAC 覆盖的 `e2e_required`**（记为 per-peer 已学习声明，避免路由 flag 被剥离后永久丢包；其可信度为 network-secret 级，语义边界见 §1.2）。清除规则：peer 移除、新协商明确 `e2e_required=false`、或路由明确收回。

---

## 4. 会话协商（`E2eSessionRpc`，2 消息 / 1 RTT）

### 4.1 Proto（additive）

```proto
service E2eSessionRpc {
  rpc Negotiate(E2eNegotiateRequest) returns (E2eNegotiateResponse);
}

message E2eNegotiateRequest {
  bytes initiator_ephemeral_pub = 1;   // 32B X25519 临时公钥
  bytes initiator_nonce = 2;           // 16B 随机数
  bool e2e_required = 3;               // 发起方声明
  bytes initiator_proof = 4;           // HMAC-SHA256(auth_key, "talen-e2e-req-v2" || transcript_prefix)
  bytes session_id = 5;                // 16B，应答匹配/防重放
  uint32 generation = 6;               // 会话代数：首建 1，rekey = active+1
  repeated string supported_algorithms = 7;  // 按偏好排序
}

message E2eNegotiateResponse {
  bytes responder_ephemeral_pub = 1;
  bytes responder_nonce = 2;
  bool e2e_required = 3;
  bytes session_id = 4;                // 回显
  bytes responder_proof = 5;           // HMAC-SHA256(auth_key, "talen-e2e-resp-v2" || full_transcript)
  string selected_algorithm = 6;
}
```

不新增 `PacketType`、不替换 HandShake、不引入任何身份/凭据/证书字段。

### 4.2 transcript 与 proof

- **认证密钥**（域分离，仅此一用）：`auth_key = HMAC-SHA256(network_secret, "talen-e2e-auth-v1")`。作用：防无 `network_secret` 攻击者的篡改/注入，防误协商/反射/降级；**不是**抗 `network_secret` 持有者的端点认证（见 §1.2）。
- **transcript 固定编码**（长度前缀、域分隔、顺序固定）：`"talen-e2e-v1"`、`network_name`、双方 `peer_id`、双方临时公钥、双方 nonce、`session_id`、`generation`、双方 `e2e_required`、发起方算法列表、所选 `algorithm`。请求 proof 覆盖前缀，应答 proof 覆盖完整 transcript；请求/应答域标签不同防反射。

### 4.3 密钥派生

```text
shared = X25519(local_ephemeral_priv, peer_ephemeral_pub)   # 拒绝全零/低阶点
transcript_hash = SHA-256(full_transcript)
root_key = HKDF-Expand(HKDF-Extract(salt = transcript_hash, ikm = shared), "talen-e2e-session-v1", 32)
```

喂给 `SecureDatagramSession::new(root_key, generation, 0, alg, alg)`。方向映射固定：initiator 发 `AToB`/收 `BToA`，responder 相反（固定向量测试）。临时私钥、`shared` 派生后 `zeroize`。

### 4.4 校验顺序与防重放（fail-closed，防 CPU DoS）

1. 格式/长度 → 2. **RPC 来源校验**（`PeerRpcPacketProcessor` 处校验 `header.from_peer_id == RpcPacket.from_peer`，不一致丢弃，全部 peer RPC 服务受益）→ 3. `initiator_proof` 常量时间验证（**先验 proof 再生成临时 X25519**）→ 4. `generation`/`session_id` 约束 → 5. 算法交集 → 6. 才生成临时密钥、派生、安装。

- **重放防线**：应答方仅安装 `generation == active.generation + 1`（或首建 `generation==1`）且 `session_id` 未用于**安装**过（有界 LRU 去重，不依赖短 TTL）的会话；发起方只接受匹配 `(peer_id, session_id, generation)` 的应答。旧请求重放 generation 不递增 → 拒绝。
- **重试与幂等收敛（防死锁，复审新增）**：发起方超时重试**复用同一 `(session_id, generation)`**；应答方缓存 `(session_id, generation) -> 应答`（含已安装会话），对与已安装/已应答会话**完全匹配**的重复请求**幂等重发同一应答**（不重新生成密钥、不重复安装、不推进任何状态）。否则"应答丢失 + 发起方重试"会永久死锁：应答方已安装并推进 generation，重试请求永远不满足 `active+1` 被拒。缓存淘汰后仍由 generation 单调性拒绝旧重放。
- **并发 tie-break**：双方同时发起时 `peer_id` 较小者胜出；落败方放弃在途请求但**保留退避重试**，确保对方请求丢失后仍收敛。
- **限速**：每 peer 限制 in-flight 协商数 + 全局速率；失败指数退避。
- **明文协商收口**：`E2eSessionRpc` 报文强制 network-key 加密（`RpcTransport::send` 对 public server/关加密不加密）；取不到可加密目标时拒绝协商并 fail-closed，避免 proof 明文形成 `network_secret` 离线字典攻击面。
- **会话状态**：`PeerId` 索引；`Negotiating/Active/Previous/Expired`；peer 掉线/PeerId 变更/路由移除即清理。**双方安装时机**：应答方在验证 `initiator_proof` 之后、发起方在验证 `responder_proof` 之后，才派生并安装 Active；任一验证失败不改 Active/Previous、不派生密钥。
- **peer RPC 白名单**：服务注册入口仅允许控制面服务注册到 peer RPC，防止未来业务服务绕过 E2E。

### 4.5 生命周期与 rekey

- 触发：本地声明/对端声明（握手、路由、协商学习）/首次有受保护 Data 无 Active 会话；**双方都未声明不协商**。
- 最大会话时长（默认 1h）或字节/包数上限任一触发 rekey：新 `session_id` + `generation+1`，到期前（剩余 10% 或 5min 取小）预协商；旧会话转 Previous 宽限 30s（解密按 Active→Previous 尝试，宽限后拒绝）；新会话 Active 前旧会话继续收发。
- 不得为省 CPU 取消 rekey（保留前向保密）。

---

## 5. 数据面封装与强制点

### 5.1 线上格式（尾部 magic + 内层元数据，零额外拷贝）

```text
发送：payload(已压缩明文) || inner_meta(14B)  → SecureDatagramSession 加密 → || suffix_magic(8B "TE2Ev1\0\0")
接收：尾部 8B 匹配 magic → 剥离 → 会话解密 → 校验并截去尾部 inner_meta(14B) → 解压 → ACL/投递
```

- `inner_meta`（受 AEAD 保护，代替 AAD）：`from_peer_id u32 | to_peer_id u32 | packet_type u8 | immutable_flags u8 | session_generation u32`。`immutable_flags = outer_flags & !(LATENCY_FIRST | LIVENESS_PROBE | LIVENESS_ECHO | ENCRYPTED)`（liveness filter 与中继会改写这些位/`reserved`；`forward_counter` 不入）。发送侧在全部终态 header（`to_peer_id`/`COMPRESSED`/`exit_node`/`no_proxy`/`not_send_to_tun`）定稿后封装；接收侧解密后逐字段比对，不一致即丢。
- 不用 AAD、不用 `reserved` 字节做标记（会被 liveness 清零）；magic 不入 AEAD，篡改只会导致格式判定失败，不造成明文投递。
- `hdr.len` 保持原值不变：`inner_meta`/magic 在**压缩后**附加、解压前剥离，不触碰 `Compressor` 依赖的长度语义（压缩标志仍走外层 `COMPRESSED` 位）。
- **开销 22B**（14B meta + 8B magic，总 50B 相对 legacy 28B）：按 22B 核算 `TAIL_RESERVED_SIZE`、virtual_nic 余量、QUIC proxy margin、UDP FEC MTU；测试覆盖最大 MTU 包。

### 5.2 统一封装出口（发送收口）

收口到 `send_msg_internal` 入口统一密封（`from == my_peer_id && is_protected_type && dst != my_peer_id`；已置 `ENCRYPTED`/已封 E2E 早退）：

- **受保护 Data 类型（`is_protected_type` 权威列表）**：`Data(1)`、`KcpSrc(11)`/`KcpDst(12)`、`QuicSrc(16)`/`QuicDst(17)`、`DataWithKcpSrcModified(18)`/`DataWithQuicSrcModified(19)`——端口转发/代理载荷均经由它们承载；其余类型（HandShake/Ping/Pong/Rpc/CardAuth/Foreign…）不封装；
- 必须覆盖：`send_msg_by_ip`（含广播 fan-out 与 `cur_to_peer_id != 0` 早退分支）、`send_msg_for_proxy`（UDP/ICMP/wrapped KCP/QUIC）、`handle_packet` 的 `from == self` 分支（补齐 QuicSrc/QuicDst/18/19 全部 Data 类）；
- 压缩在加密前，且只压缩一次（广播在 fan-out 前对明文压缩一次，之后按目的端克隆密封）；`try_compress_and_encrypt` 对已封 E2E 包必须早退（不压缩密文、不二次加密）；
- 中继（`from != self && to != self`）不加密、不判定端点策略；批处理（`for_each_packet_mut`/`into_batch()`）逐包处理、单包失败隔离。

### 5.3 强制点

| 位置 | 行为 |
|---|---|
| 发送侧 | `must_e2e=true`：有 Active 会话 → E2E 封装置 `ENCRYPTED`；无会话 → 丢弃该目的端副本 + 计数/限速日志，**不回退 legacy** |
| 接收侧（最终防线） | `must_e2e=true`：只接受 E2E 包，Active→Previous 解密（回显/头部/generation/epoch+seq 窗口/AEAD 全过才投递），任何失败丢弃，**禁止进入 network-key 解密分支**；`must_e2e=false`：带 magic 且有会话 → E2E 解密（失败直接丢弃，不落 legacy、不触发会话失效），带 magic 无会话 → 直接丢弃；无 magic → legacy 原路径 |
| 直连 | 声明节点拒绝无能力串对端的握手；旧节点发来的 legacy Data 在声明节点接收侧丢弃 |
| 广播/多播 | 逐目的端副本判定/加密，不引入群组密钥；无会话的目的端收不到（符合声明语义） |
| attached ring / 本机回环 | 豁免（本地信任通道）：`ingress.is_attached()`、`from == dst == my_peer_id` 不强制、不误丢（`handle_local_packet` 需传入 `ingress`） |
| foreign network | foreign 上下文**不携带** `require_e2e`、不协商；声明实例对跨网入口投递/跨网发送受保护 Data 一律 fail-closed；仅转发的 foreign 流量透明；多网络实例按数据最终落点的实例策略判定 |

- 解密失败不推进 replay 窗口、不触发会话失效；`commit_replay` 仅在 AEAD 成功后调用。

---

## 6. 算法协商

- 支持集：`aes-256-gcm`（默认、优先）与 `aes-128-gcm`（映射 `create_encryptor("aes-gcm", ...)`，单测固化映射）。两者线格式相同（16B tag + 12B nonce），128 位取 root_key 派生密钥前 16B；算法标识进 transcript 与派生域。
- 应答方从发起方列表选第一个本端允许且构建可用的算法；无交集/构建不支持/字段被篡改 → 协商失败 fail-closed，绝不回退或降级。发起方校验所选算法在自己列表内。
- 配置：`algorithms = ["aes-256-gcm", "aes-128-gcm"]`，顺序即偏好；启动校验列表非空、名字合法、后端可用。`require_e2e=true` 要求 `network_secret` 非空且构建含 `aes-256-gcm`，配置非法启动报错。
- 明确不采纳：ChaCha20 回退（x86_64 Windows 有 AES-NI）、换 ring/openssl 后端（先基准）、任何非 AEAD/截断 tag/短 magic。

---

## 7. 性能约束（热路径，强制）

1. **每 peer 无锁快照**：`E2eSessionManager` 用 `Arc<PeerE2eState>` + ArcSwap/原子字段维护 `must_e2e`、已认证声明、Active/Previous 会话、待协商态；每包只做一次原子读取，禁止每包查路由/配置/锁表。
2. **加密器缓存与锁预算**：会话缓存当前 epoch 的 send/recv `Arc<dyn Encryptor>`（epoch 轮换才重派生）；**发送稳态 0 次互斥锁、单包解密 ≤2 次**；E2E 实例关闭失败统计路径的锁。
3. **batch 摊薄**：封装/解封提供 batch 形态，单次取快照/锁、逐包 seq/nonce/AEAD/replay 提交，单包失败隔离。
4. **零扩容**：发送前一次性 `reserve` 22B + 压缩余量；接收先比对尾部 8B magic（固定长度、不分配、不查会话）。
5. **有界首包队列**：协商进行中的 peer 缓存受保护 Data（默认 16 包 / 64KB / TTL 2s，`0` 禁用回直接丢弃），Active 后按序补发，失败/超时/溢出丢弃并计数，绝不回退 legacy。
6. **压缩阈值**：`compress_min_payload_bytes`（默认 256）以下明文跳过压缩；压缩只影响压缩、不影响加密强制。
7. **`SecureDatagramSession` 改造**（以构造开关实现，不影响配置服务器安全通道）：E2E 实例关闭"持续解密失败自动 `invalidate()`"与失败统计；`Debug` 不输出 `root_key`；销毁 `zeroize`；移除对已删 PacketType 枚举的引用；**epoch 上界约束**（仅接受 `epoch <= max_seen + 1` 范围）防随机 epoch 垃圾包触发密钥派生风暴。
8. **可观测性**：`e2e_session_negotiation_total{result,alg}`、`e2e_data_dropped_total{reason=no_session|format|auth_fail|replay|not_ready}`、`e2e_pending_queue_depth/..._dropped_total{reason}`；日志限速聚合，不打印任何密钥材料。

---

## 8. 配置（全部，仅此）

```toml
[e2e]
require = false                        # true = 声明即用
algorithms = ["aes-256-gcm", "aes-128-gcm"]
session_max_lifetime_sec = 3600        # 到期前预协商 generation+1
rekey_grace_sec = 30                   # 旧会话宽限
compress_min_payload_bytes = 256       # 0=不设阈值
pending_queue_max_packets = 16         # 协商期间首包队列；0=禁用
pending_queue_max_bytes = 65536
pending_queue_ttl_ms = 2000
```

无 `[e2e]` 段默认关闭。**没有**身份/证书/信任库/指纹/发卡/SAS 任何配置。旧配置完全兼容；热更新见 §3。

---

## 9. 实施顺序

| 阶段 | 内容 |
|---|---|
| P0 清理 | 删除上游 secure_mode 全部派生代码（Noise 握手/PeerSession/relay Noise/credential/pinning/身份分级/085adbc 扩展）；`PeerFeatureFlag` 8/12 置 reserved；保留 snow（`web_security.rs`）、`secure_datagram`、access card；新增 `hkdf` 依赖；清理后全量回归绿（独立成笔，不与新协议混一笔） |
| P1 声明 | 配置解析、feature 串、`e2e_required` 握手字段、直连拒绝、`PeerFeatureFlag.require_e2e` 路由传播、热更新 |
| P2 会话 | `E2eSessionRpc` proto/状态机/会话表、X25519+HKDF+transcript+proof、`SecureDatagramSession` 改造、防重放/tie-break/限速、rekey 最小生命周期；固定向量与协商集成测试（直连 + 经中继） |
| P3 数据面 | 先落地 `seal_protected_for_peer`/`send_msg_internal` 收口与单测 → 按审计清单逐路径迁移（`send_msg_by_ip` 早退分支、`send_msg_for_proxy`、`from==self` 全类型、`try_compress_and_encrypt` 早退）→ 广播 fan-out 重构 → 接收 fail-closed 分支、attached/回环豁免、foreign 判定、指标 |
| P4 完善 | rekey/epoch 策略完善、队列调优、基准测试、发布说明 |

> **P4 状态（2026-12-19，v0.1.12 发布时）**：
> - **指标接入**（§7.8）：`E2eSessionManager` 现以 `new_with_stats_manager` 挂接实例 `StatsManager`，导出
>   `e2e_session_negotiations{network_name,result=initiate|respond|failure}` 与
>   `e2e_data_dropped{network_name,reason}`（reason 覆盖 `no_session/format/auth_fail/replay/not_ready/
>   queue_expired/queue_full` 等全部丢弃原因，含首包队列丢弃）。指标写入仅在失败/协商路径，稳态数据面零开销；
>   首包队列**深度** gauge 因 StatsManager 仅支持计数器暂不导出（丢弃计数已覆盖健康度）。
> - **rekey/epoch**：已在数据面复查轮（`0c6a40f`）完成——`FastCipher` 单槽无锁缓存（键含 epoch+generation）、
>   `ReplayWindow256` 大跳跃 clamp、epoch 上界约束、失败结构化分类。
> - **基准**：新增 criterion 微基准 `talen/kernel/core/benches/e2e_datagram.rs`
>   （`cargo bench -p talen-core --bench e2e_datagram`），测量会话 seal/open 单包 AEAD 成本
>   （1280/1500B，aes-gcm(AES-128) vs aes-256-gcm）。Windows 开发机 `--quick` 实测：
>   seal ~0.91–1.10µs/包（AES-128 0.91µs@1280B、1.05µs@1500B；AES-256 0.96µs@1280B、1.10µs@1500B，
>   约 0.85–1.0 GiB/s/核），open 与 seal 同量级。E2E 与 legacy 网络密钥模式共用同一 AEAD 路径，
>   E2E 不引入额外加密成本；差异仅为 22B 线格式开销（§5.1）。
> - **压测机实测（2027-01-01，10.10.15.4 / Debian 13 / 4 vCPU，v0.1.23 Linux 发行版二进制，
>   两 netns veth 经 TCP 隧道直连，默认不压缩随机载荷，200 Mbit/s 满载，两轮）**：
>   - 最大 MTU 载荷 1352B（200 Mbit/s / 18 491 pps，10s）：legacy / E2E(aes-256) / E2E(aes-128) 三模式均
>     200.0 Mbit/s、零丢包，吞吐损失 0%（目标 ≤5%）。CPU（A/B 单核占比）：legacy 19.1–22.5 / 40.4–44.1，
>     E2E(aes-256) 22.8–25.1 / 41.9–45.5，E2E(aes-128) 23.8–24.8 / 42.8–45.0（约 +2–4 / +1–2 个百分点）。
>   - 小包 64B（20 000 pps，5s）：三模式均零丢包、20 000 pps。
>   - 64B 回显 RTT（1000 样本 @200Hz）：p50 legacy 224–620µs、E2E(aes-256) 228–627µs、E2E(aes-128) 232–609µs；
>     p99 legacy 1345–2424µs、E2E(aes-256) 1165–1597µs、E2E(aes-128) 1373–1539µs。E2E p50 增量 ≤+8µs、
>     p99 均未高于 legacy（轮间抖动在 ±1ms 量级），满足 p99 增量 <0.1ms。
> - **新旧混合冒烟（2027-01-01，同机 netns，新=v0.1.23，旧=v0.1.11，17/17 通过）**：旧节点 ↔ 新未声明节点
>   经 TCP 中继双向 ping 通且互见；新声明节点 ↔ 新未声明节点自动协商 E2E 并 ping 通；新声明节点 ↔ 旧节点
>   经中继双向 100% 丢包（路由可见，发送端无会话丢弃、接收端 legacy Data 拒收）；旧节点直连新声明节点被
>   握手拒绝（声明侧日志 `rejecting e2e-required connection`，旧侧无该 peer、ping 失败）。

---

## 10. 测试与验收

### 10.1 功能与兼容

- 直连/经 2 跳中继：双向 Data 全 E2E，中继只见密文；控制面正常；会话 Active 前不投递；
- 旧节点：直连被拒；经中继的 legacy Data 被声明节点丢弃；未声明节点之间全量回归零变化（仅多 feature 串）；
- 广播：声明节点广播只达有会话目的端；混合目的端各自封装、压缩一次、不二次加密；
- 热切换：开/关声明的路由传播、阻断/恢复、宽限窗口内对端继续发 E2E 正常解密；
- 卡认证与 E2E 同时开启互不破坏（解耦：删除 access card 后 E2E 正常）。

### 10.2 安全

- 重放：旧 `session_id`/`generation`（含 TTL 过期后）被拒；旧 generation 不覆盖 Active；
- 篡改：transcript 任一字段（公钥/nonce/generation/声明/peer_id/session_id/算法）proof 失败；内层回显不一致、`exit_node/no_proxy/not_send_to_tun/compressed` 被改 → 丢弃；liveness 与中继改写 `latency_first`/`forward_counter`/`reserved` 后校验仍通过；
- 来源：header `from_peer_id` 与 `RpcPacket.from_peer` 不一致在 RPC 入口丢弃；不接受为其他 peer 建的会话；
- DoS：随机 epoch/垃圾 E2E 包不触发密钥派生风暴、不使会话失效、不推进 replay；低阶点/全零共享值拒绝；空 `network_secret` 配置被拒；proof 失败不触发 X25519 派生；
- 密钥卫生：临时私钥/`root_key` 用后 zeroize；日志/`Debug` 无密钥材料；
- 格式边界：legacy 随机密文尾部撞 `suffix_magic`（8B，概率 2^-64）时行为确定——`must_e2e=true` 丢弃、`must_e2e=false` 无会话直接丢弃/有会话解密失败丢弃，均不误投递、不触发会话失效；
- 协商收敛：应答丢失后发起方重试（复用 `(session_id, generation)`）幂等恢复，不产生死锁/不重复安装；双方并发发起 tie-break 落败方重试收敛；
- foreign/多实例：声明实例拒绝跨网入口投递与跨网发送受保护 Data，foreign 上下文不协商、仅转发流量透明。

### 10.3 性能与格式边界

- 最大 MTU 包（含/不含压缩、batch）在 22B 开销下通过；`TAIL_RESERVED_SIZE`/QUIC margin/UDP FEC 核算确认；
- 锁预算：发送稳态 0 锁、解密 ≤2 锁；batch 单次取锁；预 reserve 后无额外扩容；
- 基准（压测机 10.10.15.4）：legacy vs E2E(aes-256) vs E2E(aes-128) 吞吐/pps CPU/p99 延迟；目标大包吞吐损失 ≤5%、p99 增量 <0.1ms。

### 10.4 验收门禁

`cargo test -p talen-core`（含 e2e 新模块与 legacy/access-card/route/relay/foreign/attached/portal 全部用例）、`cargo test -p talen`、clippy 无新增告警、release 构建通过、两/三节点混合矩阵手工冒烟、代码审查确认：无新增 PacketType、无替换 HandShake、无任何持久化密钥/身份/信任状态写盘。
