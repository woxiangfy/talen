# 安全模式原地平滑迁移：分析报告与实施计划

> 状态：**已废弃（2026-12-19）**，存档于 `docs/legacy/`。整个 secure_mode / Noise / credential 栈已按 `c5d5a30`（P0 清理）删除，`PeerFeatureFlag.secure_mode = 12` 与原 credential 相关字段已 reserved；新部署与既有网络改走 `[e2e] require`（[e2e-encryption-plan.md](../e2e-encryption-plan.md)）。本文仅作历史决策记录保留，不再指向现行实现。
> 原状态（历史）：**已完成实施**（S0.5–S5 已合入：连接级安全模式、能力声明与升级握手、直连/RPC/中继回退加密、接收侧判定、strict 收紧；`PeerFeatureFlag.secure_mode = 12` 与 `SecureModeConfig.strict = 4` 为兼容 proto 扩展；foreign network 采用"注册处拒绝安全模式不一致连接"消除明文）。
> 部署基线：**当前已部署的节点全部未启用安全模式**，全网处于纯 legacy（网络密钥加密）状态。迁移起点不是"新旧混跑"，而是"全网 legacy → 逐台开启安全模式"；本文中"老节点/未升级"同时包括"老版本二进制"和"新版本但 `secure_mode` 未启用"两种，二者对端行为一致（不声明能力、不接受 Noise）。
> 目标：在不改虚拟 IP、不新建平行网络、不停机的前提下，把现有网络从"网络密钥加密"逐步切到"安全模式（Noise 会话）"。

## 0. 结论：可以逐步升级，但有硬前提

**可以**逐步升级：虚拟 IP 不变、无全网停机窗口、单台可回滚三条都能满足，做法就是逐台把 `secure_mode.enabled` 打开。但必须先满足下面五条，缺一条都不能开第一台：

1. **"能建连"与"能回退加密"必须同批落地**。首台开启安全模式的节点上线时，全网对端都是 legacy，它同时要具备"受理 legacy 入站""向 legacy 出站""经中继访问 legacy"三种回退能力（见 §6）。
2. **S0.5（放开注册门槛 / 公钥缓存）不能单独发布**。未升级节点对未置 encrypted 标志的包是**直接放行**（见 §2.2），只放开注册门槛而不补回退加密，等于把"连不上"变成"明文互通"，比升级前更弱。
3. **回滚必须双向生效**。回滚节点（`enabled=false` 但保留密钥）目前仍会应答中继 Noise 握手（见 §2.8），必须在 responder 侧同样加门禁，否则"单台可回滚"不成立。
4. **foreign network 必须先消除明文**。该路径目前是"半通 + 明文"（见 §5.6），要么拒绝安全模式不一致的连接，要么补网络密钥回退，二选一后再决定是否纳入功能对齐。
5. **降级攻击面在过渡期无法消除**。`features` 未认证，中间人可把已升级-已升级链路长期压在网络密钥上；过渡期只能靠告警观测，闭环靠全网升级完成后的 strict 模式。

推进节奏：先落基线 commit（当时仓库尚无提交，无法 diff 复核）→ 一次性合入"能力声明 + 连接级判定 + 三向回退 + responder 门禁"→ 逐台开启 `secure_mode.enabled` 并观测回退告警 → 告警归零后切 strict。

## 1. 硬性约束

1. **虚拟 IP 不变**：所有节点沿用现有 `network_name` / `network_secret` / DHCP 地址，不允许出现第二套网络。
2. **逐步切换**：不存在"某个时间点全网重启一次"的窗口，必须允许新旧节点长期共存、逐台升级。
3. **允许改代码**：混跑能力通过改造内核代码实现，不靠运维绕行（不做双实例、不做网对网桥接）。
4. **默认安全不倒退**：能走 Noise 的链路必须走 Noise；回退只发生在对端确实不具备能力时，并且回退后的保护强度等于升级前（网络密钥）。
5. **单台可回滚**：把某一台节点的安全模式关回去后，网络仍需可达；这要求"老节点"判定不可依赖可残留的路由字段（见 2.8）。
6. **迁移起点是全网 legacy**：第一台开启安全模式的节点上线时，对端全部是 legacy，因此它必须同时具备"受理 legacy 入站""向 legacy 出站""经中继访问 legacy"三种回退能力（见第 6 节说明）。

## 2. 现状代码分析（根因）

安全模式目前是**全局开关**，而不是**按连接决策**。2.1–2.4 描述"已启用安全模式的节点"与 legacy 节点相遇时的现状行为（在当前全网未启用的基线下，这种场景会在首台节点开启安全模式后立即出现）；2.6–2.8 是重新审查后发现的另外三处硬约束，它们决定"回退"能否真正生效。

### 2.1 握手层：安全客户端只走 Noise，无回退

- 客户端：[peer_conn.rs](../../talen/kernel/core/src/peers/conn/peer_conn.rs#L1339) `do_handshake_as_client`，只要安全模式开启就直接 `do_noise_handshake_as_client`。
- 老服务端在 [peer_conn.rs](../../talen/kernel/core/src/peers/conn/peer_conn.rs#L1259) `do_handshake_as_server_ext` 中收到 `NoiseHandshakeMsg1` 会走 `else` 分支报 `unexpected packet type` 并断开。
- 结论：新客户端 → 老服务端**必然失败**，且失败表现为"连接被关闭/超时"，无法在同一连接上重试另一种握手。

### 2.2 发送层：安全模式全局跳过网络密钥加密（数据面与 RPC 面共两处）

- 数据面：[peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L2495) `try_compress_and_encrypt(..., secure_mode_enabled)`：`secure_mode_enabled == true` 时只压缩、不加密。
- RPC 面：[peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L154-L172) `RpcTransport::send`：只有 `!is_dst_peer_public_server && !is_secure_mode_enabled` 才做网络密钥加密，安全模式下 RPC 同样不加密。**这一处容易被漏掉，S2/S3 的回退必须同时覆盖数据面与 RPC 面**，否则配置下发/状态查询对未升级节点是明文。
- 真正的加密交给连接级过滤器 [peer_conn.rs](../../talen/kernel/core/src/peers/conn/peer_conn.rs#L141) `PeerSessionTunnelFilter::before_send`，而它**只有在存在 Noise 会话时才加密**，无会话时原样放行（[peer_conn.rs](../../talen/kernel/core/src/peers/conn/peer_conn.rs#L158-L171)）。
- **结论（修正）**：已升级 → 未升级发出的是"压缩 + 明文"，而**未升级节点不会丢弃它**——所有 cipher 在包头 `is_encrypted() == false` 时都直接 `Ok(())` 放行（[aes_gcm.rs](../../talen/kernel/core/src/tunnel/encrypt/aes_gcm.rs#L36-L40)、[chacha20.rs](../../talen/kernel/core/src/tunnel/encrypt/chacha20.rs#L24-L28)、[ring.rs](../../talen/kernel/core/src/tunnel/encrypt/ring.rs#L79-L83)、[openssl.rs](../../talen/kernel/core/src/tunnel/encrypt/openssl.rs#L50-L54)、[xor.rs](../../talen/kernel/core/src/tunnel/encrypt/xor.rs#L26-L30)，`NullCipher` 同理 [mod.rs](../../talen/kernel/core/src/tunnel/encrypt/mod.rs#L86-L94)）。
  因此只要连接能建立，失败模式就是**静默明文**而不是断链，直接违反硬性约束 4 与 §6 的"不得出现明文数据包"。当前同网络路径靠 §2.1（握手失败）与 §2.6（注册被拒）恰好建不起连接；foreign 路径没有这两道门（见 §5.6），S0.5 放开注册门槛后同网络也会暴露。

### 2.3 接收层：加密包必须有 Noise 会话

- [peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L3273) `handle_local_packet`：安全模式下收到加密包一律走 [relay_peer_map.rs](../../talen/kernel/core/src/peers/relay_peer_map.rs#L692) `decrypt_if_needed`，无会话则丢弃。
- 老节点发来的网络密钥密文因此进不来。
- **丢弃日志与预期不同（修正）**：无会话时 `decrypt_if_needed` 会调用 [ensure_session](../../talen/kernel/core/src/peers/relay_peer_map.rs#L303-L326)，后者在无会话时**必然返回 `Err`**（`relay handshake in progress`），经 `?` 传播后实际日志是 `secure decrypt failed`（[peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L3290-L3301)）；`secure session not found` 只在"检查时无会话、随后并发建成了会话"的竞态下出现。§6 的观测项必须统计 `secure decrypt failed`，否则会误判为"没有回退流量"。
- **接收侧握手风暴**：每个无会话的入站包都会触发一次 `ensure_session` → 后台 [handshake_session](../../talen/kernel/core/src/peers/relay_peer_map.rs#L329-L378) 重试 + 指数退避。过渡期未升级节点永不响应 `RelayHandshake`，已升级节点会持续对它们发起中继握手。回退实现必须按连接/对端 legacy 判定**直接短路 `ensure_session`**，不能只在发送侧做回退。

### 2.4 中继层：无会话即"握手进行中"

- [relay_peer_map.rs](../../talen/kernel/core/src/peers/relay_peer_map.rs#L227) `send_msg`：安全模式下先 `ensure_session`，失败即认为"握手进行中"并缓存报文，最多 32 个，握手彻底失败后丢弃。
- 老节点永远不会响应 `RelayHandshake`，所以"新节点经中继访问老节点"的数据会被静默丢弃。

### 2.5 两个可利用的既有事实（决定方案可行性）

| 事实 | 依据 | 意义 |
|---|---|---|
| 握手 `features` 是自由字符串列表，未知项被忽略 | [peer_conn.rs](../../talen/kernel/core/src/peers/conn/peer_conn.rs#L433) `local_features()` 已被 liveness/FEC 使用 | 做能力协商**不需要改 proto**，不会破坏老节点 |
| 老节点只转发密文，不解析转发内容 | 转发侧早退在 [relay_peer_map.rs](../../talen/kernel/core/src/peers/relay_peer_map.rs#L235-L240) 与 [peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L3209-L3223)；`try_compress_and_encrypt` 本身只按 `secure_mode_enabled` 决定是否用网络密钥加密 | "新 → 老中继 → 新"路径可承载端到端会话密文 |

转发并非无条件：Data 类包受 `disable_relay_data`（[traffic_metrics.rs](../../talen/kernel/core/src/peers/traffic_metrics.rs#L211-L216)、[peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L3383-L3397)）与 `forward_counter > 7`（[peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L3179-L3182)）限制，`RelayHandshake` 属控制面不受 `disable_relay_data` 影响。S4 的"中继透明"结论只在未开启 `disable_relay_data` 的中继上成立，需写入验证前置条件。

### 2.6 注册门槛：同网络安全模式必须一致（混跑的第一处硬阻断）

- [peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L382-L396) `add_new_peer_conn`：
  `peer_secure_mode = !conn_info.noise_remote_static_pubkey.is_empty()`，与 `local_secure_mode` 不一致直接返回 `same-network peers must use the same secure mode`。
- legacy 连接没有 Noise 结果，pubkey 为空 → 在安全模式节点上注册必被拒。即使 S2 把"受理 legacy 握手 + 收发回退"全部做完，连接也进不了 PeerMap，§4 矩阵的"老 → 新"当前并不成立。
- 同时拆包/转发路径只持有进程级 `is_secure_mode_enabled`（[peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L1911-L1928)），没有"这条连接是否 legacy"的判定入口，回退决策无法按连接区分。进程级 flag 的完整清单（改造时一处都不能漏）：`PeerPacketRouter` / `PeerOutboundPacketRouter`（[peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L1927)、[peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L2534)）、`RpcTransport`（[peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L122-L141)）、`RelayPeerMap`（[relay_peer_map.rs](../../talen/kernel/core/src/peers/relay_peer_map.rs#L64-L160)）、连接级过滤器的 `enabled`（[peer_conn.rs](../../talen/kernel/core/src/peers/conn/peer_conn.rs#L106-L113)、[peer_conn.rs](../../talen/kernel/core/src/peers/conn/peer_conn.rs#L360-L366)）。

### 2.7 peer 公钥首连接缓存会让节点永远升不上去

- [peer.rs](../../talen/kernel/core/src/peers/conn/peer.rs#L207-L224)：`peer_public_key` 由该 peer 的第一个连接锁定，后续连接 pubkey 不一致即报 `peer public key mismatch` 并拒绝。
- 滚动升级时，该 peer 上仍挂着 legacy 连接（空 pubkey），新建立的 Noise 连接（32 字节）会被拒；只要老连接不消失，这个 peer 就永远无法升级。这比"多连接/多路径"更确定，是升级路径上的第二处硬阻断。
- foreign network 侧没有类似 §2.6 的一致性校验（[client.rs](../../talen/kernel/core/src/peers/foreign_network/client.rs#L36-L39) 直接进 peer_map），但同样受本条 pubkey 缓存约束。
- **同一函数里还有第三处首连接锁定：`peer_identity_type`**（[peer.rs](../../talen/kernel/core/src/peers/conn/peer.rs#L193-L205)）。legacy 连接没有 Noise 结果，默认 `Admin`（[peer_conn.rs](../../talen/kernel/core/src/peers/conn/peer_conn.rs#L1643-L1648)），Noise 连接按 [classify_remote_identity](../../talen/kernel/core/src/peers/conn/peer_conn.rs#L790-L815) 判定。基线（同网络 + 两端都有 `network_secret`）下两者同为 `Admin` 不冲突，但一旦出现 Credential / SharedNode 组合就会被 `peer identity type mismatch` 拒绝。S0.5 应与 pubkey 缓存一并覆盖，并补"legacy + Noise 并存"用例。

### 2.8 中继侧"节点能力判定"不能依赖 `noise_static_pubkey` 是否为空

- 路由信息广播 pubkey 时**不检查 `enabled`**（[peer_ospf_route.rs](../../talen/kernel/core/src/peers/route/peer_ospf_route.rs#L783-L787)），只要配置里还留着密钥就会广播；而 `normalize_secure_mode_config` 在 `enabled == false` 时原样返回、不清密钥（[config/mod.rs](../../talen/kernel/core/src/config/mod.rs#L111-L116)）。
- 后果一：路由尚未收敛时 pubkey 也为空 → 两个都启用安全模式的节点之间会被误判成"老节点"，静默降级到网络密钥，这不是过渡期行为而是永久性弱化。
- 后果二：单台回滚（关掉 `enabled` 但保留密钥）后仍广播 pubkey，对端按"有能力"直接做 Noise IK，本端**并不是"不接受"**（失败模式修正）：[handle_handshake_packet](../../talen/kernel/core/src/peers/relay_peer_map.rs#L539-L559) 与 [handle_relay_msg1](../../talen/kernel/core/src/peers/relay_peer_map.rs#L561-L690) 都没有 `enabled` 判定，[get_local_keypair](../../talen/kernel/core/src/peers/relay_peer_map.rs#L162-L174) 只要求配置存在，因此回滚节点会正常应答并建立会话；随后 [decrypt_if_needed](../../talen/kernel/core/src/peers/relay_peer_map.rs#L692-L695) 因非安全模式直接 `Ok(false)`，数据落到网络密钥解密分支去解 Noise 密文 → **握手成功、数据全丢**。修复必须在 responder 侧同样加门禁（未启用就不应答 `RelayHandshake`），只在 initiator 侧加能力位不足以让"单台可回滚"成立。这与 §6 的回滚要求直接冲突。
- 结论：需要显式的能力位（复用 `RoutePeerInfo.feature_flag` 或新增字段；注意这属于路由广播字段，若在 `PeerFeatureFlag` 上加位即是一次 proto 变更，prost 对未知字段是忽略的、对老节点兼容，但与 §5.1"握手 features 无协议变更"要区分开），并区分"未收敛"与"无能力"；空值不得当作"老节点"。

## 3. 方案对比

| 方案 | 虚拟 IP | 停机窗口 | 结论 |
|---|---|---|---|
| 平行建网 / 双实例 / 网对网桥接 | **会变** | 无 | 否决（IP 变化，与目标冲突） |
| 一次性全网切换 | 不变 | 需要 | 否决（无法逐步） |
| **原地混跑：能力协商 + 按连接回退** | **不变** | **不需要** | **采用** |

## 4. 目标行为矩阵

术语按部署基线收敛：**已升级** = 新二进制且 `secure_mode.enabled = true`；**未升级** = 老二进制，或新二进制但未启用安全模式（当前全网都是这一类）。

| 发起方 → 对端 | 握手 | 数据加密 | 说明 |
|---|---|---|---|
| 已升级 → 已升级 | 探测后升级为 Noise | Noise 会话（逐跳） | 常规安全路径 |
| 已升级 → 未升级 | legacy `HandShake` 探测，对端未声明能力则保持 | 网络密钥（端到端） | 过渡期降级，记警告；**回退加密落地前该行是明文而不是断链（见 §2.2）** |
| 未升级 → 已升级 | 已升级节点按 legacy `HandShake` 受理 | 网络密钥（端到端） | 未升级侧无需改动；**需先放开 2.6 的注册门槛，且必须与回退加密同批（见 §0 前提 2）** |
| 已升级 → 未升级中继 → 已升级 | 两端 Noise，中继透明 | Noise 会话密文 | 中继只转发 |
| 已升级 → 未升级中继 → 未升级 | legacy | 网络密钥 | 中继回退（依赖 2.8 的能力位） |
| 带 pinned 公钥 / 凭证节点（无 network_secret） | 仅 Noise | Noise | **禁止回退** |

注意："未升级 → 已升级"这一行现在**不成立**：握手能被受理，但会在 §2.6 的注册门槛被拒、或受 §2.7 的公钥缓存阻断。S0.5 完成前，不要用真实流量验证该行。同样地，"已升级 → 未升级"在回退加密落地前也不要用真实流量验证——未升级节点会直接接受明文（见 §2.2），连通性正常并不代表安全。

## 5. 设计要点

### 5.0 前置：安全模式必须从"进程级"降到"连接级"

对应 2.6 / 2.7，四处必须一起改，否则后续阶段无法独立验证：

1. `add_new_peer_conn` 允许"本地安全模式 + 对端 legacy"的连接注册（受配置开关约束，默认按 5.5 的前提判定）。
2. `Peer::add_peer_conn` 把空 pubkey 视为"未设置"，并在该 peer 建立 Noise 连接后主动关闭其 legacy 连接，避免公钥缓存把升级路径锁死。
3. 同一函数里的 `peer_identity_type` 首连接锁定（见 §2.7）按同样语义放开：legacy 连接默认的 `Admin` 不得挡住后续 Noise 连接。
4. 拆包/转发/中继/RPC 路径拿到"该连接/该 peer 是否 legacy"的判定，而不是只读进程级 `is_secure_mode_enabled`（完整清单见 §2.6）。

**这一步不能单独发布。** 放开注册门槛后 legacy 连接能进入 PeerMap，而 §2.2 说明未升级节点会直接接受明文——只做 S0.5 不补回退加密，等于把"连不上"变成"明文互通"，比升级前更弱。S0.5 必须与 S2/S3 的回退加密在同一个二进制内一起上线。

### 5.1 能力声明（gated，无协议变更）

握手 `features` 追加 `"secure-mode"`：Noise msg1/msg2 与 legacy `HandShake` 三条路径都带上（msg3 无 features 字段），未声明方忽略未知项。

**声明必须 gate 在 `secure_mode.enabled == true`**。若无条件追加，升级了二进制但未启用安全模式的节点也会声明能力，探测客户端会对它强发 `NoiseHandshakeMsg1`，被其 `else` 分支按 "unexpected packet type" 断连——把原本可用的 legacy 链路改坏。在当前"全网未启用"的基线下，这一条是 S1 能否安全上线的关键。

### 5.2 客户端：探测式握手

安全模式客户端不再"先 Noise"，而是：

1. 先发 legacy `HandShake`（双方都认识），读回包 `features`；
2. 含 `secure-mode` → 在同一连接上立即发起 Noise 升级；
3. 不含 → 保持 legacy，输出告警（对端为未升级节点）。

这样未升级服务端**不需要重建连接**即可完成握手；代价是新-新建连从 1.5 RTT 变为 2.5 RTT（+1 RTT）。

备选方案（记录，不采用）：先发 Noise、失败后另起连接走 legacy。UDP 打洞连接重建代价高且可能不可重建，故不采用。

### 5.3 服务端：升级窗口

已升级服务端受理 legacy `HandShake` 并回包后，若对端声明 `secure-mode` 且属于本网络，则在短超时（建议 3s）内等待 `NoiseHandshakeMsg1` 完成升级；超时/未收到则保持 legacy。实现上必须写死以下语义：

- `recv_next_peer_manager_packet` 超时会返回 `Err`（[peer_conn.rs](../../talen/kernel/core/src/peers/conn/peer_conn.rs#L640-L673)），必须转成"按 legacy 成功收尾"，不能向上传播成握手失败。
- 等待期间该函数会吞掉所有非 `NoiseHandshakeMsg1` 的包（含对端已发出的 Ping/数据），需显式定义缓冲或丢弃语义，并计入指标。
- `NoiseHandshakeMsg1` 中的 `peer_id` / `network_name` 必须与已完成的 legacy 握手一致，不一致直接断连（防止同一连接中途换身份）。
- 升级成功后用 Noise 结果覆盖 `info`，并重新 `set_remote_features`，否则 liveness/FEC 仍按 legacy 的能力集工作。
- 窗口关闭后的 `NoiseHandshakeMsg1` 必须显式处理：msg1 的 `to_peer_id` 为 0（[peer_conn.rs](../../talen/kernel/core/src/peers/conn/peer_conn.rs#L856-L860)），若窗口超时后才到达，会落进转发路径（[peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L3166-L3182)）并以 `no peer for dst_peer_id: 0` 丢弃。语义写死为"窗口关闭后收到 msg1 即断连并记指标"，不要留给转发路径兜底。

### 5.4 加密决策从"全局"改为"按连接/按会话"

- 发送（数据面）：直连 peer 由连接级过滤器在有会话时用 Noise 加密、无会话时改用网络密钥（`enable_encryption` 与算法沿用本地配置，未开启则用 `NullCipher`）。管理层的"安全模式跳过网络密钥"逻辑保持不变，避免双重加密。
  **边界**：过滤器只处理 `from == 我 && to == 本连接 peer`（[peer_conn.rs](../../talen/kernel/core/src/peers/conn/peer_conn.rs#L158-L171)），经直连邻居转发到**远端 dest** 的流量不走这条路径，必须落到中继回退，否则明文出网。
- 发送（RPC 面）：`RpcTransport::send`（[peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L154-L172)）同样要按"目标 peer 是否 legacy"决定是否用网络密钥加密；漏改会让配置下发/状态查询以明文到达未升级节点。
- 接收：安全模式下收到加密包，若该 peer **有会话** → Noise 解密（原逻辑）；**无会话** → 网络密钥解密。注意直连连接的包已在过滤器 `after_received` 内解密，`decrypt_if_needed` 实际只处理中继转发来的包。
- 接收侧必须短路 `ensure_session`：对已判定为 legacy 的对端，不要因为"无会话"就发起中继握手（见 §2.3 的握手风暴），否则回退生效后仍会持续产生 `RelayHandshake` 重试。
- 中继：**不使用 `noise_static_pubkey` 是否为空作为判定**（原因见 2.8）。改为读取显式能力位：只有明确"不支持 relay noise"才回退，"未知/未收敛"不得当作未升级节点；判定结果做短 TTL 缓存，且需区分"缓存未命中"与"确认无能力"。responder 侧同样按能力位与本地 `enabled` 决定是否应答（见 §2.8 后果二）。
- **不变量**：任何落到未升级节点的包都必须带 encrypted 标志（网络密钥密文或 Noise 密文），不得出现"压缩 + 明文"。这一条是 S2/S3/S4 的验收硬条件，必须用抓包验证，不能只看连通性。

### 5.5 安全边界

- 回退前置条件：对端未声明 `secure-mode`（客户端侧额外要求：无 pinned 公钥、本地有 `network_secret`）。
- 带 pinned 公钥的节点、无 `network_secret` 的凭证节点：**永不回退**。
- 每次回退建立连接时输出 `warn` 级日志并按 peer 去重，便于统计"还剩多少未升级节点"。回退保护强度 = 升级前水平，不产生新的弱化。
- **降级攻击面**：探测用的 `features` 是未认证字段，中间人可以同时剥离两侧的声明，把已升级-已升级链路长期压在网络密钥上，且双方都不会看到异常。因此回退日志只算过渡手段，真正闭环是 S5 的 strict 模式：不探测、只做 Noise、直接拒绝 legacy `HandShake`。strict 是全网升级完成后唯一允许长期停留的状态。

### 5.6 foreign network 的范围

foreign 路径使用同一进程级 flag 与同样的丢弃逻辑（[foreign_network/mod.rs](../../talen/kernel/core/src/peers/foreign_network/mod.rs#L1497-L1508)），且没有 §2.6 那种一致性校验（[peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L2106)、[peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L2226)、[client.rs](../../talen/kernel/core/src/peers/foreign_network/client.rs#L36-L39)）。因此它**不是单纯断链**：

- "未升级 foreign/共享节点 → 已升级节点"可以正常建连（legacy `HandShake` 在服务端不受安全模式限制）；
- 该方向的入站包是网络密钥密文，被 `decrypt_if_needed` 丢弃；
- 反方向（已升级 → 未升级 foreign）既无会话又跳过了网络密钥加密，**以明文出网并被对端接受**（见 §2.2）。

这是当前基线下唯一已经能触发明文的路径，优先级高于"是否覆盖 foreign 功能"本身。本方案第一版仍**不覆盖** foreign network 的功能对齐，但必须先消除明文：要么在 foreign 注册处拒绝与本地安全模式不一致的连接，要么在 foreign 路径补网络密钥回退加密，二选一之后再决定是否纳入同一批改造。

## 6. 分阶段实施计划

> 阶段划分是**代码合并与验证顺序**，不是"节点可以只上 S2"。由于起点是全网 legacy，第一台开启安全模式的节点同时要承担"受理 legacy 入站""向 legacy 出站""经中继访问 legacy"三种角色；缺任何一项，该节点一上线就会掉链路。因此单个节点的二进制必须一次性包含 S2+S3+S4 的回退逻辑，只能通过配置开关按方向灰度（例如先只放开入站回退），不能按节点分阶段推进。另外，回退加密落地前不要用真实流量验证任何"已升级 ↔ 未升级"组合——未升级节点会直接接受明文（见 §2.2），连通性正常并不代表安全。

| 阶段 | 改动范围 | 验证 | 回滚 |
|---|---|---|---|
| **S0 方案确认** | 本文档 | 评审通过 | — |
| **S0.5 连接级安全模式** | 注册门槛（2.6）、pubkey 缓存与 identity type 锁定（2.7）、连接级 legacy 判定（5.0） | 全网仍 legacy → 行为不变；新二进制节点互相 legacy 互联、已升级节点内部 Noise 链路均正常；legacy + Noise 并存可升级 | 撤销放行分支；**不得单独发布，必须与 S2/S3 同二进制**（见 §0 前提 2） |
| **S1 能力声明（gated）** | `local_features()` 仅在 `enabled` 时追加 `"secure-mode"` | 全网刷新后无节点错误声明；legacy 链路不受影响；已升级节点间握手成功 | 去掉一行常量 |
| **S2 入站回退** | legacy 握手受理后该连接的收发改用网络密钥 | 未升级客户端 → 已升级节点可通数据 | 保留能力声明，撤销回退分支 |
| **S3 出站回退** | 探测式握手 + 无会话回退加密 | 已升级节点 → 未升级节点可通数据 | 恢复"安全模式只走 Noise" |
| **S4 中继回退** | 能力位判定 + 中继端到端网络密钥 + responder 侧门禁 | 已升级 → 未升级中继 → 已升级/未升级 双向可达；回滚节点不再应答 `RelayHandshake`（前置：中继未开启 `disable_relay_data`） | 撤销中继回退分支 |
| **S5 收紧** | strict 开关：不探测、拒绝 legacy `HandShake` | 回退告警与 `secure decrypt failed` 归零，全网 Noise | 关闭 strict |

### 每阶段验证矩阵

- 连接矩阵：已升级-已升级、已升级-未升级、未升级-已升级、已升级-未升级中继-已升级、已升级-未升级中继-未升级。
- 并存矩阵：同一 peer 上 legacy 连接与 Noise 连接并存时可正常升级（覆盖 2.7）。
- 回滚矩阵：单台关回 `secure_mode` 后，与已升级邻居的直连与中继可达性（覆盖 2.8）。
- 功能矩阵：ICMP、TCP/UDP 数据面、路由收敛、DHCP 地址不变、RPC（配置下发/状态查询）——RPC 必须单独验，因为 `RpcTransport::send` 是独立于数据面的一条加密分支（见 §2.2）。
- 密码学验证：抓包确认已升级-已升级链路为 Noise 密文；已升级-未升级链路为网络密钥密文；**逐包检查不存在未置 encrypted 标志的数据面包与 RPC 包**（未升级节点会直接接受明文，不会报错，漏检不会体现在连通性上）。
- 观测：回退连接计数、`secure decrypt failed` 计数（不是 `secure session not found`，后者几乎不可达，见 §2.3）、对未升级节点发起的 `RelayHandshake` 次数（应随回退生效归零）、建连耗时（S3 探测式握手约多 1 RTT）、服务端升级窗口等待次数与超时次数、窗口关闭后收到 msg1 的断连次数。

## 7. 风险与待确认项

| 项 | 说明 | 处置 |
|---|---|---|
| 本地无法 `cargo check` | 仓库无历史构建缓存，且本机缺少 `protoc`（已复核属实）；`proto` 构建阶段会失败 | 握手侧改动不涉及 proto；若 2.8 的能力位加在 `PeerFeatureFlag` 上则涉及一次兼容 proto 变更，需在有 protoc 的机器上验证 |
| **明文泄漏（最高优先级）** | 2.2：未升级节点对未置 encrypted 标志的包直接放行，连接一旦建立就是明文互通；foreign 路径今天即可触发，S0.5 放开门槛后同网络也会触发 | 回退加密（S2/S3/S4）必须与"能建连"同二进制；抓包逐包确认无明文数据面与 RPC 包 |
| RPC 面漏改 | 2.2：`RpcTransport::send` 是独立于数据面的加密分支，安全模式下同样不加密 | S2/S3 回退同时覆盖 RPC；功能矩阵单独验配置下发/状态查询 |
| 回滚节点仍应答中继握手 | 2.8 后果二：回滚节点无 `enabled` 门禁，会先建立会话再丢包 | responder 侧加门禁；回滚矩阵必须覆盖中继方向 |
| 接收侧握手风暴 | 2.3：无会话入站包逐个触发 `ensure_session` 重试 | legacy 判定直接短路 `ensure_session`；对未升级节点的 `RelayHandshake` 次数应归零 |
| 观测指标误判 | 2.3：主丢弃日志是 `secure decrypt failed`，`secure session not found` 几乎不可达 | S5 归零判定与指标改用 `secure decrypt failed` + 回退告警 |
| 首连接锁定不止 pubkey | 2.7：`peer_identity_type` 同样由首连接锁定 | S0.5 一并覆盖并补并存用例 |
| 无 git 基线 | 仓库当前无任何 commit（全部 untracked），"已还原"无法用 diff 证明 | 动手前先落基线 commit/tag |
| 注册门槛阻断混跑 | 2.6 的"同网络安全模式必须一致"会在注册阶段拒绝 legacy 连接，握手成功也无效 | 纳入 S0.5，先于任何握手改造；且必须与回退加密同批发布（见 §0 前提 2） |
| peer 公钥缓存阻断升级 | 2.7 中空 pubkey 与 32 字节 pubkey 冲突会拒绝新连接，且老连接不消失则永远升不上去；同函数的 `peer_identity_type` 同样由首连接锁定 | 纳入 S0.5（两处锁定一起放开），并增加"并存/升级"用例 |
| 中继能力判定误判 | 2.8 空 pubkey 既可能是"未升级"也可能是"路由未收敛"，回滚后残留密钥还会反向误判 | 改用显式能力位；未收敛不得当作无能力 |
| 回退加密参数需一致 | 回退使用 `enable_encryption` + `encryption_algorithm` + `network_secret` 派生密钥，两端必须一致 | S2 前核对全网配置；不一致时日志会明确报解密失败 |
| 服务端升级窗口延迟 | 对端声明能力但未发 Noise 时，最多 3s 建连延迟 | 3s 可调；仅影响声明了能力却未升级的节点 |
| 中继密文转发依赖 | 未升级节点只转发不解析（已在代码中确认），但 Data 类包受 `disable_relay_data` 与 `forward_counter > 7` 限制（见 §2.5） | S4 需实测"已升级-未升级中继-已升级"路径，并确认中继未开启 `disable_relay_data` |
| 降级攻击面 | 过渡期回退到网络密钥，与升级前同级；features 未认证，中间人可强制降级 | 全网升级完成后 S5 切 strict；strict 下拒绝 legacy 请求 |
| 方向耦合 | S2/S3 按发起/响应切分，但每个节点两种角色都有 | 单节点一次性具备三种回退能力，按配置开关分方向灰度 |
| foreign network 半通 + 明文 | 5.6：未升级 foreign 节点能建连，入站被丢弃、出站以明文被对端接受 | 先消除明文（拒绝安全模式不一致的连接，或补网络密钥回退），再决定是否纳入功能对齐 |
| 多连接/多路径 | 同一 peer 可能同时存在新旧连接 | 判定以"该连接是否有会话"为准，不做进程级缓存 |

## 8. 本轮试改与回滚说明

为避免留下未评审的实现，试改内容已**全部还原**，涉及：

- `peers/conn/peer_conn.rs`：能力常量、网络密钥 cipher 构造、过滤器回退加密、探测式/升级式握手。
- `peers/peer_manager.rs`：`handle_local_packet` 无会话回退解密。
- `peers/relay_peer_map.rs`：中继路径未升级节点回退加密与判定缓存。

该轮试改**未覆盖** §2.6 / §2.7 的注册门槛与公钥缓存，因此即使原样上线也无法形成可用的混跑链路；这两处是后续 S0.5 的主要内容。

回滚后三份文件均通过 `rustfmt --edition 2024` 语法解析校验；未做类型级编译校验（原因见第 7 节）。本文档已按"全网未启用安全模式"的部署基线复核，后续任何代码改动都按第 6 节阶段推进，先评审、后编码、再验证。

复核方式说明：当前仓库**没有任何 commit**（全部文件处于 untracked 状态），因此"已全部还原"无法用 git diff 证明，只能靠读源码确认——已核对 `local_features()` 无 `secure-mode` 常量，连接级过滤器 / `handle_local_packet` / `RelayPeerMap::send_msg` 均为基线实现。建议在动手前先落一个基线 commit 或 tag，否则后续每一轮试改都无法 diff 复核。
