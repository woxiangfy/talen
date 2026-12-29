# P2P 被动接受打洞（`passive`）方案

| 项目 | 内容 |
|---|---|
| 文档状态 | 已实施（完成一轮复审与实现，2026-12-29） |
| 日期 | 2026-12-29 |
| 涉及范围 | `[p2p]` 配置语义、`P2pPolicy`、`PeerFeatureFlag`、UDP/TCP 打洞门控、被动端资源保护、CLI/API/UI/文档 |
| 关联文档 | `docs/p2p-configuration.md`、`docs/p2p-config-redesign.md`、`docs/inband-direct-design.md`、`docs/tcp-direct-design.md` |

> 目标配置：
>
> ```toml
> [p2p]
> mode = "off"      # 默认：不主动发起直连，也不提供反射服务
> passive = true    # 新增：只作为被拨方被动接受打洞；本机不主动发起
> ```

---

## 1. 目标与非目标

### 1.1 目标

1. 新增 `[p2p] passive` 参数，默认 `false`；`true` 表示本节点不发起任何直连/打洞任务，只接受同网络成员发起的入站打洞。
2. `mode = "off"` 与 `passive = true` 可组合，且不需要节点提供 `udp://` / `tcp://` 常驻 listener。
3. 被动接受仍按现有手段开关选择协议：`udp_method`（默认 `true`）、`tcp_method`（默认 `false`）。两行默认配置只接受 UDP；接受 TCP 需显式 `tcp_method = true`。
4. 保持旧节点、旧配置、主动直连模式行为不变；纯被动模式在空闲时明显更轻，在频繁入站请求下通过失败冷却与全局限速控制开销。
5. 不改变数据面安全边界：打洞隧道仍走现有认证、加密、准入校验。

### 1.2 非目标

- 不改变 `mode` 已有的中继/反射语义，不新增外部 STUN 或配置面。
- 不做“按手段独立关闭主动发起”：`passive` 是节点级方向开关，手段仍由 `udp_method` / `tcp_method` 选择。
- 不引入跨请求的候选地址缓存或长期复用检查 socket（见 §6.3）。
- 不改动 relay 转发、E2E 加密、access card 准入逻辑。

---

## 2. 配置语义

### 2.1 字段

`[p2p]` 新增字段：

| 字段 | 类型 | 默认 | 语义 |
|---|---|---|---|
| `passive` | bool | `false` | `true` 时本节点不主动发起 UDP/TCP 直连，只接受入站打洞；是否接受某手段仍由 `udp_method` / `tcp_method` 决定 |

`P2pConfig.passive: Option<bool>`，`P2pPolicy.passive: bool`。

### 2.2 生效判定

```text
accepts_direct = mode.allows_direct() || passive
accepts_udp    = accepts_direct && udp_method
accepts_tcp    = accepts_direct && tcp_method
initiates_udp  = mode.allows_direct() && !passive && udp_method
initiates_tcp  = mode.allows_direct() && !passive && tcp_method
serves_reflector = mode 含 reflector      // 原有角色，不受 passive 影响
```

由于 `mode = direct/both` 与 `passive = true` 互斥（见 §2.3），上式可等价理解为：

- `mode` 含 `direct` → `initiates_* = accepts_*`，行为与现在完全一致；
- `mode` 不含 `direct` 且 `passive = true` → `initiates_* = false`，`accepts_* = 方法开关`。

配置矩阵：

| 配置 | 接受打洞 | 主动发起 | 反射服务 |
|---|---|---|---|
| `mode="off"` | 否 | 否 | 否 |
| `mode="off", passive=true` | 是（默认仅 UDP） | 否 | 否 |
| `mode="reflector"` | 否 | 否 | 是 |
| `mode="reflector", passive=true` | 是（按方法开关） | 否 | 是 |
| `mode="direct"` | 是 | 是 | 否 |
| `mode="both"` | 是 | 是 | 是 |

默认手段规则：

```toml
# 只被动接受 UDP
[p2p]
mode = "off"
passive = true

# 被动接受 UDP + TCP
[p2p]
mode = "off"
passive = true
tcp_method = true

# 被动只接受 TCP
[p2p]
mode = "off"
passive = true
udp_method = false
tcp_method = true

# 公网反射点同时被动接受 UDP/TCP 打洞
listeners = ["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"]
[p2p]
mode = "reflector"
passive = true
tcp_method = true
```

### 2.3 校验规则（fail fast）

| 条件 | 处理 |
|---|---|
| `mode` 非法 | 解析失败（不变） |
| `passive = true` 且 `mode` 为 `direct` / `both` | **启动失败**：`passive = true conflicts with mode "direct"/"both"; use mode "off"/"reflector" for accept-only, or remove passive for active direct`。避免“mode 说主动、passive 说被动”的隐式覆盖与两套等价配置 |
| `mode` 不含 `direct` 且 `passive = false`，却显式写 `udp_method` / `tcp_method` | 启动失败（原 S2，错误文案补充可配合 `passive = true` 使用） |
| `accepts_direct = true`，但 `udp_method` 与 `tcp_method` 都为 `false` | 启动失败：`at least one of udp_method / tcp_method must be true` |
| `tcp_method = true` 但构建不支持 `tcp-hole-punch` | 启动失败（不变） |
| `preconnect = true` 且 `passive = true` | 启动失败：`preconnect = true conflicts with passive = true` |
| `preconnect = true` 且 `mode` 不含 `direct` | 启动失败（不变；与 passive 组合用更明确文案） |
| `fallback = false` 且 `mode` 不含 `direct` | 启动失败（不变；`mode="off" + passive=true` 下禁止，避免纯被动节点业务全部丢弃） |
| `mode` 含 `reflector` 但既无 `udp://` 也无 `tcp://` listener | 启动失败（不变） |
| `mode="off"/"reflector" + passive=true` 且无任何 listener | **允许**：被动接受时使用临时检查 socket，不需要常驻 listener |
| `passive` 与未知字段等 | `deny_unknown_fields` 生效；`passive` 是新增合法字段 |

### 2.4 摘要、dump、旧配置与配置面

- **启动摘要**：`p2p: mode=... passive=... udp_method=... tcp_method=... preconnect=... fallback=... udp_port_mapping=... udp_listeners=...`。
  - `passive=true` 时方法显示的是“接受”的生效值，不再打印 `inactive`；
  - `mode` 不含 direct 且 `passive=false` 时仍为 `inactive`。
- **`normalized_for_dump`**：`passive=true` 必须保留；方法字段输出条件从 `mode.allows_direct()` 改为 `accepts_direct()`；`mode` 不含 direct 且未 passive 时仍不输出方法字段。
- **旧配置兼容**：`passive` 无旧 flags 对应项；仅显式 `[p2p]` 可配置。`P2pPolicy::from_flags` 固定 `passive = false`；无 `[p2p]` 的旧配置换算逻辑不变（仍产出 `mode=off` 等）。
- **legacy flags 同步**（`instance/config.rs`）：
  - `flags.inband_direct = accepts_udp()`
  - `flags.disable_p2p = !accepts_direct()`
  - `flags.disable_tcp_hole_punching = !accepts_tcp()`
  - `flags.lazy_p2p = !preconnect`（不变）
  - `flags.disable_upnp = !udp_port_mapping_active()`，其中 `udp_port_mapping_active = accepts_udp() && udp_port_mapping`
  - 注意：部分旧下游可能把 `flags.inband_direct` 当“主动发起”使用，实施时必须逐一审计；核心路径应统一使用 `P2pPolicy` 的 `accepts_*` / `initiates_*`，不要把 legacy flags 当权威。
- **CLI / API / UI / 文案**（以实施时仓库现状为准）：
  - CLI 增加 `--p2p-passive [true|false]`，环境变量 `ET_P2P_PASSIVE`；`native/locales/app.yml` 补中英文文案；
  - 当前仓库的 `api_manage.proto NetworkConfig` 并没有任何 `p2p_*` 字段，`[p2p]` 也不在 `FORM_MANAGED_TOML_FIELDS` 中（Web 表单会按原样保留用户手写的 `[p2p]` 段），因此本轮不新增孤立 API 字段，避免与现有 API/UI 配置模型不一致；仅更新 CLI/TOML/启动日志/展示；
  - `native/src/common/p2p_display.rs` 的 `p2p_mode_label` 需要识别 `direct_passive` 位，否则 `mode=off + passive=true` 会因 `inband_direct=true` 被显示成 `direct(udp)`；被动节点显示为 `passive(udp)` / `passive(udp+tcp)`（反射+被动显示 `passive-reflector(...)`），并补对应单测；控制台拓扑/投影（`talen/src/projection.rs` 等）若直接展示该标签同步受益；
  - 更新 `docs/p2p-configuration.md`，在 `docs/p2p-config-redesign.md` 顶部/相关章节注明由本文档扩展被动模式，避免文档冲突。

---

## 3. 能力位与线缆协议

### 3.1 现有能力位语义调整

`PeerFeatureFlag`（`proto/common.proto`）现有位在新方案下按“接受能力”派生：

| 位 | 字段 | 取值 |
|---|---|---|
| 10 | `disable_p2p` | `!accepts_direct()`；被动节点必须为 `false`，否则对端在 `peer_allows_direct` 直接过滤（`hole_punch/policy.rs`） |
| 14 | `support_inband_direct` | 恒 `true`（foreign 上下文除外） |
| 15 | `inband_direct` | `accepts_udp()` |
| 16 | `inband_reflector` | `serves_udp_reflector()`（不变） |
| 17 | `tcp_direct` | `accepts_tcp()` |
| 19 | `inband_tcp_reflector` | `serves_tcp_reflector()`（不变） |

同时更新 proto 注释：位 15/17 表示“接受该手段的带内直连打洞”，不再暗示一定主动发起。

### 3.2 新增位 20：`direct_passive`

- 字段：`bool direct_passive = 20;`
- 取值：`policy.passive`。
- 语义：**该节点不主动发起直连打洞，只被动接受**。
- 默认 `false`：旧节点没有该位时按 `false` 处理，即视为“可发起”，保持旧行为和旧节点互通。
- 只有新增能力位，不新增 RPC 消息字段；旧节点忽略未知位。

### 3.3 对外宣告要求

被动节点仍需宣告：

```text
disable_p2p = false
support_inband_direct = true
inband_direct = accepts_udp()
tcp_direct = accepts_tcp()
direct_passive = true
```

否则远端不会把它选为候选，`passive` 声明失效。foreign 上下文继续统一清空相关位（14/15/16/17/19 及新增位 20）。

---

## 4. 发起方仲裁（UDP 与 TCP 统一）

### 4.1 当前问题

当前 UDP 和 TCP **都存在**“低 peer_id 固定发起”过滤：

- UDP 客户端收集任务后 `.filter(|task| my_peer_id < task.dst_peer_id)`（`connectivity/hole_punch/udp/connector.rs`）。
- TCP 客户端收集任务时 `if local_peer_id > peer_id { continue; }`（`connectivity/hole_punch/tcp.rs`）。
- TCP 服务端还拒绝 `owner >= local_peer_id` 的候选交换（`tcp.rs`）。

如果被动节点 peer_id 更低，被动端不发起、高 peer_id 主动端又按旧规则跳过，该对节点永远不会尝试打洞。**UDP 和 TCP 都需要处理，不能只改 TCP。**

### 4.2 统一规则

对某一手段，定义：

```text
local_can_initiate  = initiates_udp() / initiates_tcp()
remote_can_accept   = remote 宣告了该手段能力位（inband_direct / tcp_direct）且 !disable_p2p
remote_can_initiate  = remote_can_accept && !remote.direct_passive
```

只有双方都能接受该手段时才可能建立直连；在双方都可接受的前提下，指定发起方为：

| 本地可发起 | 远端可发起 | 指定发起方 |
|---|---|---|
| 是 | 是 | 低 peer_id |
| 是 | 否（远端 `direct_passive=true`） | 本地（不论 peer_id） |
| 否 | 是 | 远端（不论 peer_id） |
| 否 | 否 | 无（双方都被动，不尝试） |

### 4.3 客户端选择修改

- **UDP**：`collect_udp_punch_tasks` / `UdpHolePunchPeerTaskLauncher::collect_peers_need_task`：
  - 本地入口先要求 `initiates_udp()`；
  - 候选仍要求 `should_try_udp_direct(remote_flag)`（双方能力位）；
  - 去掉硬编码的 `my_peer_id < dst_peer_id`，改为按 §4.2 判断：远端 `direct_passive` 时本地直接发起；否则沿用低 peer_id 发起；
  - 任务候选已经携带 `PeerFeatureFlag`，实现时把该判断抽成 `hole_punch/policy.rs` 的共享函数，避免 UDP/TCP 各自复制规则。
- **TCP**：`TcpHolePunchConnectorData::collect_peers_need_task` / `punch_as_initiator` 同样改为共享规则；`client.start()` 只在 `initiates_tcp()` 时启动。

### 4.4 服务端校验修改

- TCP `exchange_direct_candidates` 原判断 `owner >= local_peer_id` 调整为：
  - 本地可发起（`initiates_tcp() == true`）时，保留 `owner >= local_peer_id` 拒绝，保持双方都主动时的低 ID 防并发规则；
  - 本地被动（`initiates_tcp() == false`）时，不再按 peer_id 拒绝，允许任意合法的主动方（尤其是高 peer_id 主动方）发起候选交换。
- UDP `exchange_direct_candidates` 目前没有对称的 owner 检查；建议在 `require_inband_direct()` 后加入同样的规则（本地主动时要求 `owner < local_peer_id`，本地被动时放行），保持 UDP/TCP 一致并减少被伪造/误触发的准备开销。
- 该规则不需要服务端读取远端 `direct_passive` 位，避免引入额外的路由查询依赖；误触发由客户端选择保证，服务端只做防并发兜底。被动的“双被动”场景应由两侧客户端都不产生任务来保证。

### 4.5 混合版本行为

| 组合 | 结果 |
|---|---|
| 旧主动低 ID ↔ 新被动高 ID | 旧节点发起，新被动接受，正常 |
| 旧主动高 ID ↔ 新被动低 ID | 旧节点不理解 `direct_passive`，仍按低 ID 规则不发起；新被动不发起 → **无法直连**（UDP/TCP 均如此），可回落中继，需写入文档 |
| 新主动 ↔ 新被动 | 任意 peer_id 顺序由主动方发起，正常 |
| 新主动 ↔ 旧主动 | 与现状一致，低 ID 发起 |
| 新被动 ↔ 新被动 | 双方都不发起，不尝试 |
| 旧节点 ↔ 新主动 | 行为不变 |

---

## 5. 运行时门控拆分

当前 `allows_direct()` / `allows_udp()` / `allows_tcp()` 被大量路径复用，必须按用途拆分，不能把“包含 passive”直接塞进原方法。

### 5.1 判定归属

| 用途 | 使用判定 |
|---|---|
| 能力位宣告、`disable_p2p`、`p2p_enabled` | `accepts_direct()` |
| RPC 注册、server 启动、入站处理、`require_inband_direct()`、候选准备、反射观测、端口映射 | `accepts_udp()` / `accepts_tcp()` |
| UDP/TCP 客户端任务启动、任务收集、主动拨号循环、最近流量触发 | `initiates_udp()` / `initiates_tcp()` |
| 反射服务、公网 IP URL 探测、健康同步 | `serves_reflector()`（不变） |
| `preconnect`、`fallback` 校验 | 仅 `mode` 含 direct 且非 passive 的主动模式 |

### 5.2 UDP 路径

- `UdpHolePunch::start()`（`binding.rs`）：
  - 守卫条件改为 `!accepts_udp() && !serves_reflector()` 才返回；
  - 保留 `server.start()`、RPC 注册；
  - 仅 `initiates_udp()` 时 `client.run_as_client()`；
  - reflector 公网 IP / 健康任务仍按 `serves_reflector()` 门控，不因 passive 启动。
- 入站与检查准备（全部改用 `accepts_udp()`）：
  - `UdpHolePunchRuntime::inband_direct_enabled()`、`require_inband_direct()`；
  - `prepare_direct_check()`（绑定检查 socket、host candidates、反射观测、UPnP）；
  - `resolve_inband_public_addr()`（否则被动应答时无法获得公网候选）；
  - `udp_port_mapping_active()`（被动 responder 准备候选时可使用映射）。
- 主动路径（改用 `initiates_udp()`）：
  - `collect_udp_punch_tasks` 入口；
  - `RecentTrafficTracker::mark`（`peer_manager.rs` 中当前按 `allows_direct()`/preconnect 判断，改为不主动发起时不记录需求/不唤醒任务）。

被动节点仍会真正发送探测包、绑定检查 socket、完成握手——`passive` 只代表“不主动调度发起任务”，不是“只监听不发包”。UDP 打洞需要双向发包，NAT 映射才会打开。

**遗留 UDP RPC 入口边界**：`SendPunchPacketCone/HardSym/EasySym/BothEasySym`、`SelectPunchListener` 等旧 NAT 矩阵服务端 handler 仍保存在代码中（客户端路径已退场，仅留 wire compat）；它们目前也只检查 `require_inband_direct()`。若该检查改为 `accepts_udp()`，被动节点也会放行这些可触发大范围端口发包的遗留入口。建议把**新带内直连的候选交换（`ExchangeDirectCandidates`）和 `ReflectProbe` 放行给被动节点**，而遗留 punch 发送 handler 仅在 `initiates_udp()` 的主动节点上可用（被动节点返回 `RemoteRejected("legacy punch disabled")`），避免被动节点成为旧协议端口扫描放大器；若混合版本验证确需旧节点通过被动节点走遗留路径，再单独评估并确保受全局桶/并发/限流约束。该决定写入实现与兼容性测试。

**运行依赖**：被动节点若在 NAT 后，应答时需要通过网内 reflector 观测公网映射（`inband_reflect_candidates` 仍可被发现）；若公网 IP 直接绑定在网卡接口，可直接使用 host candidates。无 reflector 且非公网直配时，被动接受可能只能提供内网候选，需在文档中说明。

### 5.3 TCP 路径

- `TcpHolePunch::run()`：
  - 仅在 `accepts_tcp()` 时 `server.start()` + 注册 `TcpHolePunchRpcServer`；
  - 仅 `initiates_tcp()` 时 `client.start()`；`collect_peers_need_task` 与 `punch_as_initiator` 的前置检查同步使用 `initiates_tcp()`。
- 入站路径（改用 `accepts_tcp()`）：
  - `exchange_direct_candidates` 的能力检查；
  - `prepare_tcp_check()`（responder 仍需绑定临时 listener、完成 TCP 反射观测、参与同时打开检查）；
  - server 的候选交换/应答逻辑。
- 被动应答仍是完整对等检查：会绑定 listener、向对端候选拨号/接受、完成握手；只是没有后台发起循环。
- TCP 被动在 NAT 后的候选观测依赖网内提供 TCP 观测的 reflector（`inband_tcp_reflector`），与主动模式一致。

### 5.4 其他调用点审计

实施时必须逐个核对所有 `allows_direct()` / `allows_udp()` / `allows_tcp()` 调用点，至少包括：

- `peers/context.rs` 的 feature flags 与 `PeerPolicyConfig.p2p_enabled`；
- `instance/config.rs` 的 legacy flags 同步与启动摘要；
- `peers/peer_manager.rs` 的 `mark_recent_traffic`、`tcp_hole_punching_disabled` 等；
- `connectivity/direct/mod.rs` 旧 `DirectConnector` 后台 launcher（虽已由新路径替代，仍须确保不会因 `accepts_direct()` 让被动节点主动发起；应使用 `initiates_direct()` 或明确禁用）；
- `hole_punch/peer_adapters.rs` 的 `p2p_policy` 传递与候选逻辑；
- `native` 的 p2p 展示与 CLI 解析。

---

## 6. 被动端资源保护

### 6.1 负载特征

- **空闲**：被动模式不启动 UDP/TCP 客户端任务、不运行 5 秒主动扫描循环、不执行主动重试/退避、不准备候选；`mode=off` 下也不运行反射点后台任务。因此空闲开销明显低于主动模式。
- **被触发时**：每个对端入站请求仍会在应答端执行完整检查准备（绑定 socket、反射观测、UPnP、候选收集、探测与握手），单次成本与主动方同量级。
- **被动方的优势**：不承担自己的主动扫描、重试循环和退避日志；失败/重试节奏由主动方驱动。
- **风险**：多对端或恶意对端频繁发起时，若没有缓存/限流，每个请求都可能重新跑完整检查。

### 6.2 现有保护（保留并利用）

- `has_direct_peer_connection` 短路：已直连对端直接拒绝重复检查（UDP/TCP 服务端均有）。
- `DirectCheckCoordinator`：同对端新的 responder 检查会 abort 旧任务，避免并发叠加（`udp/direct.rs`、`tcp.rs`）。
- `HolePunchRateLimiter`：per-peer 令牌桶（当前容量 32、补充 8/s）。
- 并发检查 semaphore：UDP `DIRECT_CHECK_MAX_CONCURRENT = 32`，TCP 也有并发 permit。
- UDP `inband_public_cache`：TTL 20 秒、按本地端口缓存公网观测；但检查 socket 每次重新绑定临时端口，跨请求命中有限，不能作为主要保护手段。
- 被动节点的 UDP responder 准备候选时仍会按 `udp_port_mapping_active()` 尝试 UPnP/IGD 映射；公网节点或不需要映射的环境建议配置 `udp_port_mapping = false`，可减少每次入站准备的外部探测开销（不影响被动接受能力）。

### 6.3 新增保护设计

#### A. 应答端 per-peer 失败冷却缓存（必须）

目的：同一对端一次完整打洞失败后，冷却期内不再重复准备/检查。

- 位置：UDP 与 TCP 各自的 server/RPC endpoint（按协议分开维护 `HashMap<PeerId, Instant>`，带过期清理/容量上限）；仅在被动应答端（`!initiates_*()`）启用，主动模式的既有重试/并发/限流行为不变。
- 行为：
  - 在 `exchange_direct_candidates` 进入 `prepare_*_check` 之前检查冷却；命中冷却直接返回 `RemoteRejected("peer recently failed, cooldown")` 一类错误，成本仅为一次 RPC 判断；
  - 仅在完整检查终态失败（`Ok(false)`、检查错误/超时）后写入冷却；**不**在限流拒绝、全局过载、本地 `no permit`、`peer already connected`、服务关闭等本地控制拒绝时写入，避免误伤；
  - 直连成功自然由 `has_direct_peer_connection` 短路；可同时清除该对端冷却；
  - TTL 取短冷却（建议初值 10s，按主动方 backoff 与测试校准），过期自动恢复；不做永久拉黑；
  - 过期/容量清理复用现有桶清理风格，避免 HashMap 无界增长。
- 竞态处理：responder 任务在旧请求被 abort/替换后可能晚到终态；写冷却前必须校验该 attempt 仍是当前 responder（复用 `DirectCheckCoordinator::finish_responder` 的 attempt_id 匹配，或提供 `is_current_responder`/让 `finish_responder` 返回是否匹配），并且当前没有已直连连接，避免旧任务的失败污染新尝试。
- 注意：只缓存“失败冷却”，不缓存候选地址；候选准备依赖新分配的本地端口和 NAT 映射，不能跨请求复用（见下文）。

#### B. 全局入站速率限制（建议与 A 同步实施）

per-peer 限流挡不住“很多不同 peer 各发起一次/频繁发起”，需要入口级保护：

- 仅在被动应答端（`!initiates_*()`）增加一个**全局令牌桶**，保护重型 `ExchangeDirectCandidates` 入口；目标是在进入 `prepare_*_check`/签名、反射观测、socket 绑定前快速拒绝；主动模式保持既有 per-peer 限流与并发 permit，避免大批量主动对端同时入站时被过紧的全局桶拖慢收敛；
- 初始值建议：突发容量 16，补充 4 次/秒（常量集中放置，实施后用实验校准；不暴露为用户配置项）；
- 全局桶 + 现有并发 permit 双保险：桶控制单位时间进入检查的数量，permit 控制同时在途检查数（UDP 32、TCP 原有上限）；两者都可拒绝时不占 permit、不占任务槽；
- 统计/日志：可复用当前限流拒绝日志或增加轻量计数器，避免刷屏；不改变现有 per-peer 桶默认值（如需降低另行评估）。

#### C. 候选缓存说明（不在本期）

- UDP 每次 defender 检查绑定新的临时本地端口，公网映射与反射观测是端口相关的；TCP 观测同样绑定本地端口。因此不能用“上一次的候选 IP:port”作为缓存。
- 若未来需要进一步降低单次准备成本，可以评估常驻/池化被动检查 socket，但涉及 NAT 映射寿命、协议 attempt 绑定和资源占用，超出本方案范围。

---

## 7. 安全边界

- 被动节点仅在现有同网络认证的 Peer RPC 通道上接受打洞信令；不新增无鉴权入口。
- 打洞成功后的隧道仍走现有客户端/服务端握手、E2E（若启用）与 access card 准入，不因 `passive` 放宽。
- 被动节点扩大了“任何同网络成员可触发本节点检查资源”的入口，因此 §6 的失败冷却、全局限速、并发 permit、per-peer 限流是必须项，不能省略。
- 全局限速与失败冷却不得被用作永久拒绝服务：TTL 到期自动恢复；对已经直连的对端不写失败冷却。

---

## 8. 兼容性

1. **旧配置 / 旧节点行为**：`passive` 默认 `false`；所有现有 `[p2p]` 配置与 `from_flags` 映射保持原行为，测试须全量回归。
2. **新配置降级到旧版本**：旧版本 `P2pConfig` 开启 `deny_unknown_fields`，读到 `passive` 会解析失败；属于新增字段的预期兼容边界，写入 release note。
3. **混合版本**：见 §4.5；旧主动高 peer_id ↔ 新被动低 peer_id 无法建立直连是已接受限制，行为回落中继。
4. **协议**：仅新增 `PeerFeatureFlag` 位 20，不改消息结构；旧节点忽略未知位。
5. **foreign/attached 上下文**：继续强制不参与 P2P，新增位一并清零。
6. **安全能力**：与 E2E、access card 正交，不要求或禁止二者组合。

---

## 9. 测试计划

### 9.1 配置与策略单测

- 解析与校验矩阵：`off+passive`、`reflector+passive`、`direct/both+passive` 报错、`passive` 默认 false、方法默认值、两手段均 false 报错、`preconnect` 冲突、`fallback=false` 与 off+passive 报错、reflector listener 约束。
- `normalized_for_dump` 往返：`off+passive` 保留被动和方法；`reflector+passive`；默认 `off` 不输出多余字段。
- 启动摘要、`P2pPolicy::from_flags`、旧配置映射、legacy flags 同步和 feature flags 派生（10/14/15/17/20）。
- 发起方仲裁矩阵（共享函数）：
  - 双主动 → 低 ID 发起；
  - 主动高 ID + 被动低 ID → 主动方发起（UDP/TCP 均测）；
  - 主动低 ID + 被动高 ID → 主动方发起；
  - 双被动 → 不发起；
  - 旧节点无 passive 位按主动处理。

### 9.2 运行时门控单测

- UDP `mode=off, passive=true`：启动后注册 RPC/server，但不启动 client 任务；`collect_udp_punch_tasks` 返回空；`mark_recent_traffic` 不产生发起需求；入站 `ExchangeDirectCandidates` 走 `prepare_direct_check` 正常应答；`inband_direct_enabled` 为真。
- TCP `mode=off, passive=true, tcp_method=true`：只启动 server/注册 RPC；本地 passive 时接受来自高 peer_id 主动方的候选交换；本地上 active 时仍拒绝 owner>=local；被动侧可执行候选准备并完成应答检查。
- 反射/端口映射门控：passive 不启动 reflector 任务；UDP `accepts_udp` 时允许 responder 的反射观测/映射。

### 9.3 资源保护单测

- 冷却：首次失败后同 peer 冷却内第二次请求在 `prepare` 之前被拒（用计数 mock 证明未调用 prepare）；TTL 过期后恢复；成功/已直连清空冷却；限流/过载/本地 permit 拒绝不写冷却。
- 冷却竞态：旧 responder 任务晚到失败，在已有新 attempt 或已直连后不能写入冷却。
- 全局令牌桶：突发上限、补充速率、超限快速拒绝且不触发 prepare/不占 permit；不同 peer 共享全局桶；per-peer 桶仍生效。
- 并发 permit 上限下 flood 不会创建无界任务。

### 9.4 回归与集成

- 现有 `cargo test -p talen-core --lib` 相关 P2P 测试全绿；主动模式行为完全不变。
- lab/e2e 更新场景：
  - 公网/可达节点 `mode=off, passive=true` 与主动节点（两侧各测高低 peer_id 顺序）UDP 直连成功；
  - `mode=reflector, passive=true` 同时反射与被动接受；
  - TCP 被动的低/高 peer_id 两种顺序（新-新）验证；
  - 被动节点无主动任务日志/无主动出站尝试；
  - 冷却与限流在有重复请求时生效。
- 混合版本验证：旧主动低 ID 能打通新被动高 ID；旧主动高 ID ↔ 新被动低 ID 回落中继并记录已知限制。
- 手工核对启动摘要、配置报错文案、CLI 参数、dump 输出、UI 表单字段。

---

## 10. 实施拆分

1. **PR1：配置与策略模型**
   - `P2pConfig.passive`、`P2pPolicy.passive` 与 `accepts_*` / `initiates_*`；
   - 校验、摘要、dump、旧配置映射、legacy flags 同步；
   - 单测与配置面（TOML 示例）先落地。
2. **PR2：能力位与发起方仲裁**
   - `common.proto` 增加位 20 `direct_passive`；
   - `context.rs` 能力位派生（含 foreign 清位）；
   - `hole_punch/policy.rs` 共享指定发起方判断；
   - UDP/TCP 客户端过滤与服务端校验调整及混合版本兼容测试。
3. **PR3：运行时门控拆分**
   - UDP `binding/server/runtime/task` 的 accepts/initiates 拆分；
   - TCP `run/collect/punch/prepare/exchange` 拆分；
   - `RecentTrafficTracker`、旧 `DirectConnector`、`p2p_enabled` 等调用点审计；
   - 启动/停止、摘要、被动入站 e2e 测试。
4. **PR4：被动端资源保护**
   - 应答端 per-peer 失败冷却（含 attempt 竞态保护）；
   - 全局入站令牌桶；
   - 单测与压测/限流验证。
5. **PR5：配置面与文档**
   - CLI/文案/展示（`p2p_display`）/文档；当前仓库无 API/UI p2p 表单字段，不新增孤立字段（见 §2.4）；
   - `docs/p2p-configuration.md` 更新及关联文档说明；
   - lab/e2e 配置与混合版本说明、release note。

---

## 11. 复审记录

> 方案初稿完成后按“语义是否自洽、协议是否可行、门控是否覆盖全、负载是否可控、兼容是否明确”逐项复审，发现并修正如下：

| # | 复审发现 | 处理 |
|---|---|---|
| R1 | 初稿曾允许 `mode="direct"/"both"` 与 `passive=true` 并用，导致“mode 说主动、passive 说被动”的隐式覆盖，并出现与 `off/reflector + passive` 等价的两套配置 | 改为启动失败；纯被动用 `off + passive`，反射+被动用 `reflector + passive`，无歧义 |
| R2 | 初稿只强调 TCP 低 peer_id 固定发起，遗漏 UDP 客户端同样存在 `my_peer_id < dst_peer_id` 过滤 | 统一为共享指定发起方判断，UDP/TCP 都改；明确被动低 ID 时主动高 ID 需能发起 |
| R3 | 能力位若按 `initiates_*` 派生，被动节点会宣告不可接受，远端直接过滤掉它，被动失效 | 明确 15/17 位按 `accepts_*` 派生；`disable_p2p=!accepts_direct()`；新增位 20 仅表示“不主动发起” |
| R4 | 新能力位若设计为正向“可发起、默认 false”，旧节点缺位会被误判为不可发起，破坏兼容 | 选择反向位 `direct_passive`，默认 false 等价于旧节点“可发起”；旧节点行为保持 |
| R5 | 服务端校验若依赖读取远端 `direct_passive` 位，会引入路由查询依赖和旧节点字段缺失问题 | 服务端采用简单规则：本地主动保留 `owner < local_peer_id`，本地被动放行任意合法 owner；主要由客户端指定发起方逻辑防并发，服务端仅兜底 |
| R6 | 失败冷却若在 responder 任务里无条件写入，旧任务被 abort/新请求成功后的晚到失败可能污染冷却；限流/过载拒绝若也写冷却会让临时拥塞变成对端惩罚 | 冷却写入前校验当前 attempt 匹配且无直连；仅检查终态失败写冷却，本地控制拒绝不写；短 TTL 自动恢复 |
| R7 | per-peer 冷却无法保护“大量不同 peer 各发起一次”，限流 32 突发偏松 | 增加全局入站令牌桶（初值突发 16、4/s，实施后校准）并与现有并发 permit 配合；per-peer 桶保留 |
| R8 | 曾考虑缓存候选准备结果，但复核代码发现 UDP/TCP 检查每次新绑临时端口，映射/观测是端口相关；现有公网缓存不可能跨请求有效命中 | 明确本期不缓存候选，只做失败冷却/全局限速；常驻检查 socket 列为未来评估项 |
| R9 | `allows_direct/udp/tcp` 被旧 `DirectConnector`、`RecentTrafficTracker`、legacy flags 等复用，简单扩展会导致被动节点走主动路径或旧组件误发起 | §5.4 增加调用点审计清单；核心明确区分 accepts/initiates，旧主动入口使用 initiates；`p2p_enabled`/`disable_p2p` 使用 accepts |
| R10 | 被动节点在 NAT 后响应时仍需公网候选与反射观测；若只改 server RPC 能力检查而遗漏 `prepare_direct_check`/`resolve_inband_public_addr`，应答会失败 | §5.2 明确 `prepare_direct_check`、`resolve_inband_public_addr`、`udp_port_mapping_active` 使用 `accepts_udp()`；文档注明 NAT 后仍需 reflector，或公网 IP 绑在接口 |
| R11 | 混合版本旧主动高 ID + 新被动低 ID 无法直连（UDP/TCP 均受影响）；旧版本解析新配置 `passive` 会失败 | 写入 §4.5/§8 和 release note；这是接受的行为边界，不尝试改变旧节点发起规则 |
| R12 | `preconnect=true`/`fallback=false` 等校验边界未明确，纯被动节点若允许 `fallback=false` 会丢全部业务 | §2.3 明确 `preconnect + passive` 冲突、`fallback=false` 仍只允许主动 direct 模式、纯被动禁止 |
| R13 | 被动入站若每次重启准备，单次成本与主动相当；需要确认“被动更轻”的准确表述 | §6.1 明确空闲更轻、入站单次同量级、负载取决于触发频率；不承诺回退/重试由被动方承担 |
| R14 | 遗留 UDP punch handler（`SendPunchPacket*`/`SelectPunchListener`）仍通过 `require_inband_direct` 门控；若改为 accepts 语义，被动节点会暴露可触发大范围端口发包的旧入口 | §5.2 明确：被动节点仅放行新带内直连的 `ExchangeDirectCandidates` + `ReflectProbe`，遗留 punch 发送 handler 仅在 `initiates_udp()` 主动模式可用；混合版本若有旧节点需求再单独评估 |
| R15 | `p2p_display` 仅凭能力位推导角色，`mode=off + passive=true` 会因 `inband_direct=true` 被错误显示为 `direct(udp)` | §2.4 增加展示要求：识别 `direct_passive` 显示 `passive(udp)` / `passive(udp+tcp)`，保留 reflector 信息并补单测 |
| R16 | 被动 responder 每次入站准备可能触发 UPnP 映射探测，公网节点上属于额外开销 | §6.2 注明可用 `udp_port_mapping = false` 关闭（不影响接受能力），实现仍按 `accepts_udp() && udp_port_mapping` 门控 |

### 复审结论

- 方案语义自洽：`mode` 负责角色与反射，`passive` 负责“不主动发起”，`udp_method`/`tcp_method` 负责接受手段；不存在隐式覆盖。
- 协议最小改动：仅新增 `direct_passive` 能力位，不改 RPC 消息；UDP/TCP 统一发起方仲裁解决低 peer_id 固定发起问题。
- 资源保护闭环：已直连短路 + per-peer 失败冷却 + 全局入站令牌桶 + 并发 permit + per-peer 限流；不会因重复请求无限重跑完整检查。
- 兼容边界明确：旧配置默认不变；混合版本部分组合会回落中继，需文档化；旧二进制读取新字段失败需在 release note 说明。
- **无阻塞项，可进入实施。**

唯一需要在实现阶段用实验校准的常量：失败冷却 TTL（建议 10s 初值）与全局令牌桶容量/补充速率（建议 16 / 4/s 初值），不影响配置语义与协议结构。

---

## 12. 实施记录（2026-12-29）

已按本方案落地：

- 配置与策略：`config/p2p.rs` 增加 `P2pConfig/P2pPolicy.passive`、`accepts_*` / `initiates_*` 判定、校验、`normalized_for_dump`、启动摘要；`P2pPolicy::from_flags` 固定 `passive=false`。
- 能力位与协议：`proto/common.proto` 增加 `bool direct_passive = 20`；`peers/context.rs` 按 accepts 派生位 15/17、`disable_p2p=!accepts_direct()`；foreign 上下文清零新位；`native/common/p2p_display.rs` 显示 `passive(...)` / `passive-reflector(...)`。
- 发起方仲裁：`hole_punch/policy.rs` 增加共享 `should_initiate_*` 判定；UDP/TCP 客户端收集任务均按“双方可发起低 ID、仅对端被动则本地任意 ID 发起”过滤；TCP 服务端在本地被动时放行高 ID 主动方，UDP 服务端新增对称 designated-initiator 校验。修正了先前只注意 TCP 的遗漏：UDP 同样存在低 peer_id 过滤，已一并处理。
- 运行时门控：UDP `binding/runtime/server/task/connector`、TCP `run/prepare/exchange/collect/punch` 拆分 accepts/initiates；被动模式下不启动客户端任务、不记录最近流量需求；被动节点仅放行 `ExchangeDirectCandidates` 与 `ReflectProbe`，旧 `SendPunchPacket*`/`SelectPunchListener` 仅在主动模式可用（返回 `legacy punch disabled for passive node`）。
- 资源保护：新增 `connectivity/hole_punch/responder_guard.rs`，实现 per-peer 10s 失败冷却（`finish_responder` 返回是否仍为当前 attempt，防止旧任务污染冷却）+ 全局令牌桶（突发 16、4/s）；仅在被动应答端（`!initiates_*()`）启用，主动模式保持既有行为，已直连短路保留。
- 配置面：CLI 增加 `--p2p-passive` / `ET_P2P_PASSIVE` 与中英文文案；更新 `docs/p2p-configuration.md`、`docs/windows-deployment.md`。按仓库现状，`api_manage.proto NetworkConfig` 原本没有任何 `p2p_*` 字段，`[p2p]` 不在 Web 表单管理字段中，因此本轮未新增孤立 API/UI 字段。
- 测试验证：
  - `cargo test -p talen-core --lib config::`：117 passed
  - `cargo test -p talen-core --lib connectivity::hole_punch`：158 passed（含新增 passive 配置/仲裁/任务收集/冷却桶/TCP 被动服务端测试）
  - `cargo check -p talen-native --lib`：通过
  - 注：`talen-native` 单测二进制在本机启动时因缺少运行时 DLL 未能执行；仅完成编译验证。

### 复审补丁（2026-12-30，v0.1.21）

对被动模式落地代码做全面复审后修补以下问题：

- **策略 API 二义性**：删除 `P2pPolicy::allows_direct/allows_udp/allows_tcp`（名字像“接受”，实际语义是“发起”），全部调用点改为显式 `initiates_*` / `accepts_*`；`initiates_direct()` 增加 `&& !self.passive` 防御，避免手工构造的 `P2pPolicy` 同时带 active mode 与 passive 时误发起。
- **冷却覆盖缺口**：被动 responder 请求通过 `try_accept` 消耗全局令牌后，若候选准备超时/报错就直接返回，未写 per-peer 冷却，故障对端可持续驱动重型准备（虽受全局桶限制）。现在 UDP/TCP 在校验通过后的准备超时/错误均写入失败冷却；`None`（本地无 permit/不可用）、服务关闭仍按本地控制拒绝不写；准备期间发现已直连则清除冷却。
- **注册时序竞态**：UDP/TCP responder 任务在 `register_responder` 之前就可能运行并完成，导致 `finish_responder` 返回 false（跳过冷却记账）并残留 responder 记录。改为 `oneshot` 门闩：先创建 `begin_check`、注册 responder 后再放行任务体。
- **UDP 替换时机**：新入站候选交换现在与 TCP 一致，在候选准备前先 `abort_responder`，避免旧检查在准备窗口内继续占用检查 socket / 探测循环叠加开销。
- **TCP-only 反射点展示**：`p2p_display` 之前只看 `inband_reflector`（UDP 反射位），只带 `tcp://` listener 的反射点被显示成 `off`；改为 `inband_reflector || inband_tcp_reflector`，`passive` + TCP-only 反射点显示 `passive-reflector(tcp)`。
- 补充回归测试：UDP 主动节点 designated-initiator 拒绝/接受、被动节点接受高 peer_id 主动方、做准备超时后冷却拦截重试（不再调用 prepare）；`P2pPolicy` 不一致构造防御；TCP-only 反射点与被动 TCP-only 反射点展示。
