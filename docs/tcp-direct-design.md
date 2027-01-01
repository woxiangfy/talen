# TCP 直连（`tcp_method`）方案复审与优化

| 项目 | 内容 |
|---|---|
| 文档状态 | **Phase A/B/C 已完成并合入**：反射点 TCP 观测、`tcp.rs` 引擎、产品构建开放与 netns e2e（全量 9 场景，含 TCP 与 passive）全部通过；真实组网已于 2026-12-30 验证 P2P 直连可用，lab README 保留三机手工复验步骤 |
| 日期 | 2026-12-28 |
| 涉及范围 | `kernel/core/src/connectivity/hole_punch/tcp.rs`、`connectivity/hole_punch/udp/{binding,runtime,rpc,server}.rs`、`listener/transport.rs`、`socket/{tcp.rs,udp/inband.rs}`、`proto/{common,peer_rpc}.proto`、`config/p2p.rs`、`docs/lab/inband-direct/` |
| 关联文档 | `docs/inband-direct-design.md`（UDP 模板）、`docs/p2p-config-redesign.md` §2.2/§2.5/§3.4（P2 反射点 TCP 观测）、`docs/p2p-configuration.md` |

> 一句话：把 TCP 打洞从“外部 STUN 观测 + NAT 类型预判 + 双侧各自发起”的旧实现，改成**与 UDP 带内直连同构**的“同网络反射点观测 TCP 映射 + 候选交换 + 固定发起方 + 有界同时打开/监听兜底 + 失败回落中继”。

---

## 0. 结论（能否开工）

**可以开始实施，但要按依赖拆开，不要一次性改完再验。**

1. **立即开工（不依赖任何未知项）**：Phase A「反射点 TCP 观测」——扩 `ReflectProbe`、新增 TCP 反射表与 TCP listener 探针分类、反射点能力位与配置校验放宽。它是当前 `tcp_method = true` 启动即报错的唯一直接原因，且改动面独立、可单测闭环。
2. **先做 2 个 spike（各 0.5–1 天）再定 Phase B 细节**：
   - **S1 同端口并发 bind**：候选端口 P 上同时保持 listener 与发起 `connect()`（`reuse_addr` + `reuse_port`）在 Linux 与 Windows 是否可用；
   - **S2 TCP listener 首字节探测**：用 `poll_peek` 做探针分类，确认不消费字节、不破坏正常隧道握手。
3. **Phase B「引擎改造」**（候选模型、交换 RPC、固定发起方/握手角色、协调器、同时打开+监听兜底、重试/日志）在 S1 结论出来后动手；S1 失败也有退化方案（见 §7），不阻塞开工。
4. 当前工作区未提交的 `tcp.rs` 改动（删除 `is_symmetric_tcp_nat` 与 NAT 类型预判、`TcpPunchCandidate.tcp_nat_type`）**方向正确，保留为起点**；其中 `get_tcp_port_mapping` 的调用会在 Phase A 完成后替换为反射点观测。

---

## 1. 现状盘点与差距

当前 `hole_punch/tcp.rs` 仍是“旧 TCP 打洞”骨架（约 1000 行）：

| # | 现状 | 问题 | UDP 模板对应 |
|---|---|---|---|
| G1 | 两侧都用 `StunInfoProvider::get_tcp_port_mapping(local_port)` 向 `tcp_stun_servers` 查询映射 | `[p2p]` 显式配置时 `legacy_stun_allowed=false`，`tcp_stun_servers` 被清空（`instance/config.rs:425-440`），必然 `failed to get tcp port mapping`；且违背“不配置外部 STUN”的方向。`config/p2p.rs:448-458` 目前在 `tcp_method=true` 时直接 bail | 同网络反射点 `ReflectProbe` + 有界观测表（`InbandReflectRegistry`）+ 失败熔断/非公网冷却 |
| G2 | `collect_peers_need_task` 没有 peer-id 排序，两端都可能向对方发起 `punch_as_initiator` | 与 UDP 在 `650c2df` 修复前的双发竞态同类：双 RPC、双连接循环、双隧道握手竞争 | 仅较低 peer id 发起 `ExchangeDirectCandidates`，较高 id 只响应 |
| G3 | 角色语义混杂：initiator 连接用 `add_connected_transport(..., Server)`，responder 连接用 `Client`；`add_accepted_transport` 固定 `add_server_tunnel` | 隧道握手角色目前靠“谁调 RPC”隐式决定；responder 没有 accept 能力，cone↔sym 在 responder 为 cone 时打不通（对称侧 SYN 被自身 NAT 丢弃，cone 侧未监听）；若改成双侧都能 accept，必须让 accept 路径也按固定角色入网 | 角色由 peer id 固定；`DirectCheckMode::Connect/Accept` 单向化 |
| G4 | 无协调器：每个入站 RPC 都 spawn 一个 10s `try_connect_to_remote`；`punch_as_initiator` 死循环重试（只认成功/黑名单），不检查 `has_direct_peer_connection`，无失败日志限流，每次重试重新选端口 | 重复 RPC 并发绑定同端口；直连已建立后仍继续尝试；日志/连接风暴 | `DirectCheckCoordinator`（每 peer 单检查、admission 互斥、responder 替换、取消）、`PunchFailureLog`、退避 `[1,1,2,4,4,8,8,16]s` |
| G5 | 候选只有单一 `connector_mapped_addr` / `listener_mapped_addr` | 没有 Host/Reflected 候选列表、清洗/排序/上限；`ExchangeMappedAddr` 无法表达多个候选或反射来源 | `DirectCandidate`（Host/Mapped/Reflected）+ `sanitize_direct_candidates` + `ExchangeDirectCandidates`（attempt_id/token） |
| G6 | TCP listener 不参与任何观测；无 TCP 反射点资格 | 反射点只有 UDP 观测（`TLP1` + `InbandReflectRegistry`）；`PeerFeatureFlag` 无“提供 TCP 观测”位 | `InbandReflectRegistry` + `ReflectProbe` + `inband_reflector` 位（16）与 `inband_reflector_degraded`（18） |
| G7 | `mode = "reflector"` 校验强制要求 `udp://` listener（`config/p2p.rs:471`） | 纯 TCP 环境（UDP 出站被封）无法部署只提供 TCP 观测的反射点 | 放宽为 `udp://` 或 `tcp://` 至少一个 |
| G8 | 实验室 e2e 仅 UDP：cone NAT 只对 UDP 做入向 DNAT，sym NAT 只对 UDP 随机 SNAT | 无法回归 TCP 打洞 | 扩 `docs/lab/inband-direct/`：TCP cone DNAT / 按目的 IP 的 TCP sym SNAT |

---

## 2. 设计：以 UDP 带内直连为模板的 TCP 版本

### 2.1 反射点 TCP 观测（Phase A）

**目标**：TCP 候选端口的公网映射由同网络 `mode` 含 `reflector` 的成员观测，不引入任何外部 STUN 配置。

**线协议（探针）**

- 固定 20 字节：magic `TLT1`（4B）+ 16 字节随机 nonce；由调用方从**候选本地端口 P** 向反射点 `tcp://` listener 发起连接后立即写出，随后正常关闭（FIN，不用 `SO_LINGER=0`，避免 RST 提前拆 NAT 映射）。
- 反射点不返回任何业务数据；读完头部并记录后关闭连接；调用方读到 EOF 即确认反射点已处理，再进入打洞阶段（消除“观测尚未落表就开始打洞”的竞态）。
- 与 `TLP1` 一样：未知 nonce / 无 claim 的连接读完头部直接丢弃，不建隧道、不入 peer 表。

**listener 侧分类（不消费字节）**

- 新增 `VirtualTcpSocket::poll_peek(&self, cx, buf) -> Poll<io::Result<usize>>`，默认返回 `Unsupported`（WASI/测试 mock 自动跳过分类，行为不变）；native `RuntimeTcpSocket` 委托 `tokio::net::TcpStream::poll_peek`。
- 分类点在 `ProtocolAcceptedTransportHandler::handle_accepted_socket`（每条连接独立 task，不阻塞 `accept()` 循环）：仅在反射点角色且存在 TCP 反射表时启用：
  1. `poll_peek` 取前 4 字节（带 ~200ms 超时）；**前 4 字节不是 `TLT1` 立刻原样交给协议升级器**（零延迟、零字节消费）；
  2. magic 匹配后继续 peek 到 20 字节，从 `socket.peer_addr()` 取源地址，`registry.record_probe(nonce, src)`，关闭连接；
  3. 超时/字节不足/`Unsupported`：原 socket 直接交给协议升级器（正常隧道握手不受影响）。
- 正常隧道连接的首字节是 `PeerConn` 握手数据，与 `TLT1` 不冲突；分类器不改变 `ServerProtocolUpgrader<TcpSocket>` 的泛型类型与签名。
- 资源边界：分类读有短超时；反射表复用 `InbandReflectRegistry` 的 256 条上限、TTL 200–5000ms、owner 归属与 first-wins；每 peer RPC 仍受现有令牌桶限流。

**反射表与 RPC**

- 复用 `InbandReflectRegistry` 类型，新增第二个实例 `tcp_reflect`（与 `udp` 的 `inband_reflect` 并列），在 `instance/mod.rs` 注入 TCP listener 分类器与反射 RPC 端点。
- 扩展 `UdpHolePunchRpc.ReflectProbe`（不新开服务，保持 S9“reflector 只放行 ReflectProbe”的注册模型）：
  - `ReflectProbeRequest.observe_tcp = 4`（bool，缺省 false = 原 UDP 行为）；
  - `ReflectProbeResponse.tcp_listeners = 7`（`repeated common.Url`，反射点已映射/运行中的 `tcp://` listener，收集规则同 `collect_reflector_listeners`，含 `mapped_listeners`）；
  - `interface_ipv4s` 复用（公网 listener 短路、`learned_reflect_ipv4s`、`public_ipv4`、URL hint、网卡地址的既有排序全部沿用）；
  - `udp_probe_degraded` 语义保持 UDP 专属；TCP 观测首版不做服务端降级位，调用方用本地 `ReflectorProbeBreaker` 熔断并跳过无 `tcp_listeners` 的反射点（后续需要再补 `tcp_probe_degraded`）。
- 反射点侧 `ReflectProbe` 处理按 `observe_tcp` 分派到 `tcp_reflect` 注册/查询；若反射点没有 `tcp://` listener 返回空 `tcp_listeners`（调用方换下一个）。
- 调用方流程与 UDP `reflect_observe_via` 同构：`ReflectProbe(observe_tcp=true, nonce, ttl)` 登记 → 向 `interface_ipv4s × tcp_listeners 端口`（及具体 listener host）发起探针连接，最多 16 个目标、3 轮、间隔 80ms、总预算 2s → 轮询 `ReflectProbe` 读 `observed`。非公网观测走同一 `ObservedNonPublic` 冷却逻辑；连接全失败/未观测按 `NoObservation` 处理。

**反射点资格与配置**

- 新增 `common.PeerFeatureFlag.inband_tcp_reflector = 19`：`serves_reflector() && 至少一个 tcp:// listener`；foreign 上下文恒 `false`（与 14/15/16/17/18 同处）。
- `PeerManagerCore` 新增（或给现有方法加 transport 参数）`inband_tcp_reflect_candidates()`：从路由快照选 `inband_tcp_reflector` 位（**不筛 `inband_reflector_degraded`**——该位由 UDP 探测失败置位，语义 UDP 专属；不健康的 TCP 反射点由调用方本地 `ReflectorProbeBreaker` 跳过），`is_public_server` 优先；收集观测时过滤熔断/非公网冷却后再取最多 4 个。
- `config/p2p.rs`：
  - `resolve_p2p_policy` 增加 `has_tcp_listener` 入参；`mode` 含 reflector 时要求 `udp://` 或 `tcp://` listener 至少一个（报错文案同步更新）；
  - `P2pPolicy` 记录 `tcp_reflector: bool`（供特性位与 `CoreUdpHolePunchService` 判断是否共享 TCP 反射表）；
  - 删除 `resolve_explicit` 中 `tcp_method = true` 的“反射点 TCP 观测未实现” bail；`tcp-hole-punch` feature 检查保留；
  - 启动摘要 `tcp_observe=reflector` 保持不变。

### 2.2 候选端口与候选集

- 每次尝试（对应 UDP 的 `prepare_direct_check`）：
  1. 选择候选本地端口 P：`bind(0)` 取得空闲端口后释放（或直接以 P 起 listener，见 §7 S1）；P 必须同时用于“探针连接 → 打洞 connect → 监听兜底”，NAT 映射按本地端口生效。
  2. 经反射点观测（可并行最多 4 个健康反射点，单反射点预算 1.5s、阶段总预算 1.8s）得到 `Reflected(observed_ip:observed_port)` 候选（可多条，带 `source_peer_id` 诊断）。注：TCP 每次 attempt 绑定新的临时端口 P 且不复用，UDP 那种“按 local_port 缓存 20s”对 TCP 命中率恒为 0，故不做跨 attempt 缓存。
  3. `Host` 候选：本机物理接口 IPv4（排除 TUN/overlay/虚拟网段，复用 `host_candidate_ipv4s` / `filter_virtual_host_candidates` 语义）+ P。
  4. 无 `Mapped`（TCP 无 UPnP/NAT-PMP 端口映射；`udp_port_mapping` 对 TCP 无效，与配置文档 S8 一致）。
- 复用 `DirectCandidate` 与 `sanitize_direct_candidates`（Host 允许私网、Reflected 仅公网单播、按 `(priority, kind_rank, addr)` 排序去重、上限 8、`Host < Reflected`）。
- IPv6 不做（与 UDP 一期一致），仅 IPv4。

### 2.3 候选交换与固定发起方

- 复用 `DirectCandidate` / `ExchangeDirectCandidatesRequest` / `ExchangeDirectCandidatesResponse` 线格式；`TcpHolePunchRpc` 改为只提供 `rpc ExchangeDirectCandidates(...)`（method index 1），旧 `ExchangeMappedAddr`（index 0）**已按评审决定直接删除**（proto 与实现均不再保留）。
- 兼容：新节点只对 `feature_flag.tcp_direct == true` 的对端发起（`should_try_tcp_direct` 已有）；旧节点没有 bit 17，不会成为新节点发起目标。旧节点若调用已删除的 index 0 方法，服务端按未知方法返回错误，旧节点按既有逻辑失败并回落中继。
- `attempt_id` / `token` 在 TCP 上只作控制面关联与日志诊断：TCP SYN 不携带载荷，无法像 `TLD1` 那样在线上校验 token；**入网安全边界仍是隧道握手（`network_secret`）通过后才 `add_*_tunnel`**，未认证连接只能消耗有界的候选连接尝试（受协调器与超时限制）。
- **固定发起方**：`collect_peers_need_task` 只保留 `my_peer_id < dst_peer_id` 的任务（与 UDP `connector.rs` 一致）；高 peer id 不主动发起、只作为 RPC 响应方。
- **固定握手角色**：低 peer id 恒为隧道握手 server（`add_server_tunnel`），高 peer id 恒为隧道握手 client（`add_client_tunnel`）；与 socket 是 `connect()` 得来还是 `accept()` 得来无关。为此把 `TcpHolePunchTransportSink::add_accepted_transport` 增加 admission 参数（framing 走 `upgrade_tcp`，再按 admission 选 `add_client_tunnel` / `add_server_tunnel`）；`add_connected_transport` 保持 `upgrade_client` + admission 选边。

### 2.4 检查引擎：有界同时打开 + 监听兜底

- 每轮 attempt（约 5s）：
  - 两侧都从候选端口 P 向对方候选列表（≤8 条）周期发起 `connect()`（每次连接超时 1–2s，间隔 200–500ms 重试），并**同时在 P 上监听**接收对端 SYN（accept 循环贯穿整轮）；
  - 任一方向建连成功即用该 socket 按固定握手角色走协议升级 + `add_*_tunnel`；成功认领后取消本侧其余 connect/accept，停止该 peer 任务；
  - 两种成功形态都覆盖：同时打开（双方 SYN 交叉、connect 各自成功）与单向可达（对端 connect 到本端 listener 被 accept，典型 cone↔sym）。
- 端口并存实现（依赖 S1）：listener 与 connect socket 都以 `reuse_addr=true` + `reuse_port=true` 绑定 P；若某平台不支持，退化为分轮方案（轮 1 低 id 监听/高 id connect，轮 2 互换，各 ~3s），见 §7。
- 协调器 `TcpCheckCoordinator`（参考 `DirectCheckCoordinator`）：
  - 每 peer 单检查；新入站 `ExchangeDirectCandidates` 替换旧 responder 任务（按 attempt_id 校验归属）；
  - `has_direct_peer_connection(peer)` 为真时拒绝准备/立即结束；
  - 发起握手前原子认领 admission，成功即取消同 peer 其它在途检查；失败释放；
  - 入站 RPC 增加每 peer 令牌桶（与 UDP `HolePunchRateLimiter` 同参数），避免重复 RPC 打爆连接尝试。
- 重试与日志：`collect_peers_need_task` 5s 周期、`has_direct_connection`/黑名单过滤；任务内退避 `[1,1,2,4,4,8,8,16]s`，失败原因用 `PunchFailureLog`（60s 窗口折叠、reason 变化立即打印、成功 reset）；仅 `InvalidServiceKey` 进 1 小时黑名单（保持现状语义）。
- 不预判 NAT 类型：双对称 NAT 预期失败、有界重试后保持中继，不视为错误。

### 2.5 配置、门控与兼容

- S9 注册矩阵不变：`TcpHolePunchRpc` 仅在 `allows_tcp()` 时注册；`reflector` 不注册 `TcpHolePunchRpc`；TCP 观测复用反射点本就注册的 `UdpHolePunchRpc.ReflectProbe`。
- `tcp_direct`(17) 已有；新增 `inband_tcp_reflector`(19)；`inband_reflector`(16) 仍表示 UDP 观测服务。`P2pPolicy` 用 `udp_reflector` / `tcp_reflector` 两个布尔分别记录“reflector 角色 + 有对应 scheme 的 listener”，仅 tcp-only reflector 不会广播 `inband_reflector`(16)。
- `tcp_method = true` 不再启动报错；`mode = "direct"` + `udp_method = false` + `tcp_method = true`（纯 TCP 直连）在网内有 TCP 反射点时可用；无反射点不阻断启动，运行期告警/调试日志（与 UDP 一致）。
- 文档：`docs/p2p-configuration.md` 删除“TCP 观测未实现/启动报错”描述，补反射点 `tcp://` listener 要求；`docs/p2p-config-redesign.md` 更新 P2 状态；lab README 补 TCP 场景。

---

## 3. 接口契约（落地时以此为准）

| 项 | 契约 |
|---|---|
| TCP 探针 | 20 字节：`TLT1` + 16B nonce；从候选本地端口 P 连到反射点 `tcp://` listener，写完等待 EOF 后关闭；不携带任何回包载荷 |
| TCP 反射表 | 复用 `InbandReflectRegistry` 第二实例；TTL 200–5000ms、上限 256、owner 校验、first-wins；`record_probe` 在 listener 分类器调用 |
| `common.PeerFeatureFlag` | 新增 `inband_tcp_reflector = 19`；foreign 置 false |
| `ReflectProbeRequest` | 新增 `bool observe_tcp = 4`（缺省 false） |
| `ReflectProbeResponse` | 新增 `repeated common.Url tcp_listeners = 7` |
| `TcpHolePunchRpc` | 仅 `rpc ExchangeDirectCandidates(ExchangeDirectCandidatesRequest) returns (ExchangeDirectCandidatesResponse)`（method index 1）；旧 `ExchangeMappedAddr` 已删除 |
| `VirtualTcpSocket` | 新增 `poll_peek`（默认 `Unsupported`；native 实现 `TcpStream::poll_peek`） |
| 检查常量 | 每 attempt 5s；单次 connect 1s；connect 重试间隔 200ms；单候选隧道握手超时 2s；观测每反射点 1.5s 预算、并行 4 个、观测总预算 1.8s；候选上限 8；并发检查上限 32（同 UDP） |
| 角色 | 低 peer id：RPC 发起方 + 隧道握手 server；高 peer id：RPC 响应方 + 隧道握手 client |
| 退避 | `[1000,1000,2000,4000,4000,8000,8000,16000] ms`；仅 `InvalidServiceKey` 黑名单 1h |

---

## 4. 代码改动映射

| 模块/符号 | 改动 | 阶段 |
|---|---|---|
| `proto/common.proto` | `PeerFeatureFlag.inband_tcp_reflector = 19` | A |
| `proto/peer_rpc.proto` | `ReflectProbeRequest.observe_tcp = 4`、`ReflectProbeResponse.tcp_listeners = 7`、`TcpHolePunchRpc.ExchangeDirectCandidates`（index 1） | A/B |
| `socket/tcp.rs` | `VirtualTcpSocket::poll_peek` 默认方法；`TcpBindOptions` 复用现有 `reuse_addr/reuse_port` | A/B |
| `kernel/native/src/socket/tcp.rs` | `RuntimeTcpSocket::poll_peek` 委托 tokio `poll_peek` | A |
| `socket/udp/inband.rs` | 复用 `InbandReflectRegistry`；新增 `TLT1` 常量与解析（或抽到 `socket/inband.rs` 供两端共用） | A |
| `listener/transport.rs` | `ProtocolAcceptedTransportHandler` 增加可选 TCP 反射表，在 `handle_accepted_socket` 内 peek 分类；`TcpTransportListener` 无需改 accept 循环 | A |
| `connectivity/hole_punch/udp/binding.rs` | `collect_reflector_listeners` 支持 `tcp`；`local_reflect_addrs` 返回 tcp listener；`ReflectProbe` 分派 `observe_tcp`；`inband_tcp_reflect_registry()` | A |
| `connectivity/hole_punch/udp/{runtime,server,rpc}.rs` | `ReflectProbe` 请求/响应字段与 TCP 分支；runtime 新增 `tcp_inband_reflect_registry()` / `local_reflect_tcp_listeners()` 默认方法 | A |
| `peers/context.rs` / `foreign_network/mod.rs` / `peer_manager.rs` | `inband_tcp_reflector` 声明与 foreign 降级；`inband_tcp_reflect_candidates()` | A |
| `config/p2p.rs` / `instance/config.rs` | `has_tcp_listener` 入参、reflector listener 校验放宽、`P2pPolicy.tcp_reflector`、移除 `tcp_method` 观测未实现的 bail、启动摘要 | A/C |
| `hole_punch/tcp.rs` | 候选端口准备、反射观测、候选交换、固定发起方/角色、`TcpCheckCoordinator`、同时打开+监听兜底、重试/日志、transport sink admission 参数 | B |
| `hole_punch/peer_adapters.rs` | `TcpHolePunchPeerSource` 增加反射点候选/观测所需接口（或复用 `UdpHolePunchRpcSource`） | B |
| `docs/lab/inband-direct/` | `lab.sh`/`e2e.sh` 增加 TCP NAT 规则与 TCP 场景；配置 `udp_method=false tcp_method=true` 变体 | C |
| `docs/p2p-configuration.md`、`docs/p2p-config-redesign.md`、lab README | TCP 观测开放说明、校验文案、验收记录 | C |

---

## 5. 分阶段与验收

### Spike（开工前，0.5–1 天各）

- **S1 同端口并发 bind**：Linux netns + Windows 本机各验证一次：绑定 listener 到 `0.0.0.0:P` 后，用 `reuse_addr+reuse_port` 的 socket 从同一 P 发起 `connect()` 到另一地址，再验证对端 SYN 能被 listener accept。产出：可行/不可行，以及 Windows 上 `reuse_addr` 的实际语义。不可行则启用 §7 的分轮退化。
- **S2 peek 分类**：mock socket 实现 `poll_peek`，验证（a）正常首字节不匹配时零消费直通协议升级；（b）`TLT1`+nonce 被记录且连接关闭；（c）超时/部分字节放行；（d）不支持 peek 的 host 行为不变。

### Phase A：反射点 TCP 观测

- 实现 §2.1 全部：proto 字段、能力位 19、配置放宽、TCP 反射表、listener peek 分类、`ReflectProbe` TCP 分支、反射点候选选择、失败熔断/非公网冷却、启动摘要。
- 验收：
  1. 单测覆盖：TCP 探针解析/分类、表上限/TTL/owner/first-wins、`ReflectProbe` 往返、配置校验（仅 tcp listener 的 reflector、两种手段均关等）、peek 直通不消费字节；
  2. 反射点只监听 `tcp://` 时仍可作为 `mode="reflector"` 启动并声明位 19；
  3. 现有 TCP 隧道连接（`[[peer]] tcp://` 握手）回归通过，日志无额外延迟；
  4. `cargo test -p talen-core --lib` 与 clippy 门禁通过。

### Phase B：TCP 打洞引擎改造

- 实现 §2.2–§2.4：候选准备与观测、交换 RPC、固定发起方与握手角色、协调器与限流、同时打开+监听兜底（或 S1 退化方案）、退避与日志。
- 验收：
  1. 单测：候选清洗/优先级、角色映射、协调器 admission 取消、transport sink admission、RPC DTO、legacy 请求拒绝；
  2. 双端 mock 引擎用例：同时打开成功、单向 connect→accept 成功、超时释放、重复 RPC 替换 responder；
  3. 无外部 STUN：整个流程只经同网络反射点。

### Phase C：开放配置 + 端到端

- 移除启动 bail（若未随 A 做）、扩 lab 规则与 e2e、三机复验、文档。
- netns e2e 场景（`udp_method=false tcp_method=true`，反射点同时监听 tcp/udp 11010）：
  - cone↔cone：`tunnel=tcp`、`direct=yes`，双向 ping 3/3，停反射点后仍通；
  - cone↔sym：两方向（低 peer id 分别为 cone / sym）均 `direct=yes`（依赖 S1 方案）；
  - sym↔sym：保持 `direct=false` 经中继 ping 3/3，每端日志有界（退避生效）；
  - 抓包/日志确认 `TLT1` 探针与 `tcp hole punch` 关键日志。
- 真机三机复验按 `docs/lab/inband-direct/README.md` 增补 TCP 步骤。

---

## 6. 风险

| 风险 | 影响 | 缓解 |
|---|---|---|
| 平台不支持同端口 listener+connect 并存 | cone↔sym 某一方向打不通 | S1 先验证；退化分轮（低 id 监听/高 id connect，再互换）；失败仍回落中继 |
| 关闭探针连接后部分 NAT 提前释放映射 | 观测到的映射端口已失效 | 探针用正常 FIN 并等 EOF；真机验证；失败按 `NoObservation`/退避处理，最终回落中继 |
| 对称 NAT 的映射按目的地址分配 | 反射点观测到的端口对 peer 无效 | 与 UDP 一致：乐观尝试、peer-reflexive/监听兜底尽力而为；双对称预期失败，明确不追求 100% |
| 未认证 TCP 探针/连接占用资源 | 反射点被刷连接 | peek 短超时、反射表 256 条 + TTL、RPC 每 peer 令牌桶、检查协调器与并发上限、legacy 请求拒绝 |
| `poll_peek` 非所有 host 支持 | WASI/测试 host 无法做 TCP 观测 | 默认 `Unsupported` 时跳过分类，仅 native 提供完整能力；文档标注 |
| 旧节点 TCP 打洞兼容 | 旧节点调用已删除的 `ExchangeMappedAddr` | 服务端按未知方法报错，旧节点回落中继；新节点只对 bit 17 对端发起，不会误伤 |

---

## 7. 决策结果（2026-12-28 已确认）

1. **S1 同端口并发 bind**：`docs/lab/tcp-direct/s1_same_port.py` 在 Windows 与 Debian 13 实测均可行——同一本地端口可同时保持 listener（`reuse_addr` + `reuse_port`）并 `connect()`，listener 仍能正常 `accept()`；两 peer 互相从同端口拨号（同时打开）双向均成功（Linux 需不同本地地址，Windows 同地址二次 bind 报 `WSAEADDRINUSE`）。Windows 必须设置 `SO_REUSEADDR`（`reuse_addr=true`），`reuse_port` 在 Windows 为 no-op。结论：采用“同时打开 + 监听兜底”主方案，无需分轮退化。
2. **TCP 观测 RPC**：复用 `UdpHolePunchRpc.ReflectProbe`（`observe_tcp=4`、`tcp_listeners=7`），不新开服务。
3. **仅 `tcp://` listener 的 reflector**：支持。配置校验放宽为 `udp://` 或 `tcp://` 至少一个；新增 `inband_tcp_reflector=19`；仅 tcp-only reflector 不广播 `inband_reflector`(16)。
4. **旧 `ExchangeMappedAddr`**：直接删除 RPC 方法（proto 与实现均移除，method index 0 不再存在），不做保留拒绝。

---

## 8. 实施状态（2026-12-28）

- **Phase A（已完成）**：`common.proto`/`peer_rpc.proto`（`observe_tcp=4`、`tcp_listeners=7`、`inband_tcp_reflector=19`、`TcpHolePunchRpc` 仅剩 `ExchangeDirectCandidates`）；`VirtualTcpSocket::poll_peek`（native 委托 `TcpStream::poll_peek`）；`TLT1` 20 字节探针与 `InbandReflectRegistry` 第二实例 `tcp_reflect`；`ProtocolAcceptedTransportHandler::with_tcp_reflect` 首字节 peek 分类（非 `TLT1` 零延迟直通、不消费字节；`TLT1` 记录后 drain 并以 FIN 关闭）；`ReflectProbe` 的 `observe_tcp` 分支；`P2pPolicy.{udp_reflector,tcp_reflector}` 与配置校验放宽；foreign 网络清 bit 19。单测覆盖：探针编解码、listener 分类（命中/直通/半包超时/不支持 peek）、`reflect_probe` TCP 往返与 owner 校验、RPC DTO 线兼容、配置矩阵。
- **S1（已完成）**：脚本与结论见 `docs/lab/tcp-direct/`。
- **Phase B（已完成）**：`hole_punch/tcp.rs` 重写为与 UDP 同构的引擎——固定发起方（`my_peer_id < dst_peer_id`）、固定握手角色（低 id = server）、反射点 TCP 观测、`ExchangeDirectCandidates` 服务端/客户端、`DirectCheckCoordinator` + `HolePunchRateLimiter` + `PunchFailureLog` + 退避/黑名单、同端口 listener + 轮转 dial 的 `run_tcp_check`。双端 mock 引擎单测（自建 mock host/listener + 公网映射路由 + `TcpHolePunchPeerSource`）已覆盖 §5 验收项：同时打开成功且双方固定角色各 admission 一次、单向 dial 被禁时 connect→accept 成功、客户端尝试超时释放 permit 与 coordinator check 状态、握手超时释放 admission claim、重复 RPC 替换旧 responder（旧 listener 释放、新 listener 保留）及 `RemoteRejected` 各分支，以及带反射点映射候选的 client↔server RPC 端到端打通。
- **Phase C（已完成）**：
  - 产品构建开放：`talen/Cargo.toml` 为 `talen-native` 启用 `tcp-hole-punch`；`compact_runtime_core_host_config()` 不再强制关闭 `tcp_hole_punching_enabled`（此前 `tl`/`tlm` 会以“requires a build with the `tcp-hole-punch` feature”拒绝 `tcp_method = true`）。
  - lab：`docs/lab/inband-direct/e2e.sh` 新增 `tcp-cone-cone`、`tcp-cone-sym`、`tcp-sym-sym` 三个场景（A/B 副本追加 `udp_method=false tcp_method=true`）；cone NAT 增加 TCP 入向 DNAT，sym NAT 的 TCP 出向改为 `40000-49999` 随机 SNAT + 仅 ESTABLISHED/RELATED；`lab.sh` 同步 NAT 规则。
  - 2026-12-28 Debian 13（netns + iptables）实测：`tcp-cone-cone`、`tcp-cone-sym` 均 `direct=yes`、`tunnel=tcp`、双向 ping 3/3 且杀掉中继 R 后仍通；`tcp-sym-sym` 保持中继 ping 3/3、无 admitted、每端 `tcp hole punch/direct` 日志 11–15 行（退避生效）；UDP 三个旧场景回归通过。全量 6 场景约 2 分钟。
  - 监听器分类超时改为内部 `timeout_at` 统一约束（空闲连接的 pending peek 也受 200ms deadline 限制，探测连接记录后 drain 不再被外层超时打断），记录探针时输出 debug 日志 `in-band TCP reflect probe recorded`。
  - **实现审查优化（2026-12-29）**：
    - 端口竞态：删除“先绑定再立即释放端口、观测后重新绑定”的 `select_local_port`，`prepare_tcp_check` 直接绑定并持有 listener 贯穿反射观测与 RPC 交换，消除端口被抢占的窗口。
    - 并发与饥饿：dial 侧每候选独立 worker 并发拨号重试（7 个黑洞候选不再饿死可达候选）；accept 侧每个连接独立 admission 任务并受 `TCP_DIRECT_MAX_INFLIGHT_ADMISSIONS=4` 限流，单个卡住的握手不再阻塞后续 SYN；反射探测改为 `for_each_concurrent(TCP_REFLECT_PROBE_CONCURRENCY=4)` 并发，并与 RPC 定时轮询 `select!` 并行，探测结束补一次最终 poll。
    - 反射点健康：新增 `TcpReflectState`（client/server 共享）——连续失败打开 `ReflectorProbeBreaker` 熔断，观测到非公网源地址记录 `NonPublicReflectCooldown`，冷却/熔断中的反射点在 `collect_tcp_observations` 直接跳过；`TcpReflectOutcome` 区分公网观测、非公网观测、无观测、失败。
    - 固定发起方：`ExchangeDirectCandidates` 服务端校验调用方 peer id 必须小于本端，否则 `RemoteRejected`；client attempt 在准备候选后与 RPC 返回后检查取消与既有直连，避免被兄弟检查认领后继续发 RPC。
    - 分类器延迟：`record_tcp_reflect_probe` 改为增量比较 `TLT1` 前缀，前缀一旦偏离立即交还协议升级器（不再等满 200ms）；新增 `mismatched_partial_magic_passes_through_without_waiting_for_timeout` 测试。
    - 新增测试 `tcp_reflect_breaker_and_nonpublic_cooldown_skip_reflectors`、`unreachable_candidates_do_not_starve_reachable_one`，并在重复 RPC 测试中补充“更高 peer id 非发起方请求被拒”断言。
    - **复审二次修正（2026-12-29）**：
      - 观测超时倒挂丢账：原单反射点超时 2s > 阶段预算 1.8s，外层阶段超时直接 drop `FuturesUnordered` future，`observe_via_tcp_reflector` 的超时/失败分支不执行，熔断器永远收不到慢/挂死反射点的失败计数。改为单反射点 1.5s（< 1.8s，常量编译期断言保证余量），先触发内部超时记录 `record_failure`，外层预算仅兜底；探针 `write_all` 也补 300ms 超时。
      - `select!` 轮询 handler 饿死探测流：原轮询 RPC（最长 1.5s）在 `select!` 分支 handler 内 `.await` 期间 `probe_rounds` 完全不被 poll，在途探测 connect/read 停顿。改为用 `tokio::spawn` + `AbortOnDropHandle` 驱动 3 轮探测，轮询循环只做 `select!(probe 完成, 定时器)` 后再发 RPC，返回/超时时自动 abort 探测任务。
      - 拨号 worker 在握手槽满时永久退出：已 `connect()` 成功的 socket 原遇 `TCP_DIRECT_MAX_INFLIGHT_ADMISSIONS` 占满就 drop 并 `return`，该候选 worker 在本轮剩余时间不再重试。改为 `select!(cancel, acquire_owned())` 等待槽位释放，不丢已建连 socket；单候选握手超时由 4s 收紧到 2s（TCP `accept()` 未认证，避免单个垃圾 SYN 占住 admission claim 耗尽 5s 检查窗口）。
      - responder 任务未纳入 `JoinSet` 导致 `stop()` 回收不到：原 `self.tasks` 从不 spawn（reaper 空转），RPC responder 用裸 `tokio::spawn`，`stop()` 后 responder 仍占端口/拨号最长 5s 且 `stop()` 不置 `stopping`。改为在 `self.tasks` 锁内（同时复查 `stopping`）spawn 并用返回的 `AbortHandle` 注册 `register_responder`，`begin_check` 提前到 spawn 前；`stop()` 自身置 `stopping = true`。
      - TCP 反射点选择解耦 UDP 降级位：`inband_tcp_reflect_candidates` 不再过滤 `inband_reflector_degraded`（UDP 专属）与冗余的 `support_inband_direct`，只看 `inband_tcp_reflector` 位。
      - 运行期策略关闭退出： `punch_as_initiator` 循环内检查 `allows_tcp()`，关闭 `tcp_method` 后退出重试而非无限退避。
      - 新增回归测试：`hanging_tcp_reflector_records_breaker_failures_before_phase_budget`、`dialed_socket_waits_for_busy_admission_slot_instead_of_giving_up`、`server_stop_aborts_inflight_responders_and_releases_resources`。
      - 验证：`talen-core` 全量单测 1171 通过 / 0 失败；CI clippy（`talen --all-targets --features ui` 与 `talen-core --all-targets`，`-D clippy::correctness -D clippy::suspicious`）与 `cargo check -p talen --no-default-features` 均通过；2026-12-29 Debian 13 远端 release 构建后 6 场景 netns e2e 全过（TCP cone-cone / cone-sym `direct=yes`、`tunnel=tcp`、杀中继后仍通，tcp-sym-sym 保持中继且日志有界）。
    - **复审三次修正（2026-12-29）**：
      - 新入站 `ExchangeDirectCandidates` 未及时替换旧 responder：原流程要等 `prepare_tcp_check`（反射观测最长 1.8s + RPC 预算 2.5s）结束、spawn 新任务后才在 `register_responder` 处中止旧 responder，期间旧 responder 仍在监听候选端口、持续拨号，且新旧两份检查会并发向反射点发探针。新增 `DirectCheckCoordinator::abort_responder(peer_id)`，在请求校验（发起方/既有直连/候选非空）通过后、`prepare_tcp_check` 之前调用，旧 responder 立即释放端口与拨号任务。
      - 停机关闭顺序：`TcpHolePunchConnector::stop()` 原先先 `client.stop().await`（等待在途 initiator 检查最长约 5s）再 `begin_stop()`，排空期间仍可接收新入站 responder RPC；改为先 `begin_stop()` 再排空 client 并注销 RPC 服务。
      - 代码重复：`admit_connected` / `admit_accepted` 的 admission 认领、取消、握手超时与失败释放逻辑合并为 `admit_transport`（仅日志 `path` 字段不同）。
      - 探针链路补测：此前引擎测试的 mock 反射点直接返回 `observed`，真实 `TLT1` 探针发送与轮询路径只在 netns e2e 覆盖；新增 `tcp_reflect_probe_reaches_reflector_and_returns_public_mapping`，mock 反射点真实 accept 并读取 20 字节 `TLT1` 探针后才回写公网观测，验证 `observe_via_tcp_reflector` 从注册 RPC → 探针连接 → 轮询拿到公网映射的完整路径。
      - 验证：`talen-core` 单测（tcp 21 项、hole_punch 152 项）本地通过，`cargo fmt -p talen -- --check` 与 CI 同款 clippy 通过；推送后由 CI（gate linux/windows/msrv）与 inband-direct-e2e 复核。
  - 三机真机复验：步骤见 `docs/lab/inband-direct/README.md` §2.3 TCP 直连复验（待有真实 NAT 环境时手工执行）。
