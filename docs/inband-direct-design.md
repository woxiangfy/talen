# 带内直连设计（In-band Direct）

| 项目 | 内容 |
|---|---|
| 文档状态 | Phase 0 已评审（§10）；Phase 1 已实施（§12）；**Phase 2 已实施**（§13–§14），在 Linux netns 模拟 NAT 完成端到端实测（§15），并固化为自动化用例与 GitHub workflow（§16）；**打洞与反射服务改为显式 opt-in（§17）**；**Phase 3 已实施（2026-12-30）**：移除常驻 STUN 分类器/外部 STUN 路径、旧 `SelectPunchListener`/`SendPunchPacket*`/`get_punch_hole_method` 与 `DirectConnector`/`DirectConnectorRpc`；`e2e.sh` 补齐 passive 场景并纳入发版门禁；真实组网 P2P 已验证可用 |
| 日期 | 2026-12-23（2026-12-24 补 §15 实测、§16 自动化与三机复验、§17 显式开关） |
| 涉及范围 | `kernel/core/src/connectivity/{stun,hole_punch,direct}`、`socket/udp/{listener,layer,packet}`、`peers/route`、`proto/peer_rpc.proto`、实例配置 |
| 关联文档 | `docs/talen-design.md`、`docs/upstream-residue.md` §1.1、`docs/protocol.md` |

> 一句话：把“公网地址观测 + 直连建立”从**独立的 STUN 服务器列表 + NAT 类型分类**，改成**已认证成员之间互相反射 + 候选地址并行连通性探测**。
>
> **配置面说明（2026-12-24 更新）**：§17 描述的两个旧开关 `flags.inband_direct` / `flags.inband_reflector` 已被 `docs/p2p-config-redesign.md` 的 `[p2p]` 配置段取代（`mode = "direct" / "reflector" / "both"`）；该 §17 保留为历史实现记录，用户配置请以 `docs/p2p-configuration.md` 为准。旧 flags 在未写 `[p2p]` 时仍按迁移规则换算。

---

## 1. 背景与问题

当前实现沿用了 EasyTier 2.7.1 的设计，默认 STUN 服务器已清空（`config/mod.rs` 4 个 `DEFAULT_*_STUN_SERVERS` 全为空数组，`docs/upstream-residue.md` §1.1），但整套机制仍完整保留。它由四段耦合组成：

1. **定时分类**：`connectivity/stun/collector.rs::start_stun_routine` 常驻探测，调用 `stun/client.rs::StunNatTypeDetector` 得出 `StunInfo.udp_nat_type`。`nat_type_udp()` 要求 `stun_server_count() >= 2`（按响应源 `recv_from_addr` 去重），否则返回 `Unknown`；另需 `change-ip` 类响应才能细分 `FullCone/Restricted/PortRestricted`。
2. **地址观测依赖外部列表**：`hole_punch/udp/binding.rs::resolve_public_addr_with_policy` 通过 `StunSocketMapper::get_udp_port_mapping_with_socket` 向 `stun_servers` 查询本机公网映射；`hole_punch/udp/client.rs` 拿不到 `stun_info.public_ip` 就直接报 `failed to get public ips`。
3. **策略由分类学驱动**：`hole_punch/udp/common.rs::UdpNatType::get_punch_hole_method` 用双方 `NatType` 组合选 `ConeToCone / SymToCone / EasySymToEasySym / None`，`connector.rs::collect_peers_need_task` 据此筛 peer。
4. **开放反射面**：`socket/udp/listener.rs:130` 给所有 UDP listener 挂了 `UdpSessionLayer::new_with_stun_responder`；`socket/udp/layer.rs` 收到匹配 `is_stun_packet`（`socket/udp/packet.rs:151`，仅检查 STUN magic `0x2112A442` + tid 前缀 `0xdeadbeef`）的包就由 `stun/responder.rs` 回 `XorMappedAddress`，不要求加入网络、不要求任何认证。

由此暴露出的问题：

| # | 问题 | 体现 |
|---|---|---|
| P1 | 公网身份要单独定义一遍 | `listeners` 通常写 `udp://0.0.0.0:11010`，公网 IP 根本不在配置里；`stun_servers` 又要求逐个节点手填 `IP:UDP端口`，且至少 2 个，与 `[[peer]]` 重复 |
| P2 | 有了认证隧道却不用 | 真正需要打洞时，两节点间必然已有中继/`[[peer]]` 隧道；这层可信通道没有用来观测地址，反而去问外部服务器 |
| P3 | 分类学重且脆 | RFC3489 决策树、`>=2` 硬门槛、策略矩阵；错判代价高（把对称 NAT 判成 cone 会反复打洞失败并进黑名单），而实际决定成败的只是“探测包能否互通” |
| P4 | 无认证反射面 | 任意开 UDP listener 的节点都会回应陌生来源的 STUN 探测；虽然只回源地址、危害有限，但设计上不干净，且 change-request 会临时创建 socket |
| P5 | 单点能力不完整 | 只用 talen 节点当 STUN 时，`responder.rs` 的 change-request 只换随机端口不换 IP，`has_ip_changed_resp` 恒为 false，类型最多判到 `Restricted` |

结论：问题不在“缺 STUN 服务器”，而在**把 NAT 判定做成外部基础设施**。

## 2. 目标、非目标与原则

**目标**

- G1 默认零配置获得直连能力：不配置任何 STUN 服务器，NAT 后节点之间仍可尝试直连。
- G2 去掉对 NAT 类型分类的决策依赖：直连与否由实际连通性检查决定。
- G3 去掉开放反射面：任何情况下不向未认证的 UDP 报文回包。
- G4 至少能用节点既有关系（`[[peer]]`、路由、listener）完成地址发现，不新增地址清单。
- G5 保留与旧版本节点的协议互通，保留过渡期回退。

**非目标**

- 不追求 100% 打洞成功率（对称 NAT 对对称 NAT 仍可能失败，失败即保留中继）。
- 不改数据面加密、路由协议、中继数据转发。
- 不引进 第三方 STUN/TURN/信令服务器，不做公网账号体系。
- P1 不在本期实现 IPv6 反射与 TCP 打洞改造，只保证接口可扩展。

**原则**

1. **观测只发生在已认证成员之间**，结果只经控制面 RPC 返回。
2. **地址来自行为**：公网映射是“某个成员看到了什么”，不是配置项。
3. **连通性即结论**：不预测 NAT 类型，直接打。
4. **直连是优化**：失败退回中继，不阻塞转发。

## 3. 术语与模型

| 角色 | 说明 |
|---|---|
| 发起端 A / 对端 B | 希望把中继连接升级为直连的两台节点（A 主动发起检查） |
| 反射点 R | 任意已与 A 建立认证隧道、且 UDP 可达的成员，替 A 观测其公网映射 |
| 控制面 | 复用现有 peer RPC（经已建立的隧道/连接承载，已加密且经身份认证） |
| 探测面 | 两节点各自绑定的候选 UDP socket 之间发送的探测包；传输本身无状态，内容靠 nonce 关联 |

候选地址（Candidate）分三类：

| 类型 | 来源 | 说明 |
|---|---|---|
| Host | 本机网络接口地址 + 候选 socket 端口 | 公网服务器节点最有用；NAT 后为私网地址 |
| Mapped | 本机 UPnP/PCP/NAT-PMP 端口映射结果 | 沿用现有 `hole_punch/port_mapping`，没有就跳过 |
| Reflected | 反射点 R 经认证 RPC 返回的 `A 源地址` | 每个 R 是一次独立观测；不合并、不要求至少 2 个 |

## 4. 总体流程

前提：A、B 之间已存在认证路径（中继连接，或 `[[peer]]` 直连/被动接入的隧道）。没有这条路径时本来也没有升级目标。

1. **选反射点**：A 从当前已连通的成员里挑候选 R（见 §5.2），向 R 的 UDP listener 发带随机 nonce 的探测包，再经控制面 RPC 询问 R 观测到的源 `IP:port`。每个 R 返回一条 Reflected 候选。
2. **候选交换**：A 把 `{Host, Mapped, Reflected}` 列表经控制面发给 B，B 同样返回自己的列表（见 §5.3）。
3. **并行检查**：双方从各自的候选 socket 向对方每个候选地址周期性发送探测包；收到与某个待检查事务匹配的回包即认定该地址对可用。
4. **升级或保留**：首个成功地址对走上层既有建连流程（`UdpHolePunchRuntime::connect_with_socket` + 协议升级 + `admit`）；其余检查取消。全部超时则保留中继，进入退避，TTL 后再试。

## 5. 关键机制设计

### 5.1 反射协议（无状态探测 + 认证查询）

新增能力挂在现有 `UdpHolePunchRpc` 服务上（或新开 `InbandReflectRpc`，评审定）：

```
message ReflectProbeRequest {
  uint32 transaction_id = 1;      // A 生成，本次观测唯一
  uint32 timeout_ms = 2;          // R 侧记录保留时长上限
}
message ReflectProbeResponse {
  uint32 transaction_id = 1;
  repeated common.Url udp_listeners = 2;   // R 的 UDP 监听 URL，供 A 构造目标地址
  repeated common.Ipv4Addr interface_ipv4s = 3;
  optional common.SocketAddr observed = 4; // 未观测到时缺省，A 稍后重查
}
```

流程与约束：

- **不必先知道 R 的公网地址**：`ReflectProbeResponse` 带 R 自己的 `udp_listeners` 与 `interface_ipv4s`（数据源与现有 `DirectConnectorRpc::GetIpList` 一致）；R 是公网服务器时其接口地址即公网可达目标。若 A 发到所有 `interface_ipv4s × udp端口` 都没有回音，说明 R 不可达，换下一个 R（不视为错误）。
- **R 不知道自身公网地址时的目标地址（2026-12-25 修复）**：R 在 1:1 NAT / EIP / 端口映射 / 容器后时接口地址是私网（`[p2p]` 下不使用外部 STUN，reflector-only 角色也不做带内观测），只靠 `interface_ipv4s` 发出的 `TLP1` 全落到不可达私网。地址来源改为行为上报、R 自持缓存：
  1. 能拨通 R 的已认证成员 A 在 `ReflectProbeRequest.reflector_endpoint_ipv4s` 上报自己用来抵达 R 的端点 IPv4（`UdpHolePunchRpcSource::reflector_endpoint_ipv4s` 取自 peer conn 的 `resolved_remote_addr` / `remote_addr`；不限 UDP 直连，TCP / QUIC 等直连隧道的拨通端点同样有效，`ring` 等中继隧道无主机地址会被跳过）。
  2. R 用 `LearnedReflectEndpointIpv4s` 有界缓存（最多 4 条、最近上报优先，过滤 `0.0.0.0` / loopback / multicast / broadcast），在 `local_reflect_addrs()` 里排在最前，随 `ReflectProbeResponse.interface_ipv4s` 返回给所有调用方——**只经中继/多跳到达 R 的调用方无需自己认识 R 的地址**，也能拿到已学到的公网端点。
  3. 直连 R 的调用方同时把自身拨通端点合并进结果（`merge_reflector_endpoint_hints`），因此不必等 R 缓存就已可用；`inband_probe_targets()` 按输入顺序去重并在上限处截断，确保已学到的公网端点排在接口私网地址之前不被截掉。
  4. R 自己没有任何入向直连调用方时（例如所有成员只经中继访问 R，而 R 只主动拨号连到公网服务器）：R 在 `local_reflect_addrs()` 里向**自己已直连的 peer** 调用常驻 RPC `PeerEndpointObservationRpc.GetObservedEndpoint`（`peers/observed_endpoint.rs`，注册在 `PeerManagerCore::run`，不限 p2p 模式），对方返回它用来抵达 R 的端点 IPv4（拨号地址或它观测到的 R 的连接源地址）。结果记入同一 `LearnedReflectEndpointIpv4s` 缓存；无缓存时按 3s 重试、已有缓存时每 60s 刷新，一次性覆盖 EIP 变化。因此只要 R 与网内任意一个 peer 有直连（包括 R 主动拨出到公网服务器），就能在零配置下得知自身公网 IPv4。
  5. 边界：若 R 与网内所有 peer 都只有纯中继/多跳关系、没有任何直连隧道，则任何节点都无法在行为上观测到 R 的对外源地址，也无法得知 R 的公网 IPv4；此时至少需要一个成员能与 R 建立直连（例如 R 直连一个公网服务器，或某成员 `[[peer]]` 指向 R），或在 `[p2p]` 配置 `reflector_public_ip_urls`（http/https 均可，最多 4 个，5 分钟刷新，响应须为单个公网 IPv4，仅作低优先级 hint）。
  6. **公网 listener 短路（2026-12-25）**：`udp://` listener 的 host 若已是具体公网单播 IPv4（排除 `0.0.0.0`/私网/link-local/CGNAT/loopback），R 直接以该地址为权威端点：`local_reflect_addrs()` 跳过 peer 查询与缓存，`record_reflect_endpoint_ipv4s()` 忽略上报提示，不再需要任何公网地址学习。调用方仍需发 `TLP1` 探测包（测的是调用方自身 NAT 映射）。
  7. **地址提示 TTL**：`LearnedReflectEndpointIpv4s` 条目 10 分钟过期，公网 IP 定期更换时由新的拨通上报 / URL hint 覆盖；R 的刷新逻辑仍为无缓存 3s 重试、有缓存 60s 刷新。
  8. **故障回传与降级声明（2026-12-25）**：
     - 调用方区分三类失败：RPC 超时/失败（`ReflectObserveOutcome::Failed`）、R 声明降级或无可用目标（`Unavailable`）、登记成功但多轮未观测到 UDP 包（`NoObservation`）。
     - `NoObservation` 时调用方发 `ReportReflectProbeFailure` 回报反射点（含 nonce、reason、尝试过的目标地址），并打 `warn` 日志（持续失败限频）；本地 `ReflectorProbeBreaker` 连续 3 次失败后熔断该反射点 120s，半开状态再失败一次立即重新熔断；RPC 超时也会尽力回报一次（但若对应 claim 已过期则服务端不计入）。
     - 服务端对失败上报做 claim 归属与一次性核销校验：只有匹配「该 `src_peer_id` 注册、未过期且尚未观测到 UDP 包」的 nonce 才计 1 次失败并移除该 claim；伪造/未知 nonce、他人 claim、已观测成功的 claim 和重复重放均忽略（直接返回当前健康视图）。`reason` 与 `probed_targets` 在收发与日志侧均限长（reason ≤160 字符，targets ≤16 条）。
     - 反射点 `ReflectorProbeHealthState` 在 60s 窗口内累计 3 次有效失败上报后进入 60s 降级：`PeerFeatureFlag.inband_reflector_degraded=true`（经路由同步下发，其他节点 `inband_reflect_candidates()` 跳过它），`ReflectProbeResponse.udp_probe_degraded=true` 且不再返回探测目标；降级期间收到新的探测成功观测即恢复。反射点同时每 5s 本地周期刷新健康视图并同步 `inband_reflector_degraded`，因此 60s 冷却到期后即使全网因降级不再发来 RPC，也会自动清除降级 flag 并经路由恢复对外声明、允许重试探。
     - 最终地址解析失败时错误信息会附带 `in-band reflector probe failed before STUN fallback: <peer/reason>`，不再只显示 STUN 的 `no UDP STUN mapping found`。
- **非公网观测结果丢弃与冷却（2026-12-25 修复）**：若反射点与调用方位于同一 LAN / NAT 后，`TLP1` 探测包经局域网直达反射点，R 观测到的源地址是调用方私网接口地址（如 `172.31.17.88`），远程对端永远无法向其打洞。调用方只接受全局可路由单播观测（排除 RFC1918 私网、CGNAT `100.64.0.0/10`、link-local、loopback、multicast、unspecified 及 IPv6 ULA），其余观测分类为 `ObservedNonPublic`：不记为反射点故障、不向反射点上报 failure、不写入 `StunInfo` 公网 IP，跳过该反射点并继续尝试下一个反射点（最多 4 个），全部不可用才回退 STUN / 端口映射。该反射点随后进入 **120s 非公网观测冷却**（`NonPublicReflectCooldown`），冷却期内不再对它发探测 RPC，到期半开重试；一旦后续返回公网观测立即清除冷却。`StunInfoCollector::report_observed_public_addr` 与 Phase 2 的 `Mapped`/`Reflected` 候选同样过滤非公网地址（`Host` 候选保留私网 IP 供同 LAN 直连）。日志：非公网跳过打 `info`（受冷却限流，每反射点每 120s 至多 1 条），整轮回退打 `in-band public mapping unavailable; falling back to STUN/port mapping`（60s 限流）。
- **反射流程的顺序**：A 先发 `ReflectProbe` 登记 `nonce`（同时拿到 R 的 `udp_listeners`/`interface_ipv4s`），再向这些地址发 `TLP1` 探测包，然后轮询 `ReflectProbe` 读 `observed`（若首次登记时 R 已观测到则直接返回）。登记必须先于探测，否则包到达时 R 无法归属。
- **反射探测包只记录、不回包**：`socket/udp/packet.rs` 的 `classify_udp_datagram` 新增探测包分支（固定 `TLP1` + 16 字节 nonce，共 20 字节）。UDP listener 收到后只在有界表里记 `nonce -> 源 IP:port`，**不在 UDP 上回复**。陌生人发来的包只会在表满/未登记时被静默丢弃或占用一条很快过期的记录，无法触发任何回包放大。直连检查包的应答规则见 §5.3（仅限已认证交换过凭证的 `TLD1` Probe）。
- **观测结果只经控制面返回**：R 在 `ReflectProbeResponse` 里按调用方 `peer_id` + `transaction_id` 查表，返回其看到的源地址。非本机发起、已过期的 nonce 一律 `None`。
- **边界**：观测表 `TTL ≤ 5s`、容量按 peer 限流（沿用 `UdpSessionLayer` 现有信号量思路）；`timeout_ms` 有上限。R 不向调用方以外的任何对象返回数据。
- 原 `stun/responder.rs` 的自动应答从 UDP listener 摘除。若过渡期仍需兼容把本节点当 STUN 用的旧节点，用一个默认关闭的配置项（如 `flags.legacy_stun_responder`）显式开启，文档标注弃用；默认行为符合 G3。

### 5.2 反射点选择

- 来源：当前路由表/连接表中与 A 有认证连接的成员（1-hop 优先）。
- 资格（不新增配置）：对端声明了 UDP listener；对端 `feature_flag` 表明支持带内反射（§5.5）；对端 `is_public_server` 为真优先（现成字段，见 `PeerFeatureFlag`）；探测能到达（发出去有 RPC 结果）。
- 数量：最多 4 个，优先不同接口 IP，避免同一台机器多个端口重复观测；探测失败自动轮换下一个，不做全局重试风暴。
- 缓存：观测结果按 `(候选 socket 上下文, R peer_id)` 缓存（TTL 建议 120s），打洞前按需刷新；不设常驻探测循环。
- 找不到任何合格 R：不阻塞转发，保持中继/`[[peer]]`；也不报错刷日志，只记 debug。

### 5.3 候选交换与连通性检查

- 新增 RPC（挂在 `UdpHolePunchRpc` 或独立服务）：

```
message DirectCandidate {
  enum Kind { HOST = 0; MAPPED = 1; REFLECTED = 2; }
  Kind kind = 1;
  common.SocketAddr addr = 2;
  uint32 priority = 3;
  optional uint32 source_peer_id = 4;   // REFLECTED 时为反射点 peer_id，仅作诊断
}
message ExchangeDirectCandidatesRequest {
  uint32 attempt_id = 1;
  bytes token = 2;                     // 16 字节随机检查凭证
  repeated DirectCandidate candidates = 3;
}
message ExchangeDirectCandidatesResponse {
  uint32 attempt_id = 1;
  bytes token = 2;
  repeated DirectCandidate candidates = 3;
}
```
（最终线格式与字段号以 §13.1 与 `peer_rpc.proto` 为准。）

- 检查凭证：每次 attempt 由发起方生成 `(attempt_id: u32, token: [u8; 16])`；请求/响应经已认证 RPC 互相交换，之后 UDP 探测/回包均携带 `TLD1` 固定 45 字节头（`magic | kind(1=Probe,2=Reply) | target attempt_id+token | source attempt_id+token`）。只有携带本端存活 attempt 凭证、且 `source` 等于已绑定对端凭证的包才会被响应；其余静默丢弃。

- 列表长度上限（如 8 条）防止放大；优先顺序 `Host > Mapped > Reflected`，但检查阶段对全部候选并行打（数量小，串行反而慢）。
- **候选地址准入与超时预算（2026-12-25 第二轮修复，v0.1.19）**：
  - `Host` 只取本机物理接口 IPv4：排除 TUN 自身地址、TUN 子网、本机静态 proxy CIDR，以及全网已学习的 overlay 虚拟 IPv4 / 代理 CIDR 地址（`is_virtual_network_ipv4`），不再用 `public_ipv4 + local_port` 拼伪 `Host`（NAT 外部端口常不等于本地端口）。`Mapped`/`Reflected` 只接受全局单播公网地址。收对端候选时同样丢弃落在本机虚拟/overlay 网段里的 `Host` 候选，避免裸 UDP 探测经 TUN 绕回自身形成“隧道套隧道”的假直连（`tests/002` 中 `10.10.16.1:49237`）。
  - 反射观测时间收敛：单个反射点观测（登记 RPC + 3 轮探测/轮询）总墙钟上限 **2s**（原理论最坏 ~6.2s）；Phase 2 `collect_inband_observations` 并行观测整体预算 **1.8s**，到期返回已完成的子集而非空等全部；UPnP 映射上限 **800ms** 且与反射观测并行执行，本地候选 `host_candidates` 亦并行收集。Phase 1 公网观测额外按本地端口缓存 **20s**（NAT 映射按本地 socket/端口隔离，绝不跨端口复用）。
  - RPC 超时匹配：客户端 `ExchangeDirectCandidates` 超时从 `3000 ms` 调整为 **`5000 ms`**；服务端 handler 用 `DIRECT_PREPARE_RPC_BUDGET = 3s` 包裹 `prepare_direct_check`，超时回 `Timeout`（不触发对端黑名单，仅 `InvalidServiceKey` 会拉黑），保证响应远在客户端超时前返回。
  - 直连检查协调（`DirectCheckCoordinator`，挂在 `UdpHolePunchRuntime` 上，client 与 server 共享）：
    - 每个远端 `owner` 只保留一个 responder check：新 `ExchangeDirectCandidates` 到达会中止并替换旧 responder 任务；按 `attempt_id` 校验归属，旧任务收尾不会误删新登记；每个 owner 若已有直连 peer 连接则直接拒绝新 responder 准备（`peer already connected`）。
    - 客户端 loop 与 `run_direct_client_attempt`、responder 任务都通过 `begin_check(peer_id)` 注册取消令牌：任一 check 在发起隧道握手准入前原子认领 `try_claim_admission()`（认领失败直接退出，不进入 `add_client_transport`/`add_server_transport`；握手失败 `release_admission()` 释放），认领成功即取消同 peer 其它在途 check；取消信号同时贯穿 `accept()`、`connect()`、admission 和主循环 `select!`，被取消的 check 不会再发起第二次握手或添加第二条隧道。
    - 固定发起方与单向角色（2026-12-26 二次修复）：v0.1.19 的 `cone-cone` 超时根因不是 acceptor 抢先认领，而是同一 peer 的并发检查与双向 `connect`/`accept` 竞态：每个节点同时跑 client check 与 responder check，且同一 check 内 `verified` 一就绪主循环就 `connect()`、`accept()` 也在并行等待。cone-cone 下双方几乎同时收到 Reply 并互相 `connect()`，各自在对方的检查 socket 上创建一条独立 mux session（`A` 的 `conn_id_A`、`B` 的 `conn_id_B`），随后两端都执行 `add_client_transport` 发起握手；而本端另一条 check 认领准入时已取消/丢弃了对应 accepted session，于是两个隧道握手都对着被丢弃的会话超时（日志表现为两端同一对端口各自 `build tunnel ... waiting for handshake request` 后失败重试，v0.1.19 修复版实测常需 4~5 轮、13s 后才偶然成功）。修复改为按交换方向固定角色，彻底去掉竞争：
      - 只有较低 peer id 主动发起 `ExchangeDirectCandidates`（`collect_peers_need_task` 过滤 `my_peer_id < dst_peer_id`），较高 peer id 只作为 RPC 响应方，不再对同一 peer 同时存在两条 client check。
      - 角色由检查来源决定而非运行时竞争：`run_direct_attempt_with_guard(..., DirectCheckMode)`，client check 为 `Connect`（probe → verified → `connect()` → `add_client_transport`，不 spawn `accept()`），responder check 为 `Accept`（probe → `accept()` → `add_server_transport`，不调用 `connect()`）。每对 peer 每轮只有一条 mux session 和一对 client/server 隧道握手，不会再有 server/server 或 client/client 竞态；原 350ms accept 宽限与按 peer id 的角色偏好逻辑已删除。
      - `DirectCheckCoordinator` 保留为同 peer 准入互斥与 responder 替换：认领取消其他 check；`remove_check` 在认领者被 abort 且未显式 `release_admission` 时清空 `admission_owner`，避免存活 check 被已死 seq 永久卡住。
    - `run_direct_attempt_with_guard` 内部用 RAII `FinishSocketOnDrop` 保证无论正常结束还是被取消/abort，都会调用 `socket.finish()` 释放 `DirectCheckRegistry` 登记。
  - 日志收敛与可见性：打洞包批次日志改为循环外每请求 1 条 `info`（`sending hole punching packets`）；`PeerTaskManager` 对主动 `abort` 产生的 `JoinError::is_cancelled()` 记 `debug` 而非 `error`；`PunchFailureLog` 只在 `reason` 不变时按 60s 窗口折叠，`reason` 变化立即输出（reason 限长 160 字符防噪声绕过去重），成功后 `reset()`。
- **检查行为**：
  - A/B 各自为每个本地候选 socket 绑定一次（复用 `UdpHolePunchRuntime::bind_udp` 的 `hole_punch_candidate` 语义），向对方每个候选周期发包（节奏与现有 punch 包一致：小批量、数百毫秒间隔），持续到 `attempt` 超时（建议沿用现有 5s 量级）。
  - **对称 NAT 的兜底**：收到携带本次 `attempt_id`/nonce 的合法探测包时，即使源地址不在对方候选列表里（典型是 symmetric NAT 给本次目的地临时分配的新映射），也直接回包；回包（Reply）的**源地址**、以及**合法 Probe 的源地址**都被记录为首个已验证地址（peer-reflexive 候选，先到先得、不再变更）。后一条对单向发起模型是必要的：若发起方在 cone NAT 后、响应方在 symmetric NAT 后，发起方发往响应方候选列表的探测会被 sym NAT 丢弃，只有响应方的探测能到达发起方；发起方以该探测源地址回连（同一 socket 的 Reply/`connect` 均沿该已建立的 sym NAT 流返回），`accept()` 即可在响应方成立。两个对称 NAT 往往仍打不通，超时后保留中继。
  - 任一地址对收到匹配回包/探测 → 仅发起方（`Connect`）用该 socket 走 `connect_with_socket` 建立 `UdpSession`、走既有 `upgrade_client`/`admit` 入网；响应方（`Accept`）只等待并接受该 SYN 后走 `add_server_transport`。
  - 失败记入黑名单（复用现有 `BLACKLIST_TIMEOUT_SEC` 语义），退避后再试。
- **被移除的决策**：`get_punch_hole_method`、`UdpNatType` 策略分支、`collect_udp_punch_tasks` 里按 `dst_nat_type` 筛选的逻辑不再参与“是否打、怎么打”。现有 `SendPunchPacket*` 系列 RPC 在过渡期保留给旧节点，新路径稳定后删除。

### 5.4 展示与遥测

- `peers` 投影的 `nat` 列降级为展示：由观测结果事后归纳——只收到 1 个反射点的结果就显示观测地址（或 `-`），多个反射点回显同一端口 vs 不同端口可粗略标注 cone/symmetric；该结果不参与任何决策。`Route.stun_info` 字段保留兼容，仅作为展示信息填充，发不出去不影响连通性。
- 增加诊断信息：当前生效的候选列表、反射点及观测时间、最近一次尝试的结果（成功地址对/超时），供 `status`/UI 排障；不新增常驻任务与持久化。

### 5.5 兼容、降级与开关

- 能力协商：`PeerFeatureFlag` 增加新字段（如 `support_inband_direct`，取下一个可用编号 14），不删旧字段；双方都支持才走 §4 新流程；任一方不支持则不建立带内直连、保持中继（旧 STUN/punch 路径已随 Phase 3 清理删除）。
- 过渡期默认值：（历史设计）曾计划“双方支持即启用”；现已由 `[p2p]` 配置段取代（默认 `off`，见 [p2p-configuration.md](p2p-configuration.md)）；旧配置里的 `stun_servers` 仍被解析但在启动时 WARN 忽略。
- 退出条件：已达成——Phase 3（2026-12-30）已移除常驻分类器、旧 RPC 与 STUN responder；`stun_servers*` 仅保留解析。
- 关闭与回滚：以 `[p2p] mode = "off"` 关闭直连；旧 STUN/punch 路径已移除，不能回滚到旧实现。

## 6. 配置面变化

| 项 | 现在 | 目标 |
|---|---|---|
| `stun_servers` / `tcp_stun_servers` / `stun_servers_v6` | 启用 NAT 判定与打洞的必要配置，至少 2 条 | 不再需要；保留解析作为旧节点兼容/诊断，标 deprecated |
| `[[peer]]` / `listeners` | 建连与监听 | 不变；UDP listener 同时成为反射能力的承载点 |
| `flags.is_public_server` | 路由/中继策略 | 复用为优先反射点标记，不强制 |
| 新增配置 | - | 默认无；仅候选开关 `direct_mode`（待定）、`legacy_stun_responder`（默认关） |

## 7. 代码改动映射

| 模块/符号 | 现状 | 目标 | 阶段 |
|---|---|---|---|
| `socket/udp/listener.rs: UdpSessionSocketListener::listen` | 挂 `new_with_stun_responder` | 换为探测记录器（不向 UDP 回包）；旧 responder 移到默认关闭的可选路径 | P1 |
| `socket/udp/packet.rs: classify_udp_datagram` / `is_stun_packet` | STUN 包分流给 responder | 新增探测包分支，写有界观测表 | P1 |
| `stun/responder.rs` | 无认证回 `XorMappedAddress` | 从默认 listener 移除；仅 `legacy_stun_responder` 时启用 | P1 |
| `stun/collector.rs: start_stun_routine` | 常驻探测循环驱动 `StunInfo` | 新路径不再依赖；仅旧路径/诊断使用 | P2 |
| `hole_punch/udp/binding.rs: resolve_public_addr_with_policy` | 只从 `stun_servers` 拿映射（+UPnP） | 优先成员反射，其次 Mapped，`stun_servers` 仅兜底 | P1 |
| `hole_punch/udp/client.rs` `public_ips.is_empty()` 分支 | 无 STUN 即中止打洞 | 改用候选集，不再依赖 `stun_info.public_ip` | P1/P2 |
| `hole_punch/udp/common.rs: get_punch_hole_method` | 按双方 `NatType` 选策略 | 退出决策路径（P2 删除或仅留诊断） | P2 |
| `hole_punch/udp/connector.rs: collect_peers_need_task/launch_task` | 按 nat 类型筛选与派发 | 按候选/历史失败记录筛选，派发并行检查 | P2 |
| `peers/route/peer_ospf_route.rs: RoutePeerInfo` 的 `udp_nat_type/tcp_nat_type` | 分类结果随路由广播、驱动对端决策 | 保留字段兼容；新路径不读取作决策 | P2 |
| `proto/peer_rpc.proto: UdpHolePunchRpc` | SelectPunchListener/SendPunchPacket* | 新增反射查询与候选交换消息；旧消息保留过渡 | P1/P2 |
| `proto/common.proto: PeerFeatureFlag` | 现有能力位 | 新增 `support_inband_direct`（编号 14） | P1 |

P1 只替换“公网地址从哪来”；P2 才动信令形态与策略矩阵，便于分步验证与回滚。

## 8. 分阶段与验收

### Phase 0 设计评审（本文档）

- 确认 §10 决策项；评审通过后补接口契约（proto 字段号、RPC 超时、常量）与任务拆分。

### Phase 1 带内反射（不改信令主干）

- 实现：探测包分类 + 有界观测表；`ReflectProbe` RPC；`resolve_public_addr_with_policy` 优先反射；去默认开放 responder；`support_inband_direct` 能力位。
- 验收：
  1. 两台 NAT 后节点 + 一台公网成员，**不配 `stun_servers`**，打洞信令能拿到本机观测地址，既有的打洞流程可继续执行；日志不再出现 `no STUN servers configured` 阻塞告警（改为 debug 级“使用成员反射”）。
  2. 向 listener 发任意伪造 STUN 探测包无回包；经认证 RPC 查询非本人 nonce 返回空；观测表超限有界。
  3. 配了 `stun_servers` 的旧路径行为不变；与旧版本节点互通仍走旧路径。
  4. 单测覆盖：nonce 隔离与过期、RPC 归属校验、候选去重、反射点轮换。

### Phase 2 候选交换 + 并行检查

- 实现：候选生成/交换 RPC；并行检查调度器；peer-reflexive 新候选回传；接入 `connect_with_socket`/`admit`；`get_punch_hole_method` 退出决策；展示字段降级。
- 验收：
  1. 公网↔NAT、NAT↔NAT（非对称）在无 STUN 配置下直连成功，路由 `direct=yes` 且成本按既有逻辑更新；对称↔对称失败时保持中继且无异常日志风暴（Linux netns 模拟 NAT 已实测，见 §15；真实三机待手工复验）。
  2. `three_node` 及现有 connectivity 集成测试回归通过；旧 `SendPunchPacket*` 对旧节点路径仍可用。
  3. 长时间运行无新增常驻探测流量（只有按需检查与 TTL 缓存刷新）。

### Phase 3 清理（可选，单独评审）

- 移除常驻 NAT 分类器、旧 `SendPunchPacket*` 与 `get_punch_hole_method`；`stun_servers` 字段标 deprecated 后再从示例配置删除；同步 `docs/upstream-residue.md` 记录。

## 9. 安全与隐私

| 面 | 变化 |
|---|---|
| 反射/放大 | UDP 探测包**不产生任何 UDP 回包**；查询只经认证 RPC 返回，且仅返回调用者自己那次探测的源地址。无放大系数，无开放 resolver |
| 未认证访问 | 陌生人发探测包最多写一条有界 TTL 记录，不建立会话、不触发 socket 创建 |
| 身份与防伪造 | 观测表键为 `(peer_id, transaction_id)`；`transaction_id` 含随机位；乱序/重放/他人 nonce 一律不接受。离路攻击者无法命中随机 nonce |
| 隐私 | 反射点 R 能看到 A 的公网 `IP:port`。R 本来就是同网络密钥下已与 A 建连的成员；但若部署方希望收紧，可后续加策略只允许 `is_public_server` 节点当反射点（默认先限定为此类，见 §10 Q1） |
| 资源 | 观测表与候选列表均有容量/TTL/长度上限；检查有每对节点并发与总预算；沿用现有信号量与黑名单 |
| 兼容路径风险 | 开放 responder 默认关闭后，若有节点被旧配置当作 STUN 服务器使用，会探测超时；迁移文档需提示：过渡期可临时开 `legacy_stun_responder` |

## 10. Phase 0 评审结论（2026-12-23）

1. **反射点资格**：默认优先 `is_public_server=true` 的已认证成员；没有公网成员时再轮换其他提供反射服务的成员（实测不可达则自动换下一个，不报错）。**（2026-12-24 调整：反射服务改为显式声明 `flags.inband_reflector`，且候选放宽到所有同网络成员、不再要求直连，见 §17。）**
2. **`direct_mode` 开关**：第一版不暴露，靠能力位自动选择；`legacy_stun_responder`（默认 `false`）用于过渡期兼容旧节点把本节点当 STUN 服务器。**（2026-12-24 调整：新增打洞接入选入开关 `flags.inband_direct` 与反射服务开关 `flags.inband_reflector`，见 §17。）**
3. **反射点地址获取**：随 `ReflectProbeResponse` 返回 `udp_listeners` + `interface_ipv4s`，不额外调用 `GetIpList`。
4. **`nat` 列展示**：Phase 1 不改展示与序列化；Phase 2 再降级为观测展示。
5. **过渡期长度**：`stun_servers` 旧路径行为不变、继续可用；`legacy_stun_responder` 默认关闭并标注弃用；具体移除版本在 Phase 3 单独评审。
6. **候选交换承载**：统一扩展现有 `UdpHolePunchRpc`（`ReflectProbe` 为 method index 6；相应用例也复用其每 peer 令牌桶限速），不新开服务。
7. **nonce 形态**：用 16 字节随机 nonce（128 bit）代替草案中的 `uint32 transaction_id`，降低离路猜测/重放概率；RPC 请求/响应回显该 nonce 供调用方校验。

## 11. 测试计划

- **单元**：观测表容量与 TTL 淘汰；nonce 归属与过期；候选生成去重与优先级；`ExchangeDirectCandidates` 长度上限；检查调度器超时/取消语义；探测包分类不误伤现有 STUN/会话包。
- **集成（`kernel/native/src/tests/three_node.rs` 等现有工具）**：无 STUN 配置下的反射与打洞；半途换反射点；对端不支持能力位时回退旧路径；旧节点仍按 `SendPunchPacket*` 完成打洞。
- **回归**：`stun_servers` 显式配置仍工作；`resolve_public_addr_with_policy` 在反射失败时正确降级到 Mapped/旧 STUN；`get_udp_port_mapping` 相关的 easy-sym 分支在旧路径下不受影响。
- **手工验收脚本**：Windows/Linux 各一 NAT 节点 + 一台公网节点，检查 `peers` 输出、日志无开放 responder 回包、抓包确认陌生 STUN 探测无响应。

## 12. Phase 1 实施记录（2026-12-23）

### 12.1 接口契约

| 项 | 契约 |
|---|---|
| `common.Flags.legacy_stun_responder` | 字段号 **48**，默认 `false`；仅显式开启时 UDP listener / hole-punch socket 才回应无认证 STUN binding 请求 |
| `common.PeerFeatureFlag.support_inband_direct` | 字段号 **14**；普通成员置 `true`，foreign-network 上下文强制 `false` |
| `peer_rpc.UdpHolePunchRpc.ReflectProbe` | method index **6**；`ReflectProbeRequest { bytes nonce = 1; uint32 timeout_ms = 2; }`（nonce 必须 16 字节），`ReflectProbeResponse { bytes nonce = 1; repeated common.Url udp_listeners = 2; repeated common.Ipv4Addr interface_ipv4s = 3; optional common.SocketAddr observed = 4; }` |
| 探测包线格式 | 固定 20 字节：magic `TLP1` + 16 字节 nonce（`socket/udp/inband.rs`）；长度不符或 magic 不符不识别；`data[4..8]` 与 STUN magic 不同 |
| 观测表 | `InbandReflectRegistry`：节点级，由 `CoreListenerRuntime` 的 UDP listener 与 `CoreUdpHolePunchRuntime` 共享；TTL 夹取 `200..=5000 ms`；容量上限 `256` 条（满了拒绝新登记，过期自动回收）；`owner` 为已认证 RPC 调用方 `src_peer_id`；同一 nonce 仅 owner 可刷新/读取；首个到达的探测源地址胜出，不抖动 |
| RPC 处理 | 复用 `UdpHolePunchRpcEndpoint` 的每 peer 令牌桶；缺 `src_peer_id` 或 nonce 非 16 字节直接拒绝；无观测表（如测试 mock/未装配）返回 `RemoteRejected` |
| RPC 超时 | `ReflectProbe` 客户端超时 `1500 ms` |
| 解析常量 | 每次解析最多 `4` 个反射点；登记 TTL `800 ms`；每反射点 `3` 轮探测、轮间 `80 ms` 后轮询 RPC；响应派生目标上限 `16`（过滤 unspecified/loopback/multicast 与端口 0，去重后按 SocketAddr 排序） |

### 12.2 落地路径

- `socket/udp/inband.rs`（新增）：探测包构造/解析、`InbandReflectRegistry` 及单测。
- `socket/udp/packet.rs`：`classify_udp_datagram` 新增 `InbandProbe { nonce }` 分支（先于 STUN 判定）。
- `socket/udp/layer.rs` / `listener.rs`：`UdpSessionLayer::new_with_parts(socket, responder, stun_responder_enabled, inband_probes)`；收到探测包只 `record_probe`，从不回包；STUN 回包仅在 `stun_responder_enabled` 时发生。
- `listener/transport.rs` / `instance/mod.rs`：实例级共享 `Arc<InbandReflectRegistry>` 注入 UDP listener 与 `CoreUdpHolePunchService`；`legacy_stun_responder` 取自 `flags.legacy_stun_responder`；出站 UDP 会话层（`connectivity/transport/udp.rs`、`connectivity/direct/udp.rs`）与 raw UDP listener 默认不再开启 STUN responder。
- `connectivity/hole_punch/udp/{runtime,server,rpc}.rs`：`UdpHolePunchSignaling/Inbound` 增加 `reflect_probe`；`UdpHolePunchRuntime` 增加 `inband_reflect_registry()` / `local_reflect_addrs()` 默认方法；`UdpHolePunchPeerSource` 增加 `inband_reflect_candidates()` 默认方法（`PeerManagerCore` 实现：直连、支持能力位、公网服务器优先）。
- `connectivity/hole_punch/udp/binding.rs`：`resolve_public_addr` 先经 `try_inband_reflectors` 轮换尝试成员反射（发送探测 → 轮询 RPC 读观测），失败再回退 `StunSocketMapper`（`stun_servers` 旧路径）；UPnP 租约流程不变；观测成功通过 `StunInfoProvider::report_observed_public_addr` 回填 `StunInfo.public_ip`，使既有打洞客户端（NAT 类型 `Unknown` → `ConeToCone`）无需改信令即可继续执行。
- `connectivity/stun/collector.rs`：未配置外部 STUN 的启动告警降为 debug（改为说明由带内反射提供地址）；新增 `inband_public_ip` 合入 `get_stun_info().public_ip`。
- `peers/context.rs` / `peers/foreign_network/mod.rs`：`support_inband_direct` 声明与 foreign 降级。

### 12.3 Phase 1 边界（未做，留给 Phase 2/3）

- 仍未做候选交换与并行连通性检查；`get_punch_hole_method` / NAT 类型仍参与任务筛选与派发（无 STUN 配置时双方 `Unknown`，按 `ConeToCone` 旧流程执行）。
- 无观测结果缓存（每次 `resolve_public_addr` 按需探测）；无显式“对端必须有 UDP listener”预检（响应为空则换下一个反射点）。
- 仅 IPv4 反射；`nat` 列展示未改；反射点负载/每对限流沿用现有 RPC 令牌桶。
- 上述 Phase 2 事项除展示字段与集成用例外已由 §13 完成，当前剩余见 §14。

## 13. Phase 2 实施记录（2026-12-23）

### 13.1 接口契约

| 项 | 契约 |
|---|---|
| `peer_rpc.UdpHolePunchRpc.ExchangeDirectCandidates` | method index **7**；客户端超时 `5000 ms`（服务端 prepare 预算 `3000 ms`）；请求/响应字段号见 §5.3（`attempt_id=1`, `token=2`, `candidates=3`）；`token` 必须 16 字节，否则 `RemoteRejected`；缺认证 `src_peer_id` 拒绝；无 runtime 能力时返回 `RemoteRejected("in-band direct unavailable")` |
| `peer_rpc.DirectCandidate` | `kind=1`（`HOST=0 / MAPPED=1 / REFLECTED=2`）、`addr=2`、`priority=3`、`optional source_peer_id=4`；`priority = kind_rank*100 + index`（`HOST < MAPPED < REFLECTED`） |
| 探测/回包线格式 | `TLD1` 固定 **45 字节**：`magic(4) | kind(1) | target attempt_id(4)+token(16) | source attempt_id(4)+token(16)`；`kind=1 Probe / 2 Reply`；长度、magic 或 kind 不符即不识别（`socket/udp/direct.rs`） |
| 检查凭证 | `DirectAttemptId { attempt_id: u32, token: [u8; 16] }`；每 attempt 随机生成，仅在已认证 RPC 中交换 |
| attempt 表 | `DirectCheckRegistry`（每个候选检查 socket 一张）：上限 `8` 条（`DIRECT_CHECK_MAX_ATTEMPTS`），TTL `10 s`（`DIRECT_CHECK_ATTEMPT_TTL`）；`set_remote` 只能绑定一次且须匹配本地 token；仅对携带存活本地 attempt 凭证且 `source` 匹配已绑定对端凭证的 Probe 回 Reply，并把该 Probe 源地址（首次）记录为已验证地址；Reply 携带合法凭证时同样记录**首个**源地址为已验证地址并通知驱动；`finish` 释放条目 |
| 候选清洗 | `sanitize_direct_candidates`：过滤端口 0、未指定/回环/组播/广播/链路本地地址；按 `(priority, kind_rank, addr)` 排序；按地址去重（低优先级值先者胜）；截断至 `8` 条（`DIRECT_MAX_CANDIDATES`）；本地发送前与收到对端列表后各执行一次 |
| 检查驱动 | 每 attempt 绑定一个 `hole_punch_candidate` UDP socket；周期 `200 ms` 向全部对端候选重发 Probe；`5 s` 超时；角色固定为单向：发起方（低 peer id 的 client check，`DirectCheckMode::Connect`）只对已验证地址 `connect()` 并 `add_client_transport`；响应方（responder check，`DirectCheckMode::Accept`）只 `accept()` 对端 SYN 并 `add_server_transport`（`AbortOnDropHandle` 管理）；同一 attempt 不再同时具备 connect 与 accept 路径 |
| 并发与释放 | 节点级并发检查上限 `32`（`DIRECT_CHECK_MAX_CONCURRENT`，`Semaphore` + `OwnedSemaphorePermit`）；permit、UPnP 租约、attempt 注册随 `DirectCheckSocket` 一起释放（`finish()`） |
| 任务筛选 | `UdpPunchTaskInfo.direct`：对端 `feature_flag.support_inband_direct == true` 且本端支持（本端普通成员恒为 true，foreign-network 强制 false）；`direct=true` 跳过 `can_punch_hole_as_client` NAT 矩阵；仅较低 peer id 生成发起任务（`my_peer_id < dst_peer_id`，较高侧只响应 RPC）；不再因 `my_nat_type.is_open()` 提前返回（带内直连按实测连通性决策，公网节点在拥有较低 peer id 时同样需要发起，否则低 id 侧为 open、高 id 侧被规则过滤会导致无人发起）；黑名单/已有直连/最近流量等原有过滤保留 |
| 重试策略 | `direct_attempt` 退避 `[1000,1000,2000,4000,4000,8000,8000,16000] ms`；`Ok(true)` 退出；Signaling 错误按 `should_blacklist_signal_error` 入黑名单；超时/未连通/普通错误按退避重试 |

### 13.2 落地路径

- `socket/udp/direct.rs`（新增）：`TLD1` 探测包构造/解析、`DirectAttemptId`、`DirectCheckRegistry` 与单测。
- `socket/udp/mod.rs` / `packet.rs` / `layer.rs`：导出与 `DirectProbe { packet }` 分类（先于 InbandProbe/STUN）；`UdpSessionLayer::new_with_direct_checks(...)` 接入 `DirectCheckRegistry`，recv task 对 `DirectProbe` 调 `handle_packet`，有 Reply 则 `send_to` 原路回包；新增 `send_raw`。
- `proto/peer_rpc.proto`：新增 `DirectCandidate`、`ExchangeDirectCandidatesRequest/Response` 与 `ExchangeDirectCandidates` RPC（index 7）。
- `connectivity/hole_punch/udp/runtime.rs`：`DirectCandidateKind/DirectCandidate/ExchangeDirectCandidates(Result)`、`DirectCheckSetup`、`DirectCheckSocket` trait；`UdpHolePunchSignaling/Inbound` 的 `exchange_direct_candidates` 默认实现；`UdpHolePunchRuntime::prepare_direct_check` 默认返回 `None`。
- `connectivity/hole_punch/udp/rpc.rs`：`PeerRpcUdpHolePunchSignaling` 与 endpoint 的 `exchange_direct_candidates` 实现（DTO 转换、token 校验、RPC 超时与限速沿用 `UdpHolePunchRpcEndpoint`）。
- `connectivity/hole_punch/udp/binding.rs`（`CoreUdpHolePunchRuntime`）：`prepare_direct_check` 绑定候选 socket、尽力 UPnP/PCP/NAT-PMP 映射、并行经 `ReflectProbe` 观测（最多 4 个反射点，公网服务器优先），组装 Host/Mapped/Reflected 候选；`CoreDirectCheckSocket` 封装 `UdpSessionLayer` + registry + 租约 + 并发许可。
- `connectivity/hole_punch/port_mapping.rs`：`UdpPortMappingLease::gateway_external_port()` 默认 `None`，`ManagedUdpPortMappingLease` 返回真实外部端口（用于生成 Mapped 候选）。
- `connectivity/hole_punch/udp/direct.rs`（新增）：候选清洗、客户端 `run_direct_client_attempt`（先 `prepare_direct_check` → `exchange_direct_candidates` → `run_direct_attempt`）、服务端 `run_direct_attempt` 双向检查驱动与单测。
- `connectivity/hole_punch/udp/server.rs`：`UdpHolePunchInbound::exchange_direct_candidates` 接 `admit()` 并发许可，绑定检查 socket 并 spawn 响应方检查，立即返回本地候选与凭证。
- `connectivity/hole_punch/udp/task.rs` / `connector.rs`：`UdpPunchTaskInfo.direct` 判定与绕过 NAT 矩阵；`launch_task` 对 `direct` 任务派发 `direct_attempt`。
- `socket/udp/tests.rs`：recv task 调用补 `direct_checks = None`。

### 13.3 测试

- `socket::udp::direct`：探测包往返/非法包忽略、分类、仅 owner 凭证可获回包、首地址胜出且按 owner 隔离、上限/过期/`finish` 释放（5 个）。
- `connectivity::hole_punch::udp::direct`：候选清洗/排序/截断、优先级、验证后连接并 `add_client_transport`、连接失败不 admit、超时释放、客户端交换与空回复/无 runtime 分支（5 个）。
- `connectivity::hole_punch::udp::task`：双方能力位绕过 NAT 矩阵、无能力位仍按旧矩阵过滤。
- `connectivity::hole_punch::udp::rpc`：`DirectCandidate` DTO 往返/缺字段/未知 kind、`direct_controller` 超时、token 错误文案。
- `cargo test -p talen-core --lib`：1075 passed / 0 failed（1 ignored）。

## 14. 复审结论与剩余事项（2026-12-23）

1. **因果顺序已修正**：设计稿 §5.1 原文“发探测包再查询”与实现不符，实现必须先在 R 侧登记 nonce 才能归属到达的 `TLP1` 包；文档已改为“登记 → 发探测 → 轮询读回”。
2. **“不回包”适用范围**：G3 约束的是无认证回包。反射 `TLP1` 依然绝不回包；直连检查 `TLD1` 仅对“携带本机存活 attempt 凭证且 `source` 与已认证 RPC 绑定的对端凭证一致”的 Probe 回 Reply，其余一律静默，未扩大开放面。
3. **peer-reflexive 处理**：未实现控制面回传候选，改为双方各自以 Reply 源地址作为已验证地址直接 connect/accept；少一轮 RPC，对称 NAT 兜底语义不变。
4. **黑名单范围**：检查超时/连接失败只退避重试，不入黑名单；只有 Signaling 错误按既有 `should_blacklist_signal_error` 规则入黑名单并终止该任务。与设计稿“失败记入黑名单”相比收窄，沿用旧打洞循环语义。
5. **Mapped 候选条件**：仅在 UPnP/PCP/NAT-PMP 租约提供 gateway 外部端口且反射观测到公网 IP 时生成；无租约或无公网观测则跳过，不会用错误端口构造候选。
6. **Open NAT 节点**：`collect_udp_punch_tasks` 仍在 `my_nat_type.is_open()` 时返回空，因此 open 节点不主动发起直连检查，但可作为 RPC 响应方执行 `ExchangeDirectCandidates` 并 accept 对端 SYN。（2026-12-26 更新：带内直连按 peer id 固定单一发起方后，若 open 节点恰为较低 peer id 会被该提前返回拦住导致无人发起，`collect_peers_need_task` 已移除该提前返回，open 节点同样按角色规则发起/响应。）
7. **能力协商缺省**：对端 `feature_flag` 缺失或 `support_inband_direct=false` 视为不支持，不建立带内直连并回落中继（旧 NAT 矩阵与 `SendPunchPacket*` 已于 Phase 3 移除）。
8. **模拟 NAT 端到端已验收（2026-12-24）**：Linux 单机 netns 三节点拓扑（cone↔cone、cone↔sym 直连成功且停中继仍通；sym↔sym 超时保持中继且无日志风暴）见 §15。已固化为自动化用例 `docs/lab/inband-direct/e2e.sh` 并接入 `.github/workflows/inband-direct-e2e.yml`（§16），三机手工复验步骤见 `docs/lab/inband-direct/README.md`。剩余事项：真实三机（家宽/热点/云主机）手工复验、§5.4 的 `nat` 展示降级与诊断字段、以及 Phase 3 清理（移除常驻分类器、旧 RPC 与 `SendPunchPacket*`）；现有旧路径保持可用。（2026-12-30 更新：Phase 3 清理、passive 场景与真实组网复验均已完成，见 §17 与 [docs/lab/inband-direct/README.md](lab/inband-direct/README.md)。）

## 15. Linux 单机 netns 模拟 NAT 端到端实测（2026-12-24）

环境：Debian 13 / 4 vCPU 测试机，内核 6.12；三节点使用同一 release 二进制（含 §13 与本轮两处修复），不配置 `stun_servers`。脚本与节点配置见 `docs/lab/inband-direct/`。

### 15.1 拓扑与 NAT 规则

- `labnode_a`（内网 10.10.1.2，虚拟 IP 10.144.144.1）位于 `labnat_a` 后，公网口 203.0.113.1；
- `labnode_b`（内网 10.10.2.2，虚拟 IP 10.144.144.2）位于 `labnat_b` 后，公网口 203.0.113.2；
- `labnode_r`（203.0.113.10，虚拟 IP 10.144.144.3）接在公网桥 `labbr` 上，作为 TCP/UDP 中继与反射点，监听 `tcp/udp 11010`；
- `lab-a` / `lab-b` 只配 `[[peer]] uri = "tcp://203.0.113.10:11010"`；`lab-r` 不配 `[[peer]]`，由 A/B 主动连入；三节点同一 `network_name/network_secret`，虚拟网段 `10.144.144.0/24`；
- **cone NAT**：出向 `SNAT --to-source <公网IP>`（端口保持）+ 入向 `PREROUTING -i wan -p udp -j DNAT --to-destination <内网IP>`（任意 UDP 均可打入）；`FORWARD` 默认 DROP，仅放行 `lan→wan` 与 `wan→lan`；
- **对称 NAT（sym）**：出向 `SNAT --to-source <公网IP>:40000-49999 --random`（仅 UDP；TCP 固定源地址以保持控制隧道），`FORWARD` 只放行 `lan→wan` 与 `ESTABLISHED,RELATED`，入向新流丢弃；
- ICMP 不做 SNAT，因此 sym 场景下 `ping 203.0.113.10` 不通属预期，不影响 TCP/UDP 控制面与被测数据面。

### 15.2 复现

```bash
# Linux 测试机（root；需要 iproute2、iptables、conntrack；抓包可选 tcpdump）
cp -r docs/lab/inband-direct /root/lab
cd /root/talen && cargo build --release -p talen            # 产物 target/release/tlm
/root/lab/lab.sh up cone cone && /root/lab/lab.sh start
/root/talen/target/release/tlm peers --pipe laba            # 等 lab-b 行变为 tunnel=udp / direct=yes
ip netns exec labnode_a ping -c 3 10.144.144.2              # 虚拟 IP 数据面
kill "$(cat /root/lab/r.pid)" && sleep 5                    # 停中继
ip netns exec labnode_a ping -c 3 10.144.144.2              # 仍应 3/3，确认不依赖中继
/root/lab/lab.sh down                                       # 清理 netns 与进程
# 其他组合：/root/lab/lab.sh up cone sym | up sym sym（先 down 再 up）
```

### 15.3 实测结果

| 场景 | 结果（`tlm peers --pipe laba` 的 `lab-b` 行） | 数据面 | 关键日志（`in-band direct` 前缀） |
|---|---|---|---|
| cone ↔ cone | 约 10 s 内 `tunnel=udp`、`direct=yes`（cost 由 2 降为 1） | A→B ping 3/3，avg ≈1.1 ms；停 `labnode_r` 后仍 3/3 | A：`accepted a peer session remote_addr=203.0.113.2:<port>`、`check connected remote_addr=203.0.113.2:<port>`、`admitted a transport`；B 对称出现 `connected`/`accepted` |
| cone ↔ sym | 约 14 s 内 `tunnel=udp`、`direct=yes` | A↔B 双向 ping 3/3，avg ≈1.0–1.2 ms；停 R 后仍 3/3 | B（sym）`connected remote_addr=203.0.113.1:<A 的映射>`；A `accepted remote_addr=203.0.113.2:<sym NAT 新建映射端口>`（随机端口 40000–49999，不在交换列表中，peer-reflexive 生效） |
| sym ↔ sym | 保持 `tunnel=-`、`direct=relay`（cost 2） | 经 R 中继 ping 3/3，avg ≈1.2 ms | 每轮 `responder check timed out` → `did not connect; retrying after backoff`；16 s 内每端 8 条 direct 日志，无风暴（退避生效） |

### 15.4 实测发现并修复的缺陷

真实 RPC/UDP 路径暴露了两处此前单测未覆盖的缺陷（均已修复并补回归测试）：

1. **RPC endpoint 的 inbound 委托缺失**：`rpc.rs` 中 `impl UdpHolePunchInbound for UdpHolePunchRpcEndpoint` 只委托了旧打洞方法，缺少 `reflect_probe` 与 `exchange_direct_candidates`；RPC handler 通过 `UdpHolePunchInbound::xxx(self, ...)` 调用时落到 trait 默认实现，分别返回 `RemoteRejected("in-band reflection not supported")` 与 `RemoteRejected("in-band direct not supported")`。表现：`ReflectProbe` 失败，候选只剩 Host（`candidates=1`）；候选交换毫秒级被拒。修复：在 endpoint 的 inbound 实现补两个委托到 `self.inner`；`server.rs` 新增 `rpc_endpoint_delegates_inband_inbound_to_server` 回归测试。
2. **探测包 target/source 写反**：`DirectProbePacket::probe(target, source)` 要求 `target=对端 attempt`、`source=本机 attempt`，而 `run_direct_attempt_inner` 写成 `probe(local, remote)`。表现：双方各自每 200 ms 向对端候选发 45 字节 `TLD1`，但对端 `DirectCheckRegistry` 按 `target.attempt_id` 查不到本机 attempt，从不回 Reply，5 s 超时（抓包见双向周期 Probe、无 Reply）。修复为 `probe(remote, local)`；`connectivity/hole_punch/udp/direct.rs` 单测中的 `FakeCheckSocket::send_raw` 改为解析 `TLD1` 并断言 `kind/source/target`。

### 15.5 验证

- `cargo test -p talen-core --lib`：1076 passed / 0 failed / 1 ignored（含新增回归测试）。
- 改动文件 `cargo clippy -p talen-core --lib --tests` 无告警；已用 `rustfmt --edition 2024` 格式化。
- 未做：真实三台机器（家宽/热点/云主机）手工复验（步骤见 §16.2 与 `docs/lab/inband-direct/README.md`）；§5.4 `nat` 展示降级；Phase 3 清理。

## 16. 自动化回归与三机复验（2026-12-24）

### 16.1 自动化用例与 GitHub workflow

- **脚本**：`docs/lab/inband-direct/e2e.sh` 在单机上用 netns + iptables 复现 §15 拓扑（命名 `ad_*`，与手工 `lab.sh` 隔离），依次执行：
  - `cone-cone`、`cone-sym`：双方 `peers --json` 中 `hostname=lab-b/lab-a` 的 `direct=true`；双向 ping 3/3；`in-band direct check connected/accepted/admitted` 日志存在；杀掉 R 后双向 ping 仍 3/3 且仍 `direct=true`；
  - `sym-sym`：20 s 后双方仍 `direct=false`；经 R 中继双向 ping 3/3；每端 `in-band direct` 日志 1..60 行。
  - 运行需 root、`iproute2`/`iptables`/`python3`/ping 和 `/dev/net/tun`（`ALLOW_NO_TUN=1` 可跳过 ping，仅测控制面）；日志默认在 `/tmp/inband-direct-e2e`，失败时自动 dump。2026-12-24 在 Debian 13 测试机全量三场景通过（约 64 s）。
- **workflow**：`.github/workflows/inband-direct-e2e.yml`（job `netns-nat`，`ubuntu-24.04`，timeout 30 min）。PR/push 命中路径过滤时自动运行，也可 `gh workflow run inband-direct-e2e.yml` 手动触发。流程：安装 `mold`/`iproute2`/`iptables`/`python3` + 固定 `protoc 35.1` → `cargo build -p talen --no-default-features --locked`（只编 `tlm`）→ 准备 `/dev/net/tun` → `sudo ... bash e2e.sh`；失败时上传 `inband-direct-e2e-logs` artifact（7 天）。CI 与手工使用同一脚本，拓扑和断言不会漂移。
- 说明：用独立 workflow 而非并入 `_gate.yml`，避免需要 root/netns 的用例拖慢每个 PR 的门禁；若希望纳入发版门禁，可把该 job 作为 `release.yml` 的前置依赖。

### 16.2 真实三机手工复验（摘要，完整步骤见 `docs/lab/inband-direct/README.md`）

1. 三台机器使用同一版本构建（`cargo build --release -p talen --features ui --locked`；Linux 取 `tlm`，Windows 取 `tlm.exe` + 同目录 `wintun.dll`，需管理员；Linux 需 root）。
2. R 为公网 IPv4 节点，安全组/防火墙放行 **TCP 11010 与 UDP 11010**；A、B 分别位于两个不同 NAT 后（家宽/办公网/手机热点/另一云环境）。三份配置同 `network_name/network_secret`，`listeners=["tcp://0.0.0.0:11010","udp://0.0.0.0:11010"]`，A/B 的 `[[peer]] uri = "tcp://<R_PUBLIC_IP>:11010"`；**不配 `stun_servers`**。
3. 先启动 R，确认 `status --pipe r` 就绪；再启动 A、B，命令加 `--log-level debug` 并将输出写日志。
4. 验证：
   - `tlm peers --pipe a` 等待 `lab-b` 行 `tunnel=udp`、`direct=yes`（两侧都看）；`routes` 中下一跳为对端自身。
   - A↔B 虚拟 IP 双向 ping 3/3。
   - **停掉 R（或封禁其 11010）后双向 ping 仍 3/3、`direct=yes`**，确认不依赖中继；之后恢复 R。
   - 抓包/日志确认 `TLP1`（R 侧 20B，`udp[0:4]=0x544c5031`）与 `TLD1`（A/B 侧 45B，`udp[0:4]=0x544c4431`），日志出现 `in-band reflect probe observed`、`in-band direct check connected/accepted`、`admitted a transport`。
   - 可选组合：cone↔cone、cone↔对称 NAT 期望 `direct=yes`；双对称 NAT 期望保持 `direct=relay`、中继 ping 正常、日志有 timeout + backoff 且无日志风暴。
5. 排错主线：`peers` 无对端 → 查 R 的 TCP 11010 与 `uri`；仅 relay 且无直连日志 → 查 UDP 11010/出站 UDP/能力位；无 Reflected 候选 → 查 R 的 UDP 11010 是否被安全组拦截；有候选不 connected → 查入向 UDP 与双对称 NAT（预期失败）。

### 16.3 后续事项

- 真实三机手工复验（家宽/热点/云主机）执行并记录结果；
- §5.4 `nat` 展示降级与诊断字段；
- Phase 3 清理（移除常驻分类器、旧 `SendPunchPacket*` 与 `get_punch_hole_method`）；旧路径保持可用。

## 17. 显式开关：打洞客户端与 UDP 反射服务（2026-12-24 调整）

> **已被取代（2026-12-24）**：本节记录的 `flags.inband_direct` / `flags.inband_reflector` 配置方式已迁移为 `[p2p]` 配置段，见 `docs/p2p-config-redesign.md` 与 `docs/p2p-configuration.md`。本节仅保留当时的设计与实现记录。

### 17.1 规则

- **想打洞的节点必须显式开启 `flags.inband_direct = true`**（默认 `false`）。未开启时：不收集/不派发打洞任务、不启动打洞客户端、`prepare_direct_check` 直接跳过、旧的 `SelectPunchListener` / `SendPunchPacket*` / `ExchangeDirectCandidates` 入站请求一律 `RemoteRejected("in-band direct disabled")`；本机继续只做中继/普通成员。旧 `stun_servers` 配置的解析路径不受影响。对端若声明 `support_inband_direct=true` 但未声明 `inband_direct=true`，生成打洞任务时直接跳过该对端（避免向未 opt-in 的节点发探测）。
- **想提供 UDP 检测（反射）服务的节点必须显式开启 `flags.inband_reflector = true`，并至少配置一个 `udp://` listener**（默认 `false`）。配置规范化时若没有 UDP listener 会自动把该开关清为 `false` 并打印 warn；只有开关生效时才对外声明 `PeerFeatureFlag.inband_reflector=true`、共享观测表并回应 `ReflectProbe`（否则返回 `RemoteRejected("in-band reflection disabled")`，listener 也不记录探测包）。
- **服务范围仅限本网络成员**：路由同步只包含同网络成员，反射点候选从路由快照里选；`ReflectProbe` RPC 仍要求已认证的 `src_peer_id` 且按 network name 做 RPC 作用域校验。非网络成员既无法调用 RPC，也不会出现在候选里。
- **反射点不再要求“直连对端”**：任何同网络成员只要声明 `support_inband_direct && inband_reflector`，都可以作为反射点（RPC 可经中继送达，`TLP1` 探测包由本机检查 socket 直接发往对端 UDP listener）；`is_public_server=true` 的成员优先，其余成员排后；每次最多取 4 个按顺序尝试。NAT 后成员的 UDP listener 通常不可达，实测不可达会自动换下一个。

### 17.2 接口契约

| 项 | 契约 |
|---|---|
| `common.Flags.inband_direct` | 字段号 **49**，默认 `false`；打洞客户端 opt-in |
| `common.Flags.inband_reflector` | 字段号 **50**，默认 `false`；UDP 反射服务 opt-in（需至少一个 `udp://` listener，否则规范化时自动置 false） |
| `common.PeerFeatureFlag.support_inband_direct` | 字段号 **14**（既有）：协议能力位；普通成员恒 `true`，foreign-network 上下文 `false` |
| `common.PeerFeatureFlag.inband_direct` | 字段号 **15**：对端已开启打洞（`flags.inband_direct`）；foreign 强制 `false` |
| `common.PeerFeatureFlag.inband_reflector` | 字段号 **16**：对端已开启反射服务且有 UDP listener；foreign 强制 `false` |

### 17.3 落地位置

- `proto/common.proto`：`Flags` 49/50、`PeerFeatureFlag` 15/16。
- `config/mod.rs` / `peers/peer_manager.rs`：`P2pPolicyFlags` 新增 `inband_direct`、`inband_reflector`（取自实例 flags）。
- `peers/context.rs` / `peers/foreign_network/mod.rs`：特性位声明；foreign 上下文三项（14/15/16）全部置 `false`。
- `instance/config.rs`：`inband_reflector` 必须有 `udp://` listener，否则 warn 并清除。
- `instance/mod.rs`：把 `inband_direct` / `inband_reflector` 传入 `CoreUdpHolePunchService`；只有 `inband_reflector` 生效时才把 `InbandReflectRegistry` 共享给 UDP listener（否则 listener 不记录探测）。
- `connectivity/hole_punch/udp/{binding,runtime,server,task}.rs`：`start()` 按开关决定是否注册 RPC 服务（仅 reflector 也注册以回应 `ReflectProbe`）与是否启动客户端；`UdpHolePunchRuntime::inband_direct_enabled()` 默认方法（Core 实现返回本地开关，mock 默认 `true`）；服务端 punch/direct inbound 加 `require_inband_direct()` 门控；`collect_udp_punch_tasks` 本地未 opt-in 直接返回空，并跳过声明协议但未 opt-in 的对端；`prepare_direct_check` / `resolve_inband_public_addr` / `inband_reflect_registry` 分别受开关门控。
- `connectivity/hole_punch/peer_adapters.rs`：`inband_reflect_candidates()` 改为从路由快照选 `support_inband_direct && inband_reflector` 的成员（移除 `peer_map.has_peer` 直连限制），公网服务器优先。
- `docs/lab/inband-direct/{r,a,b}.toml`：`r.toml` 增加 `inband_reflector = true`；`a.toml` / `b.toml` 增加 `inband_direct = true`（e2e.sh / lab.sh 无需改动）。

### 17.4 典型配置

```toml
# 公网节点 R（只做中继 + 反射点，不主动打洞）
listeners = ["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"]
[flags]
inband_reflector = true

# NAT 后节点 A / B（主动打洞，不需要当反射点，不配 stun_servers）
[flags]
inband_direct = true

# 既打洞又提供反射服务：两个开关都开，并保留 udp:// listener
[flags]
inband_direct = true
inband_reflector = true
```

### 17.5 兼容与验证

- v0.1.15 及更早的节点不识别这两个开关：它们仍按旧默认尝试打洞，但新节点未 opt-in 时会在服务端拒绝其请求；所有节点升级到包含 §17 的版本后，需显式配置 `inband_direct`（客户端）/ `inband_reflector`（反射点）才会继续打洞。
- 单测：`task.rs` 新增“本地未 opt-in 不生成任务”“对端声明协议但 opt-out 被跳过”；`instance/config.rs` 新增开关映射与反射点需 UDP listener 的规范化测试；`inband_reflect_candidates` 的直连限制移除由既有 hole-punch 测试与 e2e 覆盖。
- 端到端：`docs/lab/inband-direct/e2e.sh` + GitHub workflow `inband-direct-e2e.yml`（需更新配置后重跑确认三场景仍通过）。
