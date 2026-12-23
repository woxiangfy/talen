# 带内直连设计（In-band Direct）

| 项目 | 内容 |
|---|---|
| 文档状态 | 设计稿，待评审；**未实施** |
| 日期 | 2026-12-23 |
| 涉及范围 | `kernel/core/src/connectivity/{stun,hole_punch,direct}`、`socket/udp/{listener,layer,packet}`、`peers/route`、`proto/peer_rpc.proto`、实例配置 |
| 关联文档 | `docs/talen-design.md`、`docs/upstream-residue.md` §1.1、`docs/protocol.md` |

> 一句话：把“公网地址观测 + 直连建立”从**独立的 STUN 服务器列表 + NAT 类型分类**，改成**已认证成员之间互相反射 + 候选地址并行连通性探测**。配置面只剩 `[[peer]]` 与 `listeners`。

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
- **UDP 探测包只记录、不回包**：`socket/udp/packet.rs` 的 `classify_udp_datagram` 新增探测包分支（复用现有 hole-punch 控制包格式或新增一个固定字节头，带 nonce = `transaction_id` + 随机位）。UDP listener 收到后只在有界表里记 `nonce -> (源 IP:port, 时间)`，**不在 UDP 上回复**。陌生人发来的包只会占用一条很快过期的记录，无法触发任何回包放大。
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
  uint32 source_peer_id = 4;   // REFLECTED 时为反射点 peer_id，仅作诊断
}
message ExchangeDirectCandidatesRequest { repeated DirectCandidate candidates = 1; uint32 attempt_id = 2; }
message ExchangeDirectCandidatesResponse { repeated DirectCandidate candidates = 1; }
```

- 列表长度上限（如 8 条）防止放大；优先顺序 `Host > Mapped > Reflected`，但检查阶段对全部候选并行打（数量小，串行反而慢）。
- **检查行为**：
  - A/B 各自为每个本地候选 socket 绑定一次（复用 `UdpHolePunchRuntime::bind_udp` 的 `hole_punch_candidate` 语义），向对方每个候选周期发包（节奏与现有 punch 包一致：小批量、数百毫秒间隔），持续到 `attempt` 超时（建议沿用现有 5s 量级）。
  - **对称 NAT 的兜底**：收到携带本次 `attempt_id`/nonce 的探测包时，即使源地址不在对方候选列表里（典型是 symmetric NAT 给本次目的地临时分配的新映射），也直接回包并把该源地址作为**新发现的候选**交回控制面（peer-reflexive 候选），双方继续用这个地址对检查。两个对称 NAT 往往仍打不通，超时后保留中继。
  - 任一地址对收到匹配回包 → 用该 socket 走 `connect_with_socket` 建立 `UdpSession`、走既有 `upgrade_client`/`admit` 入网；其余地址对取消。
  - 失败记入黑名单（复用现有 `BLACKLIST_TIMEOUT_SEC` 语义），退避后再试。
- **被移除的决策**：`get_punch_hole_method`、`UdpNatType` 策略分支、`collect_udp_punch_tasks` 里按 `dst_nat_type` 筛选的逻辑不再参与“是否打、怎么打”。现有 `SendPunchPacket*` 系列 RPC 在过渡期保留给旧节点，新路径稳定后删除。

### 5.4 展示与遥测

- `peers` 投影的 `nat` 列降级为展示：由观测结果事后归纳——只收到 1 个反射点的结果就显示观测地址（或 `-`），多个反射点回显同一端口 vs 不同端口可粗略标注 cone/symmetric；该结果不参与任何决策。`Route.stun_info` 字段保留兼容，仅作为展示信息填充，发不出去不影响连通性。
- 增加诊断信息：当前生效的候选列表、反射点及观测时间、最近一次尝试的结果（成功地址对/超时），供 `status`/UI 排障；不新增常驻任务与持久化。

### 5.5 兼容、降级与开关

- 能力协商：`PeerFeatureFlag` 增加新字段（如 `support_inband_direct`，取下一个可用编号 14），不删旧字段；双方都支持才走 §4 新流程；任一方不支持则按旧 STUN/punch 逻辑运行（`stun_servers` 配置的含义不变）。
- 过渡期默认值：新流程“双方支持即启用”，不需要用户改配置；旧配置里的 `stun_servers` 仍被解析、仍可用于旧路径与诊断。
- 退出条件：当网内不再有旧版本节点且新路径通过验收后，将 `stun_servers` 系列配置标为 deprecated（保留解析、启动提示），再下一版本移除常驻分类器与 responder。
- 回滚：可加 `flags.direct_mode = "auto" | "legacy" | "off"`，默认 `auto`；`legacy` 强制旧路径。是否第一版就暴露此开关待评审（见 §10）。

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
  1. 公网↔NAT、NAT↔NAT（非对称）在无 STUN 配置下直连成功，路由 `direct=yes` 且成本按既有逻辑更新；对称↔对称失败时保持中继且无异常日志风暴。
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

## 10. 开放问题（评审需拍板）

1. **反射点资格**：默认只允许 `is_public_server=true` 的已认证 peer，还是任意已认证 peer？（建议前者；避免向完全不可达的节点白发探测。）
2. **是否第一版就暴露 `direct_mode` 开关**，还是只靠能力位自动选择？（建议先自动，保持配置面干净。）
3. **反射点地址获取**：用现成 `GetIpList` 数据还是随 `ReflectProbeResponse` 一起返回？（建议后者，少一次往返且语义内聚。）
4. **`nat` 列展示**：允许出现非枚举值的文本（如观测到的 `IP:port`）还是只映射到现有 `NatType` 枚举？涉及 UI/序列化兼容。
5. **过渡期长度**：旧协议支持保留到哪个版本；`legacy_stun_responder` 是否需要文档/告警。
6. **候选交换承载**：扩展 `UdpHolePunchRpc` 还是新开独立服务？涉及旧节点收到未知 RPC 的错误处理。

## 11. 测试计划

- **单元**：观测表容量与 TTL 淘汰；nonce 归属与过期；候选生成去重与优先级；`ExchangeDirectCandidates` 长度上限；检查调度器超时/取消语义；探测包分类不误伤现有 STUN/会话包。
- **集成（`kernel/native/src/tests/three_node.rs` 等现有工具）**：无 STUN 配置下的反射与打洞；半途换反射点；对端不支持能力位时回退旧路径；旧节点仍按 `SendPunchPacket*` 完成打洞。
- **回归**：`stun_servers` 显式配置仍工作；`resolve_public_addr_with_policy` 在反射失败时正确降级到 Mapped/旧 STUN；`get_udp_port_mapping` 相关的 easy-sym 分支在旧路径下不受影响。
- **手工验收脚本**：Windows/Linux 各一 NAT 节点 + 一台公网节点，检查 `peers` 输出、日志无开放 responder 回包、抓包确认陌生 STUN 探测无响应。
