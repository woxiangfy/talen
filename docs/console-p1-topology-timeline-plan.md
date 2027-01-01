# 控制台 P1：拓扑图 + 事件时间线实施方案（复核版）

| 项目 | 内容 |
|---|---|
| 状态 | **已实施（2026-12-20）**：按最终范围落地并已提交 |
| 范围 | 通用事件采集器 + `tl/tlm events` 查询命令；控制台 P1 的「拓扑图」「事件时间线」及支撑它们的投影、接口、页面；不含配置表单和其它 P1 项 |
| 前置文档 | `docs/web-console-plan.md`（总体规划）、`docs/logging-config-plan.md`（manifest 多实例） |
| 结论 | 拓扑可直接投影；**事件时间线不能走 `management_events()`**（当前 `tl` 构建里恒为空），改为在 talen 层订阅内核公开的实例事件总线自建环形日志——**内核零改动** |
| 范围确认（2026-12-20 最终） | **事件采集器作为通用能力**：`activity.rs` 不设特性门控，`tl` / `tlm` 都编译运行；新增 `tl events` / `tlm events` 查询命令（与 `peers`/`routes`/`trace` 同级，经 `query.rs` 的 `{"op":"events"}`）。**拓扑投影与页面仅 `ui` 特性**：`topology.rs`、`ui::serve`、诊断区页面只在 `tl`（`Variant::Full`）编译；`tlm` 不编译拓扑，也不提供拓扑页面/命令 |

---

## 1. 复核结论（先说和原计划不一样的地方）

### 1.1 数据源核对

| 数据 | 内核入口 | 当前构建可用性 | 内容与限制 |
|---|---|---|---|
| 全局拓扑 | `CoreInstance::global_peer_map_snapshot()` → `GetGlobalPeerMapResponse { global_peer_map, digest }` | 可用，`projection.rs` 的 `trace_path` 已在用 | `{ 节点 → { 直连邻居 → latency_ms } }`。内网 p2p 自选 peer center（路由表里 `peer_id` 最小的非公共服务器节点，含本机自己），各节点经 RPC 上报自己的直连对端，中心聚合后供所有节点拉取。**只有 peer_id 和毫秒值，没有主机名/IP/更新时间戳**；本地缓存约 10–15 s 刷新一次，上报心跳 ≤60 s，中心对 >180 s 未更新的节点做清理；路由表为空（单机或尚未发现对端）时为空 map |
| 本地实时状态 | `node_snapshot()` / `peer_snapshots()` / `route_snapshots()` | 可用，现有 status/peers/routes 在用 | hostname、ipv4、next_hop、cost、path_latency、`feature_flag.avoid_relay_data` / `is_public_server`、连接统计（latency_us、loss_rate、rx/tx、tunnel、is_closed） |
| 事件时间线（原计划指定源） | `CoreInstance::management_events()` | ❌ **恒为空** | 真实实现（`talen-native/.../runtime_host/event_journal.rs`）整体被 `cfg(feature = "management")` 门控；`talen` 只启用 `management-rpc`（`talen/Cargo.toml`），`EventJournal` 落到空壳实现，`events()` 直接返回 `Vec::new()`。即使启用：每实例仅 20 条、序列化成 JSON 字符串、断开事件不带原因 |
| 实例事件总线（替代源） | `talen_native::instance::factory::subscribe_native_instance_event(&instance)` → `EventBusSubscriber`（`broadcast::Receiver<GlobalCtxEvent>`） | 可用，无需改内核 | 与 CLI 事件日志（`cli_event_logger`）同一个来源，已覆盖 `PeerAdded/Removed`、`PeerConnAdded/Removed`、监听/连接错误、DHCP/地址变化、端口映射、代理网段等；核心事件由 `native/src/instance/composition.rs` 桥接进 `GlobalCtx`。广播缓冲 16 条，订阅方要尽快 drain |

**要点**：原计划的「数据已在内核」对拓扑成立，对事件只对了一半——数据确实在内核里流动，但不是 `management_events` 那个出口。不要为了让 `management_events` 有值去开 `talen-native/management`：那会拖入 clap / service-manager / web-client / json-rpc 一大片依赖，且 20 条上限和 JSON 字符串两个限制仍在。

### 1.2 顺手发现的两个问题

1. **`shortest_path` 会留下过期的本机直连边**（`projection.rs:407-417`）：构图时先加入全局图的全部边，本地实时邻居只是「追加」而不是「覆盖」。中心上报里仍残留的本机旧邻居（最多滞后 60 s+）会被当成一步直达，可能把已经断掉的链路算进路径或标成直连。拓扑和 `tl trace` 都受影响。修法：构图时剔除全局图中与 `local` 相连的边，统一以实时直连（`route_is_direct` ∪ 有未关闭连接的 peer）覆盖，并补回归单测。
2. **可观测口径要统一**：`trace_path`、拓扑投影和 `tl trace` 应共用同一套构图/选路规则（跳数优先、同跳数比延迟、`avoid_relay` 惩罚 `i32::MAX`、未测链路按 500 ms 占位），否则页面高亮的路径和命令行 trace 会不一致。

---

## 2. 目标与非目标

### 目标

1. **拓扑图**：看清 本机 / 直连 / 经谁中继 / 孤岛 / 公共服务器 / 拒绝中继节点；点节点显示「本机 → 该节点」完整路径，规则与内核选路一致。
2. **事件时间线**：按时间倒序看内核事件（节点与连接增删、监听与连接错误、地址变化等），带类别与稳定顺序；实例重启/断链后仍能看出先后。
3. **联动「看清 → 定位」**：点时间线里的节点事件 → 拓扑高亮该节点及其路径；点拓扑节点 → 时间线只突出该节点相关事件。
4. **约束**：零内核改动（不碰 `talen-core` / `talen-native`）；不引前端依赖、构建链或 CDN；页面仍单文件内嵌；沿用现有轮询风格与鉴权。

### 非目标

- 日志尾部/日志检索（原 P2 功能 16）、事件落盘或跨进程重启的历史。
- 流量曲线、i18n、主题切换、多实例按实例编辑配置。
- **拓扑的 CLI 输出**：不加 `tl topology` 子命令，查询通道 `query.rs` 不加 `{"op":"topology"}`，不在 stdout 打印拓扑。拓扑与时间线的浏览器页面只存在于 `tl` 的控制台。
- 图布局库 / 图库。

> 变更说明（2026-12-20）：事件采集器后来确认开销可忽略、应作为通用能力，因此新增了 `tl/tlm events` 查询命令；拓扑仍只走 `tl` 的控制台接口，不进 CLI。

---

## 3. 总体结构

```
内核每实例 GlobalCtx 事件总线
        │ subscribe_native_instance_event(&instance)（每实例一个接收任务）
        ▼
talen::activity::EventLog   进程内环形 1024 条，seq 单调递增，记录 unix_ms 与 instance（tl/tlm 均编译）
        │
        ├── query.rs  {"op":"events"} → `tl events` / `tlm events`（终端表格或 --json）
        │
内核实例快照（peer / route / node / global_peer_map）
        │
        ▼
projection / topology 投影（纯函数，可单测；topology 仅 ui 特性）
        │
   GET /api/topology ──┐
   GET /api/events   ──┤（仅 tl 的 Full 变体，ui 特性）
                        ▼
                        talen/assets/index.html  诊断区：左 SVG 拓扑 ｜ 右 事件时间线（＋原有 实例/节点/路由/配置）
```

改动面：

| 位置 | 动作 |
|---|---|
| `talen/src/activity.rs`（新增，**无特性门控**，tl/tlm 都编译） | `EventLog`：订阅、环形缓冲、分类摘要、单测 |
| `talen/src/topology.rs`（新增，仅 `#[cfg(feature = "ui")]`） | 构图、拓扑 DTO、路径预计算；统一构图规则 |
| `talen/src/projection.rs`（共享代码，tl/tlm 都编译） | `shortest_path` 剔除过期本机边；抽 `build_adjacency` / `shortest_path_in` / `shortest_path_with_costs` 供 `topology` 与 `trace_path` 复用（纯 bug 修复，无新行为，不影响 `tlm` 输出） |
| `talen/src/query.rs`（无门控） | 新增 `Request::Events`（`{"op":"events"}`）；`serve` 接收 `Arc<EventLog>`；`fetch_events` |
| `talen/src/cli.rs`（无门控） | 新增 `events` 子命令：`[--pipe <NAME>] [--limit <N>] [--json]`，默认 50、上限 1024 |
| `talen/src/report.rs`（无门控） | `print_events`：表格输出（UTC `HH:MM:SS`、按需加宽实例列） |
| `talen/src/ui/mod.rs`（`ui` 特性） | 注册 `/api/topology`、`/api/events`，把 `Arc<EventLog>` 传进服务，保存配置成功后 `events.sync(&manager)` |
| `talen/src/run.rs` | 创建 `EventLog`、启动后与 1 s reconcile 接入、退出时 shutdown；`query::serve` 与 `ui::serve` 共享同一个 `Arc<EventLog>` |
| `talen/assets/index.html` | 诊断区（SVG + 时间线）、样式、轮询与联动（仅 `ui` 构建内嵌） |
| `talen/Cargo.toml` | tokio 增加 `"sync"` 特性；dev-dependencies 增加 `cidr`、`url`（测试用）；不新增 crate |
| 内核（`talen-core` / `talen-native`） | **不改** |
| `talen/src/bin/mini.rs`、`Variant::Mini` 路径 | **不改**；`tlm` 只获得通用事件采集器与 `events` 命令，不编译 `topology.rs` 与页面 |

---

## 4. 事件采集（talen 层，内核零改动）

### 4.1 为什么不用 `management_events()`

- 当前构建下恒为空（见 §1.1），且改动点在 `talen-native` 的 feature 门控上，属于碰内核仓。
- 订阅事件总线是内核**已经公开**的接口：`subscribe_native_instance_event` 与 `GlobalCtxEvent` 均无 feature 门控，`cli_event_logger` 就是它的第一个消费者；broadcast 支持多个订阅者。
- 自建采集器可以自己决定：环形容量、时间戳（`unix_ms`，前端直接 `new Date(ms)`）、进程级单调 `seq`（轮询增量与稳定排序）、实例归属、丢事件标记。

### 4.2 `EventLog` 设计

```rust
struct Record {
    seq: u64,              // 进程级单调，稳定 key / 排序依据
    unix_ms: u64,          // 采集时刻（SystemTime）
    instance: String,      // 采集时的实例名（重建后同名可延续展示）
    instance_id: String,   // 实例 UUID，用于区分重建前后
    event: GlobalCtxEvent, // 原样保存，读取时再分类
}

struct EventLog {
    inner: Mutex<Inner>,                    // ring: VecDeque<Record>（上限 1024），next_seq
    tasks: Mutex<HashMap<Uuid, JoinHandle<()>>>,
}
```

- **上限**：进程级 1024 条，超出丢最旧；多实例共享环，实例字段区分（8 实例平均各 ~128 条）。
- **`sync(manager)`**（reconcile）：
  - `manager.instances()` 得到当前实例集合；对未订阅的实例调用 `subscribe_native_instance_event(&instance)`，返回 `None`（运行时宿主不可用）则下轮重试；
  - 每个实例起一个任务：`rx.recv().await` 成功即入环；`Lagged(n)` **不静默丢**——写入一条合成记录（`category = "internal"`, `kind = "EventsDropped"`，detail 带 n）；`Closed` 结束任务并移除订阅记录；
  - 实例被删除/重建：旧任务结束，新 `instance_id` 重新订阅；**旧事件保留在环里**，时间线能看出「重启前 → 重启后」。
- **启动接线（`run.rs`）**：
  1. 创建 manager 后建立 `Arc<EventLog>`；
  2. 每成功 `run_network_instance` 一次，立即同步调 `event_log.sync(&manager)`，让实例在启动阶段就接上（避免等周期任务）；
  3. 起一个 1 s 周期的 reconcile 任务（覆盖 UI 保存配置触发的 delete + run），与 export 任务一起在退出时停止；
  4. `EventLog` 同时传给 `query::serve(...)`（`tl/tlm events`）和 `ui::serve(...)`（`/api/events`、`/api/topology`，仅 `ui` 特性）。`ui::config::restart_instances` 成功后顺手调一次 `sync`，新实例即时接入（不调也只是最多晚 1 s）。
- **`tlm` 范围（最终）**：
  - `activity.rs` 无特性门控：`tl` / `tlm` 都编译运行事件采集器，都提供 `events` 查询命令；`query.rs`、`cli.rs`、`report.rs` 相应改动同样无门控。
  - `topology.rs`、`ui` 模块与页面仍只在 `ui` 特性下编译（`lib.rs` 中 `#[cfg(feature = "ui")] mod topology;`，`ui::serve` 也在 `ui` 门控下）；`tlm` 发布构建是 `--no-default-features`（见 `release.yml`），因此 `tlm` 没有 `/api/topology`、`/api/events` 与拓扑页面。
  - `Cargo.toml` 将 `tokio/sync` 放进主依赖的 tokio 特性列表（采集器通用，`subscription` 需要 `broadcast`）；门禁 `cargo check -p talen --no-default-features --all-targets` 守住 `tlm` 构建零告警。
- **编译兼容性**：
  - `GlobalCtxEvent` 在 native 的 `management` 开/关下变体集合不同（`ConfigPatched` 只在 `management` 下存在），而 talen 侧看不到 native feature：已知变体逐一 `match` 显式归纳，末尾必须留 `_` 兜底（`kind` 取 `format!("{event:?}")` 的首段，摘要显示原始 Debug 截断）。
  - 该构建下 `GlobalCtxEvent` 没有 `Serialize` 派生（同样只挂在 `management` 上）：**不要**试图把它 `to_value`，分类摘要由 talen 侧 `match` 直接产出 DTO。
  - 事件里的 `PeerConnInfo` 等类型来自 `talen_native::proto::api::instance`，talen 已经链接 `talen-proto api`（`management-rpc`），可直接读字段。

### 4.3 分类与摘要（已知变体）

| category | 变体 | 摘要要点 / `peer_id` |
|---|---|---|
| `conn` | `PeerConnAdded` / `PeerConnRemoved` | `peer_id`、`conn_id`、`tunnel.tunnel_type`、`is_client`；「与节点 X 建立/断开连接（tcp，主动/被动）」 |
| `peer` | `PeerAdded` / `PeerRemoved` | 「节点 X 加入/离开网络」，`peer_id` |
| `listener` | `ListenerAdded`、`ListenerAddFailed`、`ListenerAcceptFailed`、`ConnectionAccepted`、`ConnectionError`、`ListenerPortMappingEstablished` | 本地/远端 URL、错误原因；错误类用 `error` 级别配色 |
| `outbound` | `Connecting`、`ConnectError` | 目标 URL、IP 版本、错误信息 |
| `address` | `DhcpIpv4Changed`、`DhcpIpv6Changed`、`DhcpIpv4Conflicted`、`DhcpIpv6Conflicted`、`PublicIpv6Changed`、`PublicIpv6RoutesUpdated`、`ProxyCidrsUpdated` | 旧值→新值；代理网段「+a -b」；**这是「为什么掉线」最直接的一类线索**（地址冲突/变更） |
| `misc` | `PortForwardAdded`、`VpnPortal*`、`TunDeviceReady/Error`、`UdpBroadcastRelayStartResult` | 单行摘要 |
| `internal` | 采集器合成 `EventsDropped` | 总线积压丢失 n 条 |
| 其它 | `_` 兜底 | kind 取 Debug 首段，未识别变体照常显示 |

规则：带错误信息的统一归到红色/警告样式；摘要文本由 Rust 生成（页面当前就是中文硬编码），`peer_id` 单独字段供联动；`detail` 只放少量标量（不要塞连接统计等大对象）。

---

## 5. 拓扑投影

### 5.1 构图规则（Rust，纯函数，可单测）

1. **节点全集** = `{local}` ∪ 路由表 peer ∪ 连接表 peer ∪ 全局图 key ∪ 全局图所有邻居。
2. **本地实时直连集** = 路由表中 `next_hop_peer_id == peer_id` 的 peer ∪ 连接表里有未关闭连接的 peer（兼容「已连上但路由尚未广播」）。
3. **边**：
   - 全局边：全局图每条 `(from → to, latency_ms)`，归一为无向对 `(min,max)`，去自环、去重（双向都有时取较小延迟，并保留来源标记）；`latency_ms` 原样取上报值（ms），缺失为 `None`，不编造 500 占位到展示字段。
   - 剔除所有与 `local` 相连的全局边，改为加入本地实时直连边（延迟优先取默认连接 `stats.latency_us / 1000`，无则 `None`），`source = "local"`。
4. **可达性/孤岛**：在合并图上从 local BFS；不可达节点 `path = null` 且列入 `islands`。
5. **路径**：对每个节点调用统一后的 `shortest_path`（同一份已剔除过期本机边的图）：先跳数后延迟、离开 `avoid_relay` 节点边权 `i32::MAX`、未测链路 500 ms 占位。`avoid_relay` 与 `is_public_server` 取自路由表 `feature_flag`。整份响应出自同一次快照，图里有边 ⇔ 路径可用。
6. **节点字段合并**：路由表（hostname、ipv4、cost、path_latency、feature_flag、next_hop）、连接表（直连、延迟）、全局图（`in_global_map`）；本机取 `node_snapshot`。
7. **状态旗标**：
   - `global_map`：全局图非空；
   - `stale_self_report`：全局图里本机条目的直连集 ≠ 本地实时直连集（说明中心视角滞后，页面提示「本机直连以实时路由表为准」）；
   - `islands`：未与本地连通的节点 id。
8. **共享构图**：抽 `build_graph(local, live_direct_edges, avoid_relay, global)` 供 `collect_topology` 与 `shortest_path` / `trace_path` 共用，§1.2 的过期本机边问题在这里一次性修掉（同时修正 `tl trace`）。
9. **规模**：节点数 < 50 时全量投影（O(N·E log V) 的路径预计算可接受）；> 200 时只对前若干节点算路径（阈值写常量，先不提前优化）。

### 5.2 DTO 示例

`GET /api/topology` → 每个运行实例一项：

```json
[
  {
    "instance": "default",
    "local_peer_id": 1001,
    "global_map": true,
    "stale_self_report": false,
    "islands": [4242],
    "nodes": [
      {
        "peer_id": 1001, "hostname": "node-a", "ipv4": "10.144.144.1/24",
        "local": true, "direct": true, "routed": true, "next_hop": 1001,
        "cost": 0, "path_latency_ms": 0,
        "hops": 0, "path": [],
        "avoid_relay": false, "public_server": false, "in_global_map": true
      },
      {
        "peer_id": 1002, "hostname": "node-b", "ipv4": "10.144.144.2/24",
        "local": false, "direct": true, "routed": true, "next_hop": 1002,
        "cost": 1, "path_latency_ms": 4,
        "hops": 1, "path": [1002],
        "avoid_relay": false, "public_server": false, "in_global_map": true
      },
      {
        "peer_id": 4242, "hostname": "node-x", "ipv4": "10.144.144.9/24",
        "local": false, "direct": false, "routed": false, "next_hop": null,
        "cost": null, "path_latency_ms": null,
        "hops": null, "path": null,
        "avoid_relay": false, "public_server": false, "in_global_map": true
      }
    ],
    "edges": [
      { "a": 1001, "b": 1002, "latency_ms": 4, "source": "local" },
      { "a": 1002, "b": 1003, "latency_ms": 12, "source": "global" }
    ]
  }
]
```

`path` 为「本机之后到该节点」的 peer_id 序列：本机 `[]`，直连 `[x]`；不可达 `null`。

### 5.3 退化路径

- **全局图为空**（刚启动 / 单机 / 中心暂不可达）：仍输出本地视图——local + 直连节点（实线）+ 路由表里 `next_hop != self` 的中继节点（`routed = true`、`direct = false`、`next_hop` 指向第一跳、`path = null`）。页面用虚线把中继节点挂到它的 `next_hop` 上并标「下一跳」，同时显示提示条「全局拓扑未同步，仅显示本地直连与路由下一跳」。
- **单机无对端**：只有本机节点、空边，页面显示「暂无对端」。
- **多实例**：每实例独立一份 `TopologyView`，页面按实例名切换。

---

## 6. 接口

- `GET /api/topology` → `TopologyView[]`（见 §5.2）。
- `GET /api/events` → `EventView[]` 平铺、按 `seq` 倒序（新在前）：

```json
[
  {
    "seq": 418, "unix_ms": 1797730000123,
    "instance": "default", "instance_id": "…uuid…",
    "category": "conn", "kind": "PeerConnAdded",
    "peer_id": 1002,
    "summary": "与节点 1002 建立连接（tcp，主动）",
    "detail": { "conn_id": "…", "tunnel": "tcp", "is_client": true }
  }
]
```

- 复用现有 `handle_connection` 的 Host 校验、token / Cookie 鉴权、`respond` / `respond_json_error`；不加 `/api/v1` 前缀。
- **CLI 查询通道**：`GET /api/topology` 只在 `ui::serve`（`tl` 的 Full 变体）注册，没有 `{"op":"topology"}` 查询通道；事件则同时有 `{"op":"events"}`（`Request::Events`），供 `tl events` / `tlm events` 使用，与网页接口读同一个 `EventLog`。`events` 命令：`[--pipe <NAME>] [--limit <N>] [--json]`，默认近期 50 条、上限 1024，终端打印 UTC `HH:MM:SS` 表格；拓扑验收只在浏览器页面进行。

---

## 7. 页面（`talen/assets/index.html`）

### 7.1 布局

```
Talen
meta: pid · 更新时间 · 实例数
┌─ 诊断 ─────────────────────────────────────────┬──────────────────────────┐
│ [实例 tabs（仅多实例）]                          │ 事件时间线   近 N 条        │
│  ← SVG 拓扑（本机居中，分层环，选中路径高亮）      │ [全部][连接][节点][监听][错误]│
│  提示条（全局未同步 / 全局略滞后）                │ 09:17:51 ● 与节点 1002 断开 │
│  图例：本机 · 直连 · 中继 · 孤岛 · 禁转 · 公      │ 09:17:48 ● 节点 1003 加入   │
└────────────────────────────────────────────────┴──────────────────────────┘
实例 / 节点 / 路由（现有三张表不变）
配置（现有表单不变）
```

- 诊断区放在 h1/meta 之后、原有表格之前（第一屏就是「看清 → 定位」）。
- 实例 tabs 只在 `instances.length > 1`（manifest 多实例）时显示；单实例隐藏。

### 7.2 拓扑图规格

- 纯 SVG，`viewBox="0 0 720 400"` 自适应宽度，无第三方库。
- **布局：确定性 BFS 分层径向**（不用力导向——每 2–4 s 轮询重绘会抖动，也不可测）：
  - local 居中；按到本机的最少跳数分层，第 i 层半径 `60 + 56*i`（超界收缩）；
  - 同层节点按（父节点层内角序, peer_id）排序后均分角度 → 拓扑不变位置就不变；
  - 孤岛节点放图底部独立带（分隔线 + 「未与本地连通 n」），按 peer_id 排列；
  - 退化（全局图为空）时：直连节点第 1 层，中继节点挂在其 `next_hop` 外圈，用虚线连接并标注「下一跳」。
- **视觉编码**：

| 元素 | 编码 |
|---|---|
| 本机 | 主色实心圆 + 外环，标签「本机」+ hostname |
| 直连节点 / 中继节点 / 孤岛节点 | 实线圆 / 实线圆（稍细描边）/ 虚线圆且整体降透明度 |
| 徽标 | `公` = public_server；`禁转` = avoid_relay |
| 边 | `source=local` 实线较粗；`source=global` 细实线；退化 `next_hop` 虚线；未测延迟不显示数值 |
| 选中路径 | 路径上的边加粗高亮、端点节点描边加粗；其余边和节点降透明度 |
| 延迟标注 | 默认隐藏，hover 节点或选中路径时显示在相关边上（`12 ms`） |
| hover | 提示框：hostname、peer_id、ipv4、跳数、路由 cost / 路径延迟、直连或经谁 |

- **交互**：点击节点选中（高亮本机→该节点路径），点击空白/再点一次清除；选中态存在 JS 变量里，轮询重绘保留；被选节点消失（断开）时保留选中为「定位中」但图上不再高亮，时间线仍按 peer_id 过滤。
- **提示条**：`!global_map` → 全局未同步提示；`stale_self_report` → 全局视角略有滞后提示；`islands.length > 0` → 「n 个节点未与本地连通」。
- **节点过多**：> 40 个只画本机 + 一跳 + 二跳，其余折叠为「+n 个更远节点」文字。

### 7.3 时间线规格

- 卡片标题右侧：条数（`近 N 条`，最多渲染 100 行）+ 类别筛选 chips（全部 / 连接 / 节点 / 监听 / 错误 / 地址 / 其它）；选中实例后只显示该实例事件。
- 每行：`HH:MM:SS`（由 `unix_ms` 本地化）+ 类别色点 + 摘要（含 peer 徽标，可点）+ 悬停显示 `detail`。
- 错误类（`error` 字段非空的 kind，如 `ListenerAddFailed` / `ConnectionError` / `ConnectError` / `Dhcp*Conflicted` / `TunDeviceError`）红色强调；连接删除、节点移除用中性/暖色区分。
- **增量不闪烁**：记住已渲染的最大 `seq`，每轮只给 `seq > 旧最大值` 的行播放一次入场高亮；列表重排用 `seq` 作为 key。
- **联动**：选中某节点后，`peer_id` 匹配的行加「相关」样式，其余行淡化；点任意带 `peer_id` 的行会选中该节点（如果图上没有该节点，仅保留过滤状态并提示）。
- **空态/重建**：无事件显示「暂无事件（实例重启后重新记录）」；检测到同实例名但 `instance_id` 变化时在时间线顶部插一条分隔提示「实例已重启」。

### 7.4 轮询与状态

- 现有 `/api/status`、`/api/peers`、`/api/routes` 保持 2 s；新增 `/api/events` 2 s、`/api/topology` 4 s（全局拓扑本身也是 10–15 s 级刷新，无需更快）。
- `document.hidden` 时跳过轮询；恢复可见时立刻拉一次。
- 任一请求失败：保留上一次渲染，只在对应卡片角落显示「更新失败」，不清空画面。
- 现有 `loadConfig` 与保存逻辑不动；保存成功后的重建由后端 reconcile 自动续接事件。

### 7.5 约束

- 仍为单文件内嵌（`include_str!`），不加外链脚本/CSS、不走 CDN。
- 颜色/字号沿用现有深色变量风格（背景 `#0f1115`、卡片 `#161a22`、边框 `#2a2f3a`、正文 `#e6e6e6`、次级 `#8a93a6`、状态色沿用 `.ok/.idle` 并补错误红）。
- 此阶段**不拆** `shell.html / app.js / views.js`（避免与 P1 大重构互相拖累）；若后续拆分，这两个视图原样迁入 `views.js`。（2027-01-01 已按此拆分：诊断视图迁入 `views.js`，外框与渲染器为 `shell.html` / `app.js`。）

---

## 8. 测试与验收

### 8.1 单测

- **拓扑（`topology.rs` / `projection.rs`）**
  - 节点全集 = local ∪ routes ∪ peers ∪ global keys ∪ global 邻居；
  - 过期的全局本机边被剔除（新单测，修复前应失败）；实时直连（含路由未广播的活跃 conn）覆盖为本机边；
  - 孤岛判定与 `path = null`；可达节点 `path` 与 `shortest_path` 一致（含 3 跳保留中间节点、avoid_relay 绕行、未测 500 ms 占位）；
  - 全局图为空 → 退化本地视图仍含中继节点与 `next_hop`；单机只有本机；
  - `stale_self_report` 在全局本机条目与实时直连不一致时为 true；
  - 全局边去重/去自环/延迟取值规则。
- **事件（`activity.rs`）**
  - 环形上限与 `seq` 单调；`Lagged(n)` 写入 `EventsDropped`；任务关闭清理；
  - 分类函数：对 ≥15 种变体样例断言 `category / kind / peer_id / summary`；未知/兜底分支不 panic；
  - `EventView` JSON 往返（字段名、缺省省略）。
- **已有测试**：`talen` 现有 103 个测试不回归。

### 8.2 手工验收（浏览器控制台 + `tl/tlm events`）

> 拓扑与页面在 `tl` 启动后打印的 management UI 页面里验收；事件可用 `tl events [--limit N] [--json]` / `tlm events` 对照。现有 `tl peers` / `tl routes` / `tl trace` 作为对照真值，不提供拓扑命令。

1. 3 节点本地组网（例如 a↔b↔c，c 无直连 a）：页面节点、直连关系、延迟与 `tl peers` / `tl routes` 对照一致；点 c 的路径高亮顺序与现有 `tl trace <c>` 对照一致。
2. 杀掉 c：≤2 s 时间线出现连接断开/节点移除类事件；拓扑在 5–15 s 内收边（最坏走 60 s 心跳 + 中心清理）；中间态出现 `stale_self_report` 提示条。
3. 恢复 c / 制造网络中心切换：拓扑自行收敛，无残留永远不消失的边。
4. 单机启动：拓扑只有本机 + 「暂无对端」，时间线显示启动期事件。
5. 页面保存配置触发重建：时间线出现重启分隔提示且旧事件仍在；新实例的监听等事件正常进入。
6. manifest 多实例：tabs 切换后拓扑与时间线只属于该实例。
7. 断网/关掉某个端口：`ListenerAddFailed` / `ConnectionError` / `ConnectError` 以错误色出现。

### 8.3 门禁

- `cargo test -p talen --features ui --locked`
- `cargo check -p talen --no-default-features --all-targets --locked`（mini 变体：事件采集器与 `events` 命令应通过编译；证明 `topology.rs` 与 UI 接线被 `ui` 门控，`tlm` 不编译拓扑/页面；同时核对 `Cargo.lock` 无新 crate）
- `cargo check -p talen --all-targets --locked`（默认特性，`tl`）
- `cargo clippy -p talen --features ui --all-targets -- -D correctness -D suspicious`
- `cargo fmt --all -- --check`
- `query.rs` 新增 `Request::Events` 的往返测试；`cli.rs` 新增 `events --pipe/--limit/--json` 解析校验测试；`report.rs` 新增 `print_events` 表格测试。
- Windows 构建用 `CARGO_TARGET_DIR=C:/talen-target`（D 盘空间紧张）。

---

## 9. 实施顺序与提交切分

1. **采集层**：`activity.rs`（`EventLog`、分类、单测）＋ `run.rs` 接线 ＋ `query.rs` `{"op":"events"}` ＋ `cli.rs`/`report.rs` 的 `events` 子命令；`ui::serve` 挂 `/api/events`。
2. **拓扑层**：统一构图 ＋ `shortest_path` 过期边修复（先写失败单测）＋ `topology.rs` DTO ＋ `/api/topology`。
3. **页面**：诊断区布局 → SVG 渲染 → 时间线 → 联动与提示条 → 轮询/空态打磨。
4. **收尾**：同步 `docs/web-console-plan.md` 的 P1 注记（通用事件采集器 + `tl/tlm events`；拓扑与页面仅 `tl` 控制台）。**不做**：`tl topology`、`{"op":"topology"}` 查询通道、拓扑终端输出；`tlm` 不编译拓扑/页面。

已落地：以上 1–3 步与收尾文档同步在本分支完成，`cargo test -p talen --features ui --offline` 128 passed、mini `cargo check --no-default-features --all-targets --offline` 通过、`clippy -D correctness -D suspicious` 通过、`node --check` 校验页面脚本通过。

建议 3 个提交：`feat: event log collector`、`feat: topology projection and shortest_path fix`、`feat(ui): topology graph and event timeline`（可合并，但拆开便于回看）。

---

## 10. 风险与对策

| 风险 | 影响 | 对策 |
|---|---|---|
| 事件订阅依赖内核广播缓冲仅 16 条 | 下游慢时 `Lagged` 丢事件 | 采集任务只做入环（无 I/O、无锁开销大的操作）；`Lagged` 显式记录；压测观察 |
| 实例启动最初瞬间的事件可能在订阅建立前发出 | 时间线缺最开头一两条 | `run_network_instance` 返回即同步 `sync`；UI 重建后 1 s 内 reconcile 补接 |
| 全局拓扑滞后 / 中心切换期为空 | 误显示旧边或空图 | 剔除本机旧边并以实时直连为准；`stale_self_report` 与 `global_map=false` 双提示；退化为本地视图 |
| 节点多时 SVG 拥挤 | 不可读 | >40 折叠到两跳；分层径向按 peer_id 稳定排序；>100 只留表格（后续） |
| 轮询重绘导致选中/滚动/闪烁问题 | 交互体验差 | 选中态存 JS；时间线按 `seq` 增量高亮；SVG 确定性布局位置不跳 |
| 多实例时间线顺序混乱 | 先后关系错 | 进程级单调 `seq` 排序，实例字段过滤 |
| 内核升级新增/改动事件变体 | 编译失败或显示未知 | 显式 match ＋ `_` 兜底（Debug 首段）；单测覆盖代表性变体 |
| 依赖面变化 | 编译体积/时间 | 仅 tokio 补 `sync` 特性，不新增 crate，不碰内核 |

---

## 11. 需要拍板

| # | 问题 | 建议 |
|---|---|---|
| 1 | 事件时间线数据源：talen 层订阅事件总线，还是改 `talen-native` 放开 `EventJournal`？ | **订阅事件总线（零内核改动）**；可自定容量/时间/seq，不碰内核仓，不增加 feature 组合 |
| 2 | 事件环形容量 | 进程级 1024 条（每实例约百条）；超出丢最旧 |
| 3 | 拓扑布局：确定性 BFS 分层径向 vs 力导向 | **分层径向**（轮询下不跳动、可单测；力导向留作可选） |
| 4 | 是否顺手修 `shortest_path` 的过期本机直连边 | **修**：有单测复现，同时修正 `tl trace` |
| 5 | 是否同时新增 `tl topology` / `tl events` 查询通道命令 | **最终（2026-12-20）**：`events` 作为通用能力新增为 `tl/tlm` 默认查询命令（与 `peers` 同级），`Request::Events` 接入 `query.rs`；`topology` 不加，仍只走 `tl` 控制台页面 |
| 6 | 全局拓扑更新时间戳（内核未暴露） | v1 不碰内核，用 `stale_self_report` + 文案披露收敛时间；若以后要显示「缓存于 x 秒前」，再单开小改动 |
