# P2P / 打洞配置语义重构方案（草案）

| 项目 | 内容 |
|---|---|
| 文档状态 | **v0.12 语义定稿（2026-12-24：`port_mapping` 改名 `udp_port_mapping`，字段名直接带 `udp` 点明只作用于 UDP 直连；`fallback` 默认 `true`；`preconnect` 默认 `false`）** |
| 日期 | 2026-12-24 |
| 涉及范围 | TOML 配置、`common.Flags` / API `NetworkConfig` / CLI / UI 文案、`connectivity/hole_punch`、`stun`、`direct`、PeerFeatureFlag 声明 |
| 关联文档 | `docs/inband-direct-design.md` §17、`docs/windows-deployment.md`、`docs/protocol.md`、`docs/lab/inband-direct/` |

> 一句话：把现在散落在 `[flags]` 和顶层 STUN 列表里的 **14 项打洞相关配置**，收敛为一个独立的 `[p2p]` 配置段：**`mode`（角色四选一）+ `udp_method` / `tcp_method`（两个直连手段开关）+ 3 个默认即推荐的可选开关**。普通用户只写 `mode` 一行；要明确允许或禁止某种直连手段时才写手段开关。**配置面不出现任何外部 STUN 服务器地址**：地址观测统一由同网络 `mode` 含 `reflector` 的成员完成。
>
> 后续扩展：只被动接受打洞的 `passive = true`（与 `mode = "off"/"reflector"` 搭配）由 `docs/p2p-passive-plan.md` 定义；本文档仍描述主动直连模式的主体语义。
>
> **实施状态（2026-12-30）**：P1/P2 已发布；P3 清理已执行——移除 `connectivity/stun`（常驻分类器/外部 STUN/responder）、旧 UDP NAT 矩阵（`SendPunchPacket*`/`SelectPunchListener`/`get_punch_hole_method`）与 `DirectConnector`/`DirectConnectorRpc`。`stun_servers*` 仍保留 TOML 解析但已忽略并在启动时 WARN；旧 `Flags`/CLI/UI 字段暂未删除（后续可单独收口）。

---

## 0. 快速配置（普通用户只看这一节）

### 0.1 先选角色（`mode`）

| 我想做什么 | 配置 | 说明 |
|---|---|---|
| 什么都不想管，默认走中继 | **不写 `[p2p]`**（等价 `mode = "off"`） | 不开直连、不提供反射服务 |
| 我想和别的节点直连 | 两端都加 `[p2p] mode = "direct"` | 默认用 UDP 手段；网内至少还要有一台公网节点配 `mode = "reflector"`（或 `both`）；只有一端开不会直连；不需要配 `udp://` listener |
| 我是公网机器，愿意帮同网络节点测地址 | 保留 `udp://` listener，加 `[p2p] mode = "reflector"` | 必须公网可达、防火墙放行 UDP；内网/NAT 后节点不要开；TCP 观测同样由 reflector 节点提供（需公网 `tcp://` listener，见 [tcp-direct-design.md](tcp-direct-design.md)） |
| 既要直连，也愿意帮别人测地址 | `[p2p] mode = "both"` | 同时具备上面两种能力 |
| 默认：只在本机要往某对端发数据时，才主动给它打洞 | 不用写（`preconnect = false` 默认） | 本机往谁发过业务数据，才在 30 秒内为谁尝试；没发过就不打扰；别人仍可主动与我建立直连 |
| 想后台提前给所有可用邻居都打洞（预建连） | 加 `preconnect = true` | 每 5 秒扫描，为所有满足条件且未直连的对端尝试，不管有没有数据；探测与建连开销更大 |
| 不允许流量回落中继 | 加 `fallback = false` | 高级开关，慎用：直连不可用时该消息直接丢弃，不回落中继 |

### 0.2 再选直连手段（`udp_method` / `tcp_method`）

| 我想做什么 | 配置 | 说明 |
|---|---|---|
| 只要 UDP 直连（**默认，推荐**） | 不用写，或显式写 `udp_method = true` | `udp_method` 默认 `true`，`tcp_method` 默认 `false`；所以只写 `mode = "direct"` 就等于“允许 UDP 直连” |
| 还要允许 TCP 打洞 | `tcp_method = true` | 两端都要写；TCP 观测同样由同网络 `reflector` 节点提供（需公网 `tcp://` listener），**不需要也不允许配置外部 STUN** |
| 只要 TCP 打洞（UDP 出站被封的环境） | `udp_method = false` 且 `tcp_method = true` | 必须显式关掉默认的 UDP 手段；两端都要写 |

### 0.3 最短示例

```toml
# 1) 默认：不写 [p2p]，也不写任何 disable_* / inband_* / stun_servers
# 2) 想直连的节点（两端都这样写；默认就是 UDP 直连）
[p2p]
mode = "direct"

# 3) 公网反射点（中继 + 帮别人测公网 UDP 地址）
listeners = ["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"]
[p2p]
mode = "reflector"

# 4) 两者兼有
[p2p]
mode = "both"

# 5) 额外允许 TCP 打洞（可选；两端都要写）
[p2p]
mode = "direct"
tcp_method = true

# 6) 只用 TCP 打洞（关闭默认的 UDP 手段）
[p2p]
mode = "direct"
udp_method = false
tcp_method = true
```

**只写这几行。** 不要写 `stun_servers`、`tcp_stun_servers`、`disable_p2p`、`disable_udp_hole_punching`、`disable_tcp_hole_punching`、`need_p2p`、`lazy_p2p` 等旧参数；如果旧配置里已经有，按 §3.1 删除或替换（`[p2p]` 存在时旧 flags 一律被忽略）。

### 0.4 三条底线

1. **两端都要开**：`mode` 含 `direct`，并且同一种手段两边都为 `true`，否则不会用该手段直连。
2. **手段只管“直连怎么建”**：不控制 listener、中继转发、路由或反射观测；关闭某个手段不代表关闭对应协议的服务端口（§2.3 S7）。
3. **反射点必须公网可达**；`[p2p]` 里不配置任何外部服务器地址。

### 0.5 你的拓扑在新方案下

| 节点 | 角色 | 新配置 |
|---|---|---|
| A / B（公网，UDP+TCP） | 中继 + 反射点 | `[p2p] mode = "reflector"`，保留 `udp://` listener |
| C（公网，仅 TCP 接入） | 只当中转 | 不写 `[p2p]`（默认） |
| C（若愿意额外开 UDP 端口） | 也可当反射点 | 加 `udp://` listener + `[p2p] mode = "reflector"` |
| H / I / J / K（想直连） | 直连节点 | `[p2p] mode = "direct"`（默认 UDP 手段） |

K 通过 C 的 TCP 接入不影响这一配置：打洞时 K 会临时绑定检查 socket，只要能 UDP 出站到反射点即可；直连的另一端（如 H、I、J）也必须 `mode = "direct"`。

### 0.6 排查只看三件事

1. 没直连：两端 `mode` 是否都含 `direct`；UDP 手段两端是否都启用（默认启用）且网内至少有一台 `mode` 含 `reflector` 的公网节点、该节点有 `udp://` listener 且公网可达；TCP 手段两端是否都 `tcp_method = true`、当前构建与版本是否支持反射点 TCP 观测、网内是否有提供 TCP 观测的反射点（公网 `tcp://` listener）。TCP 打洞不预判 NAT 类型，失败会回落中继。
2. 启动日志里有一行 `p2p: mode=... udp_method=... tcp_method=... preconnect=... fallback=... udp_port_mapping=...`（见 §2.6），以它为准。
3. 反射点配错（如 `mode = "reflector"` 但没有可用的观测 listener）现在会**启动报错**，不再静默失效（见 §2.5）。

---

## 1. 现状盘点

### 1.1 现有相关参数（共 14 项）

**`[flags]` 内 11 项**

| 参数 | 默认 | 实际语义 | 隐藏耦合 / 坑 | 主要代码位置 |
|---|---|---|---|---|
| `inband_direct` (49) | `false` | 带内直连打洞客户端 opt-in | 未开时本地不生成任务、不启客户端、入站 RPC 全部拒绝；但会被 `disable_p2p`、`disable_udp_hole_punching` 静默吞掉 | `hole_punch/udp/{task,binding,server}.rs` |
| `inband_reflector` (50) | `false` | UDP 地址观测（反射）服务 opt-in | 无 `udp://` listener 时规范化自动清为 `false` 仅打 warn；同样会被 `disable_udp_hole_punching` 吞掉 | `instance/config.rs`、`hole_punch/udp/{server,binding}.rs` |
| `disable_p2p` (11) | `false` | “普通自动 P2P”总闸 | 广播给对端使用；被 `need_p2p` 反向豁免；foreign/attached 上下文强制 `true`；不影响反射服务 | `hole_punch/policy.rs`、`peers/peer_manager.rs`、`peers/{context,attached,foreign_network}` |
| `need_p2p` (38) | `false` | “即使你关了/lazy 了，也要主动连我”的跨节点豁免 | 让**对方的配置被本端声明覆盖**，双方配置互相影响；新 opt-in 模型下与“显式同意才打洞”冲突 | `hole_punch/policy.rs` |
| `lazy_p2p` (37) | `false` | 仅当最近有流量时才尝试 P2P | 后台任务另被对端 `need_p2p` 豁免；同时影响 `RecentTrafficTracker` 记录 | `policy.rs`、`peer_manager.rs` |
| `p2p_only` (32) | `false` | 只允许走直连发包，无直连则丢包 | 不是打洞开关，是转发约束；还会压掉 `latency_first` | `peer_manager.rs::check_p2p_only_before_send` / `send_msg_internal`；新模型映射为 `fallback = false` |
| `disable_udp_hole_punching` (13) | `false` | 关闭整个 UDP 打洞服务 | `CoreUdpHolePunchService::start()` 直接 return，**连带 `inband_direct` 客户端和 `inband_reflector` RPC 全部不生效** | `hole_punch/udp/binding.rs:418` |
| `disable_tcp_hole_punching` (34) | `false` | 关闭旧 TCP 打洞 | 只作用于依赖 TCP NAT 类型判定的旧路径；host 侧还有 `tcp-hole-punch` cargo feature 影响 | `hole_punch/tcp.rs:891`、`instance/config.rs:147` |
| `disable_sym_hole_punching` (30) | `false` | 旧 NAT 矩阵路径不对对称 NAT 尝试 | 带内直连互认后不经过 NAT 矩阵，此开关对新路径无效 | `hole_punch/udp/task.rs:92`、`udp/common.rs` |
| `disable_upnp` (40) | `false` | 关闭自动端口映射（UPnP-IGD / NAT-PMP） | 辅助直连的端口映射，本身不控制打洞；只作用于 UDP 打洞路径 | `hole_punch/udp/binding.rs`、`hole_punch/port_mapping.rs`、`native/src/common/upnp.rs` |
| `legacy_stun_responder` (48) | `false` | 恢复旧的无认证 STUN 应答 | 已默认摘除，仅过渡兼容 | `socket/udp/{layer,listener}.rs` |

**顶层配置 3 项**

| 参数 | 默认 | 实际语义 | 说明 |
|---|---|---|---|
| `stun_servers` | 空 | 外部 STUN 列表：旧 NAT 类型分类 + 公网地址观测 fallback | 与网络内反射点重复；不配时旧 NAT 类型恒 `Unknown` |
| `tcp_stun_servers` | 空 | TCP STUN 列表 | 同上，供旧 TCP 打洞用 |
| `stun_servers_v6` | 空 | IPv6 STUN 列表 | 同上 |

**不在本次范围**：`disable_relay_data`（是否替别人转发数据，属转发策略）、路由/ACL/加密相关开关。

### 1.2 问题清单

| # | 问题 | 具体表现 |
|---|---|---|
| Q1 | **命名按机制、不按用户意图** | 同一件事有肯定/否定/豁免三种表达：`inband_direct` / `disable_p2p` / `need_p2p` |
| Q2 | **冗余且不等价** | “不开打洞”可以用“什么都不配 / `disable_p2p=true` / `disable_udp_hole_punching=true`”表达，但三者副作用不同（是否影响反射、是否拒绝入站、是否影响旧节点） |
| Q3 | **跨节点隐式生效** | `need_p2p` 能覆盖对端 `disable_p2p`/`lazy_p2p`；出问题时必须同时看两端配置才能判断 |
| Q4 | **静默失效** | `mode=reflector` 无 UDP listener → 自动清掉仅 warn；`disable_udp_hole_punching=true` → `inband_direct/reflector` 全废却无报错；`disable_p2p=true` → 新开关失效 |
| Q5 | **组合爆炸** | 8 个布尔互相组合，实际有效语义不超过 6 种，普通用户无法选出正确组合 |
| Q6 | **新旧两套默认语义并存** | v0.1.15 及以前默认自动打洞；当前 main（含 §17 开关，尚未发版）默认不打洞；`stun_servers` 仍保留旧路径，文档要同时讲两套 |
| Q7 | **配置入口有缺口** | 新开关只在 `[flags]`/TOML/CLI（CLI 由 proto 元数据自动生成）可用；`api_manage.proto NetworkConfig` 没有 `inband_direct/inband_reflector` 字段，UI/配置 API 无法设置；`native/locales/app.yml` 没有中文文案 |
| Q8 | **文档分散** | 规则散在 `inband-direct-design.md` §17、`windows-deployment.md`、README、lab README，各自说一部分 |

---

## 2. 新配置语义（**本阶段评审重点**）

### 2.1 设计原则

1. **一个意图一个入口**：普通用户只面对 `[p2p]` 段，不需要知道 `[flags]` 里有哪些历史开关。
2. **角色化**：用 `mode` 枚举表达“我在 P2P 里扮演什么角色”，而不是让用户拼布尔组合。
3. **保持显式 opt-in**：默认 `mode = "off"`，不打洞、不提供反射服务（延续 2026-12-24 的决定）。
4. **错配立即报错**：不再静默降级/自动清开关；每条错误给出可直接照做的修复方法。
5. **正名、正语义**：取消否定式开关；字段名描述**行为**而不是协议名或机制名（`upnp` → `udp_port_mapping`、`lazy_p2p` → 取反为 `preconnect`、`p2p_only` → 取反为 `fallback`）；不再保留跨节点“点名”机制。
6. **旧参数只减不增**：过渡期做映射，随后删除，不在新模型里留兼容别名。

### 2.2 新配置段 `[p2p]`

```toml
[p2p]
mode = "off"             # off | direct | reflector | both（默认 "off"）
udp_method = true        # 是否允许带内 UDP 直连（默认 true；仅 mode 含 direct 时有效）
tcp_method = false       # 是否允许 TCP 打洞（默认 false；仅 mode 含 direct 时有效）
preconnect = false       # 可选；默认只在向某对端发送业务数据时才为该对端打洞；true = 后台预先给所有可用邻居打洞（旧 !lazy_p2p）
fallback = true          # 可选；直连不可用时是否允许退回中继发送。默认 true；false = 该消息直接丢弃、不回落中继（旧 !p2p_only）
udp_port_mapping = true  # 可选；允许自动 UDP 端口映射（UPnP-IGD / NAT-PMP；旧 !disable_upnp）
```

| 字段 | 类型 | 默认 | 含义 |
|---|---|---|---|
| `mode` | 枚举字符串 | `"off"` | 本节点在 P2P 里的角色：是否直连、是否提供反射服务，见 §2.4 |
| `udp_method` | bool | `true` | 是否使用**带内 UDP 直连**作为一种直连手段；`mode` 含 `direct` 时生效 |
| `tcp_method` | bool | `false` | 是否使用 **TCP 打洞**作为一种直连手段；`mode` 含 `direct` 时生效；需构建启用 `tcp-hole-punch` 且反射点 TCP 观测可用（后者待实现） |
| `preconnect` | bool | `false` | 是否在后台**预先**为所有可用对端尝试建立直连。默认 `false`：只有本机向某个对端发过业务数据包，才在 30 秒内为该对端尝试（详见下方说明）；`true`：不管有没有数据，每 5 秒扫描都为所有可用对端尝试。两种情况下别人主动发来的直连请求都正常响应 |
| `fallback` | bool | `true` | 直连不可用时是否**允许退回中继**发送。`true`（默认）：照常经中继发出，业务不断；`false`：该消息直接丢弃，不回落中继（发送侧约束，与具体手段无关；仅允许在 `mode` 含 `direct` 时显式写 `false`） |
| `udp_port_mapping` | bool | `true` | 是否允许向本地网关申请**自动 UDP 端口映射**（把公网 UDP 端口映射到本机 UDP 端口，尽力尝试 UPnP-IGD / NAT-PMP）；仅在 `mode` 含 `direct` 且 `udp_method = true` 时生效，是 UDP 直连的辅助手段而非必需条件；只用 TCP 时无效 |

**默认行为“有业务数据才主动打洞”具体指什么**（对应旧 `lazy_p2p = true` 的实现，见 `RecentTrafficTracker`）：

- **只算本机主动发往该对端的业务数据包**：发送路径（访问对端网段的机器、经隧道发给对端的数据）会记下“这个对端有需求”。握手、保活心跳、邻居发现、对端发来的入站数据都**不算**。
- **记录保留 30 秒**（`RECENT_HAVE_TRAFFIC_TTL`，覆盖 5 秒的后台扫描周期加一次直连尝试）；首次记录会立即唤醒打洞任务，不用等下一个 5 秒周期。30 秒内没有新的发送记录且仍未直连，就停止为该对端尝试，直到再次向它发数据。
- **只对单播目的对端记录**：一次发给多个对端的广播/组播不记录；已经直连的对端不记录。
- **`preconnect = true` 才恢复后台预建连**：后台任务每 5 秒扫描一次，会给**所有**满足条件且尚未直连的对端主动尝试打洞，不管有没有往它发过数据；同时忽略上面的流量记录。适合“访问很少但要求第一次就直连”的场景，代价是与你无关邻居的探测与建连开销。
- **只管主动方向**：对方主动想和你直连时，仍按 `mode` 与对应手段正常响应。

**字段命名说明（v0.11 修订）**：三个可选开关一律用“描述行为”的名字，不用协议名、不用与 `mode` 角色重名的词、不用限制性措辞：

- `preconnect`（v0.9 曾名 `only_on_traffic`，v0.8 曾名 `on_demand`）：默认行为是“有数据要发才给谁打洞”，它不该是一个要用户特意打开的开关；`only_on_traffic = true` 读起来像一条限制规则，又长又含糊。改成正向的 `preconnect`（预先建连）：**默认 `false` 就是“有数据才主动打洞”**；想后台提前给所有邻居打洞时才显式 `true`。
- `fallback`（v0.8–v0.10 曾名 `direct_only`，原 `require_direct`）：这个开关管的不是“直连怎么建”，而是**直连不通时要不要退回中继**；`direct` 一词还与 `mode = "direct"`（角色：参与直连）重词，同段里一词两义。改用 `fallback`（是否允许退回中继），默认 `true`，写 `false` 表示禁止回落、直连不可用即丢包。不用 `no_relay` 是因为它是否定式，且容易与 `disable_relay_data`（是否替别人转发）混淆。
- `udp_port_mapping`（原 `upnp`，v0.8–v0.11 曾名 `port_mapping`）：实现实际覆盖两种网关协议——UPnP-IGD 与 NAT-PMP（代码 `UdpPortMappingBackend::{Igd, NatPmp}`；PCP 仅出现在旧注释，未实现）；单一协议名既不准确也属于普通用户不认识的缩写；该功能只作用于 UDP 打洞路径，字段名带上 `udp` 后不用看文档也能知道它跟 TCP 无关。

**为什么用两个布尔而不是 `methods` 数组**：直连手段目前只有 `udp`、`tcp` 两个确定取值。布尔字段的好处：

- 每个手段有独立且合理的默认值（UDP 默认开、TCP 默认关），裸写 `mode = "direct"` 即得到推荐行为；
- TOML / CLI / API / UI 表单（布尔开关 + 独立中英文标签）天然对应，不需要处理数组顺序、去重、非法值；
- 每个手段映射一个能力位（`udp_method → PeerFeatureFlag.inband_direct`、`tcp_method → PeerFeatureFlag.tcp_direct`），配置语义与协议语义一一对应，含义一眼可见；
- 代价是将来若出现第三种直连手段需要再加一个布尔字段；当前只有两种确定取值，先按显式布尔定稿，未来新增手段时再评审是否收敛为枚举/数组（见 §6 #18）。

**`udp_method` / `tcp_method` 各取值语义**：

- `udp_method = true`（默认）：带内 UDP 直连，不依赖外部 STUN；用临时检查 socket + 同网络反射点观测公网映射 → 交换候选 → 双方同时发 UDP 探测包 → 在验证过的 UDP socket 上建会话。
- `tcp_method = true`：TCP 打洞，沿用现有 `hole_punch/tcp.rs` 的“双方同时 listen/connect”思路，**但不再用 STUN 预判 TCP NAT 类型或要求“双端非对称”**：先从同网络 `mode` 含 `reflector` 的公网成员（`tcp://` listener）观测本端映射地址，交换候选后乐观尝试同时打开，尝试时间有上限，失败回落中继（观测协议与实现另排期，见 §2.5 / §3.4）。保留它是因为在“UDP 出站被全封、只允许 TCP”的环境里它是唯一仍可能直连的手段；默认不启用，普通用户无需感知。不使用 `tcp_stun_servers` 等外部服务器配置。

### 2.3 语义规则（逐条编号，便于评审）

- **S1（总闸）**：`mode` 是唯一的“是否参与直连 / 是否提供反射服务”总闸。默认 `off`：既不主动发起，也不接受别人的直连请求，也不提供反射服务。
- **S2（手段字段只在 `mode` 含 `direct` 时可写）**：`mode` 不含 `direct` 时，配置里**显式写了** `udp_method` 或 `tcp_method`（无论 `true` 还是 `false`）都按配置错误处理（§2.5），错误信息说明“手段字段只控制直连手段，不影响 reflector 观测能力；请删除该行或把 mode 改为 direct/both”。配置写出/导出（`dump()`、API/UI 保存）在 `mode` 不含 `direct` 时不输出这两个字段，避免切换 `mode` 后留下自相矛盾的配置。
- **S3（直连至少选一种手段）**：`mode` 含 `direct` 时，`udp_method` 与 `tcp_method` 不能同时为 `false`，否则启动失败。
- **S4（默认值即推荐）**：`udp_method` 默认 `true`、`tcp_method` 默认 `false`。只写 `mode = "direct"` 表示“允许用 UDP 直连”；只想用 TCP 时必须显式 `udp_method = false` + `tcp_method = true`。
- **S5（手段并列，不互斥）**：两种手段可以只开一种，也可以同时开。同时开时两种都被允许，实现可并行尝试、先验证成功者生效；配置语义**不承诺**手段的优先顺序（需要优先级属于实现策略，不是配置契约）。
- **S6（同手段双方 opt-in）**：A 与 B 的 `mode` 都含 `direct`，且双方同一手段都为 `true` 才会尝试该手段；任一方该手段为 `false` 时，不主动向对方发起，也不接受对方通过该手段的入站请求（对应服务端 RPC 不注册/拒绝）。A 开 `tcp_method`、B 不开，不会回落到“用 UDP 试试 TCP 的地址”——两种手段彼此独立。
- **S7（手段字段不影响角色与协议栈）**：`udp_method` / `tcp_method` **只**控制 `mode` 含 `direct` 时的直连手段：
  - 不控制反射服务：reflector 的观测能力由 `mode` 含 `reflector` + 监听端口决定（有 `udp://` listener 提供 UDP 观测；公网 `tcp://` listener 提供 TCP 观测，后者待实现）；与 `udp_method` / `tcp_method` 无关（reflector-only 节点本来也不能写手段字段，见 S2）。
  - 不控制中继/转发/路由/加密，也不关闭任何 listener 或协议端口。
- **S8（辅助开关边界）**：
  - `preconnect` 只影响本端**主动发起**：默认 `false` 只在本机向该对端发过业务数据后 30 秒内主动尝试，`true` 时后台对所有可用对端尝试；入站请求由 `mode` 与对应手段决定；对两种手段一致。
  - `fallback` 是发送策略，与使用哪种手段无关；默认 `true`（回退中继）。显式写 `fallback = false` 而 `mode` 不含 `direct` 时报错（既不想回中继、又不参与建直连，只会全部丢包）。
  - `udp_port_mapping` 只在 `mode` 含 `direct` 且 `udp_method = true` 时生效；`tcp_method` 单独开启时 `udp_port_mapping` 无效（摘要打印 `udp_port_mapping=inactive`），不阻断启动。
- **S9（`off` 的入站硬门控）**：带内 `UdpHolePunchRpc` 按 `mode` + `udp_method` 注册——`off` 不注册，`reflector` 只放行 `ReflectProbe`，仅 `direct/both` 且 `udp_method = true` 时提供完整服务；`TcpHolePunchRpc` 仅在 `mode` 含 direct 且 `tcp_method = true` 时注册，否则对端收到服务不存在/被拒并回落中继。旧 `DirectConnectorRpc`（旧 STUN UDP 打洞）随外部 STUN 路径退场，不再注册。

### 2.4 四种 `mode` 的行为矩阵

| mode | 主动向别人发起直连 | 接受别人的直连请求 | 提供反射服务 | 需要自备 `udp://` listener |
|---|---|---|---|---|
| `off`（默认） | 否 | 否 | 否 | 否 |
| `direct` | 是（按 `udp_method` / `tcp_method`；默认 `preconnect=false` 仅在本机向该对端发过业务数据后 30 秒内；`preconnect=true` 时后台对所有可用对端尝试） | 是（仅已启用的手段） | 否 | 否（`udp_method` 打洞时临时绑定检查 socket） |
| `reflector` | 否 | 否 | 是（观测能力由 listener 决定） | **是**（当前版本必须；后续允许仅 `tcp://` 提供 TCP 观测） |
| `both` | 是（同 `direct`） | 是（同 `direct`） | 是（同 `reflector`） | 是（给反射服务用） |

### 2.5 校验与错误信息（fail fast）

| 条件 | 处理 |
|---|---|
| `mode` 不是 `off/direct/reflector/both` | 配置解析失败，错误信息列出 4 个合法值 |
| `mode` 不含 `direct`，但显式写了 `udp_method` 或 `tcp_method` | **启动失败**：`udp_method/tcp_method only apply to mode "direct" or "both"; remove it or change mode`（S2） |
| `mode` 含 `direct`，但 `udp_method = false` 且 `tcp_method = false` | **启动失败**：`at least one of udp_method / tcp_method must be true when mode allows direct` |
| `tcp_method = true`，但当前构建未启用 `tcp-hole-punch` 特性 | **启动失败**：提示用启用该特性的构建，或把 `tcp_method` 设为 `false`（不静默降级）。`talen` 产品构建（`tl`/`tlm`）已默认启用该特性，且 compact runtime 不再关闭 `tcp_hole_punching_enabled` |
| `[p2p]` 内出现未知字段（如 `tcp_stun_servers`、`methods`） | `P2pConfig` 开启 `deny_unknown_fields`，解析失败并提示合法字段；`tcp_stun_servers` 额外提示“地址观测由 `mode = "reflector"` 的成员提供” |
| `mode` 含 `reflector`，但 `listeners` 中既没有 `udp://` 也没有 `tcp://` | **启动失败**：`mode = "reflector" requires at least one udp:// or tcp:// listener; add one to listeners or change mode to "off"/"direct"`（取代现在的 warn + 静默清 false） |
| `fallback = false` 且 `mode` 不含 `direct` | **启动失败**：`fallback = false requires mode "direct" or "both"`（默认的 `fallback = true` 或显式写 `true` 不报错） |
| `preconnect = true` 且 `mode` 不含 `direct` | **启动失败**：`preconnect requires mode "direct" or "both"`（显式写 `preconnect = false` 不报错） |
| `[p2p]` 与旧 p2p flags（`inband_*` / `disable_p2p` / `disable_udp_hole_punching` / `disable_tcp_hole_punching` / `disable_upnp` / `lazy_p2p` / `p2p_only` / `need_p2p` / `disable_sym_hole_punching` / `legacy_stun_responder` / `stun_servers*`）同时出现 | **静默忽略旧 flags**：`[p2p]` 是唯一入口，旧字段不参与任何计算、不报错、不阻断启动（可在 debug 日志记一次被忽略的字段名） |
| 旧 flags 出现但**没有** `[p2p]` 段 | 走 §3.2 的迁移换算，保证升级过渡期旧配置仍能启动 |
| 运行期通过 API/UI 热更新配置 | 走同一归一化与校验，不能只在启动时校验（例如热更新成 reflector 但既无 `udp://` 也无 `tcp://` listener 也要拒绝） |
| `mode = "direct"` + `udp_method = true`，但没有任何 `udp://` listener | **允许**：打洞时临时绑定检查 socket（与现实现一致）；但 §0.1 的前提仍成立——网内需要至少一台 reflector，否则运行时无法测得公网地址（日志告警，不阻断启动） |
| `mode = "direct"` + `tcp_method = true`，无任何 `udp://` listener | 允许（走 TCP 手段不需要本端 UDP listener）；要求网内有提供 TCP 观测的反射点（公网 `tcp://` listener，已实现）；不读取任何外部 STUN 地址，运行期无候选时告警 |
| 反射节点内网不可达（无法自动判定） | 不阻断启动；启动日志给出提示，运行时探测失败会自动轮换下一个反射点 |

### 2.6 可观测性

启动时打印一行生效摘要（info 级），部署时以它为准：

```
p2p: mode=direct udp_method=true tcp_method=false preconnect=false fallback=true udp_port_mapping=true udp_listeners=1
```

- `mode` 不含 `direct` 时打印 `udp_method=inactive tcp_method=inactive udp_port_mapping=inactive`；`mode` 含 `direct` 但 `udp_method=false` 时 `udp_port_mapping=inactive`。
- `tcp_method=true` 时追加 ` tcp_observe=reflector`（地址观测来自网内反射点，不配置外部服务器），P1 阶段该配置会先启动失败。
- 旧配置触发映射时，紧邻打印一条：`p2p: legacy flags mapped: inband_direct=true -> mode="direct"; remove deprecated flags in the next release`。
- 没有 `[p2p]` 且没有任何旧打洞 flags 时额外打印 info：`p2p: direct is disabled by default (mode=off); add [p2p] mode = "direct"/"reflector" if you need direct connections`，提醒从 ≤ v0.1.15 升级的用户。
- 摘要输出**生效值**（不是原始字段值）；`talen status` / 管理 API 可返回同一结构（非本期必须）。

---

## 3. 兼容与迁移

### 3.1 旧 → 新处置总表

| 旧参数 | 处置 | 新对应 / 说明 |
|---|---|---|
| `flags.inband_direct` | 合并 | `mode` 含 `direct`（与 `inband_reflector` 同为 true 时 → `both`）；同时派生 `udp_method = true` |
| `flags.inband_reflector` | 合并 | `mode` 含 `reflector`（需 `udp://` listener） |
| `flags.lazy_p2p` | 改名并取反 | `preconnect = !lazy_p2p`（旧 `lazy_p2p=false` 意味着后台预建连 → `preconnect=true`；新版裸写默认 `preconnect=false`，默认行为改为“有数据才主动打洞”） |
| `flags.p2p_only` | 改名并取反 | `fallback = !p2p_only`（旧 `p2p_only=true` 只许直连 → 新 `fallback=false` 禁止回落中继；默认 `fallback=true`） |
| `flags.disable_upnp` | 改名并正名 | `udp_port_mapping = !disable_upnp` |
| `flags.disable_p2p` | **废弃/删除** | 默认 `mode = "off"` 已表达“不参与自动 P2P”；需要直连就显式 `mode = "direct"` |
| `flags.disable_udp_hole_punching` | **废弃/删除** | 由 `mode` 控制；不再需要单独的“一刀切”开关 |
| `flags.disable_tcp_hole_punching` | 合并为手段开关 | `tcp_method = false`；不再保留独立布尔字段。TCP 打洞作为 `tcp_method` 继续存在并可显式启用（见 §2.2） |
| `flags.disable_sym_hole_punching` | **废弃/删除** | 仅旧 NAT 矩阵 UDP 路径使用；带内 UDP 不经过该路径，新的 TCP 手段也改为乐观尝试、不再预判对称性，退场后无效果 |
| `flags.need_p2p` | **废弃/删除** | 显式 opt-in 模型下由双方 `mode`/手段决定；`preconnect` 只影响本端主动发起，入站仍响应。收到旧节点的 `need_p2p` 不再越过本端 `mode` |
| `flags.legacy_stun_responder` | **废弃/删除** | 旧无认证 STUN 应答，随旧 STUN 路径退场，不进入新配置面 |
| `stun_servers` / `stun_servers_v6` | **废弃/删除** | UDP 公网地址观测改由 `mode = "reflector"` 的同网络成员提供；过渡期仅保留解析供 NAT 分类/展示，清理阶段删除 |
| `tcp_stun_servers` | **废弃/删除（不进入 `[p2p]`）** | 外部 STUN 与“同网络反射点观测、不把公网地址泄露给第三方”的方向冲突；旧配置（无 `[p2p]`）迁移期仍按旧路径读取，新 `[p2p]` 不接受该字段；TCP 观测改由同网络反射点提供（P2 实现） |
| `flags.disable_relay_data` | 保留原样 | 不属于打洞/直连语义，不在本方案内改名或删除 |

**取舍说明**：

- **TCP 打洞保留为一等语义**：`tcp_method` 是长期稳定的配置项。即使当前默认不用，纯 TCP 出站网络里它是唯一仍可能直连的手段；把手段建模进 `[p2p]`，以后启用或调整只动开关，不会另造一堆零散参数。**但 TCP 的地址观测必须与 UDP 一样来自同网络反射点，不能重新引入 `tcp_stun_servers` 这类外部服务器字段**。
- **旧 `DirectConnector`（依赖外部 STUN 的旧 UDP 打洞）与 legacy STUN 应答退场**：它们的能力已被带内 UDP 直连覆盖，且与新方案“同网络反射点观测、不依赖外部 STUN”的方向冲突。
- **旧 p2p flags 处理**：出现 `[p2p]` 段时，旧 flags 一律静默忽略；没有 `[p2p]` 段时才走 §3.2 的临时换算。

### 3.2 未写 `[p2p]` 时的旧配置等价换算（迁移期）

仅当配置里**没有** `[p2p]` 段时，归一化按下面公式从旧 flags 推导有效策略。这套换算只保证“按当前 main 的 `inband_*` 开关写的配置”行为等价，**不能**让已发布的 ≤ v0.1.15 配置保持原行为（见下文）。

```
has_udp_listener = listeners 中存在 scheme == "udp"
udp_punch_ok     = inband_direct && !disable_p2p && !disable_udp_hole_punching
reflect_ok       = inband_reflector && has_udp_listener && !disable_udp_hole_punching
mode             = udp_punch_ok && reflect_ok ? "both"
                 : udp_punch_ok               ? "direct"
                 : reflect_ok                 ? "reflector"
                 :                              "off"
udp_method       = mode 含 direct          // 旧 direct 派生已隐含 inband_direct && !disable_p2p && !disable_udp_hole_punching
tcp_method       = mode 含 direct && !disable_p2p && !disable_tcp_hole_punching
                   且构建支持 tcp-hole-punch  // 否则为 false；mode 含 direct 时因条件不满足而丢弃则 warn
preconnect       = mode 含 direct && !lazy_p2p     // 否则置 false（不 warn，旧 lazy_p2p 默认值就是 false）
fallback         = !(mode 含 direct && p2p_only)   // 默认 true；mode 不含 direct 时恒 true（p2p_only=true 丢弃并 warn）
udp_port_mapping = !disable_upnp
```

**兼容性说明（需写入 release note）**：

- **≤ v0.1.15 升级**：这些已发布版本的配置里没有 `inband_direct` / `inband_reflector`（v0.1.15 是自动打洞），按上式会全部得到 `mode = "off"`、`udp_method`/`tcp_method` 均不生效（`tcp_method` 丢弃并 warn）。这是“默认关闭、显式开启”的有意变化，不是行为不变；升级后用户需手动加 `[p2p]`。启动日志对“既没有 `[p2p]` 也没有任何旧打洞 flags”的配置打印提示（§2.6）。
- **`lazy_p2p` / `p2p_only` 单独出现**：旧配置可能只有这两个开关而没有 `inband_direct`。`lazy_p2p` 默认 `false` 会按 `preconnect = !lazy_p2p` 派生出 `preconnect = true`，但 `mode` 若为 `off`（没有 `inband_direct`）就直接置 `false`、不 warn（否则每台旧配置都会刷告警）。`p2p_only = true` 在 `mode` 含 direct 时映射为 `fallback = false`；若 `mode` 不含 `direct` 则重置为默认 `fallback = true` 并丢弃 `p2p_only`、warn，避免触发 §2.5 的启动错误、导致旧配置升级后直接起不来。
- **旧 `inband_reflector=true` 但没有 `udp://` listener**：旧行为是 warn 后清掉；派生映射按 `reflect_ok=false` 降级并 warn。**启动失败只针对显式 `[p2p]` 里声明了 reflector 的情况**，与 §2.5 一致。
- **TCP 手段的迁移**：旧配置如果同时开启 `inband_direct` 与旧 TCP 打洞（`!disable_p2p && !disable_tcp_hole_punching`），会派生 `mode="direct", udp_method=true, tcp_method=true`；如果只有旧 TCP 打洞、没有 `inband_direct`，`mode` 派生为 `off`，`tcp_method` 不保留并 warn（与“≤ v0.1.15 默认关闭”一致）。显式写了 `[p2p]` 时旧 flags 被忽略，不走本公式。
- **旧 `tcp_stun_servers` / `stun_servers` 的过渡行为**：没有 `[p2p]` 的旧配置若换算得到 `tcp_method = true`，迁移期为保持旧行为，仍由旧顶层 `tcp_stun_servers`（未设时回落到旧 `stun_servers`）提供 TCP 观测；它**不会**被复制进 `[p2p]`，显式写了 `[p2p]` 的节点不读取任何外部 STUN。待反射点 TCP 观测实现（P2）后，旧顶层字段对 TCP 打洞也不再必需，P3 一并删除。
- **`DirectConnector` / legacy STUN / `disable_sym_hole_punching` / `legacy_stun_responder`**：不再被新路径读取；无 `[p2p]` 时按上式产出策略，`stun_servers*` 仅留 NAT 分类/展示解析。
- **`inband_direct=true` 且 `disable_p2p=true`**：旧行为下本地不生成任务、但仍可能响应别人入站；新映射为 `mode = "off"`，入站也拒绝，与“关闭 P2P”的字面意图一致。

### 3.3 混合版本与协议位

内部由新策略派生现有线缆字段，不改 `peer_rpc.proto` 消息结构；仅在 `common.proto` 的 `PeerFeatureFlag` 增加一个 `tcp_direct` (17) 位（旧节点忽略未知字段，向后兼容）：

| `PeerFeatureFlag` 位 | 新策略下的取值 |
|---|---|
| `support_inband_direct` (14) | 普通成员恒 `true`；foreign 上下文恒 `false` |
| `inband_direct` (15) | `mode` 含 `direct` 且 `udp_method = true` |
| `inband_reflector` (16) | `mode` 含 `reflector` 且有 `udp://` listener |
| `tcp_direct` (17，新增) | `mode` 含 `direct` 且 `tcp_method = true`；foreign 上下文恒 `false` |
| `disable_p2p` (10，给旧版看) | `!mode.contains(direct)` |
| `need_p2p` (9，给旧版看) | 恒 `false`（新版不再点名别人） |

- 新 ↔ 新：按 `mode` / 手段派生位互通；UDP 需双方位 15 同真，TCP 需双方位 17 同真。
- 新 ↔ ≤ v0.1.15：旧节点没有 `inband_direct`(15)/`tcp_direct`(17) 位。新代码会把“有 14 位但无 15 位”判为未 opt-in，因此**不会主动向旧节点发起 UDP 带内直连**；但 v0.1.15 会按自动打洞主动向本节点发起，我方 `mode` 含 `direct` 且 `udp_method = true` 时响应并参与，否则拒绝。旧节点的 `need_p2p` 不再视为越过本端 `mode` 的许可；旧节点的 `disable_p2p=true` 在适配层折算为“不参与直连”。
- 新节点若只做 reflector（`mode = "reflector"`），派生给旧版看的 `disable_p2p=true` 会让旧版不把它当打洞目标；其反射能力仍按旧版自身候选逻辑决定。
- **旧节点与 TCP 手段**：旧节点没有 `tcp_direct`(17) 位，新节点无法确认其显式同意，因此不主动向旧节点发起 TCP 打洞；旧节点主动发起时，若我方 `mode` 含 direct 且 `tcp_method = true`（且反射点 TCP 观测可用、旧节点未禁用 TCP 打洞），则按 TCP 打洞路径响应；否则 `TcpHolePunchRpc` 未注册，对端得到服务不存在并回落中继。
- **旧 `DirectConnector` / legacy STUN 打洞**：已退场，对应 RPC 不注册，旧节点调用会收到“服务不存在”/超时并回落中继，不会误判直连成功。

### 3.4 废弃与删除节奏

| 阶段 | 内容 | 兼容性 |
|---|---|---|
| **P1（语义定稿后的首次实现）** | 新增 `[p2p]`（`mode`、`udp_method`、`tcp_method`、3 个辅助开关，**不含 `tcp_stun_servers`**）、校验、启动摘要、映射层、单测；CLI 对应 `--p2p-*` 参数；行为调用点切到 `P2pPolicy`：UDP 打洞按 `udp_method` 门控，`UdpHolePunchRpc` 按 `mode + udp_method` 注册；`tcp_method` 为保留值，显式 `true` 且观测未实现时启动失败（不静默降级）；`DirectConnector`、旧 NAT 矩阵 UDP 打洞任务、legacy STUN responder 退场；旧 flags 有 `[p2p]` 时静默忽略、无 `[p2p]` 时按 §3.2 换算（旧配置含 TCP 时继续用旧顶层 STUN 过渡）；文档、lab 配置、e2e 脚本切到新写法 | 旧 flags（无 `[p2p]`）经换算继续可用；≤ v0.1.15 配置按 §3.2 变为默认关闭；旧 `DirectConnector`/legacy STUN 不再提供（回落中继）；新 `[p2p]` 的 `tcp_method = true` 待 P2 开放 |
| **P2（下一版本）** | 实现**反射点 TCP 观测**（同网络 `mode` 含 reflector 的公网 `tcp://` listener 观测连接源地址并返回映射；不做 NAT 类型预判定，双端乐观同时打开、超时回退中继），开放 `tcp_method = true`；`api_manage.proto NetworkConfig` 增加 `[p2p]` 字段与 `api_input` 双向映射；`app.yml` 补中英文文案；UI 配置页展示 `[p2p]`、旧字段折叠标灰 | 旧 flags 仍接受但只出现在“已废弃”区；`[p2p]` 不含任何外部 STUN 字段 |
| **P3（1–2 个 minor 后）** | 从 `Flags` / TOML / API / CLI / UI 删除旧字段（proto 字段号 `reserved`，不复用）；删除 `DirectConnector`、旧 NAT 矩阵、旧 UDP 打洞任务分支、`stun_servers*` / `tcp_stun_servers` 解析、`legacy_stun_responder` 等死代码（以届时评估为准）；**保留 `hole_punch/tcp.rs` 作为 `tcp_method` 的实现（观测来源改为反射点）** | 旧配置中这些字段按 release note 迁移；`[p2p]` 成为唯一入口 |
| 始终保留 | `[p2p]` 字段（`mode`、`udp_method`、`tcp_method` 及其余开关）、`PeerFeatureFlag` 14/15/16/17 位、`TLD1`/`TLP1` 协议、TCP 打洞（`tcp_method`，经反射点观测）、反射服务仅同网络成员可见（含 UDP，P2 起含 TCP 观测） | — |

---

## 4. 实现影响面（语义已定，实现阶段再细化）

> 本节列出影响面与初步模型，便于估算改动范围；语义已定稿（§2、§6.1），具体实现细节与 PR 拆分在开发前再细化。

### 4.1 内部模型

```rust
pub enum P2pMode { Off, Direct, Reflector, Both }

impl P2pMode {
    pub fn allows_direct(self) -> bool { matches!(self, Self::Direct | Self::Both) }
    pub fn serves_reflector(self) -> bool { matches!(self, Self::Reflector | Self::Both) }
}

pub struct P2pPolicy {
    pub mode: P2pMode,
    pub udp_method: bool,      // 生效值；mode 不含 direct 时恒 false
    pub tcp_method: bool,      // 生效值；mode 不含 direct 时恒 false
    pub preconnect: bool,      // true = 后台预先对所有可用对端建连；false（默认）= 有业务数据才主动打洞
    pub fallback: bool,        // true（默认）= 直连不可用时允许退回中继；false = 直连不可用即丢包
    pub udp_port_mapping: bool,
}

impl P2pPolicy {
    pub fn allows_udp(&self) -> bool { self.mode.allows_direct() && self.udp_method }
    pub fn allows_tcp(&self) -> bool { self.mode.allows_direct() && self.tcp_method }
}
```

- `P2pPolicy` 存**生效值**；S2 要求的“显式是否写了手段字段”在解析层用 `Option<bool>` 判定，归一化完成后不再保留“是否显式”的信息。
- `config::P2pPolicyFlags` 的 8 个布尔（`disable_udp_hole_punching`、`disable_sym_hole_punching`、`disable_upnp`、`lazy_p2p`、`disable_p2p`、`need_p2p`、`inband_direct`、`inband_reflector`）由 `P2pPolicy` 取代。

### 4.2 影响面清单

| 层 | 改动 |
|---|---|
| `config/toml.rs` | `Config` 增加 `p2p: Option<P2pConfig>`（`mode` 字符串枚举、`udp_method: Option<bool>`、`tcp_method: Option<bool>`、`preconnect` / `fallback` / `udp_port_mapping: Option<bool>`，**无 `tcp_stun_servers`**）；`P2pConfig` 加 `#[serde(deny_unknown_fields)]`；`dump()` 仅在字段偏离默认时输出，但显式 `mode="off"` 也要保留，`mode` 不含 direct 时不输出手段字段（S2）；旧 flags 字段保留为 deprecated 解析 |
| `instance/config.rs` | 归一化：`[p2p]` 存在时旧 flags 静默忽略；无 `[p2p]` 时按 §3.2 换算；执行 §2.5 校验并返回启动错误；生成 §2.6 启动摘要；替换现有 `inband_reflector` 静默清除逻辑；热更新复用同一入口 |
| `config/mod.rs`、`peers/{context,peer_manager,attached,foreign_network}` | 用 `P2pPolicy` 替代 `P2pPolicyFlags` 与零散 flags 读取；`PeerRuntimeSnapshot` 增补策略字段；`PeerPacketPolicy.p2p_only` 改 `fallback`（取反语义：`p2p_only == !fallback`；发送检查为“无直连且 `!fallback` 则丢包”）；foreign/attached 上下文强制 `Off`；feature 位按 §3.3 派生 |
| `connectivity/hole_punch/{policy,udp,tcp,direct}`、`peer_adapters.rs`、`instance/mod.rs` | 调用点改读 `allows_udp()` / `allows_tcp()` / `serves_reflector()` / `preconnect` / `fallback` / `udp_port_mapping`；`udp` 与 `tcp` 分别按对应手段门控与注册 RPC；`DirectConnector`、旧 NAT 矩阵任务、legacy STUN responder 退场；不再有第二层布尔拦截 |
| `proto/common.proto` | P1：`PeerFeatureFlag` 增加 `bool tcp_direct = 17;`；旧 `Flags` 字段保留为 deprecated，P3 删除时标 `reserved` |
| `native/src/core.rs`（CLI） | 增加 `--p2p-mode`、`--p2p-udp-method`、`--p2p-tcp-method`、`--p2p-preconnect`、`--p2p-fallback`、`--no-p2p-udp-port-mapping`（名称以 CLI 规范为准），与配置层走同一归一化入口；旧 `--inband-*` 等参数保留但被 `--p2p-*` 覆盖 |
| `proto/api_manage.proto` + `api_input.rs` + `app.yml`（P2） | `NetworkConfig` 增加 `p2p_mode`、`p2p_udp_method`、`p2p_tcp_method`、`p2p_preconnect`、`p2p_fallback`、`p2p_udp_port_mapping`；`FORM_MANAGED_TOML_FIELDS` 与合并逻辑纳入 `p2p`；补中英文文案；`web_client.rs` 等配置副本同步 |
| 文档 | 新增面向用户的 `docs/p2p-configuration.md`（§0 展开版）；`docs/inband-direct-design.md` §17 标注“已被配置重构取代”；`docs/windows-deployment.md`、README、`docs/lab/inband-direct/{README,r,a,b}.toml`、`e2e.sh` 切到 `[p2p]` |

### 4.3 建议 PR 拆分

1. **PR1（配置模型 + 行为收敛 + CLI）**：`P2pPolicy`/`P2pMode` + `[p2p]` 解析 + 校验 + 启动摘要 + 旧 flags 映射/忽略 + 行为调用点改读 `P2pPolicy` + CLI 参数 + 单测。配置层与行为层必须同版本落地，否则 `[p2p]` 写了不生效。
2. **PR2（API/UI/文案 + 反射点 TCP 观测）**：`NetworkConfig` / `api_input`（含 `FORM_MANAGED_TOML_FIELDS`）、`app.yml` 文案、UI 表单、配置副本；反射点 TCP 观测实现并开放 `tcp_method = true`。
3. **PR3（文档与用例）**：新用户指南、旧文档标注、lab/e2e 配置迁移并重跑三场景。
4. **后续 PR（P3）**：删除废弃字段与死代码（单独评审）；保留 `hole_punch/tcp.rs` 作为 `tcp_method` 实现。

---

## 5. 验证计划（随实现细化）

**单元测试**

- 配置解析：4 种 `mode`、非法 `mode` 报错文案；`mode` 不含 `direct` 时显式 `udp_method`/`tcp_method`（含 `false`）报错；`mode` 含 `direct` 且两手段均 `false` 报错；`tcp_method = true` 在构建无 `tcp-hole-punch` 特性或 P1 观测未实现时明确报错；`[p2p] tcp_stun_servers` / `methods` 作为未知字段报错；`mode = "direct"` 裸写得到 `udp_method=true, tcp_method=false`；`mode = "direct", udp_method=false, tcp_method=true` 得到仅 TCP；`fallback/preconnect` 与 `off/reflector` 组合报错（`fallback=true` 或 `preconnect=false` 不报错）；`reflector/both` 无 `udp://` listener 报错；`[p2p]` 与旧 p2p flags 并存不报错且旧值不生效；`dump()` 往返（含显式 `mode="off"`、`mode` 不含 direct 时不输出手段字段）。
- 迁移：旧 `lazy_p2p=true` / `p2p_only=true` 但无 `inband_direct` 时不报错、丢弃并 warn；≤ v0.1.15 风格配置映射为 `mode="off"` 且 `tcp_method` 丢弃并 warn；`inband_reflector=true` 无 listener 走旧映射只 warn 不失败，显式 `[p2p]` 才失败；旧 `inband_direct + 旧 TCP 打洞` 派生 `udp_method=true, tcp_method=true`；旧顶层 `tcp_stun_servers` 仅对无 `[p2p]` 的旧配置在 `tcp_method=true` 时继续生效；热更新校验。
- 等价性：对“旧 flags（无 `[p2p]`）”的典型组合（`inband_direct` × `inband_reflector` × `disable_p2p` × `disable_udp_hole_punching` × `disable_tcp_hole_punching` × `lazy_p2p` × `p2p_only` × `disable_upnp`）逐项断言换算后的 `P2pPolicy` 与 §3.2 一致。
- 行为：UDP 任务生成按 `allows_udp()`（off / 仅 reflector / `udp_method=false` 不生成；对端未 opt-in 跳过；旧 NAT 矩阵与 `SendPunchPacket*` 任务不再生成）；`tcp_method=true` 在 P1 快速失败，P2 起按 `allows_tcp()` 门控；`UdpHolePunchRpc` / `TcpHolePunchRpc` 注册矩阵；`DirectConnectorRpc` 不注册、legacy STUN responder 不响应；`preconnect=false`（默认）时无业务数据不生成任务、有发送记录才生成；`preconnect=true` 时后台为所有候选生成；`preconnect` 下入站候选交换仍成功；feature 位 14/15/16/17 派生与旧对端折算。
- 现有回归：`cargo test -p talen-core --lib`、`cargo test -p talen --features ui` 全绿。

**端到端**

- 更新 `docs/lab/inband-direct/{r,a,b}.toml` 与 `e2e.sh` 生成配置：R 用 `mode="reflector"`，A/B 用 `mode="direct"`（默认 UDP 手段），移除旧 STUN/旧打洞参数；`inband-direct-e2e` 三场景（cone-cone / cone-sym / sym-sym）在 `DirectConnector`、旧 NAT 矩阵退场后结果与现在一致（证明带内 UDP 直连不依赖旧路径）。
- TCP 打洞冒烟（`tcp_method=true`）在 P2 反射点 TCP 观测实现后再补；P1 仅验证显式 `tcp_method=true` 会快速失败并给出清晰错误。
- 新增一个 `both` 节点配置冒烟（配置解析 + 启动摘要断言）。

**手工演练**

- 核对摘要行；`mode="reflector"` 删掉 `udp://` listener 报错并给修复提示；`mode="direct" udp_method=false tcp_method=false` 报错；`mode="reflector" udp_method=false` 报错并提示手段字段不影响观测；`tcp_method=true` 在 P1 快速失败；`[p2p]` 写 `tcp_stun_servers` 解析失败；`[p2p]` 与旧 flags 并存时旧 flags 被忽略；v0.1.15 风格配置默认 `off` 并打印迁移提示。

---

## 6. 已定决策与剩余风险

> 原 18 项待评审点已由 AI 自行分析拍板并全部关闭，不再有待拍板项；本节只记录结论、理由与已接受的剩余风险。

### 6.1 已定决策

| # | 议题 | 结论 | 理由 |
|---|---|---|---|
| 1 | 配置形态 | 独立 `[p2p]` 段；`mode` 四选一 + `udp_method` / `tcp_method` 两个布尔 + 3 个辅助开关 | 普通用户只看 `[p2p]`；当前只有两种手段，布尔比数组更直观，也一一对应能力位；未来出现第三种手段再评审是否改枚举/数组 |
| 2 | 命名与默认 | `mode = off / direct / reflector / both`，默认 `off`；UI 分别显示“关闭/直连/反射/两者”；`udp_method` 默认 `true`、`tcp_method` 默认 `false` | 显式 opt-in；裸写 `mode = "direct"` 即得到推荐的 UDP 直连，TCP 需显式开启 |
| 3 | 手段与角色边界 | 手段只控制直连方式；反射观测只由 `mode` 含 `reflector` + listener（`udp://` / `tcp://`）决定；手段不关 listener/中继/转发 | 避免恢复“一个开关管多件事”的旧耦合；reflector-only 节点禁止写手段字段 |
| 4 | 组合与入站 | 两种手段并列不互斥、不承诺优先顺序；同手段双方 opt-in；`preconnect` 只管本端主动发起（默认 false = 有业务数据才打洞，true = 后台预建连）；`fallback` 与手段无关（默认 true，回退中继；false 则直连不通即丢包）；`udp_port_mapping` 仅 `udp_method=true` 生效；`off` 对 `UdpHolePunchRpc` / `TcpHolePunchRpc` 硬门控 | 语义可判定、两端对称、失败不靠对端“点名”豁免 |
| 5 | TCP 打洞定位 | 保留为 `tcp_method`，默认关；纯 TCP 出站环境唯一可能直连的手段；`DirectConnector`、旧 NAT 矩阵 UDP 打洞、legacy STUN responder 退场，P3 删代码；`stun_servers*` / `tcp_stun_servers` 不进 `[p2p]` | 保留窄场景价值又不让普通用户感知；外部 STUN 与“同网络观测、地址不外泄”冲突 |
| 6 | TCP 观测与 NAT 判定 | 由同网络 `reflector` 的公网 `tcp://` listener 观测映射；**取消 TCP NAT 类型预判门槛**，拿观测地址后乐观尝试同时打开、设定时长上限、失败回落中继；P1 写 `tcp_method=true` 启动快速失败 | 单反射点即可工作，不需要多台 reflector 或复刻 STUN NAT 分类；代价是成功率不保证，但对默认关闭的窄场景可接受 |
| 7 | 错误处理 | 错配一律启动失败并给修复提示（模式非法、`mode` 无 direct 却写手段、两手段均 false、reflector 无观测 listener、`fallback=false/preconnect=true` 与 mode 冲突、`[p2p]` 未知字段）；网内无 reflector 不阻断启动，仅运行时告警 | 启动能查出的错误绝不静默；网内其他节点状态无法在启动时判定 |
| 8 | 旧配置兼容 | 无 `[p2p]` 走 §3.2 换算；有 `[p2p]` 时旧 p2p flags 静默忽略（用户已拍板）；≤ v0.1.15 默认 `off` 并打印提示；P3 删除旧字段后，配置文件里残留旧字段按未知字段报错并提示迁移 | 旧配置平滑过渡但只有 `[p2p]` 一个入口；不把旧默认自动沿用，避免再次出现“配了不知道有没有生效” |

### 6.2 剩余风险与约束（已接受，不阻塞定稿）

| # | 风险 | 影响 | 应对 |
|---|---|---|---|
| R1 | 反射点误开在内网或防火墙未放行 UDP | 探测失败、候选轮换浪费少量时间 | 文档注明公网前提；启动提示；运行时探测失败自动轮换下一候选 |
| R2 | 网内没有 reflector 时 `direct` + `udp_method` 不会成功 | 实际回落到中继 | 允许启动；无候选时日志告警；e2e/文档按“至少一台反射点”演示 |
| R3 | TCP 乐观打洞在对称 NAT / 严格防火墙下成功率不保证 | 浪费有限的尝试时间后回落中继 | 尝试时间上限 + 失败退避；`tcp_method` 默认关闭，仅窄场景启用 |
| R4 | 混合版本与旧路径退场 | 旧节点发来的旧直连 RPC 得到“服务不存在”/超时并回落中继；旧节点 `need_p2p` 不再越过本端 `mode` | 写入 release note；保留 `PeerFeatureFlag` 14/15/16/17 派生与旧位折算，§3.3 为验收依据 |
| R5 | ≤ v0.1.15 升级后默认不打洞 | 升级用户不配置就不直连 | 启动 info 提示 + release note，属显式 opt-in 的有意变化 |

---

## 7. 附录：与现有文档的关系

- `docs/inband-direct-design.md` §17 记录的是**当前**两个开关（`inband_direct` / `inband_reflector`）的行为契约；本方案通过后，§17 保留为历史记录，并在开头加一句“已被 `docs/p2p-config-redesign.md` 取代（待实施）”。
- 实现完成后，用户只需要看 `docs/p2p-configuration.md`（≤ 1 页）和启动日志摘要；设计细节仍留在 `docs/inband-direct-design.md`。

---

## 8. 修订摘要（历史）

| 版本 | 要点 |
|---|---|
| v0.2 | 复审初稿：修正迁移承诺（≤ v0.1.15 默认 `off` 并提示）；`lazy_p2p`/`p2p_only` 单独出现时丢弃并 warn；并存旧 flags 改为启动报错；补 `off` 服务端硬门控、`PeerPacketPolicy`、`attached/foreign` 强制 `Off`、`FORM_MANAGED_TOML_FIELDS`、显式 `mode="off"` 保留、同版本落地原则 |
| v0.3（已被取代） | 曾拍板路线 B（旧 TCP 打洞冻结退场），随后被 v0.4 否决 |
| v0.4 | 用户明确：TCP 打洞不删，语义一次定好；旧 p2p flags 并存静默忽略；引入 `methods` 数组与 `tcp_stun_servers`、`PeerFeatureFlag.tcp_direct`(17) |
| v0.5（已被取代） | 复审 `tcp_stun_servers`：`DEFAULT_TCP_STUN_SERVERS` 等内建默认早已为空，放回 `[p2p]` 会造成静默失效；移出 `[p2p]`，TCP 观测改由同网络反射点提供（P2 实现）；P1 显式选择 `tcp` 快速失败；增加 #15/#16 待评审点 |
| v0.6 | 用户意见：直连手段只有 `udp`、`tcp` 两个值，拆成 `udp_method` / `tcp_method` 两个布尔；先定配置语义，再谈实现。重写 §0/§2 为语义评审稿：明确 S1–S9 语义规则、更新校验与摘要、迁移公式与 feature 位派生改为布尔、实现影响面标为待细化、待评审点更新并新增 #17/#18 |
| **v0.7（语义定稿）** | 用户要求自行处理待评审点并重新审核优化。关闭全部 18 项待评审点：独立 `[p2p]`、`mode` 四选一、`udp_method=true/tcp_method=false`、手段与反射观测解耦、并列不互斥；TCP 观测由同网络 reflector `tcp://` listener 提供且**取消 TCP NAT 类型预判门槛**（乐观尝试、超时回退中继）；P3 残留旧字段报错提示迁移；§6 改为“已定决策 + 已接受风险（R1–R5）”，不再有待拍板项；同步修正 §0.6、§2.2、§3.1、§3.4、§4 中关于 TCP NAT 门槛与“待评审”的表述 |
| **v0.8** | 用户反馈三个可选开关命名奇怪。改名：`on_demand` → `only_on_traffic`、`require_direct` → `direct_only`、`upnp` → `port_mapping`，并补充命名理由（不用协议名、不与 `mode` 角色重名、不用含糊的“按需”）；CLI/API/`P2pPolicy` 字段名、摘要日志、校验文案同步 |
| **v0.9** | 用户追问“本机有实际流量”怎么理解。按 `RecentTrafficTracker` 实现把判据写具体：仅本机主动发往该对端的业务数据包算（握手/保活/发现/入站不算）、记录 30 秒（覆盖 5 秒扫描周期与一次尝试）、单播才记录、入站不受影响；§0.1 / §2.2 字段表与配置注释 / §2.3 S8 / §2.4 矩阵同步。字段名不变 |
| **v0.10（当前）** | 用户意见：默认就该是“有数据才主动打洞”，且 `only_on_traffic` 名字差。取消 `only_on_traffic`，改为正向字段 `preconnect`（默认 `false` = 有业务数据才打洞；`true` = 后台预先为所有可用对端建连）；旧 `lazy_p2p` 迁移改为 `preconnect = !lazy_p2p`（`mode` 不含 direct 时直接置 false 不 warn）；同步 §0.1 快速配置（新增“预建连”一行）、§2.2 字段表/说明/命名理由、§2.3 S8、§2.4 矩阵、§2.5 校验、§2.6 摘要、§3.1/§3.2 迁移、§4 结构体与 CLI/API 字段、§5/§6 与修订表 |
| **v0.11** | 用户意见：`direct_only` 的 `direct` 与 `mode = "direct"` 重词，且它管的是“直连不通是否退回中继”。改名 `direct_only` → `fallback`（是否允许退回中继，默认 `true`；`fallback = false` 即禁止回落、直连不可用丢包）；迁移改为 `fallback = !p2p_only`；校验改为仅 `fallback = false` 且 `mode` 不含 direct 报错；`PeerPacketPolicy`/CLI/API 字段同步。另据代码核实 `port_mapping` 实现只有 UPnP-IGD 与 NAT-PMP 两个后端（无 PCP），文档表述与命名理由同步修正 |
| **v0.12（当前）** | 用户反馈 `port_mapping` 难以理解，且该功能只作用于 UDP 路径，要求名字带 `udp`。改名 `port_mapping` → `udp_port_mapping`；字段表/说明/命名理由/S8/摘要/迁移公式/结构体/CLI(`--no-p2p-udp-port-mapping`)/API(`p2p_udp_port_mapping`)/决策表/修订表同步 |
