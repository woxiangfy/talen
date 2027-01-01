# P2P / 直连配置（`[p2p]`）

本文是面向用户的配置说明；设计细节与迁移规则见 `docs/p2p-config-redesign.md`。

> **旧 STUN 配置已废弃**：常驻 NAT 分类器与外部 STUN 查询已移除。TOML 里残留的 `stun_servers` / `tcp_stun_servers` / `stun_servers_v6` 仍可解析但不生效（启动时 WARN 一次），公网地址观测统一由同网络 `mode = "reflector"` 成员的带内探测提供。旧版打洞信令（`SelectPunchListener`、`SendPunchPacket*`、`DirectConnectorRpc`）已从协议与代码中删除；全网升级到清理后版本前，新旧节点直连会失败并自动回落中继。

## 1. 先选角色（`mode`）

| 我想做什么 | 配置 |
|---|---|
| 默认走中继，不参与直连也不提供反射服务 | **不写 `[p2p]`**（等价 `mode = "off"`） |
| 和别的节点直连（双方都要写） | `[p2p] mode = "direct"` |
| 公网节点，帮同网络节点观测地址（UDP 观测需保留 `udp://` listener；TCP 观测需保留 `tcp://` listener） | `[p2p] mode = "reflector"` |
| 既直连也帮别人观测地址 | `[p2p] mode = "both"` |
| 只被动接受别人来打洞，自己不主动发起（如公网节点） | `[p2p] mode = "off"` + `passive = true` |

想直连时，网内至少还要有一台公网节点配 `mode = "reflector"`（或 `both`），并且该节点有与所用直连手段对应的观测 listener：UDP 直连需要可达的 `udp://` listener 并放行 UDP，TCP 直连需要可达的 `tcp://` listener 并放行 TCP（只配 `tcp://` listener 的反射点只提供 TCP 观测，不会广播 UDP 反射能力）。只开一端不会直连。

`passive = true` 只关闭主动发起，不关闭接受：本节点不会启动后台打洞任务，但会响应同网络主动节点发来的候选交换并参与握手检查。它需要与至少一个主动节点（`mode` 含 `direct` 且对应手段开启）配合才能建立直连；双方都被动时不会发起打洞。被动节点若在 NAT 后，仍需网内有对应的反射点（`mode` 含 `reflector`）提供公网候选观测；公网 IP 直接配在接口上则不需要。

## 2. 再选直连手段（`udp_method` / `tcp_method`）

| 我想做什么 | 配置 | 说明 |
|---|---|---|
| 只要 UDP 直连（默认，推荐） | 不用写 | `udp_method` 默认 `true`，`tcp_method` 默认 `false` |
| 还要允许 TCP 打洞 | 两端都加 `tcp_method = true` | 产品构建已启用 `tcp-hole-punch`；网内需有带 `tcp://` listener 的 `mode` 含 `reflector` 节点提供 TCP 观测 |
| 只用 TCP 打洞 | `udp_method = false` + `tcp_method = true` | 必须显式关掉默认的 UDP 手段，两端都要写 |

`udp_method` / `tcp_method` 只在 `mode` 含 `direct` 或 `passive = true` 时可写，且至少启用一种。`passive = true` 时的默认值与主动模式一致：`udp_method` 默认 `true`、`tcp_method` 默认 `false`，即只写 `mode = "off"` + `passive = true` 时**只被动接受 UDP 打洞**；要接受 TCP 需显式 `tcp_method = true`。

## 3. 可选开关

| 字段 | 默认 | 含义 |
|---|---|---|
| `passive` | `false` | `true`：只被动接受入站打洞、不主动发起；只能与 `mode = "off"/"reflector"` 搭配，不能与 `mode = "direct"/"both"` 同时使用；与 `preconnect = true` 冲突 |
| `preconnect` | `false` | `false`：只有本机向某对端发过业务数据后 30 秒内才为该对端打洞（握手、保活、入站不算）；`true`：后台每 5 秒扫描，为所有可用对端提前打洞；仅主动直连可用，`passive = true` 时禁止 |
| `fallback` | `true` | `true`：直连不可用时照常经中继发送；`false`：该消息直接丢弃、不回落中继（慎用）；纯被动（`mode = "off"/"reflector"` + `passive = true`）下禁止设为 `false` |
| `udp_port_mapping` | `true`（需构建启用 `upnp` 特性且主机支持） | 是否允许向本地网关自动申请 UDP 端口映射（UPnP-IGD / NAT-PMP）；`accepts_direct` 且 `udp_method = true` 时生效。主机不支持时强制折算为 `false`；**当前产品发布构建（`tl` / `tlm`）未启用 `upnp` 特性，该开关实际恒为 `false`，不发起端口映射** |
| `reflector_public_ip_urls` | 空（关闭） | 仅 `mode` 含 `reflector` 可用。最多 4 个 HTTP(S) URL（`http://` 与 `https://` 均可，由用户自行选择），反射点每 5 分钟 GET 一次、要求响应体是单个公网 IPv4，用作自身公网地址的**低优先级兜底提示**（排在直连 peer 行为观测和 `public_ipv4` 之后、网卡地址之前）。非 reflector 模式配置或非法 URL 会启动失败。启用即表示本机主动访问该 URL，可能向对方暴露自身出口 IP |

## 4. 示例

```toml
# 默认：不写 [p2p]，也不需要写任何 disable_* / inband_* / stun_servers

# 直连节点（A、B 两端都写）
[p2p]
mode = "direct"

# 公网反射点
listeners = ["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"]
[p2p]
mode = "reflector"
# 可选：反射点自身公网 IP 兜底探测（http/https 均可，返回单个 IPv4），仅纯中继拓扑且无直连 peer 时需要
# reflector_public_ip_urls = ["https://api.example.com/ip"]

# 纯被动节点：只接受别人来打洞，自己不发起（默认只接受 UDP；接受 TCP 加 tcp_method = true）
[p2p]
mode = "off"
passive = true
# tcp_method = true

# 公网反射点同时被动接受 UDP/TCP 打洞
listeners = ["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"]
[p2p]
mode = "reflector"
passive = true
tcp_method = true

# 两者兼有；例如关闭自动端口映射（需 upnp 特性，产品构建默认不含）、并后台预建连
[p2p]
mode = "both"
preconnect = true
udp_port_mapping = false
```

只写这几行即可。不要在新配置里写 `stun_servers`、`tcp_stun_servers`、`disable_p2p`、`disable_udp_hole_punching`、`disable_tcp_hole_punching`、`need_p2p`、`lazy_p2p`、`p2p_only`、`disable_upnp`、`inband_direct`、`inband_reflector` 等旧参数；`[p2p]` 存在时旧 flags 会被忽略，`[p2p]` 内出现 `tcp_stun_servers` 等未知字段会解析失败。

### 命令行

| 参数 | 说明 |
|---|---|
| `--p2p-mode off\|direct\|reflector\|both` | 对应 `mode` |
| `--p2p-passive [true\|false]` | 对应 `passive` |
| `--p2p-udp-method [true\|false]` | 对应 `udp_method` |
| `--p2p-tcp-method [true\|false]` | 对应 `tcp_method` |
| `--p2p-preconnect [true\|false]` | 对应 `preconnect` |
| `--p2p-fallback [true\|false]` | 对应 `fallback` |
| `--no-p2p-udp-port-mapping` | 对应 `udp_port_mapping = false` |

也可用环境变量 `ET_P2P_MODE`、`ET_P2P_PASSIVE`、`ET_P2P_UDP_METHOD`、`ET_P2P_TCP_METHOD`、`ET_P2P_PRECONNECT`、`ET_P2P_FALLBACK`、`ET_NO_P2P_UDP_PORT_MAPPING`。命令行只覆盖显式给出的字段，配置文件 `[p2p]` 中的其它字段保留。

## 5. 启动日志与排查

启动时会打印一行生效摘要：

```
p2p: mode=direct passive=false udp_method=true tcp_method=false preconnect=false fallback=true udp_port_mapping=false udp_listeners=1
```

`udp_port_mapping` 显示的是折算后的生效值：仅当构建启用 `upnp` 且主机支持时为 `true`，产品发布构建下恒为 `false`。

`peers` 表格里的 `p2p` 列给出每个节点自报的 `[p2p] mode`：`off`、`direct(udp)`、`passive(udp)`、`passive-reflector(udp)`、`reflector`（仅配 `tcp://` listener 的反射点同样显示为 `reflector`，被动 TCP 反射点显示 `passive-reflector(tcp)`）、`both(udp)` 等；老版本节点（不支持带内直连）显示 `legacy`。它和 `direct` 列（当前是否真的直连）配合使用：`p2p=direct(...)` 却 `relay` 才说明打洞或反射点有问题；`legacy` 节点不会参与带内直连。`nat` 列已不再参与直连决策，只在 JSON 输出里保留兼容。

- 没直连：两端是否都能接受该手段（主动端 `mode` 含 `direct`，被动端 `passive = true`，且同一手段都启用）、是否至少有一方是主动端（双方都被动不会发起）、网内是否有公网 `mode` 含 `reflector` 的节点且有与所用手段对应的可达 listener（UDP 需要 `udp://`，TCP 需要 `tcp://`）。
- 混合版本：旧版本节点不理解 `direct_passive` 能力位，只会按旧规则由低 peer_id 发起；若旧版本主动节点 peer_id 更高、新版本被动节点 peer_id 更低，则旧节点不会发起，无法建立直连（回落中继）。反之旧节点低 peer_id 时可正常发起、新被动节点应答。
- 反射点在 NAT / EIP 后自己不知道公网 IP 时，会从能直连到它的成员上报的拨通端点学习（`ReflectProbe` 请求携带端点提示，缓存 10 分钟过期，公网 IP 变更会自动收敛），也会主动向自己直连的 peer 查询对方观测到的本机连接源地址（`PeerEndpointObservationRpc`）；因此只需反射点与网内任意 peer 有一条直连隧道（包括反射点主动拨出连到公网服务器），纯中继访问反射点的成员也能拿到可达公网目标。也可配置 `reflector_public_ip_urls` 让反射点周期性请求 HTTP(S) 探测网址获取自身出口 IPv4 作为低优先级兜底。
- 如果 `udp://` listener 直接监听的是具体公网 IPv4（如 `udp://203.0.113.5:41990`），反射点直接以该地址为准，不再向 peer 查询或使用任何缓存/URL 提示；调用方仍会发 UDP 探测包，因为那是测调用方自己的 NAT 映射。
- TCP 直连的公网映射由带 `tcp://` listener 的反射点观测：调用方从候选本地端口向反射点 `tcp://` listener 发起连接并写出 20 字节 `TLT1` + nonce 探针，listener 用 `poll_peek` 分类（前 4 字节不是 `TLT1` 的连接零延迟直通正常隧道协议、不消费字节），记录来源地址后关闭连接（FIN），调用方读到 EOF 后再开始打洞。`ReflectProbe` 请求带 `observe_tcp = true` 时使用独立 TCP 反射表并返回 `tcp_listeners`；`PeerFeatureFlag.inband_tcp_reflector` 表示节点提供 TCP 观测。
- 探测故障闭环：调用方登记成功但多轮内未收到 UDP 探测（超时）时，会向反射点上报 `ReportReflectProbeFailure`，并在本地记 warning、连续失败 3 次后熔断跳过该反射点 120s；反射点只对匹配本调用方已注册、未观测 claim 的上报计 1 次失败（防伪造与重放），60s 内累计 3 次有效上报后临时声明 `inband_reflector_degraded=true` / `ReflectProbeResponse.udp_probe_degraded=true` 且不再被其他节点选中；反射点每 5s 本地刷新健康状态，60s 冷却到期即使无人再发 RPC 也会自动清除降级声明并允许重试探，收到成功观测也会立即恢复。RPC 本身不可达时无法回报，由调用方本地熔断兜底。日志关键字：调用方 `in-band reflector probe timed out` / `in-band reflector probe failed at RPC layer`，反射点 `caller reported UDP probe timeout`。
- `mode` 含 `reflector` 但既没有 `udp://` 也没有 `tcp://` listener、既不含 `direct` 也未 `passive = true` 却写手段字段、两种手段都关、`fallback = false`/`preconnect = true` 与模式或 `passive` 冲突、`passive = true` 与 `mode = "direct"/"both"` 同时使用等都会**启动失败**并给出修复提示。
- 网内没有反射点不阻断启动，但运行期无法测得公网地址，直连会回落到中继。

## 6. 从旧配置迁移

- 已写 `[p2p]`：旧 `[flags]` 中的 p2p 开关（`inband_*`、`disable_*hole_punching`、`disable_p2p`、`need_p2p`、`lazy_p2p`、`p2p_only`、`disable_upnp`）与顶层 `stun_servers*` 一律不生效。
- 未写 `[p2p]`：旧 flags 按 `docs/p2p-config-redesign.md` §3.2 临时换算并打印 `p2p: legacy flags mapped ...` 提示；仅写了 `lazy_p2p` / `p2p_only` 而没有 `inband_direct = true` 的配置换算为 `mode = "off"`。
- ≤ v0.1.15 的配置没有 `inband_direct` / `inband_reflector`，升级后默认 `mode = "off"`（启动日志有提示）；需要直连请按本文加 `[p2p]`。
