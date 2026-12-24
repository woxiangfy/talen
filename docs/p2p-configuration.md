# P2P / 直连配置（`[p2p]`）

本文是面向用户的配置说明；设计细节与迁移规则见 `docs/p2p-config-redesign.md`。

## 1. 先选角色（`mode`）

| 我想做什么 | 配置 |
|---|---|
| 默认走中继，不参与直连也不提供反射服务 | **不写 `[p2p]`**（等价 `mode = "off"`） |
| 和别的节点直连（双方都要写） | `[p2p] mode = "direct"` |
| 公网节点，帮同网络节点观测地址（需保留 `udp://` listener） | `[p2p] mode = "reflector"` |
| 既直连也帮别人观测地址 | `[p2p] mode = "both"` |

想直连时，网内至少还要有一台公网节点配 `mode = "reflector"`（或 `both`），并且该节点有 `udp://` listener、防火墙放行 UDP。只开一端不会直连。

## 2. 再选直连手段（`udp_method` / `tcp_method`）

| 我想做什么 | 配置 | 说明 |
|---|---|---|
| 只要 UDP 直连（默认，推荐） | 不用写 | `udp_method` 默认 `true`，`tcp_method` 默认 `false` |
| 还要允许 TCP 打洞 | 两端都加 `tcp_method = true` | 需构建启用 `tcp-hole-punch`；反射点 TCP 观测尚未实现前会启动报错 |
| 只用 TCP 打洞 | `udp_method = false` + `tcp_method = true` | 必须显式关掉默认的 UDP 手段，两端都要写 |

`udp_method` / `tcp_method` 只在 `mode` 含 `direct` 时可写，且至少启用一种。

## 3. 可选开关

| 字段 | 默认 | 含义 |
|---|---|---|
| `preconnect` | `false` | `false`：只有本机向某对端发过业务数据后 30 秒内才为该对端打洞（握手、保活、入站不算）；`true`：后台每 5 秒扫描，为所有可用对端提前打洞 |
| `fallback` | `true` | `true`：直连不可用时照常经中继发送；`false`：该消息直接丢弃、不回落中继（慎用） |
| `udp_port_mapping` | `true` | 是否允许向本地网关自动申请 UDP 端口映射（UPnP-IGD / NAT-PMP）；仅 `mode` 含 `direct` 且 `udp_method = true` 时生效 |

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

# 两者兼有；例如关闭自动端口映射、并后台预建连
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
| `--p2p-udp-method [true\|false]` | 对应 `udp_method` |
| `--p2p-tcp-method [true\|false]` | 对应 `tcp_method` |
| `--p2p-preconnect [true\|false]` | 对应 `preconnect` |
| `--p2p-fallback [true\|false]` | 对应 `fallback` |
| `--no-p2p-udp-port-mapping` | 对应 `udp_port_mapping = false` |

也可用环境变量 `ET_P2P_MODE`、`ET_P2P_UDP_METHOD`、`ET_P2P_TCP_METHOD`、`ET_P2P_PRECONNECT`、`ET_P2P_FALLBACK`、`ET_NO_P2P_UDP_PORT_MAPPING`。命令行只覆盖显式给出的字段，配置文件 `[p2p]` 中的其它字段保留。

## 5. 启动日志与排查

启动时会打印一行生效摘要：

```
p2p: mode=direct udp_method=true tcp_method=false preconnect=false fallback=true udp_port_mapping=true udp_listeners=1
```

- 没直连：两端 `mode` 是否都含 `direct`、同一手段是否都启用、网内是否有公网 `mode` 含 `reflector` 的节点且有可达的 `udp://` listener。
- `mode` 含 `reflector` 但没有 `udp://` listener、`mode` 不含 `direct` 却写手段字段、两种手段都关、`fallback = false`/`preconnect = true` 与 `mode` 冲突等都会**启动失败**并给出修复提示。
- 网内没有反射点不阻断启动，但运行期无法测得公网地址，直连会回落到中继。

## 6. 从旧配置迁移

- 已写 `[p2p]`：旧 `[flags]` 中的 p2p 开关（`inband_*`、`disable_*hole_punching`、`disable_p2p`、`need_p2p`、`lazy_p2p`、`p2p_only`、`disable_upnp`）与顶层 `stun_servers*` 一律不生效。
- 未写 `[p2p]`：旧 flags 按 `docs/p2p-config-redesign.md` §3.2 临时换算并打印 `p2p: legacy flags mapped ...` 提示；仅写了 `lazy_p2p` / `p2p_only` 而没有 `inband_direct = true` 的配置换算为 `mode = "off"`。
- ≤ v0.1.15 的配置没有 `inband_direct` / `inband_reflector`，升级后默认 `mode = "off"`（启动日志有提示）；需要直连请按本文加 `[p2p]`。
