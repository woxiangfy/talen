# Talen 架构与可行性方案

| 项目 | 内容 |
|---|---|
| 文档状态 | 架构评审稿（实现核对至 2026-12-12；2026-12-17 补记入口配置双模式；2026-12-23 标注下述已变更事实；2027-01-01 校正直连/凭证相关描述） |
| 日期 | 2026-12-12 |
| 分析基线 | EasyTier 2.7.1（本仓库 vendored 基线） |
| 目标产物 | Windows / Linux 单文件可执行程序，两个变体：full（内置本地管理界面）与 mini（无界面，仅基础状态） |
| 界面形态 | 内嵌静态单页（shell.html + app.js + views.js，手写 HTML/CSS/JS，无前端构建链、无第三方运行时） |

> 本文只回答两个问题：整体架构长什么样、是否可行。接口契约、文件结构、依赖声明、命令行参数属于施工图，在各阶段启动时另行产出，不进入本方案。

> **变更注记（2026-12-23，2027-01-01 校正）**：上游 secure_mode / Noise / credential 栈已于 2026-12-19 整体删除（`c5d5a30`），加密改走 `[e2e] require`（[e2e-encryption-plan.md](e2e-encryption-plan.md)）；直连准入改为节点本地接入卡（[access-cards-plan.md](access-cards-plan.md)）；直连统一走 `[p2p]` 配置段与带内反射/候选交换（UDP/TCP，旧 STUN/打洞信令已随 P2P Phase 3 清理删除，见 [p2p-configuration.md](p2p-configuration.md)）；控制台已新增 `events` 查询与拓扑/时间线页面（[console-p1-topology-timeline-plan.md](console-p1-topology-timeline-plan.md)）。§4 原 Noise/凭证/STUN 行与 §5 的 E1 已按现状改写或标注失效；现行实现以 [protocol.md](protocol.md) 与 [core-architecture.md](core-architecture.md) 为准。

---

## 1. 背景与目标

### 1.1 现状实测

v2.6.4 Windows 发布包（zip 31.1 MB）解压后共 77.9 MB：

| 文件 | 解压后 | 用途 | 本项目是否需要 |
|---|---|---|---|
| easytier-core.exe | 23.27 MB | 组网主程序 | 需要 |
| easytier-cli.exe | 9.51 MB | 命令行客户端（静态链接了整套内核） | 由主程序 `status` / `peers` / `routes` / `trace` 子命令替代 |
| easytier-web.exe | 20.81 MB | 自建配置服务器 | 不需要 |
| easytier-web-embed.exe | 23.60 MB | 配置服务器 + 内嵌面板 | 不需要 |
| wintun.dll | 0.41 MB | TUN 驱动 | 需要 |
| Packet.dll / WinDivert64.sys | 0.30 MB | FakeTCP 抓包驱动 | 不需要 |
| easytier-gui 安装包（另发） | 10.1–10.4 MB | Tauri 桌面端 | 不需要 |

参照物：官方 `easytier-mini` 在 x86_64-musl、`opt-level=z` 下 **小于 5 MB**，已包含 TCP/UDP 隧道、TUN、UDP 打洞、AES-GCM、smoltcp、DHCP、ICMP 代理、Web 客户端。这说明“小内核”在架构上是成立的。

### 1.2 问题归因

体积膨胀不是内核造成的，按影响排序：

1. **一个仓库打包了四个产品**：core、cli、web、web-embed 各带一份内核，另有独立 GUI。
2. **默认 feature 全开**：QUIC（quinn + rustls）、KCP（C 库）、FakeTCP（pnet + WinDivert）、Magic DNS（hickory + zbus）、UPnP（hyper + xmltree + natpmp）、WireGuard（boringtun）、zstd/lzo。
3. **feature 依赖链耦合**：`cli → management → web-client → extended-services`，想要本地命令行就得带上 Web 客户端、VPN Portal、IPv6 Provider 一整套。
4. **维护面膨胀**：GUI、Web 服务端、Android/iOS/鸿蒙/Magisk/FFI 多套消费方共用一个 workspace。

### 1.3 目标

- 交付两个变体，共享同一套内核与产品层：
  - **full**：单个可执行文件，双击即用，启动后可打开本机管理界面。
  - **mini**：单个可执行文件，后台运行，无界面、无管理端口、无流量曲线，只提供基础运行状态（进程存活、实例状态、本机地址、在线节点数）。
- 两个变体的网络能力一致：TCP/UDP 组网、TUN、带内直连（UDP/TCP 打洞）、AES-GCM、端到端加密（`[e2e]`）、接入卡准入（`[access_control]`）、子网代理、端口转发、ICMP 代理、ACL、日志、服务注册。
- 与上游 EasyTier 节点保持协议互通（同 network_name / network_secret / 加密算法 / MTU）。
- 体积：目标 full 在 Windows / Linux 控制在 8 MB 以内（Windows 侧另含必须落盘的 wintun.dll），mini 再低约 0.7 MB。2026-12-13 在**共享 `ui` 的单次构建**下实测两变体均约 12.9 MB，**未达目标**；此后 mini 改为单独构建，量级不变，见 §11.5。
- 代码完全自有：源码在本仓库内，可自由删改，不依赖上游发布节奏；两变体同源构建，不维护两套实现。

### 1.4 边界与非目标

- 不做配置服务器、多租户、账号体系（不引入 easytier-web）。
- 不做原生 GUI 框架（不引入 Tauri / Electron）。
- 不默认启用 QUIC、KCP、FakeTCP、WireGuard Portal、Magic DNS。
- **不修改内核协议、数据面加解密、路由与中继逻辑**（架构红线，见 §3 D6）。
- 不做插件体系、远程管理、多用户界面。
- mini 不做界面、配置写入、流量曲线与任何管理动作；配置只从文件或命令行进入，状态只读。
- 移动端不在本期交付范围；后续以原生壳复用同一套页面。

---

## 2. 总体架构

### 2.1 分层

```
┌──────────────────────────────────────────────┐
│ 呈现层   内嵌静态页面（手写 HTML，仅 full；mini 无此层）     │
├──────────────────────────────────────────────┤
│ 通道层   full：回环 HTTP + 进程内；mini：只读状态     │
├──────────────────────────────────────────────┤
│ 产品层   生命周期、策略默认值、平台适配、配置持久化      │
├──────────────────────────────────────────────┤
│ 内核层   数据面 / 控制面 / 协议 / 加密（语义冻结）      │
└──────────────────────────────────────────────┘
```

| 层 | 职责 | 不该做的事 |
|---|---|---|
| 呈现层 | 展示状态、收集操作（仅 full） | 不直连内核、不持有机密、不写协议逻辑 |
| 通道层 | full：页面鉴权与请求路由；mini：输出只读状态 | 不承载业务规则 |
| 产品层 | 启停内核、覆盖默认值、落盘、平台差异 | 不修改协议语义 |
| 内核层 | 组网、路由、加密、转发 | 不感知界面与存储路径 |

### 2.2 数据流与依赖方向

- 依赖方向单向向下，内核不感知界面。
- 只有两条数据流：内核状态 → 快照 → 页面；页面动作 → 产品层 → 内核。
- UI 与内核同进程，因此产品层调用内核不需要跨进程 RPC、不需要独立 CLI 进程；但实例管理与只读状态接口仍复用内核的 management-rpc 类型（只引入 `talen-proto/api`，不含 Web 客户端与 JSON-RPC 服务）。

### 2.3 与上游形态的对比

| 维度 | 上游 | 本项目 |
|---|---|---|
| 进程数 | 4+（core/cli/web/web-embed） | 1 |
| 内核副本 | 每个产物各一份 | 1 份 |
| 界面 | 独立 Tauri GUI / 独立 Web 面板 | full 内嵌静态页面；mini 无 |
| 管理通道 | 本地 RPC + CLI | full 回环 HTTP + 进程内；mini 只读状态 |
| 配置来源 | 文件 / 配置服务器 | full 界面 + 文件；mini 仅文件与命令行 |
| 产物 | 6 个文件，77.9 MB（GUI 另发） | 两变体各 1 个文件，实测约 12.9 MB（目标 6–7 MB，未达） |

---

## 3. 架构决策

| # | 决策 | 选择 | 放弃的替代 | 理由 |
|---|---|---|---|---|
| D1 | 内核归属 | 源码自有，不带历史、不设 remote | 依赖上游 crate / 长期 rebase | 需要裁模块、改默认值、换实现，补丁表达不了；且要求完全可控 |
| D2 | UI 集成 | 与内核同进程 | 独立 Web 服务 / 独立管理进程 | 去掉跨进程 RPC 与多进程；仅保留轻量 management-rpc 类型 |
| D3 | 界面技术 | 静态单页 + 手写回环 HTTP/JSON 接口 | 第三方 UI 框架 / 原生 GUI | 无前端构建链、无运行时依赖；页面与接口同源维护 |
| D4 | 内核裁剪 | 关闭 feature，不删源码 | 直接删代码 | 可逆，保留将来加回 QUIC/KCP 的能力 |
| D5 | 交付形态 | 单文件 + 可选服务模式 + 便携模式 | 安装包 + 托盘常驻 | 便携优先；服务模式只做后台，不驻留托盘 |
| D6 | 协议边界 | 协议、握手、加密语义冻结 | 私有扩展 | 互通的前提；改协议即自绝于官方节点 |
| D7 | 依赖自持 | git 依赖全部 pin 到具体 rev，最终本地化 | 跟随上游分支 / 继续依赖上游仓库 | pin rev 保证可复现；尚未本地化，上游删库仍会阻断构建（见 `docs/upstream-residue.md` §3.1） |
| D8 | 管理能力边界 | 关闭 management，保留 management-rpc | 整体移除 RPC 能力 / 启用完整 management | 实例管理器与只读快照入口都在 management-rpc 下，代价仅为 `talen-proto/api` |
| D9 | 变体构建 | 同源构建两个变体：full（带界面）与 mini（无界面） | 只做 full / 两套代码 | 网络能力完全相同，差异只在界面与状态通道，用编译特性隔离，避免双份维护 |

---

## 4. 功能取舍

成本 = 体积 + 维护 + 攻击面。决策标记：**保留**（默认启用）/ **可选**（代码保留，默认不启用，feature 关闭或配置关闭）/ **不使用** / **移除**（不参与编译）。控制方式标记：**feature**（靠依赖声明开关）/ **配置**（内核常驻，靠配置默认值控制）/ **常驻**（非 feature，不参与裁剪）/ **子 crate** / **项目自有**。

| 分组 | 功能 | 控制方式 | 成本 | 决策 | 说明 |
|---|---|---|---|---|---|
| 内核 | 端到端加密（`require_e2e`：X25519 + HKDF + AES-GCM） | 配置 | 中 | 保留 | `[e2e] require` 声明即用；AEAD 后端产品默认 `ring-crypto`；上游 secure_mode/Noise 栈已删除 |
| 内核 | 中继转发（数据 / RPC） | 常驻 | 低 | 保留 | P2P 失败兜底 |
| 内核 | 路由（延迟优先、按需 P2P） | 常驻 | 低 | 保留 | 选路质量 |
| 内核 | MTU / 限速 / 流量统计 | 配置 | 低 | 保留 | |
| 内核 | zstd / lzo 压缩 | feature | 中 | 移除 | 默认 None；对端启用时的降级行为须实测 |
| 内核 | UDP FEC | 配置 | 中 | 可选 | 弱网才开；编解码常驻编译 |
| 内核 | TUN 虚拟网卡 | feature | 高 | 保留 | 组网本体 |
| 内核 | smoltcp 用户态栈 | feature | 中 | 保留 | tun 的包解析依赖 |
| 内核 | IPv4 / IPv6 双栈 | 配置 | 低 | 保留 | 双栈常驻；仅 DHCPv6 / 公网 IPv6 provider 是 feature |
| 内核 | DHCP 自动分配 IP | feature | 低 | 保留 | `dhcp-ipv4` |
| 内核 | 多实例 instance_name | 配置 | 低 | 保留 | 无额外依赖 |
| 内核 | netns（Linux） | 常驻 | 低 | 不使用 | 无 feature 门控，容器场景不启用即可；彻底删代码需另立改造 |
| 内核 | 公网 IPv6 provider | feature | 低 | 移除 | 少见 |
| NAT | 带内直连（UDP 打洞，cone / symmetric） | 常驻 | 中 | 保留 | 核心价值；同网络反射点观测地址 + 候选交换，无需外部 STUN；`[p2p]` 配置段默认 `off` |
| NAT | 带内直连（TCP 打洞） | feature | 低 | 保留 | `tcp-hole-punch`（产品构建已启用），`[p2p] tcp_method = true` |
| NAT | STUN / NAT 类型分类 | — | — | 移除 | 常驻分类器与外部 STUN 查询已随 P2P Phase 3 清理删除；`stun_servers*` 仅保留解析并 WARN 忽略 |
| NAT | UPnP / NAT-PMP | feature | 中 | 移除 | 拉入 hyper + xmltree + natpmp；产品构建不含 `upnp` 特性，`udp_port_mapping` 实际恒为 `false` |
| 传输 | TCP / UDP | 常驻 | 低 | 保留 | 基础 |
| 传输 | WebSocket / WSS | feature | 中 | 可选 | 需要穿 HTTP 反代时打开 |
| 传输 | QUIC | feature | 高 | 可选 | quinn + rustls |
| 传输 | KCP | feature | 中 | 可选 | C 库 kcp-sys |
| 传输 | FakeTCP | feature | 中 | 移除 | pnet，小众；Windows 抓包后端已随 WinDivert 移除 |
| 传输 | WireGuard Portal | feature | 中 | 移除 | boringtun |
| 传输 | wrapped transport | feature | 低 | 可选 | 特殊拓扑 |
| 传输 | endpoint-discovery（域名节点解析） | feature | 中 | 保留 | 默认开启；域名形式的服务器地址依赖它，代价是 rustls |
| 组网 | 子网代理 proxy_network | 常驻 | 中 | 保留 | 主要使用场景 |
| 组网 | 端口转发 port_forward | 常驻 | 低 | 保留 | |
| 组网 | SOCKS5 入口 | feature | 中 | 可选 | 依赖 smoltcp；默认关闭 |
| 组网 | 出口节点 / routes | 常驻 | 低 | 保留 | |
| 组网 | ICMP 代理 | feature | 低 | 保留 | 保证 ping 通 |
| 组网 | UDP 广播中继（Windows） | feature | 低 | 仅 raw socket | 随 tun 门控；WinDivert 后端已移除，本机发出的广播可能抓不到 |
| DNS | Magic DNS（et.net） | feature | 高 | 移除 | hickory + zbus |
| DNS | DNS resolver 转发 | feature | 中 | 移除 | 与 Magic DNS 绑定；endpoint-discovery 自身的解析不受影响 |
| 管理 | 本地管理界面 | 项目自有 | 中 | full 保留 | 仅 full；mini 不编译呈现层 |
| 管理 | 实例管理 + 只读状态接口（management-rpc） | feature | 低 | 两形态保留 | 仅 `talen-proto/api`；实例句柄与快照入口依赖它 |
| 管理 | 只读查询（status / peers / routes / events / probe / trace） | 项目自有 | 低 | 两形态保留 | mini 的唯一对外能力；full 也可用，均经本机 IPC 按需查询 |
| 管理 | management 总特性（web-client / JSON-RPC / extended-services） | feature | 高 | 移除 | 含配置服务器客户端与扩展服务 |
| 管理 | easytier-cli | feature | 高 | 移除 | 由 `status` / `peers` / `routes` / `trace` 子命令替代 |
| 管理 | Web 客户端（连配置服务器） | feature | 中 | 移除 | 无配置服务器 |
| 管理 | easytier-web 服务端 | 子 crate | 高 | 移除 | 不在产物内；已归档到 `archive/upstream/` |
| 管理 | GUI（Tauri） | 子 crate | 高 | 移除 | 不在产物内；已归档到 `archive/upstream/` |
| 管理 | 日志（文件滚动 / 控制台） | feature | 低 | 保留 | `logging` 独立于 management，需显式开启 |
| 管理 | 系统服务注册 | 项目自有 | 低 | 保留 | 开机自启 |
| 安全 | ACL 链 / 规则 / 分组 | 常驻 | 中 | 保留 | 非 feature，内核常态代码 |
| 安全 | 节点本地准入卡（`[access_control]`，2026-12-19 实施） | 配置 | 低 | 保留 | `require_card` / `verify_card_on_outbound`；卡库由内核 `easytier-cli access-card` 管理 |
| 安全 | private_mode | 配置 | 低 | 保留 | |
| 安全 | TCP/UDP 监听白名单 | 配置 | 低 | 保留 | |
| 生态 | Android / iOS / 鸿蒙 / Magisk | 子 crate | 高 | 移除 | 不在本期产物内；须移出 workspace 成员 |
| 生态 | FFI / uptime 工具 | 子 crate | 高 | 移除 | 不在本期产物内；须移出 workspace 成员 |

裁剪原则：

1. 控制方式为 feature 的项，通过依赖声明开关；为配置的项，通过默认值与界面控制；为常驻的项不参与裁剪，决策含义只是“不默认关闭、不做产品化入口”。
2. 默认组合必须能在无外网、无公网 IP 的环境下完成组网。
3. 任何“移除”项都不删除内核源码，只保证不参与编译；子 crate 归档到 `archive/upstream/`，不再作为 workspace 成员，否则其依赖仍进入 Cargo.lock、仍被构建与安全扫描覆盖。
4. 可选能力只改一行依赖声明即可恢复；常驻能力没有开关，恢复无需改动。

### 4.1 两个变体的差异

两变体的网络能力相同，差异集中在呈现层与状态通道，通过一个编译特性（如 `ui`）隔离：

| 能力 | full | mini |
|---|---|---|
| 内嵌界面与静态资源 | 有 | 无 |
| 回环 HTTP 管理端口与鉴权 | 有 | 无 |
| 配置写入（界面） | 有 | 无，仅读文件与命令行 |
| 基础状态（存活、实例状态、本机地址、在线节点数） | 有 | 有，`status` 只读查询 |
| 对端与路由明细（延迟/丢包/收发字节/下一跳/代理网段） | 有（页面表格） | 有，`peers` / `routes` 只读查询 |
| 到指定对端的逐跳链路与时延 | 无 | 有，`trace` 只读查询 + 逐跳探测 |
| 网络能力（组网、代理、转发、ACL、E2E、接入卡） | 相同 | 相同 |
| 服务模式 | 支持 | 支持，为主用法 |

约束：mini 不引入界面运行时、图表包与 `ui` 特性，因此不产生管理端口，也不存在本地管理面的鉴权问题；状态通过本地 IPC（Windows 命名管道 / Unix socket）**按需查询**，不开放监听端口，也不在空闲时写盘。

---

## 5. 内核改造面

原则：**协议、加密、路由、中继一律不动**。原 E1（凭证存储门控解耦）已随 2026-12-19 secure_mode / credential 栈整体删除（`c5d5a30`）而失效，当前内核改造面只保留 §4 的功能裁剪与产品层接入卡/E2E（见文首变更注记）。

不需要做的改动：

- 不需要外露实例句柄：`InstanceManager::run_network_instance` 已返回实例 ID，`instances()` 已返回实例句柄，`CoreInstance` 提供 `stop()` 与只读快照接口，产品层直接使用即可；
- 不需要改上游 `Cargo.toml` 增加聚合 feature；
- 不需要拆 TUN 的 Linux 依赖（只影响 Linux 目标）；
- 不需要拆 smoltcp（包解析属代码级依赖，拆不掉）。

保留 management-rpc 的说明：实例管理器、compact 工厂与只读状态接口都在该 feature 下，体积代价仅为 `talen-proto/api`；上游 mini 的实测体积基线也包含它。

---

## 6. 界面架构

> 本章仅适用于 full。mini 不包含呈现层、静态资源、HTTP 服务与鉴权逻辑。

### 6.1 集成方式

- 页面是单个 HTML 文件（内联样式与脚本），编译期以 `include_str!` 嵌入二进制，无前端构建链、无运行时解压。
- 页面由本地回环地址提供，随机端口，启动时生成一次性凭据。
- 界面与内核同进程；页面每 2 秒轮询读取内存快照，动作经回环 HTTP 提交给产品层，再由产品层进程内调用内核。

### 6.2 页面结构

单个静态页面，按区块呈现并轮询刷新：

| 区块 | 内容 |
|---|---|
| 实例 | 实例名 / ID、运行状态、本机地址、在线节点数、监听地址 |
| 节点 | 每个 peer 的连接、直连标记、延迟、丢包、收发字节 |
| 路由 | 节点、主机名、地址、下一跳、开销、路径延迟、代理网段 |
| 配置 | 网络名、密钥、本机地址、监听、主机名、MTU 表单；提交后校验、写回并重启实例（manifest 多实例模式下该区只读，仅展示实例清单） |

页面只做“展示 + 提交动作”，不承载协议判断；所有校验以产品层为准。图表、多语言、主题，以及 ACL / 网关 / 日志页面不在当前实现内。

### 6.3 安全模型

两条链路分别定义，不混用：

- 页面 ↔ 产品层：回环 HTTP。仅监听回环地址，不对外暴露端口；启动生成一次性凭据，首次访问校验后转为会话 Cookie；写操作只接受 POST；校验 Host 为回环，防止 DNS rebinding。
- 产品层 ↔ 内核：进程内调用，不经过网络，也不产生额外信任边界。

服务模式下的一次性凭据不得写入通用日志（日志通常可被其他本机用户或采集系统读取），应写入权限受限文件（POSIX 0600、Windows 仅当前用户与 SYSTEM），或只在交互终端显示。当前实现：Unix 以 0600 创建；Windows 在该文件上写入仅当前用户与 LocalSystem 的受保护 DACL（继承项被替换），失败时降级为普通文件并在日志中告警。

界面无远程资源依赖，断网可用。

### 6.4 资源体积

页面由三个内嵌静态资源组成：`shell.html`（9.5 KB，样式与外框）、`app.js`（6.0 KB，通用渲染器与轮询）、`views.js`（45 KB，视图描述；诊断拓扑/时间线在内），无第三方 UI 运行时与图表包。`ui` 特性只影响 full：mini 用 `--no-default-features` 构建，不编译页面与回环管理通道，因此比 full 小（体积见 §11.5）。

---

## 7. 平台架构

### 7.1 Windows

- TUN 驱动不内嵌：`wintun.dll` 必须与可执行文件同目录。发布包已随附该 DLL（`release` 流程从 `third_party/x86_64/` 拷入 zip），并附其许可文本 `wintun-LICENSE.txt`；自行编译的构建需手工放置；内嵌释放仍未实现（P3 待补）。
- 创建网卡与服务注册都需要管理员权限：首次运行必须提权，提权失败要给出明确提示，不静默降级为“无网卡模式”。便携模式同样需要提权创建网卡，只是配置、日志与驱动缓存留在可执行文件目录。
- 服务模式只做后台：不驻留托盘、不弹浏览器，管理地址写入日志，凭据写入权限受限文件（见 §6.3）。
- 不引入 WinDivert，减少驱动与杀软冲突面；Windows UDP 广播中继只保留 raw socket 一种抓包后端。

### 7.2 Linux

- 静态链接（musl），单文件可直接分发。
- 服务模式通过 systemd 注册，仅授予网络管理能力，不要求完整 root。
- 便携模式不改变权限要求：创建 TUN 仍需 CAP_NET_ADMIN 或 root，便携只约束文件落点。
- 依赖 netlink 完成网卡与路由操作，属平台必需。

### 7.3 便携模式

- 由命令行开关或标记文件触发；配置、日志、驱动缓存全部落在可执行文件目录下。
- 便携模式不写注册表、不注册服务、不碰系统目录；权限要求与安装模式一致（Windows 提权、Linux CAP_NET_ADMIN）。

### 7.4 mini 形态

- 无界面、无监听端口、无常驻管理任务；以服务模式或前台进程运行，“放那即可”。
- 状态获取只读且按需：`status`（存活、实例状态、本机地址、节点数）、`peers`（对端明细）、`routes`（路由表）、`trace`（到指定对端的逐跳链路与时延）经本机 IPC 现查现返，不提供任何写操作，也不在空闲时写盘。`trace` 是其中唯一会**产生流量**的命令，且只在执行的那一刻按 `--count` 发几个只读 RPC，不常驻、不轮询。
- 配置来源仅文件与命令行；配置变更由重启生效，不做界面式热更新。
- 日志默认写滚动文件用于排障；不采集、不展示流量曲线。

### 7.5 移动端（后续）

- 复用同一套页面，只替换壳与地址；不重写界面，不在本期交付。

---

## 8. 可行性

### 8.1 体积可行性

| 组成 | 估算 |
|---|---|
| 内核（含 smoltcp、加密、TCP/UDP、打洞、TUN） | 3.5–4.5 MB |
| 子网代理 + 端口转发 + ACL + 日志 | +0.5 MB |
| 本地 HTTP 与序列化 | +0.3 MB |
| 内嵌页面（单个 HTML） | +0.1 MB |
| 自有外壳代码 | +0.2 MB |
| **合计 full（Linux musl，`opt-level=z`）** | **约 5.5–6.5 MB** |
| **合计 full（Windows，strip 后，不含 wintun.dll）** | **约 6.5–7.5 MB**；wintun.dll 另计 0.41 MB |
| **合计 mini（Linux musl，`opt-level=z`）** | **约 4.8–5.8 MB** |
| **合计 mini（Windows，strip 后，不含 wintun.dll）** | **约 5.8–6.8 MB**；wintun.dll 另计 0.41 MB |
| **Windows 落盘总量（full，可执行文件 + wintun.dll）** | **约 7–8 MB** |

依据：官方 mini 变体在同等编译选项下已做到 5 MB 以内（其特性集包含 management-rpc，即本方案保留的部分）。本方案 full 在其上增加界面与配置能力；mini 只增加基础状态输出，减去页面资源。最终以实测为准：2026-12-13 在 Windows x86_64 用 `cargo build --release` 实测 full / mini 均约 12.9 MB（该轮两变体共享 `ui`），见 §11.5。实测高于本节估算，部分原因是当前 release profile 使用 `opt-level = 3` + LTO + strip，而非本节估算所设的 `opt-level = z`。

### 8.2 单文件可行性

界面与资源均可静态嵌入；唯一的强制磁盘写入是 Windows 驱动，且只需一次、可校验、可回退。严格说是“单可执行文件 + 一次驱动的释放”，不是零落盘。除此之外不需要安装目录、不需要运行时文件。

### 8.3 功能可行性

子网代理、端口转发、ACL、日志在 2.7.1 中已有完整实现，本方案只做暴露与编排，不重写；实例句柄与只读快照接口也已由 `InstanceManager` 与 `CoreInstance` 公开。§5 的 E1（凭证存储门控解耦）已随 credential 栈删除而失效。

### 8.4 互通可行性

只要协议层冻结，本产品与官方节点在 network_name / 密钥 / MTU 一致时可直接组网。风险不来自实现，而来自“是否修改协议”这一决策，已列为红线。

feature 差异需要单独验证：对端启用 zstd / lzo / QUIC / KCP / IPv6 时，本产品应能协商降级或不参与该能力，而不是握手失败。该矩阵未实测前，互通结论只覆盖默认特性组合。

### 8.5 维护可行性

| 指标 | 数值 | 含义 |
|---|---|---|
| 内核代码 | 18.9 万行 / 440 文件 | 需要长期维护的主体 |
| 可移出代码 | 约 4.4 万行（19%） | web / gui / contrib 源码；已归档到 `archive/upstream/`，不再参与构建与依赖审计 |
| 依赖规模 | 1,126 个包 | 升级与安全响应面 |
| 测试存量 | 1,700+ 处 | 改内核时的回归资产 |
| git 依赖 | 4 个 | 已全部固定到具体 rev（不再跟随分支）；本地化尚未完成，取决于上游仓库可用性 |

结论：web / gui / contrib 等子 crate 已归档到 `archive/upstream/`，不再参与构建、不进入 Cargo.lock，构建与安全扫描面下降约五分之一。内核与依赖仍是主要成本；方案通过“协议冻结 + 缩小平台 + 默认关闭可选能力”把年度变更面压到最低。

### 8.6 可行性汇总

| 能力 | 结论 | 依据 | 残余风险 |
|---|---|---|---|
| 体积（目标 full 6–7 MB / mini 5–6 MB） | 未达 | 2026-12-13 以共享 `ui` 的单次构建实测各约 12.9 MB（§11.5）；发版已改为 mini 单独构建，但量级不变 | 需接受约 12.9 MB 的 full，或继续裁剪依赖 |
| 单文件 | 可行 | 资源静态嵌入 | Windows 驱动必须落盘一次 |
| 零构建界面 | 可行 | 单个静态 HTML，无构建链与第三方运行时 | 页面功能需手工维护 |
| 实例管理 / 只读状态 | 可行 | `InstanceManager` 返回句柄，`CoreInstance` 已有快照接口 | 必须保留 management-rpc |
| 双形态（full / mini） | 可行 | 同一产品层与内核，仅以 `ui` 特性隔离呈现层 | 两套验收需并行执行；发布须同源同版本 |
| 子网代理 / 转发 / ACL | 可行 | 内核已有实现 | 配置语义需对齐 |
| Windows / Linux | 可行 | 上游已验证双平台 | Windows 需提权；macOS / 移动端后续 |
| 与官方节点互通 | 可行 | 协议不动 | 改协议即失效；feature 差异需实测 |

---

## 9. 风险与边界

| 风险 | 影响 | 架构级应对 |
|---|---|---|
| 不再跟随上游后错过安全修复 | 漏洞响应滞后 | 关注公告，必要时在本仓库自行修复；关键模块保留回归测试 |
| 上游依赖的 4 个 git 仓库消失 | 无法构建 | 已全部 pin 到具体 rev；本地化完成后才能摆脱该依赖（待办） |
| 协议被无意修改 | 与官方节点断连 | 协议与加密冻结；变更需单独立项 |
| 页面为自写单页 | 扩展靠手工维护 | 页面无外部依赖、无构建链；按区块增量实现，接口由产品层校验 |
| Windows 驱动 / 杀软 | 启动失败或误报 | 官方驱动 + 哈希校验 + 旁置回退；不引入 WinDivert |
| 提权依赖 | 首次启动需管理员 / CAP_NET_ADMIN，与“双击即用”有摩擦 | 提权提示与失败路径明确；服务模式一次提权后免密运行 |
| 本地管理端口被本机程序访问 | 配置被篡改 | 仅回环 + 一次性凭据 + Cookie + Host 校验；服务模式凭据不落通用日志 |
| 单人维护 | 响应能力有限 | 移出外围子 crate、冻结默认能力、控制平台数量 |
| 双产物并行 | 版本漂移或验收遗漏 | 同源、同版本号、一次产出两包；验收矩阵按变体执行 |
| LGPL-3.0 与第三方许可 | 分发合规 | 自用无对外义务；对外分发需随附源码，并为静态链接的单文件提供可重链接材料；wintun 二进制适用其独立许可，随包附许可文本 |
| 功能裁剪过度 | 特定网络不通 | 可选能力保留代码，只改依赖声明即可恢复 |

---

## 10. 阶段划分

| 阶段 | 架构目标 | 判定标准 |
|---|---|---|
| P0 骨架 | 内核可被嵌入，单进程可启动 | E1 完成；双平台各产出 full 与 mini 两个可执行文件，均能与另一节点组网；实测体积写回本文档 |
| P1 可观测 | full 读通道成立；mini 状态可用 | full 页面展示的节点、路由、流量与内核一致；mini 的 status 输出与实例实际状态一致 |
| P2 可配置 | full 写通道成立 | 配置、子网代理、端口转发、ACL 改动生效并可持久化；明确哪些字段热更新、哪些需重建实例 |
| P3 可交付 | 两个变体的交付形态成立 | full：干净机器可用、提权路径明确、服务模式无交互、便携版换机即用；mini：后台运行无交互、无监听端口、status 可读、体积达标 |

每阶段结束时再确定该阶段的接口、字段与文件结构；不进本方案，避免过早固化。

当前状态（2026-12-17）：P0、P1 已完成；P1 含按需查询通道（`status` / `peers` / `routes` / `trace`）与日志落盘。P2 已完成配置写入（校验 → 原子写回 → 重启，失败回滚上一次配置与实例）；2026-12-16 起入口 `config.toml` 支持单实例 / manifest 多实例双模式，日志段（`[console_logger]` / `[file_logger]`）收归入口并进程级生效（见 §11.4 第 13 条），manifest 模式下管理页配置区只读。P3 未完成：驱动随包已由 `release` 流程提供（zip 内含 `wintun.dll`），仍需完成的是内嵌释放与便携模式开关（服务注册已提供：`service install`，Windows 走 SCM、Linux 走 systemd）；Linux musl 产物由 CI 构建、未在本机验证。P2 的写面范围与是否引入热更新待定，见 §10.1。

### 10.1 待定：P2 写通道的范围与热更新

状态：**待定，不进入实现**。本节只登记已核实的事实与候选路径，供后续决策，不作承诺。

待决的问题：P2 判定标准写的是"配置、子网代理、端口转发、ACL 改动生效并可持久化"，而界面实际可写字段只有 6 个（网络名、密钥、本机地址、监听、主机名、MTU，见 `talen/src/ui/config.rs` 的 `ConfigPatch`）。两者差距如何处理，未定。

已核实的事实（2026-12-11）：

| 事实 | 依据 |
|---|---|
| 子网代理 / 端口转发 / ACL 的"可改并生效"在启动读取配置文件这条路径上已经成立，属既有能力，不是 P2 的增量 | `ConfigFileControl::STATIC_CONFIG`，文件即权威 |
| 界面写入任一字段都会删除全部实例并重建，轮询就绪上限 15 秒，没有热更新路径 | `ui/config.rs` 的 `apply_config` / `restart_instances` |
| 写回使用 `toml::Value` + `to_string_pretty`，会丢失注释、按字母序重排键、把内联表展开为段表 | 2026-12-11 以 toml 1.1.6 实测；`toml_edit` 局部编辑可完整保留原文本 |
| 上游 2.7.1 管理面具备运行期补丁（`acl set`、`port-forward add/remove`、`whitelist`，不重启实例，并写回配置） | `core/src/management/full/config_patch.rs`；CLI 帮助文本原文 "without restarting easytier-core" |
| 该补丁的服务端在 `management` feature 下注册，本方案只开启 `management-rpc`，故当前不可用 | `core/src/management/mod.rs` 的 `#[cfg(feature = "management")]` |
| 补丁并非全字段覆盖：DHCP 取得地址时，`ipv4` 补丁被忽略 | `config_patch.rs` 的 `!candidate.get_dhcp()` 判定 |

候选路径与粗略成本（用于决策，非排期）：

| 路径 | 内容 | 成本 | 已知代价 |
|---|---|---|---|
| A 扩界面 | 界面补齐子网代理 / 端口转发 / ACL | 约 5 天 | 仍全部走重建实例，断流点增多；页面为手写 HTML，维护成本上升 |
| B 收窄定义 | 界面保持 6 字段，代理 / 转发 / ACL 明确只走配置文件 | 约 1 小时文档 | 若不同时改用 `toml_edit` 写回，界面每次保存都会格式化用户手写配置，"配置优先"不成立 |
| C 热更新 | 接入或复刻运行期补丁 | 约 5–8 天，另需一次 feature 边界决策 | 放开 `management` 会引入管理通道与体积增量；自写补丁需复制 partial-commit、端口预绑定与回滚契约，存在与上游漂移的风险 |

重新评估的触发条件（满足任一条再做决定）：

- 出现"运维不接触文件系统"或"多节点批量配置"的实际需求；
- "保存后短暂断线"被反馈影响正常使用；
- 上游将运行期补丁移出 `management` 门控，或 CLI 之外的入口成为主流用法。

另记一处独立缺陷，与本决策无关，可单独排期：界面保存会抹掉配置文件中的注释与分组（见上表第 3 行）。改为 `toml_edit` 局部编辑即可修复，工作量约 2 小时。

---

## 11. 附录

### 11.1 上游发布包实测（v2.6.4，分析起点）

```
easytier-windows-x86_64/
  easytier-core.exe        23.27 MB
  easytier-cli.exe          9.51 MB
  easytier-web.exe         20.81 MB
  easytier-web-embed.exe   23.60 MB
  wintun.dll                0.41 MB
  Packet.dll                0.21 MB
  WinDivert64.sys           0.09 MB
```

其他平台参考：Android APK 21.4–34.4 MB；macOS zip 28.8–32.2 MB；Linux x86_64 zip 24.3 MB；GUI AppImage 91.5–93.3 MB。

### 11.2 内嵌页面

| 文件 | 大小 | 说明 |
|---|---|---|
| talen/assets/{shell.html,app.js,views.js} | 9.5 KB / 6.0 KB / 45 KB | 视图分离：外框 + 通用渲染器 + 视图描述，无外部依赖 |

无第三方 UI 运行时、无图表包、无外部字体与网络请求。

### 11.3 代码参考位置（内核 2.7.1）

| 用途 | 文件 |
|---|---|
| feature 定义 | `talen/kernel/native/Cargo.toml` 的 `[features]`（2.7.1 约 266–410 行，行号随上游漂移） |
| 默认特性与 CLI 依赖 | `talen/kernel/native/Cargo.toml` 中 `default` 与 `cli` 条目 |
| 配置项全集 | `talen/kernel/core/src/config/toml.rs` |
| 运行开关（Flags） | `talen/kernel/proto/proto/common.proto` 第 8–95 行 |
| 准入卡配置 | `talen/kernel/core/src/config/toml.rs` 的 `AccessControlConfig`；相对路径锚定见 `talen/kernel/native/src/common/entry.rs`；E1 原 `credential_file` 已随凭据栈删除 |
| 实例管理与句柄 | `talen/kernel/native/src/instance/factory.rs` 的 `native_compact_instance_manager_with_runtime`；`talen/kernel/core/src/instance/manager.rs` 的 `run_network_instance` / `instances` |
| 只读状态接口 | `talen/kernel/core/src/instance/management.rs` 的 `peer_snapshots` / `route_snapshots` / `metric_snapshots` 等 |
| 启动入口 | `talen/kernel/native/src/easytier-core.rs`；`talen/kernel/native/src/core.rs` 为 CLI 参数定义且受 management 门控，不用作嵌入入口 |
| smoltcp 代码依赖 | `talen/kernel/native/src/instance/shared_virtual_nic/dispatcher.rs` 第 16 行 |
| 精简参考实现 | `archive/upstream/easytier-contrib/easytier-mini/` |
| 运行期配置补丁（§10.1 待定项） | `talen/kernel/core/src/management/full/config_patch.rs`；RPC 入口 `talen/kernel/core/src/management/instance_rpc/config.rs` |
| 配置写入与页面 | `talen/src/ui/config.rs`；页面 `talen/assets/shell.html`、`app.js`、`views.js` |

### 11.4 已确认决策

| # | 事项 | 结论 |
|---|---|---|
| 1 | Windows 服务模式交互 | 不驻留托盘、不自动打开浏览器；管理地址写日志，凭据写入权限受限文件 |
| 2 | 流量曲线 | 当前不实现图表；页面以表格展示节点连接统计（延迟、丢包、收发字节） |
| 3 | 移动端页面 | 原生壳复用同一套页面，不重写 |
| 4 | 目录规范 | 安装模式用系统目录；便携模式用可执行文件同目录，由开关或标记文件触发 |
| 5 | 与上游关系 | 上游源码作为 vendored 基线纳入本仓库，不带历史、不设 remote、不承诺同步 |
| 6 | 内核改造 | 仅 E1 一处；协议与加密不动 |
| 7 | 管理能力边界 | 关闭 management，保留 management-rpc；页面走回环 HTTP，产品层与内核走进程内调用 |
| 8 | 权限模型 | Windows 创建网卡/注册服务需提权；Linux 需 CAP_NET_ADMIN；便携模式不改变权限要求 |
| 9 | 交付变体 | 同源构建 full 与 mini；差异仅在呈现层与状态通道，用 `ui` 特性隔离 |
| 10 | mini 状态通道 | 无界面、无监听端口；本地 IPC 按需查询 `status` / `peers` / `routes` / `events` / `probe` / `trace`，空闲不写盘 |
| 11 | 直连与反射 | 不内置也不依赖外部 STUN；直连由 `[p2p]` 配置段显式开启（默认 `off`），地址观测由同网络 `mode` 含 `reflector` 的公网节点经带内探测提供 |
| 12 | 上游品牌残留 | 用户可见文本、日志、默认文件名、UA、防火墙组名一律改 talen；协议契约（`easytier.flag`、`et.net.`、TUN GUID、`easytier_version` 字段）与 LGPL 署名保留。清单见 `docs/upstream-residue.md` |
| 13 | 入口配置双模式与日志归属 | 入口恒为 `config.toml`：顶层无 `instance` 键为单实例网络配置，有 `instance` 键为 manifest 多实例；`[console_logger]`/`[file_logger]` 只从入口读取、进程级生效，按字段优先级 CLI 显式 > 配置文件 > 默认；manifest 模式下管理页配置区只读。详见 `docs/logging-config-plan.md` |

### 11.5 P0–P2 实测（Windows x86_64）

首轮 2026-12-10；状态通道、日志与 `trace` 改造后于 2026-12-12 复测（`cargo test -p talen` 73 个用例、`cargo build --release -p talen` 零警告）。2026-12-13 在 Win32 绑定迁移（`winapi` → `windows 0.62`）与 wasm 段落清理后重新构建，体积复测见下表；功能用例仍以 2026-12-12 那轮为准。

构建：`cargo build --release -p talen`；特性集合 `ring-crypto, dhcp-ipv4, icmp-proxy, logging, proxy-cidr-monitor, smoltcp, tun, management-rpc, endpoint-discovery`（未启用 `management`；2026-12-20 由 `aes-gcm` 切换为 `ring-crypto`，基准约快 2.8–3.7 倍，见 `kernel-resource-optimization.md` P2-1）。

| 产物 | 体积 |
|---|---|
| `tlm.exe` | 12.9 MB（13,535,232 B）— 该轮与 full 共享 `ui` 特性 |
| `tl.exe` | 12.9 MB（13,535,232 B） |

> 上表是 2026-12-13 那次**单次 `cargo build --release -p talen`** 的结果：两变体共享
> `ui`，所以大小相同。此后发版改为两次构建（mini 走 `--no-default-features`）。
> 2026-12-14 v0.1.4 的 CI 构建给出首个分开构建的实测（Linux musl，`strip`）：
> `tl` 13,378,448 B（12.8 MB）、`tlm` 13,153,168 B（12.5 MB）——**mini 只比 full 小
> 约 0.2 MB**，说明 `ui` 特性不是体积主因，达标要靠裁依赖而不是切变体。

说明：

- full 已接入回环 HTTP 只读界面 + 配置写入：随机端口、Host 回环校验；一次性 token 写入权限受限文件（Unix 0600；Windows 仅当前用户与 LocalSystem 的受保护 DACL），首次访问下发会话 Cookie。只读接口含 `/api/status`、`/api/peers`、`/api/routes`；配置接口 `GET /api/config` 回显、`POST /api/config` 修改（产品层校验 → 未变更则跳过 → 原子写回 TOML → 停止旧实例并重启 → 失败回滚旧配置与旧实例）。非法 IPv4 / MTU / 监听会被拒绝且不改动文件。
- `cargo build --release -p talen` 一次产出两个 exe，此时两者共享 `ui` 特性（`default = ["ui"]`）、体积相同；mini 只是不启动管理页、不做回环监听。发版流程改为两次构建：`tl` 用默认特性，`tlm` 用 `--no-default-features`（不含 `ui` 代码，体积更小），并分开发成 `talen-*` 与 `talen-mini-*` 两个压缩包，见 [release.md](release.md) §3。
- 状态通道改为**按需查询**：节点启动后在本机 IPC 端点（Windows `\\.\pipe\talen-<名称>`，Unix `<tmp>/talen-<名称>.sock`，0600）上提供只读快照，`status` / `peers` / `routes` / `trace` 每执行一次才采集一次，空闲时零磁盘写入。查询有 5 秒超时，节点卡住时报错而不是挂死。`--state-file` 降级为**可选导出**（给外部监控采集），不给就不写；`--no-state-file` 可压过环境变量。启用导出时，文件在**正常退出**（Ctrl-C / 实例停止）时删除，被强杀会残留，此时靠 mtime 陈旧检测兜底（超过 30 秒提示进程可能已退出）。
- 查询失败的三种结果**互不混淆**：端点无人监听 → `not running`、退出码 0（节点不在不算命令失败）；端点存在但当前账号无权访问 → `access ... was denied`、退出码 1，并提示改用提权终端或启动节点的账号（Windows 上节点以 SYSTEM 运行时普通账号必然撞到这条，实测见部署文档第 9.2 节）；其余错误原样抛出。把权限问题并进「未运行」会让值班的人去找一个其实活着的进程，所以不做这种合并。
- 对端集合以**路由表**为准，再按 `peer_id` 关联连接计数。只遍历连接表会把经中继到达的对端整行丢掉——实测三节点拓扑（两个叶子都不监听、只出站连中心节点）：旧实现 `peers` 只出 1 行、`status` 也报 `peers=1`，而网络里实际有 2 个对端。现在 `status` 的 `peers=` 与 `peers` 的对端行同源同口径（`peers` / `routes` 的第一行是本机，`cost=0`、`next_hop` 指向自身，与 `easytier-cli` 的 `Local` 行对应，因此不参与 `peers=` 计数），中继对端标 `direct=relay`，下一跳见 `routes` 的 `next_hop` 列（`peer_id` 等于自身即直连），中继行的 `tunnel`/`rx`/`tx` 为空是正常的：流量不落在本机连接上。
- 「是否直连」**不用** `directly_connected_conns` 判断，改用路由判据（`next_hop == peer_id`，即 `cost=1`）。原因：内核构造该列表时排除了打洞连接（`peers/conn/peer.rs::get_directly_connections` 过滤 `is_hole_punched`），而打洞成功的路径恰恰是 `cost=1` 的一跳直连——用旧判据会把打洞成功标成 `relay`，`status` 的 `direct=` 还会显示 0，正好与「打洞是否成功」这个最常问的问题相反。内核用例 `instances_build_direct_connection_via_upnp_udp_hole_punch` 断言了打洞成功后 `route.cost == 1` 且存在 UDP 连接，可作对照。该判据抽成纯函数并有单测；**完整打洞链路未在本机复现**（本机无 STUN/NAT，两个叶子之间打不出洞，`cost` 稳定为 2），端到端当时仍待真实 NAT 环境验证（后续已由带内直连 netns e2e 与真实组网验证覆盖，见 [inband-direct-design.md](inband-direct-design.md)）。
- 日志默认落盘：控制台与滚动文件（默认配置文件同目录 `talen.log`，100 MB × 10）都输出 `info`；文件写入用行缓冲，进程运行期间即可 `Get-Content -Tail`。`--log-file-level off` 可关闭文件日志。
- 新增 `trace <对端>`：把「到某个对端的整条链路」和「每跳要多久」分开回答。**路径**来自中心节点的全局拓扑——路由表本身答不了这个问题，因为每个对端的 `next_hop_peer_id` 都是**本机**把包交给谁，远端对端全都指向同一个第一跳，只按它倒推会把三跳路径缩成「第一跳 → 目标」；真正的中转顺序在 `global_peer_map` 里（每个节点上报自己的直连邻居与实测时延），本机已缓存且每 10–15 秒刷新，本地按内核同一套规则重算即可，**不发查询包**。重算必须复现内核的两个细节才算等价而非近似：一是 `avoid_relay_data` 节点的出边代价加 `AVOID_RELAY_COST`（内核 `normalize_edge_cost`），否则会算出穿过「不转发数据」节点的路径——菱形拓扑实测过，内核选 A 分支、未复现时选了 B；二是未测链路按 500 ms 占位（`RouteCostCalculatorImpl::calculate_cost`）。用字典序 Dijkstra on `(跳数, 时延)` 一次搜索即可等价于内核「先最少跳数、再在等跳子图上最小 cost」的两步法。**已知与内核不一致的场景**：内核 OSPF 邻接（`conn_map`，`SyncRouteInfo` 交换）与中心上报（`ReportPeers` 的 `list_peers()`）不同源，瞬态下边集可能不同；`suppressed_peer_ids` 与 foreign network 拓扑产品层拿不到；`latency_first = true` 时内核按纯延迟选路而本实现固定按跳数优先。因此输出用 `kernel_next_hop` 与 `hops[0]` 对比做自检，不一致就提示「以 `routes` 的 `next_hop` 为准」；拓扑尚未同步时退化为「只显示第一跳」并在 `source` 字段标注，不把不完整路径当完整路径。**时延**只能现测——路由表的 `path_latency` 是各段链路代价之和，而链路代价在中心节点测到时延之前会退化成每段 `500` 的占位值（实测两跳拓扑为 `501`），所以它不能当延迟读。探测走内核已有的 peer RPC 通道，负载是 `PublicIpv6AddrRpc.GetLease`：选它是因为它是**每个节点都无条件注册**的只读 RPC（注册点在路由组件，不在可选特性里）、不改任何状态，而探针只关心「有没有回包、用了多久」——远端回一个「没有租约」的错误同样是完整的一去一回。RPC 包不受 `disable_relay_data` 约束（`is_relay_data_packet` 只归类数据面包），所以**中继对端无需任何额外配置即可探测**，实测两跳对端 0% 丢包。逐跳探测的累计 RTT 就是 traceroute 语义，相邻两跳的差值即该段链路时延。上限 6 秒总预算，超出把剩余跳标 `skipped`，避免命令看起来卡死。
- 顺带修一个**单位 bug**：`Route::path_latency` 本身就是毫秒（`peer_center` 的代价函数返回 `DirectConnectedPeerInfo::latency_ms`，上游 `easytier-cli` 也原样打印），而 `peers` / `routes` 之前又除了一次 1000，把 `501 ms` 的两跳路径显示成 `0.5 ms`——这也解释了早前「中继行延迟恒为 0.0」的现象：不是采集不到，是显示口径错了。现在两处同源（`projection::path_latency_ms`）并有单测。
- 组网冒烟通过：full 与 mini 两个独立进程（`no_tun = true`、`bind_device = false`）经 `tcp://127.0.0.1` 互连；full 的 `/api/peers` 与 `/api/routes`、mini 的 `peers` / `routes` 均显示 `peers=1`、`sl-b / 10.144.144.2/24`。无凭据请求返回 401，携带会话 Cookie 可正常读取。
- Linux `x86_64-unknown-linux-musl`：当前构建机缺少 musl C 交叉编译器，而 `endpoint-discovery` 引入的 `ring` 需要 C 编译。已确认保留 `endpoint-discovery`，Linux 包在具备 musl 交叉工具链（或 CI）的环境构建，不在本机强推。
