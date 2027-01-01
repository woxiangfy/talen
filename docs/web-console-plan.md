# 管理控制台：功能规划与实施建议

| 项目 | 内容 |
|---|---|
| 状态 | 规划稿（内核接口核对至 2026-12-12 工作树；P1 已全部实施，2027-01-01 复核） |
| 对标 | easytier-web 2.7.1 控制台（`archive/upstream/easytier-web`） |
| 现状 | 诊断（拓扑 + 事件时间线）、路径追踪、概览 KPI、实例/节点/连接/路由表、分组配置表单 + 原始 TOML（脱敏/显示原文/保存回滚）；前端拆为 shell.html + app.js + views.js |
| 目标 | 单机控制台：看清网络 → 定位问题 → 改配置 → 验证，闭环 |

> 复核（2026-12-20，已实施）：P1 的「拓扑图 + 事件时间线」已单独复核，实施方案见 `docs/console-p1-topology-timeline-plan.md`。要点：全局拓扑可直接读 `global_peer_map_snapshot`（p2p 自选中心聚合，不依赖公共服务器）；**事件时间线不能直接读 `management_events()`**——`tl` 只启用 `talen-native/management-rpc` 而非 `management`，`EventJournal` 在当前构建里是空壳，改为在 talen 层通过 `subscribe_native_instance_event` 订阅实例事件总线自建环形日志（内核零改动）。§2.1 第 5、7 项与 §6 拓扑布局一项以新文档为准。最终范围：事件采集器为通用能力（`tl`/`tlm` 均编译运行，新增 `tl events` / `tlm events` 查询命令与本机环形 1024 条）；拓扑投影与诊断区页面仅在 `ui` 特性的 `tl` 控制台编译，`tlm`（mini，`--no-default-features`）不编译拓扑/页面。
>
> 复核（2027-01-01，P1 剩余已实施）：`ui/mod.rs` 拆出 `router.rs`（路径→用例）与 `service.rs`；静态资源拆为 `shell.html` + `app.js`（通用渲染器/轮询/错误提示）+ `views.js`（8 个视图描述，诊断拓扑与时间线原样迁入）；`ui/config.rs` 改用 `toml_edit` 局部编辑（保留注释与键序），新增原始 TOML 读写（默认脱敏，`?reveal=1` 显示原文后可编辑，保存校验→重建→失败回滚）；`projection::collect_peers` 补齐主机名/地址/隧道/P2P/版本/延迟丢包/收发，`trace::collect_report` 为页面提供路径追溯 + RTT 探测。接口保持同源无版本：`GET /api/{status,peers,routes,events,topology,trace,config,raw}`、`POST /api/config`、`POST /api/raw`、`GET /app.js`、`GET /views.js`；未引入 `/api/schema`、`/api/data?view=` 与 `/api/intent/*` 抽象，视图依赖与呈现均在 `views.js`（新增复用现有数据的只读视图只改 `views.js`），轮询仍为 HTTP 短轮询。P1 表单分组覆盖「需重启（网络身份/地址/监听/主机名/MTU）」与「只读（实例 id/peer id/版本/运行监听/连接统计）」；ACL/端口转发/代理网段/出口节点等热生效高级项留待 P2（功能 17–20），当前以原始 TOML 兜底。

---

## 1. 结论（先说建议）

1. **不做"设备"概念**。上游的「设备列表 / 成员管理」在我们这里是「本机实例 + 远端 peer」。照搬会引入一个不存在的对象层。
2. **不引入前端构建链，但要拆页面**。保留单文件内嵌，把「一个 script 函数」拆成「渲染器 + 视图描述」，否则功能越加越乱。
3. **接口不留版本与兼容层**。页面与接口同源嵌入同一二进制，不存在版本错配，`/api/v1` 这类前缀没有意义。
4. **写入先做对、再做快**。一期统一「校验 → 局部写回 → 重建 → 失败回滚」，热补丁（`web-client`）后置；断流在页面上明说，不假装是热生效。
5. **性价比最高的两件事是拓扑和事件**。数据已在内核（`global_peer_map_snapshot`、`management_events`），只缺页面；它们直接回答"网络长什么样"和"为什么断了"。
6. **多实例原定不做，2026-12-16 已推翻**：入口 `config.toml` 增加 manifest 模式承载多实例（`instance = ["a.toml", "b.toml"]`），见 `docs/logging-config-plan.md`；控制台一期在 manifest 模式下配置页只读，不做按实例编辑。

---

## 2. 功能矩阵

优先级依据：是否补齐「看清 → 定位 → 修复 → 验证」闭环。数据来源列均已在内核验证存在。

### 2.1 看清（P1）

| # | 功能 | 解决什么 | 数据来源 | 生效 | 期 |
|---|---|---|---|---|---|
| 1 | 概览 KPI | 进程是否健康、有几个实例、多少节点 | `node_snapshot` / `peer_snapshots` / `metric_snapshots` | 读 | P1 |
| 2 | 节点表 | 谁在线、直连还是中继、延迟丢包 | `peer_snapshots` + `route_snapshots` | 读 | P1 |
| 3 | 连接明细 | 同节点多条隧道时哪条在跑 | `peer_snapshots.conns.stats`（延迟/丢包/收发/隧道类型） | 读 | P1 |
| 4 | 路由表 | 下一跳、路径延迟、代理网段 | `route_snapshots` | 读 | P1 |
| 5 | 拓扑图 | 网络形状、孤岛、绕行 | `global_peer_map_snapshot` | 读 | P1 |
| 6 | 路径追踪 | 我的流量经过谁、几跳 | `projection::shortest_path` + `probe_peer` | 读 | P1 |
| 7 | 事件时间线 | 为什么断了、什么时候加的监听 | `management_events` | 读 | P1 |

### 2.2 配置（P1–P2）

| # | 功能 | 解决什么 | 数据来源 | 生效 | 期 |
|---|---|---|---|---|---|
| 8 | 分组配置表单 | 改配置不用记 TOML 键名 | `toml_config()` + `TomlConfig` 校验 | 重建 | P1 |
| 9 | 原始 TOML 编辑 | 表单覆盖不到的高级项 | 配置文件 + `toml_edit` 局部编辑 | 重建 | P1 |
| 10 | 导入 / 导出 | 迁移、备份、对比 | 配置文件 | 重建 | P2 |
| 11 | 实例启停 / 重建 | 改坏后快速恢复 | `run_network_instance` / `delete_network_instances` | 热 | P2 |

表单分组必须按**影响面**分，而不是按 TOML 结构分：

| 分组 | 字段 | 页面提示 |
|---|---|---|
| 热生效 | ACL、端口转发、代理网段、出口节点 | 保存即生效 |
| 需重启 | 网络身份、`ipv4`、`listeners`、`hostname`、MTU、VPN 门户 | 保存将重建实例，短暂断线 |
| 只读 | 实例 id、peer id、版本、运行监听、连接统计 | 不可编辑 |

### 2.3 修复（P2）

| # | 功能 | 解决什么 | 数据来源 | 生效 | 期 |
|---|---|---|---|---|---|
| 12 | 手动连接节点 | 发现失败时手动兜底 | `add_connector` / `remove_connector` / `list_connectors` | 热 | P2 |
| 13 | 断开指定 peer | 清掉坏连接、触发重连 | `close_peer_conn` | 热 | P2 |
| 14 | 出口节点切换 | 换出口不改配置重启 | `update_exit_nodes` | 热 | P2 |
| 15 | 日志级别 | 现场提级排查 | `common::log::set_file_level`（文件级；控制台级未导出） | 热 | P2 |
| 16 | 日志尾部 | 不登录机器看日志 | 滚动日志文件 | 读 | P2 |

### 2.4 网络能力（P2–P3）

| # | 功能 | 解决什么 | 数据来源 | 生效 | 期 |
|---|---|---|---|---|---|
| 17 | ACL 规则编辑 | 谁能访问谁、哪个端口 | 配置 `[acl]` + `apply_config_patch` | 热/重建 | P2 |
| 18 | ACL 命中统计 | 验证规则确实生效 | `acl_stats` | 读 | P2 |
| 19 | 子网代理 | 把本机局域网带进虚拟网 | 配置 `proxy_network` + patch | 热/重建 | P2 |
| 20 | 端口转发 | 把虚拟网端口暴露到本机 | 配置 `port_forwards` + patch | 热/重建 | P2 |
| 21 | 监听映射 | NAT 后的公网地址声明 | 配置 `mapped_listeners` | 重建 | P3 |
| 22 | 临时凭证 | 访客短期接入、到期失效 | `generate_credential` / `revoke_credential` / `credential_snapshots` | 热 | P3 |
| 23 | VPN 门户 | WireGuard 客户端接入 | `vpn_portal_info`（需 `wireguard` feature） | 读 | P3 |

### 2.5 明确不做

| 项 | 原因 |
|---|---|
| 登录 / 注册 / 验证码 / OIDC / 会话 | 单机单用户，回环 + 一次性令牌已足够 |
| 设备注册表、拉黑、enroll 命令 | 依赖中心服务端，我们没有这个层 |
| 中央网络下发、成员配置托管、webhook | 同上；配置权威在本机文件 |
| SQLite / 迁移 | 没有需要持久化的服务端状态 |
| 多实例（多网络并行） | ~~需把配置模型改为目录/多段；收益低于成本~~ 2026-12-16 已改为支持：入口 manifest 模式，见 `docs/logging-config-plan.md`；控制台一期只读 |
| 图表库 / 组件库 / 路由库 / CDN | 违反单文件与零构建约束 |

---

## 3. 分期与验收

### P1：可观测闭环 + 配置可写

交付：功能 1–9。

配套重构（必须同期做，否则 P2 会继续堆在单页里）：

| 位置 | 动作 |
|---|---|
| `talen/src/ui/mod.rs` | 拆出 `router.rs`（路径→用例）、`service.rs`（用例入口） |
| `talen/src/ui/config.rs` | 改为 `intent`：`toml_edit` 局部编辑；按分组打补丁；保留现有回滚契约 |
| `talen/src/projection.rs` | 增加 `topology`、`events`、`peer_detail` 三个投影 |
| `talen/assets/index.html` | 拆为 `shell.html` + `app.js`（通用渲染器）+ `views.js`（视图描述） |
| `talen/src/ui/http.rs` | 增加路由表与静态资源分支；保持一请求一连接 |

验收：
- 页面展示的实例、节点、路由、拓扑与 `tl peers` / `tl routes` 一致。
- 保存配置保留注释与键序；重启失败回滚文件与实例。
- 新增一个只读视图只改 `views.js`，不改渲染器与路由。

### P2：修复与网络能力

交付：功能 10–20。

关键决策：ACL / 端口转发 / 代理网段是否开 `web-client` 走 `apply_config_patch`。建议**先全部走重建**，观察真实断流影响后再决定，因为开 `web-client` 会增加编译面与依赖，而收益只在"少断一次线"。

验收：
- 每个写操作有明确成功/失败反馈，失败不改变运行态。
- ACL 保存后 `acl_stats` 能反映命中变化。

### P3：按需

交付：功能 21–23、流量曲线、i18n/主题。
先做凭证与 VPN 门户的**可行性验证**（secure mode 依赖、feature 体积），再决定是否进产品。

---

## 4. 接口形态（压缩版）

页面与接口同源，不留版本前缀：

```
GET  /api/schema            视图描述
GET  /api/data?view=<name>  快照（按视图取）
POST /api/intent/<action>   写意图（统一 JSON 体）
GET  /api/raw               原始 TOML
```

- `schema` 描述视图树、列、表单分组、动作；页面只渲染与提交。
- `data` 只返回当前视图需要的 DTO，不再是三张表全量轮询。
- `intent` 统一返回 `{ok, error?, applied:"hot"|"restart"}`。
- 鉴权、Host 校验、写锁、错误映射全部在控制面，用例不感知 HTTP。

---

## 5. 主要风险

| 风险 | 影响 | 应对 |
|---|---|---|
| 一期重构拖住功能 | 页面迟迟不变 | 先做「拓扑 + 事件 + 原始 TOML」，这三个不依赖视图描述完成 |
| 手写 HTTP 扩展 | 接口增多后分支膨胀 | 路由表 + 统一响应函数；不引框架 |
| 重建断流 | 用户改一个字段全实例重建 | 页面按影响面分组并显式提示；P2 再评估补丁 |
| 原始 TOML 泄露密钥 | 截图外传 | 默认脱敏，显示原文二次确认 |
| 凭证 / VPN 门户依赖未验证 | 做完不可用 | P3 前先做一次端到端验证再排功能 |

---

## 6. 需要拍板

| 问题 | 建议 | 影响 |
|---|---|---|
| ACL/转发是否一期就上热补丁 | 不上，先重建 | 决定是否引入 `web-client` |
| 是否保留 `/api/v1` 前缀 | 不保留 | 决定接口是否允许破坏性演进 |
| 拓扑用 SVG 手绘还是引入图布局算法 | 手绘力导向（节点数 < 50） | 决定是否需要额外计算代码 |
| 明确放弃多实例？ | 原：放弃；2026-12-16 改为支持 manifest 多实例（控制台一期只读，见 `docs/logging-config-plan.md`） | 配置模型扩展为 单实例 / manifest 双模式 |
