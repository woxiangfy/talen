# 上游 EasyTier 修复跟踪

| 项目 | 内容 |
|---|---|
| 文档状态 | 维护中（每次跟踪/移植按 §1 流程执行并更新） |
| 同步策略版本 | 2026-12-19 v3（差异台账 + 五阶段流程 + 分级门禁 + 提交前检查清单 + §1.5 分区跟踪黑/白/灰名单） |
| 上游仓库 | https://github.com/EasyTier/EasyTier |
| 我们的基线 | 上游 main 快照 `d6a1b6d`（2026-12-05）；版本号仍为 2.7.1（派生自 EasyTier 2.7.1 系列，源码包含 v2.7.1 tag 之后到 `d6a1b6d` 的提交） |
| 上次检查窗口 | 已连续覆盖 `d6a1b6d..0fbd4e8`：12-10～12-12 补查 12 个 + 12-13～12-15 8 个 + 12-17～12-19 9 个，共 29 个提交 |
| 检查覆盖到的上游提交 | `0fbd4e8`（2026-12-19，`fix(peers): scope IPv6 subnet broadcast to local CIDR and honor enable_ipv6 (#3007)`）；2026-12-19 评估时上游 `main` 仍为 `0fbd4e8` |
| 上次检查时间 | 2026-12-19 21:30 +08:00（§3.3 的 9 个提交全部完成评估：5 个移植、2 个核对关项、1 个暂缓、1 个已满足；水位推进至 `0fbd4e8`，见 §3.3 与 §5。暂缓项 `9c5421a` 已于同日晚间按 P1 门禁专门移植，`730f274`） |
| **下次起点** | **`0fbd4e8..main` 中 2026-12-19 21:30 之后的新提交**；若上游历史被改写，则按日期重新取 2026-12-16 之后的全部提交并与此表去重 |
| 实现进度 | 低风险批次 5 项已移植（`0c33b54`）+ 基线测试稳定性修复 `d0dbf98`；开放 PR `#3008`/`#3007`/`#3001` 已按 PR head 移植（`a36dc3e`/`099fadc`/`6e657d1`），其合入版 `a231619`/`0fbd4e8` 已核对（§3.3）；12-17～12-19 批次已全部处置（`387ea03`/`0ed7ac2`/`12fc3a4`/`fd1245e`/`91c4c1f`/`32af81b`/`b027c29`）；`9c5421a`（OSPF 双策略合表）已按 P1 门禁移植（`730f274`）；上游安全模式栈已于 `c5d5a30` 整体删除，改走 `require_e2e`（P1–P3） |

> 本文档只记录「上游改了什么、我们是否能用、用到哪一步」，不替代 `docs/upstream-residue.md`
> （残留清理清单）和 `docs/legacy/secure-mode-migration.md`（已废弃的安全模式迁移方案存档）。

---

## 1. 同步策略（每次跟踪/移植都照此执行）

**总原则：上游提交只对上游当时那棵树成立。** 本仓相对上游已有改名、依赖替换和模块裁剪，
任何移植都必须在本仓重新证明语义等价，不能把上游 diff 当文本直接搬运，更不能因为「上游 CI 过了」
就跳过本地验证。拿不准时：宁可不跟，也不带不确定依赖硬套。

### 1.1 本仓相对上游的已知差异台账（每次移植前先对照）

| 差异 | 本仓现状 | 对移植的影响 / 必查项 |
|---|---|---|
| crate / 二进制改名 | `easytier-core/native/proto` → `talen-core/native/proto`；产品只有 `tl`/`tlm`，不启用 `talen-native` 的 `management` feature | 路径映射；判断改动是否落在产品发布路径；trace target、日志/错误前缀等需改为 `talen_*`，不能保留上游 crate 名 |
| 有序哈希容器替换（`d0ea7f7`） | `ordered_hash_map::OrderedHashMap` → `indexmap::IndexMap`（如 `peers/route/peer_ospf_route.rs` 的 `peer_infos` / `conn_map`） | **两者语义不同**：`OrderedHashMap::insert` 更新已有 key 会移到表尾，`IndexMap::insert` 保持原位。移植若触达有序表（同步行、缓存、OSPF 行）、依赖遍历顺序/游标的逻辑，必须逐个更新点核对顺序不变量：需要移尾时显式 `shift_remove` 后再 `insert`，删除也统一用 `shift_remove`，并补确定性顺序测试 |
| 依赖 / 构建裁剪 | 已移除 `windivert`；proto 构建 `zip = 8.6 default-features=false` + `deflate-flate2-zlib-rs`（已满足 `176eca1`）；本地调整过 `git-version` 等依赖；`Cargo.lock` 独立 | 不要整段照搬上游 `Cargo.toml` / `Cargo.lock`；依赖升级按 `docs/cargo-dependency-plan.md` 单独评估，不随 bugfix 夹带 |
| 模块裁剪 | 无 `resolv_conf.rs`、`gateway/relay.rs`、WASI host、`easytier-web` / `easytier-uptime` / `easytier-go` / `easytier-js` 等 | 依赖缺失模块的提交不能整体套用；只拆内核可独立部分，否则标记「不适用/需适配」等模块补齐再跟 |
| 安全模式栈已删除（黑名单，2026-12-19） | `c5d5a30`（P0）整体删除上游 secure_mode 栈：`peers/conn/peer_session.rs`、`peers/credential_manager.rs`、`peer_conn` / `relay_peer_map` 的 Noise 握手与会话路径、`peer_rpc.proto` 的 `PeerConnNoiseMsg*` / `RelayNoiseMsg*`、`PeerFeatureFlag.secure_mode=12` 与 `is_credential_peer=8`（已 reserved）；加密改走自有 `require_e2e`（P1–P3：`a5e04e4` / `5df750e` / `b8c7e9c`） | 上游安全模式 / Noise 会话 / credential 相关提交（已合入 `4efa852` / `f16ab65` / `db03ec3` / `4f73dab`，仍开放的 `#2976` / `#2979`）**不适用、不移植**，不得把已删栈带回；`01905ce` 未取的凭据信任校验随该栈一并放弃。共享 message 新字段须防撞号：本仓已用 `HandshakeRequest.e2e_required = 8`、`PeerFeatureFlag.require_e2e = 13` |
| feature 门控差异 | 产品未启用 `management` / `socks5` / `kcp` / `magic-dns` 等；CI 与本地默认构建覆盖面不同 | 先确认受影响 feature 是否在 CI/产品构建面内；至少对触达 feature 做 `cargo check --tests`，不能只测默认 feature |
| 其它本地改动 | 注释、warning 清理、可见性/工具链配置等存在小改 | cherry-pick 前做三方比对，上下文不匹配就手工回移，不以「上游只有这一个文件」为由覆盖 |

### 1.2 五阶段流程

**Stage 1 拉取与登记（Scan）**

1. 起点用「SHA 水位 + 日期」双条件：打开上游 `commits/main`，取顶部「下次起点」范围（水位提交之后
   且提交日期不早于上次检查日期；当前为 `f7d6fc8` 之后、2026-12-16 起）；不假设上游历史未被改写，
   历史被改写时按上次检查时间重新枚举并按 SHA 去重。
2. 每条记录 SHA、日期、标题（PR），逐条读 diff；对复杂提交再读 PR 页拿动机、验证说明、混跑/兼容注意事项。
3. 识别提交关系：是否成组、是否有前置依赖、是否 revert/部分 cherry-pick、是否混有无关重构。
4. 先按 §1.5 分区分流：黑名单只登记「不适用（安全模式栈已删除）」不读 diff，灰名单只登记「仅观察」，
   白名单才逐条读 diff；在 §3 表登记一行并归类（状态图例见 §3 表头），写清「改了什么、为什么用/不用、
   依赖是什么」；未读完/结论未定不要推进水位。

**Stage 2 可移植性评估（Assess）**

1. 路径映射后做**三方比对**：上游父提交文件 vs 上游补丁 vs 本仓当前文件；同时查本仓是否已有等价实现
   或后续提交（`git log -S` / 对同名函数比对）。

   | 上游路径 | 本仓路径 |
   |---|---|
   | `easytier-core/src/...` | `talen/kernel/core/src/...` |
   | `easytier/src/...` | `talen/kernel/native/src/...` |
   | `easytier-proto/proto/...` | `talen/kernel/proto/proto/...` |

2. 对照 §1.1 差异台账：目标文件是否涉及改名、容器语义、裁剪模块、feature 门控、安全模式 API 代差。
3. 检查前置依赖：所需类型/函数/能力位/依赖版本是否已在基线；依赖不齐时选择「整组一起跟」「拆纯逻辑部分」
   或「暂不跟」，并写明拆分边界。
4. 给出处置与风险级别（§1.3），列出涉及文件、测试、回滚点。只分析不动代码的结论也写「未移植」。

**Stage 3 实施（Port）**

1. 一个上游提交对应一个本地提交（或明确的一组），不混入无关重构和顺带清理；commit message 标注
   upstream SHA/PR 与本地适配点，便于回溯和单提交 revert。
2. 上下文不匹配按设计手工回移；因本地差异做的每一处改动都要能说明原因，并尽量配测试。
3. 涉及 proto：先核对字段号空闲、是否 `optional`/有默认值、旧节点是否忽略未知字段、serde/TOML 是否兼容；
   涉及配置结构时确认旧配置可反序列化。
4. 行为类修复优先先写能复现缺陷的确定性测试（确认失败），再落修复；原提交自带测试要一并带齐，
   不能只搬实现不带测试。
5. 触达本地替换过的容器/API 时，逐一审计全部更新/删除/遍历点，而不是只改上游 diff 覆盖到的行。

**Stage 4 验证（Verify）——按风险级别过门禁**

| 级别 | 典型改动 | 必过门禁 |
|---|---|---|
| P0 安全/协议/依赖 | 密钥与会话、`peer_rpc`/配置 proto、依赖或容器语义变化、跨模块并发核心 | 整组设计与兼容审查 + 全套门禁；proto 字段/旧节点兼容核对；受影响 feature 矩阵 `cargo check --tests`；`cargo test -p talen-core --lib`（含新增回归）；高并发 stress；release 零新 warning；`fmt`/clippy；Linux/Windows/MSRV CI 全绿 |
| P1 内核逻辑 | 路由/同步/peer 状态机、并发、凭据、数据面修复 | 全套单测 + 确定性回归测试 + 高并发 stress（`--test-threads=256` 循环 ≥30 轮无失败，必要时先跑基线确认是否既有问题）+ release 零新 warning + CI 全绿 |
| P2 性能/健壮性/夹具 | 单文件性能优化、缓冲/遍历、测试夹具（无并发状态机改动） | 目标测试 + 受影响 crate `cargo test --lib` 全量 + `cargo check --tests`（覆盖触达 feature）+ release 零新 warning + CI 全绿；`fd07fe4` 这类仅 Linux 编译的文件，Windows 本机无法实跑时如实标注，由 Linux CI 覆盖 |
| 不适用/仅参考 | 未引入的 crate、已满足项、纯功能新增未排期 | 只登记结论，不改代码 |

通用要求：

- 本机验证至少包括：受影响 crate 的 `cargo test --lib` 全量（不只跑单测名）、受影响 feature 的
  `cargo check --tests`、`cargo fmt --check`、与 CI 一致的 clippy、`cargo build --release -p talen` 零新增 warning。
- 时序/并发相关改动：单独跑通不算数，必须放进整套测试并发下重复跑；高并发循环建议 ≥30 轮，
  并在修复/移植前记录基线复现率作为对照（能复现时）。新增回归测试应「移植前失败、移植后通过」。
- 平台限制：本机只能验证 Windows 时，Linux-only 代码与 CI 才能跑的测试要在记录里标明「未本机验证，待 CI 复核」，
  不能默认通过。
- CI 失败处理：先判定是否基线既有（对比同用例在改动前的运行历史/基线提交），已有证据支持既有偶发才允许
  重触发；否则一律按回归处理，定位修复或 revert。**不得无证据归因为 flaky。**
- 验证未闭环（CI 红、门禁未跑）前，不把该提交标成「已移植完成」。

**Stage 5 收尾与回滚（Land）**

1. 推送后确认 `gate / msrv`、`gate / linux`（Format/Check/Clippy/Test kernel）、`gate / windows` 全绿，
   记录 run id 与提交号；失败按 Stage 4 的 CI 失败处理。
2. 更新 §3 对应行状态/验证结果、§5 变更记录、顶部水位/实现进度；同步 `.workbuddy/memory/YYYY-MM-DD.md`。
3. 回滚策略：保持每项上游移植原子化；合入后出现回归，优先 `git revert` 对应移植提交恢复基线，
   再分析原因。文档提交与代码提交分开，避免文档改动触发 CI 时掩盖真实失败定位。

### 1.3 提交前检查清单（移植类改动手动逐项勾）

- [ ] 已在 §3 登记上游 SHA/PR，识别了提交组、前置依赖与上游侧注意事项
- [ ] 已完成三方比对（上游父文件 / 上游补丁 / 本仓当前文件）
- [ ] 已对照 §1.1：改名、有序容器语义、裁剪模块、feature 门控、安全模式 API 代差逐项确认
- [ ] 前置/同组提交是否齐备；拆分边界已说明；未齐不硬移
- [ ] 涉及 proto / 配置格式时已核对字段号、optional 默认值、旧节点与旧配置兼容
- [ ] 上游测试已带齐；本地适配点有回归测试（行为修复先红后绿）
- [ ] 路由/同步/并发改动已做高并发 stress，并与基线复现率对照
- [ ] 受影响 crate `--lib` 全量测试通过；未能在本机验证的平台/feature 已标注并留待 CI
- [ ] `cargo fmt --check`、clippy、`cargo build --release -p talen` 无新增问题
- [ ] 提交原子、message 标注 upstream SHA、diff 仅含预期文件
- [ ] 推送后 CI 三门禁全绿并记录 run id；失败已按基线/回归判断处理
- [ ] 已更新本文档（§3 / §5 / 顶部水位）与工作区记忆日志

### 1.4 下次跟踪快速路径

1. 按 §1.2 Stage 1 取新提交并登记 §3；能移植的按 Stage 2～5 执行。
2. 每条更新 §3 状态（已移植 / 已部分移植 / 整包 / 建议跟 / 可选 / 不适用 / 已满足）与本仓提交号、验证证据。
3. 更新顶部「检查窗口 / 覆盖提交 / 检查时间 / 下次起点」与 §5；工作区记忆同步追加一条本轮记录。

### 1.5 分区跟踪：黑名单 / 白名单 / 灰名单（2026-12-19 起）

上游不是所有改动都值得跟。Stage 1 登记前先按本节分流，避免在已分叉的子系统上做无效移植：

| 分区 | 范围 | 处置 |
|---|---|---|
| **黑名单（不跟）** | 上游 secure_mode / Noise 会话 / credential peer 栈：`peers/conn/peer_session.rs`、`peers/credential_manager.rs`、`peer_conn.rs` 的 Noise 握手与会话路径、`relay_peer_map.rs` 的 Noise 部分、`peer_rpc.proto` 的 `PeerConnNoiseMsg*` / `RelayNoiseMsg*` / `PeerConnSessionActionPb`、`PeerFeatureFlag.secure_mode` 与 `is_credential_peer`（本仓已 reserved 8/12）、vpn-portal 的 Noise 密钥脱敏、`docs/peer_session_root_key_protection.md` 一类文档 | 本仓已于 `c5d5a30` 整体删除该栈，加密改走自有 `require_e2e`（P1–P3）。相关提交（已合入 `4efa852` / `f16ab65` / `db03ec3` / `4f73dab` 及仍开放的 `#2976` / `#2979`）**一律不移植**，§3 不再逐条评估；上游提交只碰黑名单路径即判「不适用（安全模式栈已删除）」，混合提交只拆出非安全模式部分 |
| **白名单（继续跟）** | 共享内核路径的性能与 bugfix：`peers/conn/peer.rs` / `peer_map.rs`、`peers/route/*`（OSPF 路由与同步）、`tunnel/framed.rs`、RPC 队列 / ring、`dns`、`connectivity`、IPv6 广播、`tun`、`proxy`、`packet/flow`、CLI / config 等 | 按 §1.2 五阶段正常跟踪移植；每条仍须过 §1.1 差异台账与 §1.3 门禁 |
| **灰名单（按需 / 暂缓）** | 大型新功能与架构变更：DERP overlay peers（#3009–#3012）、可插拔外部 transport（#2935）、foreign-network 中继流量统计 / 配额（#2998）、zone-scoped meshing（#2960）、HTTP(S) 拉取 TOML（#2883）、web / GUI / wasi / go 等 | 默认只登记「仅观察」，不排期；产品明确需要时再按整组设计评估。本仓未引入的 crate（web / uptime / go / js）直接「不适用」 |

补充规则：

- **判定看路径而不是标题**：白名单提交若引用了黑名单类型 / 字段（如 `01905ce` 里的凭据信任校验），按 §1.1 降级拆取纯逻辑部分。
- **proto 字段号防撞**：本仓已用 `HandshakeRequest.e2e_required = 8`（上游现为 1–6）、`PeerFeatureFlag.require_e2e = 13`（8/12 已 reserved）；上游后续给共享 message 加字段前须核对字段号。
- **不再维护「安全模式 API 代差」**：上游安全模式后续演进（strict、能力位等）与 `require_e2e` 无关，仅在需要参考设计思路时阅读。
- **定期复核分区**：每轮跟踪时顺带看一眼黑名单路径是否被上游删除或重构；若某天本仓删除 `require_e2e` 或重新引入上游安全模式，再调整本节。

---

## 2. 当前进度与水位

- 我们的上游源码快照：**`d6a1b6d`**（2026-12-05，`fix(proxy): pass peer packets without a valid TCP header (#2950)`）。
  上游在 2026-12-06～12-09 没有新提交，所以 12-09 左右克隆/拉取上游得到的就是 `d6a1b6d`；
  crate 版本号仍写 `2.7.1`（v2.7.1 tag 是 `0d9c52b`，11-15），因此此前说的「2.7.1 基线」实际源码
  已包含 tag 之后到 `d6a1b6d` 的提交。
- 已连续覆盖区间：`d6a1b6d..f7d6fc8`，共 **20** 个提交：
  - 2026-12-10～12-12：12 个（2026-12-16 补查，见 §2.1、§3.1）
  - 2026-12-13～12-15：8 个（首轮跟踪，见 §3）
- 水位（已评估的最后一个提交）：`0fbd4e8`（2026-12-19）。§3.3 的 9 个提交已于 2026-12-19 完成评估：
  5 个移植、2 个核对关项、1 个暂缓（`9c5421a`，同日已按 P1 门禁移植 `730f274`）、1 个已满足（`2134a45` 产品路径，仍按内核 CLI 形态移植）；
  覆盖区间更新为 `d6a1b6d..0fbd4e8` 共 29 个提交。

### 2.1 历史缺口补查（2026-12-16）

用户记得克隆上游大约在 12-09，核对后与源码快照吻合：首轮只从 12-13 起查，确实漏了 12-10～12-12。

- **快照在 `d6a1b6d` 的证据**：本仓已含 12-05 的 `4efa852`（`noise_secret_digest_from_msg3` 及单测）、
  `beef3ad`（`send_queue_full` 计数）、`d6a1b6d`（`peer_packet_without_complete_tcp_header_passes_unchanged`
  单测），以及 12-04 的 `79a23e7`（`boringtun = "0.7.1"`）。
- **`d6a1b6d..12-09` 无上游提交**（12-06～12-09 列表为空），因此 12-09 克隆不会漏更早的提交；
  `d6a1b6d` 及以前全部已在基线内，不需补查。
- **12-10～12-12 的 12 个提交均不在本仓**，逐项核对过：本地没有 `resolv_conf.rs`、没有
  `gateway/relay.rs`、`PortForwardConfigPb` 无 `comment`、无 `take_environment_update`、无
  `windivert` 依赖（已主动移除）、`kcp-sys` 仍是旧 rev；处置见 §3.1。

### 当前基线的几个硬事实（判断可移植性时用）

- 本仓内核源码基本是上游 `d6a1b6d` 原样（crate 已改名为 `talen-core` / `talen-native` / `talen-proto`，版本号仍 2.7.1）；
  产品 `tl` / `tlm` 只构建 `talen` 的两个 bin，产品依赖没有启用 `talen-native` 的 `management`
  feature，因此内核的 `easytier-core` / `easytier-cli` 路径（`native/src/core.rs`）不随产品发布。
- 安全模式会话实现仍是 2.7.1 旧 API：`PeerSessionStore::upsert_responder_session` /
  `apply_initiator_action` 直接写共享表；服务端 Noise XX 在验证 msg3 前就把 `root_key_32` 放入 msg2
  发出。上游 12-13 起的安全提交针对的正是这套路径。
- `peer_rpc.proto` 当前空闲字段号（已核对）：`PeerConnNoiseMsg1Pb` 7、`PeerConnNoiseMsg2Pb` 12、
  `RelayNoiseMsg1Pb` 6、`RelayNoiseMsg2Pb` 11；上游新提交使用这些编号，prost 对未知字段忽略，
  旧节点互通不受影响。
- 上游待跟提交都晚于我们的快照 `d6a1b6d`；判断能否直接 cherry-pick 前先确认目标文件上下文
  是否匹配，不匹配就按设计手工回移。

---

## 3. 已跟踪提交清单

状态图例：**建议移植** = 可独立移植；**需适配** = 有前置或依赖，需拆分/改造；**整包** = 必须与同组
提交一起移植，不单独 cherry-pick；**仅参考** = 对我们当前产品无直接影响。全部优先级只代表建议，
实际排期由后续需求决定。

| 日期 | 提交 | 标题（PR） | 状态 | 结论与依据 |
|---|---|---|---|---|
| 12-13 | `0cb3971` | fix(core): reject listener shorthand port overflow (#2974) | 已移植（P2，仅内核 CLI） | 与 `native/src/core.rs` 的 `gen_listeners` 同源：端口简写 `port + port_offset` 未做 checked_add；偏移 `tcp/udp=0, wg/ws=1, quic/wss=2, faketcp=3`，65533–65535 会溢出（debug panic / release 回绕）。但只影响内核 CLI 路径，`tl/tlm` 不编译 `core.rs`，发版包也不含内核二进制。<br>**已移植**：`gen_listeners` 改返回 `anyhow::Result<Vec<String>>` 并用 `checked_add + with_context`，三处 `parse_listeners` 调用点补 `?`；新增 `listener_shorthand_rejects_port_offset_overflow`（`#[cfg(feature = "websocket")]`）。验证：`cargo check -p talen-native --tests` 通过；`cargo test -p talen-native --features cli --lib listener_shorthand_rejects_port_offset_overflow` 1 passed。 |
| 12-13 | `f16ab65` | feat(peers): seal XX session roots and commit after admission (#2980) | 整包（P1，安全模式） | 用一次性 Noise N 密封 CREATE/SYNC 的会话 root，候选会话延迟到准入后再提交，并带并发/超时/容量限制与 `encrypted-root-v1` 能力位；新增 Msg1 字段 7 `client_static_pubkey`、Msg2 字段 12 `encrypted_root_key`。我们 2.7.1 存在其修复的根密钥提前下发与共享表预占问题。改动 11 文件 +1849/-392，API 命名与 2.7.1 不同，不能直接 cherry-pick，需手工回移或先对齐上游。附设计文档可一并参考。 |
| 12-14 | `db03ec3` | feat(peers): guard shared sessions against handshake downgrades (#2982) | 整包（P1，安全模式） | 依赖 `f16ab65`：记录每个 network+peer 的保护状态，升级时轮换 root，拒绝 legacy/迟到响应，并对中继缓存会话复检路由公钥与凭据信任；新增 Relay Msg1 字段 6、Msg2 字段 11 `protected_session`。PR 注明只带 #2980 的节点与已标记 protected 的对端做中继 IK 可能失败，必须与 `f16ab65` 同批。 |
| 12-14 | `4f73dab` | fix(peers): share datagram counters across relay and direct paths (#2993) | 仅随安全包 | 修复 `f16ab65` 引入的连接级会话（`connection_only`）与中继会话各自持有发送计数器/重放窗口的问题。我们 2.7.1 直连与中继共用同一个 `(network_name, peer_id)` 会话表，没有该分叉；不要单独移植，随安全包一起带。 |
| 12-14 | `e87a3b6` | perf(packet): carry a compact flow hash with trace correlation (#2991) | 已移植（P2） | `ZCPacket.flow_key: Option<FlowKey>` 改为 8 字节 `FlowHash(NonZeroU64)`，减少每包元数据并增加 `easytier_core::flow` trace；不改线上格式。我们 `packet/flow.rs`、`peer_flow.rs`、`peers/conn/peer.rs` 均处于其父形态，结构对齐；移植时把 trace target 改为 `talen_core::flow`，补测试断言同五元组不同分片标志哈希一致、加解密往返保留哈希。<br>**已移植**：`packet/flow.rs`（`FlowHash`/`parse_flow_hash`/随机 seed）、`packet/mod.rs`、`peers/conn/peer.rs`（含三条 flow trace）、`peer_flow.rs`、`peer_map.rs`、`peer_manager.rs`；trace target 全部为 `talen_core::flow`；测试相应改为 `flow_hash` 并补同五元组不同分片标志相等断言。验证：`cargo test -p talen-core --lib` 1017 passed / 0 failed / 1 ignored（含 flow 相关 12 项）。 |
| 12-14 | `fd07fe4` | test(dns): wait for the private D-Bus listener before connecting (#2994) | 已移植（P2，仅测试） | 只改 Linux D-Bus 夹具：socket 文件出现在 bind 与 listen 之间，改为实际探测 listener。我们 `native/src/instance/dns_server/system_config/linux/resolved_fixture.rs` 仍是 `while !socket.exists()`。CI 只编译 native 测试（`--no-run`）不运行，故只影响本地 Linux 测试。<br>**已移植**：改为 `while let Err(error) = UnixStream::connect(&socket)` 并在超时断言中带上最后错误；`use std::os::unix::net::UnixStream;`。该文件仅 Linux 平台编译，Windows 本机未编译/未运行，需 Linux CI 或本地复核。 |
| 12-15 | `01905ce` | perf(peers): avoid cloning route records for relay identity (#2995) | 已部分移植（P2，仅纯查询优化） | 新增 `RoutePeerIdentity` 及 `Route::get_peer_identity`，中继查身份不再克隆整条 `RoutePeerInfo`（含 credential proof）。我们 `relay_peer_map.rs` 仍走 `get_route_peer_info` 返回整条记录，方向可用；但同提交里 `get_remote_static_pubkey` 的 `is_credential_trusted` 与 32 字节强校验来自 `db03ec3`，我们 2.7.1 只有底层 `is_pubkey_trusted_with_source`。可只拆「路由身份不克隆」的纯性能部分，或等安全包落地后整体对齐。影响 2 个真实 `Route` 实现 + 测试 mock，另含 `test-utils` 的 `bound_url` 小改（我们已有该 feature）。<br>**已部分移植**：取纯查询优化部分——`RoutePeerIdentity` + `From<&RoutePeerInfo>`、`Route::get_peer_identity`（`Route` trait / `DisabledRoute` / `PeerRoute` / 两个测试 mock）、`OspfRouteTable::get_peer_identity`、`PeerMap::get_route_peer_identity` 及首条记录优先测试、`RelayRouteTransport::get_route_peer_identity` 及 `PeerMapRelayRouteTransport`/测试 mock 改名、`RelayPeerMap::get_remote_static_pubkey` 改读 identity（校验 `peer_id` 一致与 32 字节公钥存在，保留原 `Vec<u8>` 返回类型，**未**引入 `db03ec3` 的凭据信任检查与 `[u8;32]` 返回类型）。**未取**：上游 `rpc/standalone.rs` 的 `bound_url` 与 `dns_server/server_instance.rs` 测试改绑实际地址——后者依赖 12-11 的 `ResolvConfConfigurator` 测试（我们未跟 `454979c`），故一并跳过。验证：`cargo test -p talen-core --lib` 1017 passed（含 `route_identity_uses_the_first_peer_record_even_if_its_key_is_invalid`、relay 4 项）。 |
| 12-15 | `f7d6fc8` | perf(tunnel): grow framed read buffers on demand (#2990) | 已移植（P2） | 单文件 `easytier-core/src/tunnel/framed.rs`：初始 512 字节，校验帧长后按需增长，读端 pending 时释放大的空尾缓冲，并保留帧间隙缓冲；测试补分片/超长帧/大包留存。我们 `tunnel/framed.rs` 仍是固定 `max_packet_size` 起始容量 + `poll_read`，上下文一致，耦合最低，可优先纳入。<br>**已移植**：`tunnel/framed.rs` 采用 512 字节起步 + `poll_read_buf` + 按帧长预留 + 小帧耗尽后释放大尾缓冲；补 3 个测试（分片大帧接小帧、大尾缓冲留存到小帧、超长帧在扩容前拒绝）。验证：本模块 5 项测试全过，`talen-core --lib` 全量 1017 passed。 |

### 3.1 历史缺口补查清单（2026-12-10～12-12，12 个）

| 日期 | 提交 | 标题（PR） | 状态 | 结论与依据 |
|---|---|---|---|---|
| 12-10 | `0897615` | fix(windows): update WinDivert to release thread events (#2968) | 不适用 | 只改 `easytier/Cargo.toml` 与 `Cargo.lock` 的 `windivert-rust` rev。本仓已主动移除 WinDivert 依赖与 Windows 抓包后端（`docs/talen-design.md` §「不引入 WinDivert」，`fake_tcp/netfilter/mod.rs` 只有 pnet/BPF 分支），无需跟。 |
| 12-11 | `454979c` | feat(dns): support unmanaged Linux resolv.conf (#2827) | 可选（P2，内核特性） | 13 文件 +1979/-75，新增 `system_config/resolv_conf.rs` 并让 Linux `new_configurator` 在非 systemd-resolved 时回退接管 `/etc/resolv.conf`。本仓 `linux.rs` 仍直接返回 `Unsupported`，无 `resolv_conf.rs`；产品 `tl/tlm` 未启用 `magic-dns` feature，当前不受影响。属功能补齐而非 bugfix，需时只取 core/native 部分（GUI/其他 crate 可丢）。 |
| 12-12 | `7141ec4` | fix(web): compute the traffic chart rate per connection (#2815) | 不适用 | 只改 `easytier-web` 前端图表，本仓未引入该 crate。 |
| 12-12 | `0d77b45` | feat(wasi): pull versioned host environment updates + fix payload copy race (#2932) | 可选（P2，需适配） | 改动跨 Rust core WASI ABI、`easytier-go`、`easytier-js` 与 proto（`InstanceConfigPatch.dns = 19`、DNS 记录模型）；含 hostabi payload 竞态修复。我们无 `take_environment_update` / `environment_epoch`，Go/JS 部分不在本仓；仅在未来做 WASI 嵌入/宿主更新时才拆 Rust 部分移植。 |
| 12-12 | `92523c8` | feat: support comments on port forwarding rules (#2946) | 可选（P2，功能新增） | 端口转发规则加 `comment` 并支持 IPv6 `scope_id`：proto `common.PortForwardConfigPb` 新增 4/5/6、`api_manage.PortForwardConfig` 新增 6、`web.HeartbeatRequest` 新增 14；TOML 用 `#[serde(flatten)]` 兼容旧配置。本仓 `common.proto:273` 只有 1–3、TOML/管理面无 `comment`。纯增量功能，按产品需求排期。 |
| 12-12 | `176eca1` | build(proto): limit zip 8.6 to deflate on Windows (#2942) | 已满足 | 上游把 proto 构建期 `zip` 改为 `default-features=false, features=["deflate"]`。本仓 `talen/kernel/proto/Cargo.toml:61-63` 已用 workspace `zip = 8.6.0 default-features=false` + `deflate-flate2-zlib-rs`，效果等价/更严，无需移植。 |
| 12-12 | `e7cc52d` | deps(uptime): upgrade jsonwebtoken to 12 (#2941) | 不适用 | 仅 `easytier-uptime` 依赖升级，本仓未引入该 crate。 |
| 12-12 | `5c6fc28` | fix(kcp): reset discarded proxy streams (#2913) | 建议跟（P2，内核） | 真实 bugfix：新增 `core/src/gateway/relay.rs` 统一 TCP 双向 relay 策略，KCP 在响应写失败/客户端丢弃响应时仍把请求送完再结束（修复请求截断与 destination FD 滞留），SOCKS5 复用同一实现，并把 `kcp-sys` rev 从 `268533…` 升到 `a83d095…`。本仓无 `gateway/relay.rs`、`socks5/server.rs` 仍是旧 `TransferProgress`、`kcp-sys` 仍是旧 rev。产品 `tl/tlm` 未启用 `socks5`/`kcp`，当前不影响产品；内核默认/full 构建与 CI 的 kernel cli 检查会编译该路径，建议随内核维护排期。 |
| 12-12 | `5ba82b9` | perf(easytier-go): reuse TCP read buffers for guest copies (#2922) | 不适用 | 仅 `easytier-go`，本仓未引入。 |
| 12-12 | `0e74d66` | fix(web): migrate OIDC to patched RSA (#2940) | 不适用 | 仅 `easytier-web`，本仓未引入。 |
| 12-12 | `49342cf` | fix(web): upgrade SQLite and session dependencies (#2939) | 不适用 | 仅 `easytier-web`，本仓未引入。 |
| 12-12 | `5bcac06` | deps: refresh QUIC, URL, cookie and zstd lock entries (#2944) | 可选（低优先） | 仅 `Cargo.lock` 依赖刷新（如 quinn-proto 0.11.18→0.11.19、url 2.5.8→2.5.9、zstd 0.14.0→0.14.5、cookie）；本仓 lock 仍在旧版本，未跟。由依赖治理单独评估，不随 bug 修复强行升级。 |

### 3.2 上游开放 PR 观察清单（未合入，不计入水位；2026-12-17 复查）

复查时上游 `main` 仍为 `f7d6fc8`（2026-12-15T16:40Z），12-16～12-17 的活动全部是**未合入的开放 PR**，
不能按已发布提交对待；下列为已核对本地同源、值得优先关注合入的候选（合入后再按 §1 流程转 §3 正式跟踪）。

| PR / 分支 | 状态 | 标题 | 本地核对结论与建议 |
|---|---|---|---|
| #3008 `9ae93a1`（base main，含 `4205cc5`） | open（12-18 上游仍有更新，待复查）→ 已本地移植（`a36dc3e`） | fix(peers): avoid PeerMap mutual-dial race and Peer::close_peer_conn shutdown panic | **已移植**（P1）。本地原为 `get().is_none()` + 无条件 `insert` 的 TOCTOU 形态（并发互拨覆盖先建 `Peer`、重复 `PeerAdded`；并发删除时 `.get().unwrap()` panic），`close_peer_conn` 为 `.send(...).await.unwrap()`。移植：`peer.rs` 新增 `pending_admissions`/`announced` 与 `AtomicUsize`，`close_peer_conn` 忽略发送失败；`peer_map.rs` 改 `entry()` + `begin_admission`（`guarden::guard::ContextGuard`）+ `remove_idle_peer`，`clean_peer_without_conn` 改走空闲清理。**本地适配**：本仓无安全模式 `commit_session` API，无法用「会话已消费」触发 `add_peer_conn` 失败，准入失败/挂起清理改为验证 `pending_admissions` 保护与 `PeerAdded` 只发一次，另补 `close_peer_conn` 在 close listener 退出后不 panic 测试；`admin_context` 夹具改用 `NoopPeerContext`。验证见 §5。 |
| #3007 `6d75ec1`（base main） | 上游已合入 `0fbd4e8`（12-19）→ 已本地移植（`099fadc`，合入版与 head 的增量待核对） | fix(peers): scope IPv6 subnet broadcast to local CIDR and honor enable_ipv6 | **已移植**（P1）。原 `is_all_peers_broadcast_ipv6` 按目的地址重建 `Ipv6Inet` 判 `last_address()`，并把未配置 ipv6 时默认长度当 64（任何远端 `/64` 末地址都算全网广播，`/127`、`/128` 误判）；`get_msg_dst_peer_ipv6` 未检查 `enable_ipv6`。移植：改为匹配 `self.context.ipv6()` 本地前缀 `network_length() < 127 && last_address()`，并在 `get_msg_dst_peer_ipv6` 开头对 `!flags().enable_ipv6` 返回 `(Vec::new(), false)`。**本地适配**：portable 夹具直接构造 `Flags::default()` 绕过 TOML 默认解析（`enable_ipv6` 为 false，生产 TOML 默认 true），故新增测试的启用分支与既有 `nic_filter_rewritten_ipv6_destination_controls_routing` 夹具显式置 `enable_ipv6 = true`，并增加 `Ipv6BroadcastRoute` 让禁用分支可观测（而不是空路由恒等通过）。验证见 §5。 |
| #3001 `a37ce1c`（base main） | 上游已合入 `a231619`（12-17）→ 已本地移植（`6e657d1`，合入版与 head 的增量待核对） | fix(connectivity): jitter retries for offline manual peers | **已移植**（P2）。`RetryBackoff` 由固定 `delay` 改为 `base_delay` + deadline 抖动（`base_delay..=2×base_delay`，封顶后 45–60s），保留快速首连；失败重连不再锁步。**本地适配**：本仓 `rand = 0.10.2`，用 `rand::rng().random_range(range)` + `rand::RngExt` 替代上游 `thread_rng().gen_range`；`offline_connector_backs_off_independently_until_recovery` 测试同步为区间断言。验证见 §5。 |
| #3000 `e74ac76`（base main） | open，12-17 | fix(quic): release idle accepted UDP sessions | 可选（P2，仅 `quic` feature）。本地 `listener/transport.rs:107-110` 的 acceptor 循环仍把 `TunnelError::Shutdown` 当错误返回，`native/src/tunnel/quic.rs:535-596` 的 `run_quic_accepted_session` 无 idle 释放（最后一个连接结束后 Quinn endpoint 与会话许可长期滞留）。产品 `tl/tlm` 未启用 `quic`，只影响内核/CLI 的 quic 构建面。 |
| #3006 `a669181`（base main） | open，12-16 | fix(easytier): include smoltcp, icmp-proxy, and magic-dns in runtime proxy_enabled | 低优先（产品路径不受影响）。本地 `native/src/instance/config.rs:53` 同上游旧形态，但产品走 `compact_runtime_core_host_config`（`:74` 已按 `cfg!(feature = "smoltcp")` 置 true），仅非 compact 的内核 CLI 在「关掉 kcp/quic 但开 smoltcp/icmp-proxy」自定义组合下受影响；改动 1 文件 +20/-1，可顺手跟。 |
| #2987 `6e82331`（base `perf/rpc-control-queues`） | 已合入该分支（12-18），未进 main；父 PR #2986 仍开放，同系列 #2989/#2985 已合入 main（§3.3）、#2988 已关闭未合入 | perf(rpc): store boxed packets in internal rings | 仅观察。内部 ring 改 `Box<ZCPacket>`（测例 31.6MiB→4.0MiB，多连接场景）；分支未对 main，等 #2986 合入后再与 `614150a` 一起评估。 |
| #3009～#3012 | open，12-17 | feat: DERP overlay peers 系列（4 个 PR） | 仅观察。新增无地址 overlay peer / DERP 发现连接 / core+CLI / web 配置整套新功能，未合入，不属本轮 bugfix 范围。 |
| #2998 / #2935 | open，12-16 | foreign-network relay 流量统计限额 / 可插拔外部 transport seam | 仅观察。大型功能新增（+2835/-26、+1179/-37），均未合入；仅在产品有对应需求时再评估。 |

> 说明：更早日期的开放 PR（#2976/#2977/#2978/#2979、#2981/#2985/#2986/#2988/#2989、#2898 等）本轮未逐条重评；
> 其中 #2976/#2979 与已合入的安全模式提交（`f16ab65`/`db03ec3`）主题重叠且同属安全模式栈，按 §1.5 黑名单**不再跟**；
> #2977/#2981/#2985/#2989 已于 12-18～12-19 合入 main（转入 §3.3 待评估）；#2987 合入的是 `perf/rpc-control-queues`
> 分支、#2988 已关闭未合入（均未进 main）；#2978（vpn-portal）、#2986（tunnel/RPC 队列压缩）仍开放，未评估。

### 3.3 2026-12-17～12-19 新合入提交（2026-12-19 已评估完毕，水位推进至 `0fbd4e8`）

2026-12-19 复查上游 `main` 已到 `0fbd4e8`；`f7d6fc8` 之后新合入 **9 个**，全部为 perf/fix、**无安全模式提交**。
当日完成逐条 diff 阅读与三方比对，处置如下：

| 日期 | 提交 | 标题（PR） | 状态 | 结论与依据 |
|---|---|---|---|---|
| 12-17 | `a231619` | fix(connectivity): jitter retries for offline manual peers (#3001) | 已移植（合入版与 PR head 无增量，关项） | 即 §3.2 `#3001`，本地 `6e657d1`。比对 `a231619` 与 PR head `a37ce1c` 全量 diff：逐字节一致，无增量，关项。 |
| 12-18 | `5f91dbd` | fix(core): accept tcp:// URLs for --rpc-portal (#2972) | 已移植（P2） | `native/src/rpc_service/api.rs` 的 `parse_rpc_portal` 剥 `tcp://` 前缀再解析；本地同位置同源。**已移植**（`fd1245e`）：strip_prefix + 单测 `rpc_portal_accepts_tcp_url`。验证：该单测通过。 |
| 12-18 | `e4099d3` | fix(quic): release idle accepted UDP sessions (#3000) | 已移植（P2，仅 quic 构建面） | `listener/transport.rs` 的 acceptor 循环把 `TunnelError::Shutdown` 视为正常结束；`run_quic_accepted_session` biased select + `wait_idle` 后 2s 宽限退出，释放准入许可与 endpoint。本地 quic.rs / transport.rs 上下文与上游旧形态一致。**已移植**（`b027c29`）。验证：quic 相关 12 项测试全过（含重构后的 `accepted_udp_session_supports_multiple_quic_connections` 与新增 `idle_quic_session_releases_admission_after_last_connection`）；transport 夹具测试通过。 |
| 12-18 | `8651be7` | perf(core): use two shards for small maps on low-core hosts (#2985) | 已移植（P2） | `foundation/mod.rs` 的 `small_map_shard_amount`：1–2 核 2 分片、更大 8、未知 4（旧实现 `×4→pow2→min8`）。本地同源。**已移植**（`0ed7ac2`）。验证：`cargo test -p talen-core --lib` 1036 passed / 1 ignored。 |
| 12-18 | `ebfaa34` | fix(dns): concatenate multi-string TXT chunks and expose resolve_txt_all (#2977) | 已移植（P2） | TXT RDATA 多段（≤255B）按序拼接：`concat_txt_chunks` + `resolve_txt_all`/`lookup_txt_all`；本地 `common/dns.rs` 同源（RESOLVER 为 `Arc<Resolver<GenericConnector<TokioRuntimeProvider>>>`，泛型直接适配）。**已移植**（`91c4c1f`）。验证：`txt_chunks_are_concatenated_in_order` 通过；magic-dns 既有失败与本改动无关（见 §5 基线对照）。 |
| 12-18 | `614150a` | perf(rpc): reduce preallocated internal ring capacity (#2981) | 已移植（P2） | peer RPC 三条 duplex ring 容量从 `RING_TUNNEL_CAP` 收到 32：`create_ring_tunnel_pair_with_capacity` + `create_rpc_tunnel_pair`，写满时背压等待。本地 `ring.rs`/rpc 三文件同源；父 PR `#2986` 仍开放，本提交独立成立。**已移植**（`32af81b`）。验证：新增 `bidirectional_rpc_drains_concurrent_bursts`（256 并发过 32 容量 ring）通过；`rpc_tunnel_stuck_test` 等既有 RPC 用例通过。 |
| 12-19 | `9c5421a` | perf(ospf): share route indexes across next-hop policies (#2989) | 已移植（P1） | 单表承载双策略：`OspfRouteTable` 新增 `least_cost_next_hops` + `get_next_hop_with_policy`/`current_next_hop`，`build_from_snapshot` 去 `policy` 参数并改为 least-hop → 为可达 peer 先填 `peer_infos` → least-cost → 推进 `next_hop_map_version`（保证 reader 不会在新 least-cost 下一跳可见前缺少中继元数据，KCP permission 检查可用）；`list_routes` 去 `route_table_with_cost` 参数；删除 `PeerRouteServiceImpl.route_table_with_cost` 整张副表（内存减半、少一次全表维护）。三方比对：触达的 7 个函数/结构体/全部调用点本仓与上游父提交逐字节一致，无本地适配点（`refresh_credential_trusts_and_disconnect` 为黑名单路径不涉及）。**已移植**（`730f274`，diff 统计与上游完全一致 +116/-63）：新增 `both_policies_track_suppression_and_topology_changes`（分叉路径、抑制与拓扑恢复），改 `repeated_avoid_relay_penalties_preserve_routes_and_latency`/`builds_next_hop_and_proxy_lookup_from_snapshot` 为单表双策略断言。验证见 §5（--lib 1038 passed；peers::route 256 并发 30 轮全过；fmt/clippy/release 零新增）。 |
| 12-19 | `2134a45` | fix(easytier): include smoltcp, icmp-proxy, and magic-dns in runtime proxy_enabled (#3006) | 已移植（P2，低优先） | 产品路径已满足（`compact_runtime_core_host_config` 已按 smoltcp 置位），仅非 compact 内核 CLI 自定义 feature 组合受影响。**已移植**（`12fc3a4`）：`runtime_core_host_config` 扩 proxy_enabled feature 集合 + 单测。 |
| 12-19 | `0fbd4e8` | fix(peers): scope IPv6 subnet broadcast to local CIDR and honor enable_ipv6 (#3007) | 已移植（合入版有增量，已补齐） | 即 §3.2 `#3007`，本地 `099fadc` 按 PR head 移植。合入版 `0fbd4e8` 与 PR head `6d75ec1` 差异：**合入版去掉了 `get_msg_dst_peer_ipv6` 的 `enable_ipv6` guard**（本仓保留 guard，为文档化的本地超集，`ipv6_routing_respects_enable_ipv6_flag` 测试在）；**合入版新增 2 处测试**（`nic_filter_routes_remote_ipv6_subnet_last_address_as_unicast`、广播表 /126 与 /128 末地址两例）。**已补齐**（`387ea03`）。验证：相关 6 项测试全过。 |

> 方向背景（2026-12-19 只读核查，不作为跟踪依据）：上游自 v2.7.1（11-15）以来 main 共 72 个提交
> （fix 47 / feat 10 / perf 7 / deps 3 / 其余 test 2 + refactor/chore/build 各 1），其中触及 `easytier-core` 34 个、
> `easytier-proto` 5 个；安全模式相关仅 `4efa852` / `f16ab65` / `db03ec3` / `4f73dab` 4 个（集中 12-13～12-14）。
> 上游当前主线为内核性能（RPC / tunnel / OSPF / map）与跨子系统健壮性修复；开放 PR 方向为 DERP overlay peers
> （#3009–#3012）、可插拔外部 transport（#2935）、foreign-network 中继流量统计/配额（#2998）、zone-scoped meshing
> （#2960）、HTTP(S) 拉取 TOML（#2883）等大型功能（§1.5 灰名单），安全相关只剩 `#2976`/`#2979` 两个 12-13 后未动的
> 旧 PR（与已合入 `#2980`/`#2982` 重叠，归黑名单）。

---

## 4. 建议的移植顺序（仅建议，尚未执行）

1. **低风险性能/健壮性（2026-12-16 已完成）**：`f7d6fc8` → `e87a3b6` → `01905ce` 纯查询优化部分
   → `0cb3971` / `fd07fe4`。均已在本地工作区落地并记录验证情况（见 §3 表状态列）。
2. ~~安全模式整体回移~~ **已作废（2026-12-19）**：本仓已用 `c5d5a30` 删除上游 secure_mode 栈并改走
   `require_e2e`（P1–P3），`f16ab65` / `db03ec3` / `4f73dab` 及上游后续安全模式提交按 §1.5 黑名单不再跟，
   `01905ce` 未取的凭据信任校验一并放弃；**不要回移**。
3. **12-10～12-12 补查项**：`5c6fc28`（KCP/SOCKS5 修复）按内核 P2 排期；`454979c` / `92523c8` /
   `0d77b45` 是功能新增、`5bcac06` 是依赖刷新，按需求再排；`0897615` / 其它 web、go 提交不适用，
   `176eca1` 已满足。
4. **12-17～12-19 新合入 9 个（§3.3，2026-12-19 已全部处置完毕，水位推进至 `0fbd4e8`）**：`a231619` 与 PR head
   无增量关项；`0fbd4e8` 的测试增量已补齐（`387ea03`）；`5f91dbd`/`8651be7`/`ebfaa34`/`614150a`/`e4099d3`/
   `2134a45` 已移植；`9c5421a`（OSPF 双策略合表）已按 P1 门禁专门一轮移植（`730f274`）。

---

## 5. 变更记录

- **2026-12-16**：建立本文档；完成 2026-12-13～2026-12-15 共 8 个提交的只读分析（结论见 §3），
  未修改任何代码；水位登记为 `f7d6fc8`。
- **2026-12-16（补查）**：确认本仓上游快照实际为 `d6a1b6d`（2026-12-05，12-06～12-09 上游无提交，
  与「约 12-09 克隆」的记忆一致），修正顶部基线描述；补查 2026-12-10～12-12 共 12 个缺失提交
  （§3.1），连续覆盖范围更新为 `d6a1b6d..f7d6fc8` 共 20 个提交；其中 `5c6fc28` 为可跟的内核 bugfix，
  其余不适用/已满足/可选功能或依赖项。仍未修改任何代码。
- **2026-12-16（低风险批次移植）**：按 §4 第 1 条执行 `f7d6fc8`（framed 读缓冲按需增长）、
  `e87a3b6`（8 字节 flow hash + `talen_core::flow` trace）、`01905ce` 纯查询优化部分
  （`RoutePeerIdentity` / `get_peer_identity` / 中继身份读取不再克隆整条记录，未取凭据信任与
  `bound_url` 等依赖项）、`0cb3971`（监听简写端口溢出拒绝）、`fd07fe4`（Linux D-Bus 夹具探测
  listener）。验证：`cargo test -p talen-core --lib` 1017 passed / 0 failed / 1 ignored；
  `cargo check -p talen-native --tests` 通过；native 测试与 Linux-only 夹具未能在本机实跑，
  原因见 §3 各行。工作区变更已提交并推送：`3ec1e36`（`fix(native): avoid unused mut on non-unix config writes`，清掉
  `talen-native` release 下 `config_storage.rs` 的既有 warning）+ `0c33b54`（本批 5 个上游提交 + 本文档）。
  `cargo build --release -p talen` 零警告。
- **2026-12-16（CI 验证）**：推送后 `ci` 运行 `49660080947`（`0c33b54`）：`msrv`、`windows` 通过，
  `linux` 在 `Test kernel` 失败，唯一失败用例 `peers::attached::tests::secure_attached_peer_inherits_exit_nodes_and_updates`
  （`attached.rs:820` 等路由收敛 60s 超时）。该用例在本次改动之前就反复在 Linux CI 同点失败
  （历史运行 `e89da88`/`873ee4c`/`9e0315c`/`362b3dc`/`6f63d41`/`213e3b5` 均同为该用例，属既有 flaky，
  与本次移植无关）；本机 Windows 连续 3 次单独运行该用例均在 0.44s 内通过。
  因无仓库 admin 权限无法重跑失败 job，推送空提交 `11a6652` 重新触发 `ci` 运行 `49662465833`，结果相同；
  更新本文档的提交 `9c53b13` 再次触发 `ci` 运行 `49664435885`，仍为同一用例失败。统计最近 31 次 `ci`
  运行：成功 14 次、该用例失败 13 次，确认是基线既有高概率 flaky，而非本批改动引入。
- **2026-12-16（native 测试实跑）**：补跑 `cargo test -p talen-native --features cli --lib
  listener_shorthand_rejects_port_offset_overflow`：**1 passed**（`target/debug/Packet.dll` 已就位）。
- **2026-12-16（CI flaky 专项修复）**：定位并修复 Linux CI 反复超时的既有 flaky 用例
  `peers::attached::tests::secure_attached_peer_inherits_exit_nodes_and_updates`（与上游移植无关）。
  - **根因**：`SyncedRouteInfo` 的 `conn_map` / `peer_infos` 用 `IndexMap` 存有序表，
    `build_conn_peer_list` / `build_route_info` 反向遍历，遇到 `last_update < last_sync_succ_timestamp`
    就 `break`，依赖表按 `last_update` 升序；但更新已有条目时只做 `insert`（IndexMap 原位替换），
    没有像 `update_my_peer_info` 那样先 `shift_remove` 再插到表尾。secure 模式下 attached 是
    credential peer 且 `allow_relay = false`，其 conn 行被对端拒绝（`do_sync_route_info`），本端
    由 `fill_empty_peer_info` 留下 version 0 的 stale conn 行在表尾；session 的同步游标一旦越过
    该行，network 自己更新到 v4（含 attached 连边）的 conn 行就被尾行 `break` 挡住、永远发不出去，
    exit 学不到 attached 的路由 → `wait_for_route` 超时。属确定性逻辑缺陷，并发/CI 负载只是放大了
    时序窗口。
  - **修复**：`update_peer_infos`、`update_conn_info_one_peer`、`SyncedRouteInfo::update_my_conn_info`
    在更新已有条目时统一 `shift_remove` 后再插入表尾，恢复 `last_update` 升序不变量；新增回归单测
    `updated_sync_rows_move_to_tail_so_incremental_sync_does_not_starve`（覆盖 conn 行被尾行隐藏与
    peer_info 移尾）。
  - **验证**：本机 Windows `cargo test -p talen-core --lib` **1018 passed / 0 failed / 1 ignored**；
    `--test-threads=256` 高并发循环连续 **30** 轮全过（修复前约 1/4～1/10 概率复现，同机同参数）。
    推送后 GitHub `ci` 运行 `49677744649`（`d0dbf98`）：`gate / msrv`、`gate / linux`（含
    `Test kernel`、`Format`、`Clippy`）、`gate / windows` **全部 success**。文档补记提交 `82c6074`
    的运行 `49679162889` 同样全绿。
- **2026-12-17（开放 PR 移植）**：按 §3.2 将 `#3008`（`4205cc5`+`9ae93a1`）、`#3007`（`6d75ec1`）、
  `#3001`（`a37ce1c`）移植到本仓（上游仍为 open 未合入 main，按 PR head 对齐；改动仅限 4 个核心文件与测试，
  未动 proto/依赖）。本地适配点见 §3.2 各行：`#3008` 测试缺 `commit_session` 改为挂起准入/单次通告 +
  close listener 退出用例；`#3007` portable 夹具显式置 `enable_ipv6=true` 对齐生产 TOML 默认值并加强禁用
  分支断言；`#3001` 适配 rand 0.10 API（`RngExt::random_range`）。
  验证：`cargo fmt --all -- --check` 通过；`cargo clippy -p talen-core --lib --features proxy-packet --tests
  -- -D correctness -D suspicious` 无新增告警（仅既有测试死代码/chunks_exact 提示）；
  `cargo test -p talen-core --lib`（默认 feature，`--test-threads=256`）**1039 passed / 0 failed / 1 ignored**；
  `cargo test -p talen-core --lib --features proxy-packet` **1130 passed / 0 failed / 1 ignored**；
  受影响 4 组测试（peer_map/peer/ipv6/offline_connector）`--test-threads=256` 循环 30 轮 **0 失败**；
  `cargo build --release -p talen` 成功且零 warning。CI 未触发（尚未推送）。
- **2026-12-17（复查，未改代码）**：核对上游 `main` 仍为 `f7d6fc8`（2026-12-15T16:40Z，`perf(tunnel): grow framed read buffers on demand (#2990)`），
  12-16～12-17 没有新的已合入提交，水位与 §2/§3 结论不变；12-16～12-17 的活动均为未合入的开放 PR，
  新增 §3.2 观察清单：确认本地与上游旧形态同源、值得优先跟的有 `#3008`（PeerMap 并发准入竞争 +
  `close_peer_conn` shutdown panic）、`#3007`（IPv6 广播范围与 `enable_ipv6` 开关）、`#3001`（离线手动 peer
  重试抖动）；`#3000` 仅 quic feature、`#3006` 产品 compact 路径已满足，属可选/低优先；`#2987` 依赖未合入的
  #2986 系列，DERP 四连 PR 与 #2998/#2935 为大型新功能，仅观察。
- **2026-12-16（同步策略优化）**：将 §1 重构为可执行的上游同步策略：新增 §1.1 本仓差异台账
  （crate 改名、有序容器语义差异、依赖/模块裁剪、feature 门控、安全模式 API 代差）、§1.2 五阶段
  流程（Scan/Assess/Port/Verify/Land）、§1.3 风险分级验证门禁与提交前检查清单、§1.4 快速路径；
  明确三方比对、先红后绿回归测试、高并发 stress、平台限制如实标注、CI 失败须先判基线/回归不得无证据
  归因 flaky 等要求。检查水位、提交结论与既有移植结果不变。
- **2026-12-19（策略更新与上游方向核查，未改代码）**：只读核查上游方向——main 自 v2.7.1（11-15）以来
  72 个提交（fix 47 / feat 10 / perf 7 / deps 3 / 其余 5；触及 `easytier-core` 34 个、`easytier-proto` 5 个），
  安全模式相关仅 `4efa852` / `f16ab65` / `db03ec3` / `4f73dab` 4 个（集中 12-13～12-14）；`f7d6fc8` 之后
  新合入 9 个（12-17～12-19）全是 perf/fix、无安全模式提交；开放 PR 方向为 DERP overlay（#3009–#3012）、
  外部 transport（#2935）、foreign relay 配额（#2998）、zone meshing（#2960）、HTTP 配置（#2883）等大型功能。
  据此更新文档：§1.1「安全模式 API 代差」改为「安全模式栈已删除（黑名单，`c5d5a30`，改走 `require_e2e`）」
  并补 proto 字段撞号约束（`HandshakeRequest.e2e_required=8`、`PeerFeatureFlag.require_e2e=13`）；新增 §1.5
  分区跟踪（黑/白/灰名单）并在 Stage 1 第 4 步加入分区分流；§2 水位行、§3.2 状态（`#3007`→`0fbd4e8`、
  `#3001`→`a231619` 上游已合入；`#3008` 上游 12-18 有更新待复查；`#2976`/`#2979` 归黑名单；`#2987`/`#2988`
  未进 main、`#2986` 仍开放）、§4 第 2 条作废；
  新增 §3.3 登记新合入 9 个（待评估，水位仍为 `f7d6fc8`）；同步记录 12-17 三项移植已推送
  （`a36dc3e`/`099fadc`/`6e657d1`，CI 随 `b2d32ff` 全绿）。未修改任何代码。
- **2026-12-19（§3.3 批次评估与移植，水位推进）**：逐条读 diff + 三方比对完成 §3.3 全部 9 个提交的评估。
  移植 6 项（7 个本地提交）：`387ea03`（`0fbd4e8` 测试增量：广播表 /126、/128 末地址两例 +
  `nic_filter_routes_remote_ipv6_subnet_last_address_as_unicast`；本仓保留 PR head 的 `enable_ipv6` guard 作为
  文档化超集）、`0ed7ac2`（`8651be7` 小 map 双分片）、`12fc3a4`（`2134a45` proxy_enabled feature 集合）、
  `fd1245e`（`5f91dbd` `--rpc-portal` 接受 `tcp://`）、`91c4c1f`（`ebfaa34` TXT 多段拼接）、`32af81b`（`614150a`
  peer RPC ring 容量收到 32 + 256 并发突发测试）、`b027c29`（`e4099d3` quic 空闲会话释放准入许可）。
  `a231619` 与 PR head 逐字节一致关项；`9c5421a`（OSPF 双策略合表）因 P1 高风险 + 本地 `IndexMap`/`d0dbf98`
  差异，登记为「需适配、暂缓」，待专门一轮按高并发 stress 门禁移植。本机验证：`cargo test -p talen-core --lib`
  1036 passed / 1 ignored；`cargo test -p talen-native --lib` 失败集与基线逐项对照一致（dns_server×2、
  `rpc_basic_test`、`test_bidirect_rpc_manager`、`faketcp_socket_pingpong`、`runtime_v6_hole_punch_*` 均为本机
  环境既有问题，stash 对照确认；`test_magic_dns_update_replaces_records_for_same_client` 并发下偶发、单跑通过）；
  quic 12 项全过；`cargo check --tests`（core/native）、`cargo fmt --check`、clippy 无新增、
  `cargo build --release -p talen` 零警告。水位推进至 `0fbd4e8`，覆盖 `d6a1b6d..0fbd4e8` 共 29 个提交。
- **2026-12-19（`9c5421a` OSPF 双策略合表专门移植，P1）**：此前暂缓的 `9c5421a` 按专门一轮执行。
  Stage 2 三方比对结论良好：触达的 7 个函数（`get_next_hop`/`get_topology_next_hop`/`clean_expired_route_info`/
  `gen_next_hop_map_with_least_hop`/`gen_next_hop_map_with_least_cost`/`build_from_snapshot`/`list_routes`）、
  `OspfRouteTable` 结构体与 `PeerRouteServiceImpl` 相关调用点，本仓与上游父提交**逐字节一致**；§1.1 差异台账逐项过：
  无有序容器依赖（双 next-hop 表均为 DashMap，`snapshot.peer_infos` 为 Vec）、无 proto/feature/安全模式路径
  （`refresh_credential_trusts_and_disconnect` 为黑名单栈、本提交仅删其下方一行副表清理），本仓已删的
  `get_peer_identity` 与提交无关。无需本地适配，diff 统计与上游完全一致（+116/-63）。
  实施要点：单表新增 `least_cost_next_hops`；`build_from_snapshot` 顺序改为 least-hop 重建 → 为可达 peer
  先填 `peer_infos`（含抑制过滤）→ least-cost 重建 → 统一推进版本（上游第二个 fix 部分：保证
  least-cost 新下一跳可见前中继元数据已可查）；`update_route_table` 由两次全表构建并成一次。
  验证：`cargo test -p talen-core --lib` **1038 passed / 0 failed / 1 ignored**（含新增
  `both_policies_track_suppression_and_topology_changes`）；`peers::route::` 全组 256 并发循环 **30 轮全过**；
  `cargo check -p talen-core --tests`、`cargo fmt --all -- --check`、clippy（`-D correctness -D suspicious`）
  零错误（`instance/tests.rs` 的 unused import 为既有）、`cargo build --release -p talen` 零警告。
  代码提交 `730f274`，文档提交随后分开。
