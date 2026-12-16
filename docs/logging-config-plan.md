# 入口配置双模式与进程级日志：实施方案

| 项目 | 内容 |
|---|---|
| 状态 | **已实施**（2026-12-16 复核修订 v2 后落地；单测与门禁全部通过） |
| 复核结论 | 已按 v2 落地：native `common::entry` 解析器/类型、CLI 与 `LogOverrides`、服务定义只录显式日志参数、启动就绪门与 `InstancePatrol`、UI manifest 只读、`trace` 歧义报错、`core.rs` 告警挪位；真实双实例仍走发布前手工验收（§8 末） |
| 起因 | EasyTier 因多实例删掉 TOML 日志配置；Talen 决定支持多实例，并把日志收在入口 `config.toml` |
| 范围 | `talen/src/{cli.rs,run.rs,status.rs,trace.rs,lib.rs,service/mod.rs,ui/config.rs}`、`talen/assets/index.html`、`talen/kernel/native/src/common/{config.rs,log/mod.rs}`、`talen/kernel/native/src/core.rs`、相关测试与文档 |
| 已拍板 | ① 控制台级别可进配置；② manifest 严格 schema；③ 运行期单实例失败保留其余实例；④ manifest 模式下 UI 配置页只读 |
| 不改 | 内核 `easytier-core` 的多 `-c` / `--config-dir` 语义、管理 RPC 协议、`[console_logger]`/`[file_logger]` 字段名 |

---

## 1. 设计要点

- **入口永远是 `config.toml`**：默认在 exe 同目录（现有 `default_config_path`，`cli.rs:471-477`），`--config` 仍只接受一次（`cli.rs:286-288`）。
- **两种模式由入口文件自身判别**：顶层有 `instance` 键 → manifest 多实例模式；没有 → 当前单实例网络配置模式（可附加日志段）。
- **日志只属于入口文件**：`[console_logger]` / `[file_logger]` 两种模式都从 `config.toml` 读，进程级单 logger，不再存在"按实例各写一份日志"的歧义。
- **零参数启动 + 服务只注册一次**：服务定义不再冻结日志参数；改 `config.toml`（日志、实例清单）或实例文件后 `service restart` 生效，不需要卸载重装服务（重启生效，不是热加载）。
- **读路径基本复用**：状态、peers/routes 查询、状态导出、`trace`、内置页实例表已经按 `manager.instances()` 遍历或按目标归属实例；主要工作在入口解析、启动/生命周期、trace 的目标歧义加固与配置写路径。

## 2. 两种配置模式

### 2.1 单实例模式（与当前格式兼容）

```toml
network_identity = { network_name = "office", network_secret = "..." }
ipv4 = "10.144.144.1/24"
listeners = ["tcp://0.0.0.0:11010"]
instance_name = "office-node"

[console_logger]
level = "info"          # 可选；缺省 info

[file_logger]           # 可选；缺省 level = info
level = "info"          # off = 不写文件
dir = "logs"            # 缺省：config.toml 所在目录；相对路径相对 config.toml 所在目录
file = "talen.log"      # 缺省：talen.log；非默认 pipe 时 talen-<pipe>.log
size_mb = 100
count = 10
```

### 2.2 manifest 多实例模式

```toml
instance = ["a.toml", "b.toml"]

[console_logger]
level = "info"

[file_logger]
level = "info"
dir = "logs"
file = "talen.log"
size_mb = 100
count = 10
```

- 入口文件不再是网络配置，只承载实例清单和进程级日志段。
- 每个 `instance` 条目是一个普通网络配置文件的路径；相对路径相对 `config.toml` 所在目录解析，绝对路径原样使用。
- 各实例文件仍使用第 2.1 节的网络字段格式（不含日志段）。

### 2.3 日志段字段与默认值

| 段.键 | 缺省 | 取值 / 校验 | 说明 |
|---|---|---|---|
| `console_logger.level` | `info` | `off`/`error`/`warn`/`info`/`debug`/`trace` | 控制台级别；`off` 直接关闭控制台 |
| `file_logger.level` | `info` | 同上 | 文件级别；`off` 关闭文件日志，不建目录 |
| `file_logger.dir` | `config.toml` 所在目录 | 非空字符串 | 相对路径相对 `config.toml` 所在目录；不存在则创建 |
| `file_logger.file` | `talen.log` / `talen-<pipe>.log` | 非空字符串 | 默认名按解析后的 pipe 规则（`cli.rs:481-487`） |
| `file_logger.size_mb` | `100` | `>= 1` | 现状只校验 count（`cli.rs:366-368`），`size_mb = 0` 会直接传给 `FileSink`（`kernel/native/src/common/log/file.rs:58`），本次一并拦住 |
| `file_logger.count` | `10` | `>= 1` | 滚动保留份数 |

字段名与 `talen-core` 现有 `ConsoleLoggerConfig`/`FileLoggerConfig`（`kernel/core/src/config/toml.rs:304-316`）一一对应；解析用 native 侧新建的严格类型（带 `deny_unknown_fields`），不改内核类型。

### 2.4 模式判别与严格校验

先按 `toml::Table` 解析入口文本（语法错误带文件路径上下文），再判别：

- **存在 `instance` 键 → manifest 模式**，整体按严格 schema（`deny_unknown_fields`）反序列化：
  - 顶层只允许 `instance`、`console_logger`、`file_logger`；其余键（包括 `ipv4`、`network_identity` 等网络字段）报错并提示"网络配置请放进实例文件"；
  - `instance` 必须是非空字符串数组；条目为空/纯空白、展开后的路径重复、或指向 `config.toml` 自身（等价于嵌套 manifest）均报错。**路径比较前先 `canonicalize`**（实例文件必须可读，规范化失败本身即报错），保证 `./a.toml` 与 `a.toml`、相对/绝对写法能判重；
  - 实例文件不存在/不可读/TOML 非法/网络配置校验失败：报错带条目序号、原始字符串、解析后的绝对路径；
  - 实例文件顶层出现 `instance`、`console_logger`、`file_logger` 报错（日志只在入口 `config.toml` 生效）；
  - 每个实例文件必须显式写非空 `instance_name` 且互不重复。原因：缺省值是固定字符串 `"default"`（`kernel/core/src/config/toml.rs:25-27`），不写会全部同名。
- **不存在 `instance` 键 → 单实例模式**：
  - 网络部分仍按现状 `TomlConfig` 校验（`Config` 结构没有 `deny_unknown_fields`，`kernel/core/src/config/toml.rs:415-461`；日志段不会被网络解析器吞掉，也不会进 `dump()`）；
  - 顶层 `console_logger`/`file_logger` 若存在必须是表且字段严格；旧配置里写坏的 `file_logger = "ignored"` 从"告警忽略"变为报错（见 §5 迁移）；
  - 误写 `instances = [...]` 会掉入单实例解析并报缺 `network_identity`；解析失败时对 `instance` 近似键加一句提示。
- manifest 内日志段缺省规则与单实例完全一致；实例文件不允许日志段，避免出现"改了不生效"的错觉。
- 两种模式都**不做 `${VAR}` 环境变量展开**：产品路径 `load_toml_config_from_path`（`common/config.rs:36-40`）现状就不展开，manifest/实例文件保持一致（§11）。

## 3. 解析位置、优先级与路径

- **resolver 放在 `talen/kernel/native`**（`common/config.rs` 或新子模块 `common/entry.rs` / `common/log_config.rs`）：`toml` 在 `talen` crate 是 `ui` 特性下的可选依赖（`talen/Cargo.toml:24,49`），mini 变体 `tlm` 没有它；而 `talen-native` 的 `toml` 与 `log` 都是无条件依赖。解析与门禁不改 `talen` 的依赖结构。
- **类型归属（本次明确）**：`LogOverrides`（6 个字段全 `Option`）与 `ResolvedLogOptions` 都定义在 native，`talen/src/cli.rs` 直接 `pub use` 并在 `lib.rs` 重导出，避免"talen 定义输入、native 定义输出"造成 native 反向依赖或重复类型：
  - `LogOverrides { console: Option<LevelFilter>, file: Option<LevelFilter>, dir: Option<PathBuf>, file_name: Option<String>, size_mb: Option<u64>, count: Option<usize> }`
  - `ResolvedLogOptions { console: Option<LevelFilter>, file: LevelFilter, dir: PathBuf, file_name: String, size_mb: u64, count: usize }`
- 接口（示意）：
  - `parse_entry(text, source) -> EntryConfig`（模式 + manifest 条目或仅日志段）；
  - `resolve_log_options(&EntryConfig, config_path, pipe, cli_overrides: &LogOverrides) -> ResolvedLogOptions`；
  - `expand_instances(&EntryConfig, config_path) -> Vec<LoadedInstance>`（manifest 展开并校验；单实例返回缓存文本）；
  - `validate_entry(...)`：UI / `service install` 复用的完整校验入口（入口 + 日志 + 实例全部通过才返回）。
- **优先级（按字段独立合并）：CLI 显式 > 配置文件 > 内置默认**。
  - CLI 现有 6 个 flag 保留，作为显式覆盖：`--log-level`、`--log-file-level`、`--log-dir`、`--log-file`、`--log-size-mb`、`--log-count`（`cli.rs:269-274` 的默认值填充删掉，`:361-392` 的 fallback 移到 resolver）。
  - CLI 显式值仍在 `parse_run` 里即时校验（级别、`count >= 1`、`size_mb >= 1`）：现有 `invalid_levels_and_counts_are_rejected` 的解析期断言不变，`--log-size-mb 0` 同样在解析期拒绝；配置文件里的值由 resolver 校验并给出带路径/键名的错误。
  - 例：文件里只配 `dir`，命令行只传 `--log-file-level debug`，其余字段仍取文件。
- **`RUST_LOG`**（行为沿用现状，写进文档）：只影响控制台；解析出的控制台级别为 `off` 时直接关闭、不看 `RUST_LOG`；否则设置了非空 `RUST_LOG` 时以它覆盖解析出的级别，未设置才用解析值（`kernel/native/src/common/log/mod.rs:160-195`：`console_with_default_targets` 对 `Some(Off)` 直接返回 off，`from_environment` 只在 `RUST_LOG` 解析出指令时覆盖）。
- **路径锚点**：
  - `instance` 条目、`file_logger.dir`、默认日志目录、默认 UI token 文件都锚定 `config.toml` 所在目录；
  - CLI 显式 `--log-dir` 仍相对当前工作目录；`service install` 记录显式 `--log-dir` 时转绝对路径（沿用 `absolute(base_dir, ...)`，`service/mod.rs:116-122`）；
  - 实例文件内其它相对路径字段（如 `credential_file`）锚定实例文件自身所在目录，写入文档。
- 合并后统一校验并给出可定位错误：非法 level、`size_mb == 0`、`count == 0`、类型错误、未知键；错误信息包含入口/实例文件路径、段名、键名。

## 4. 启动流程与生命周期

### 4.1 启动顺序（fail-fast）

1. 读一次 `config.toml` 原始文本；不存在/不可读直接报错（尚无 logger，错误由进程入口写 stderr）。
2. 判别模式并解析入口（manifest 严格校验 / 单实例提取日志段）。
3. 合并日志覆盖、校验、`init_logging`（`run.rs:42`，改为接收 `ResolvedLogOptions`）：目录建不了、级别非法直接退出，不静默降级。
4. 展开并校验全部实例：manifest 逐个读取 + `TomlConfigLoader::new_from_str_with_source`；**任一失败则一个实例都不启动**，返回带实例名/路径的错误。单实例直接复用第 1 步文本构造 `TomlConfigLoader`（不再二次读文件）。
5. 绑定进程级查询端点（`run.rs:47-48`）：重复 `--pipe` 在触碰网络前失败。
6. 逐个 `manager.run_network_instance(config, ConfigFileControl::STATIC_CONFIG)`（`run.rs:54-55`），记录每个实例的 `(id, instance_name)`，并逐个 `log::info!` 报告 started。
7. **就绪门**（单实例与 manifest 统一走）：等待全部实例 `is_ready()`（`kernel/core/src/instance/management.rs:84`）；**任一实例 `latest_error()` 非空（`:80`）或超时** → 停掉已启动实例（`delete_network_instances`）并返回错误。
   - 判定依据已核对：`latest_error` 在实例启动时先清空（`kernel/core/src/instance/lifecycle.rs:253`），失败时写入并转到 `Stopped`（`:275`），所以新启动实例的 `latest_error().is_some()` 不会误报。
   - 超时取**总时限 15s**（不是逐实例 15s），轮询 100ms，抽成公共 helper `wait_until_ready(&manager, &ids, timeout)`，UI `restart_instances`（`ui/config.rs:239-271`）改为调用它的单实例版本。
   - 行为变化点：单实例的 `on_started` 以前在 `run_network_instance` 后立刻触发，现在在所有实例就绪后触发；对外查询/状态输出不变。
8. 全部就绪后才起查询服务、管理页、状态导出，并触发 `on_started`。

### 4.2 失败策略（已拍板）

- **启动失败（任一实例未就绪/报错/超时）**：整体失败退出，不触发 `on_started`，不留下半启动状态。
- **运行中单实例停止/失败**：记录带实例名与 `latest_error()` 的日志，其余实例继续运行；该实例在状态快照中呈 `running=false` 并带错误信息。
- **全部实例都停止**：视为意外退出，沿用现有 `bail!`（`run.rs:100-128`），让服务管理器/守护进程重启。
- **收到关闭信号**：停止全部实例，清理状态文件与 UI token 文件后正常退出（保持现状）。
- 实现要点：`manager.wait()` 只在全部实例停止时返回（`kernel/core/src/instance/manager.rs:496-509`），不能用来发现"单个实例挂了"；主循环 `select!` 在 `shutdown`、`manager.wait()` 之外每 1s 巡检各实例 `is_ready()`/`latest_error()`，按实例 id 维护 `was_ready` 表，只在 `true → false` 跳变时记一次带实例名与错误的日志（巡检逻辑抽成纯状态机 `InstancePatrol`，可单测）。

### 4.3 状态快照

- `InstanceStatus`（`talen/src/status.rs:20-40`）增加 `error: Option<String>`（`#[serde(default, skip_serializing_if = "Option::is_none")]`，旧 JSON 无该字段仍可读、新 JSON 无错误时不出现噪声字段），取自 `latest_error()`；`collect_status`（`:51-99`）照旧遍历全部实例。
- `tl status` 摘要（`report.rs:24-45`）补上失败标记/错误摘要；JSON 输出为增量字段。

## 5. 服务、CLI 与迁移

- **CLI 解析**（`cli.rs:264-392`）：
  - `RunOptions.log` 改为 `LogOverrides`（native 定义，6 个全 `Option`）；`parse_run` 只记录显式传入的日志 flag；`parse_number`/计数校验保留在解析期（见 §3）；
  - 非日志默认值（`config` 默认路径、`pipe`、`state_file`、`ui_token_file`）保持现状（`ui_token_file` 仍按 `config` 所在目录解析）。
- **服务定义**（`service/mod.rs:73-114`）：
  - `definition_args` 只记录 `--config`（绝对路径）、`--pipe`、状态导出相关 flag、full 变体的 `--ui-token-file`（绝对路径）；**只有显式传入的 `--log-*` 才写入**；`--log-dir` 显式时转绝对路径；
  - `service install` 预检（`:133`）升级为 `validate_entry` 完整校验（入口、manifest 展开、全部实例、日志段均通过才注册），并把 `ResolvedLogOptions` 传给 `platform::install`；
  - 无参数 `service install` 使用默认 `config.toml`；之后改配置只需要 `service restart`；
  - `service/unix.rs:62` 与 `service/windows/admin.rs:64` 的 `log directory` 回显改为打印 `ResolvedLogOptions.dir`（`platform::install(variant, &RunOptions, &ResolvedLogOptions, StartType)`）。
- **升级迁移注意**：
  - 旧版本装好的服务定义里冻结了 `--log-*` 默认值，升级后会继续盖住 `config.toml`；发布说明要求升级后重新 `service install` 一次（或手工去掉定义中的日志参数）。
  - 单实例旧配置中的 `[file_logger]`/`[console_logger]` 从"告警忽略"变为**生效**；之前随手写的 `level = "off"` 之类现在真的会关日志，需在发布说明点明。
  - 旧配置里写坏的日志段（如 `file_logger = "ignored"`、`level = 123`）从告警变为**硬错误**；错误信息需带可操作提示（"单实例配置中的日志段现在生效；删除该段或改成合法字段/级别"），发布说明同步列出。
- **内核路径不变**：`ignored_logging_sections` 告警（`kernel/native/src/common/config.rs:42-61` 与 `:64-72`）从通用 loader 挪到 `easytier-core` 自己的加载调用点（`kernel/native/src/core.rs:1382` 的配置循环、`validate_config`（`:1602`，调用在 `:1615`、`:1617`））；helper 提为 `pub(crate) fn warn_ignored_logging_sections(source, text)` 供两处调用；`kernel/native/tests/config_logging.rs` 与 `common/config.rs:145` 起的单测随调用点调整；产品路径不再触发该告警。

## 6. 管理页、查询与状态导出

- **读路径已多实例就绪，不改**：`collect_status`（`status.rs:51`）、`projection.rs` 的 peers/routes 收集（`:68`、`:243`）、`report.rs` 的 `instance` 列、状态文件导出循环（`status.rs:107-133`）都已按 `manager.instances()` 遍历。
- **`trace` 也已按实例选择**：`trace.rs:272-345` 先 `resolve(&routes, target)` 得到 `target.instance`，再把 `Some(&instance)` 显式传给 `fetch_trace_path`（`:310`）与 `fetch_probe`（`:336`），**不需要新增 `--instance`**。只补一处歧义加固：`resolve()`（`trace.rs:132-165`）按 peer_id/ipv4/hostname 取第一条命中；manifest 下多个实例若都省略 `hostname` 会得到同名默认主机名，命中多于一条时改为报错并列出各条所属 `instance`，不静默挑第一个（peer_id 唯一，不涉及）。
- **写路径必须加模式守卫**（否则会坏）：
  - `read_config_view`（`ui/config.rs:38-81`）：`ConfigView` 增加 `mode: "single" | "manifest"` 与 `editable: bool`，manifest 模式返回 `editable=false` 并附带实例路径列表，不伪造空网络字段；
  - `talen/assets/index.html`（配置表单 `:48-68`，`loadConfig`/提交逻辑 `:149-205`）：`editable === false` 时禁用/隐藏配置表单，提示"多实例模式：请直接编辑 config.toml 与实例文件"；
  - `POST /api/config` → `apply_config`（`ui/config.rs:186-224`）：第一步判别模式，manifest 直接返回错误且不写任何文件；单实例保持"校验 → 局部写回 → 重建 → 失败回滚"现状，并在写回前用同一日志解析器校验日志段（保留日志段的测试断言值相等，不依赖 `to_string_pretty` 的键序）；
  - `restart_instances`（`ui/config.rs:242-271`）先删全部实例再起一个的行为只允许在单实例模式执行；manifest 模式的按实例编辑/重启列为不做（一期）。
- **查询 endpoint 是进程级**，不变。

## 7. 代码改动清单

| 文件 | 改动 |
|---|---|
| `talen/kernel/native/src/common/config.rs`（或新子模块） | 入口解析（模式判别、manifest 严格 schema、日志段解析）、`LogOverrides`/`ResolvedLogOptions` 类型、日志合并与校验、manifest 实例展开与校验、`validate_entry`；通用 loader 去掉 `ignored` 告警 |
| `talen/kernel/native/src/common/log/mod.rs` | `init_with_file` 衔接 `ResolvedLogOptions`（可用 `From<&ResolvedLogOptions>` 或直接传字段）；日志解析相关单测放此处或新子模块 |
| `talen/kernel/native/src/core.rs` | `easytier-core` 自身加载点（`:1382`、`validate_config :1602/:1615/:1617`）显式调用 `warn_ignored_logging_sections`；`ignored_logging_sections` 提为 `pub(crate)` |
| `talen/src/cli.rs`（及 `lib.rs` 重导出） | 改用 native 的 `LogOverrides`；去掉解析阶段日志默认值；保留 level/count/size_mb 解析期校验；单测更新（默认值类断言移到 native resolver 单测） |
| `talen/src/run.rs` | 新启动顺序；N 实例启动与就绪门；共享 `wait_until_ready` helper；`InstancePatrol` 巡检 + 失败策略；逐实例 started 日志 |
| `talen/src/status.rs`、`talen/src/report.rs` | `InstanceStatus.error` 与填充；摘要输出失败标记/错误摘要 |
| `talen/src/service/mod.rs`、`service/{unix.rs,windows/admin.rs}` | `definition_args` 只写显式日志参数；`install` 完整预检与 `log directory` 回显取 `ResolvedLogOptions`；单测更新 |
| `talen/src/ui/config.rs`、`talen/assets/index.html` | 模式感知：manifest 只读提示/写入拒绝；单实例写回前校验日志段 |
| `talen/src/trace.rs` | `resolve()` 多实例歧义报错（约 10 行 + 单测） |
| `talen/kernel/native/tests/config_logging.rs`、`common/config.rs` 单测 | 告警挪位后同步；移除"日志被忽略"断言 |
| `docs/windows-deployment.md` §4.5、`docs/web-console-plan.md` | 文档：双模式、日志段、优先级、生效方式；控制台规划中的多实例结论指向本方案 |

## 8. 测试计划

- **入口解析单测**（native，`tempfile`）：模式判别；单实例无/有日志段；manifest 严格模式拒绝网络字段、未知键、非数组/非字符串、空数组、重复路径（含 `./a.toml` 与 `a.toml` 等价写法）、自引用；实例文件含日志段/嵌套 `instance` 被拒；缺失实例文件报错带条目与解析路径；缺 `instance_name` 或重复被拒。
- **日志解析单测**（native）：两模式默认值；6 个字段逐项生效（console 1 个、file 5 个）；`LogOverrides` 按字段覆盖；相对 `dir` 锚定 config 目录；非法 level、`size_mb=0`、`count=0`、类型错误、日志段未知键均报错且信息含路径与键名；`RUST_LOG` 交互沿用 `common/log/mod.rs` 现有测试。原 `cli.rs` 的默认值断言（`logging_defaults_to_an_info_file_next_to_the_config`、`logging_keeps_a_drive_absolute_config_directory`、`log_file_name_follows_the_endpoint`、`logging_flags_override_the_defaults`）改为对 resolver 的断言；`invalid_levels_and_counts_are_rejected` 保留在 `cli.rs`。
- **启动与生命周期**：
  - `run_until` 可无网络覆盖的路径：入口/manifest 非法 → 在绑定 pipe 与启动实例前失败且不触发 `on_started`；重复 `--pipe` 失败；单实例文本复用不二次读文件（可观察删除文件后仍按已读文本启动）。
  - 就绪门与巡检抽成不依赖真实内核的纯状态机（输入为 `(id, name, ready, error)` 序列），单测：任一实例报错立即失败、15s 总超时、巡检 `true→false` 只记一次、全部停止走 `manager.wait()` 分支。
  - **真实双实例启动不进默认门禁**：仓库当前没有拉起真实节点的集成测试（`talen` 无 `tests/` 目录，实例启动依赖 TUN 与真实端口），放到手工验收清单（§8 末）或标 `#[ignore]` 的本地测试；默认门禁保证解析/门禁/写路径全部覆盖。
- **服务与迁移单测**：不传日志参数时定义不含任何 `--log-*`；显式传入才保留且 `--log-dir` 转绝对；`install` 拒绝非法 manifest/日志段；旧单实例坏日志段报错信息含迁移提示。
- **管理页单测**：manifest 模式 `read_config_view` 返回 `editable=false` 与实例列表、`apply_config` 被拒且文件字节不变；单实例 patch 保留日志段值、非法日志段被拒；`resolve()` 歧义报错列实例名。
- **状态**：`error` 字段序列化/反序列化兼容（旧 JSON 无该字段仍可读）。
- **门禁命令**（沿用 `docs/cargo-dependency-plan.md` §4，补 native 单测）：`check -p talen --no-default-features --all-targets`、`check -p talen --all-targets --features ui`、`test -p talen --features ui`、`test -p talen-native --lib`、`check -p talen-native --features cli`、`test -p talen-core --lib`、`clippy -p talen --all-targets`。
- **手工验收（发布前）**：① 旧单实例配置原样升级，行为不变（日志默认同目录 `talen.log`）；② manifest 两份实例文件启动，`status`/`peers`/`routes`/内置页列出两个实例，`trace` 命中正确实例，歧义主机名报错；③ 改 `config.toml` 日志级别与实例清单后 `service restart` 生效；④ 旧服务定义升级后重新 `service install`，定义中不再冻结 `--log-*`；⑤ manifest 模式配置页只读、POST 被拒且文件不变。

## 9. 风险与运行约束

- **改配置需重启进程**：改 `config.toml` 或实例文件后需 `service restart`/重启节点生效；不做文件 watcher 热加载。
- **多实例资源与冲突**（写进文档并在错误里可定位）：各实例 `listeners` 端口不得相撞（默认端口 11010 需显式区分）、`ipv4` 网段不得重叠、`0.0.0.0/0` 出口路由只能一个实例、每个实例各占一个 TUN 网卡（Windows 各占一个 wintun 设备）。
- **进程级共享**：日志（多实例混在一个 `talen.log`，靠 `instance_name`/id 区分）、查询 pipe、状态导出、关闭/崩溃域都是进程级；启动失败按 §4.2 整体失败，运行中失败保留其余。
- **路径语义差异**：`file_logger.dir` 相对 `config.toml`，CLI `--log-dir` 相对 cwd，文档需并列写清。
- **故障隔离弱于多进程**：需要更强隔离的部署仍应拆多进程/多服务。
- **改动面与推进顺序**：涉及 CLI、启动、服务、状态、UI、native 配置层与测试，但不动内核运行时协议；按 ① 解析器与类型（native 单测通过）→ ② CLI/服务定义（`cli`/`service` 单测通过）→ ③ 启动与生命周期（门禁单测通过）→ ④ UI/状态/trace → ⑤ 文档与手工验收 推进，每步跑对应门禁。
- **默认门禁不覆盖真实双实例**：TUN/端口相关行为由发布前手工验收兜底，不要把它当作已自动验证。

## 10. 已拍板的实施细节（v2 复核定稿）

1. **`file` 不自动补 `.log`**：沿用 `FileSink` 原样 `dir.join(file)`（`common/log/file.rs:51-53`）；迁移说明写清老配置需写全 `easytier.log`。
2. **`trace` 不加 `--instance`**：实例由目标路由归属决定（`trace.rs:276-277`）；只把多实例同名目标的静默取第一条改为报错并列实例名。
3. **就绪超时**：所有实例共用一个 15s 总时限 + 100ms 轮询，与 UI 重启等待共用 helper。
4. **不做 `${VAR}` 展开**：入口与实例文件均沿用产品路径现状，不引入 `env_parser`。
5. **类型放 native**：`LogOverrides` / `ResolvedLogOptions` 均由 `talen-native` 定义并导出，`talen` 仅重导出。

## 11. 明确不做

- 不做按实例的日志配置（日志仍是进程级单文件）。
- 不做日志按实例拆文件、不做配置热加载/文件监听。
- 不把日志字段加进实例网络配置 `Config`。
- manifest 模式下不做 UI 按实例编辑/按实例重启（一期只读）。
- 不新增 `--config-dir`（manifest 已覆盖目录式管理，避免两套入口）。
- 不做入口/实例文件的 `${VAR}` 环境变量展开。
- 不改内核 `easytier-core` 的多 `-c` 语义与 `talen-core` 的配置结构体。
- 不改日志滚动实现与文件命名规则。
- 不为 `trace` 新增 `--instance` 参数。

## 12. 复核修订记录（v2，2026-12-16）

| # | 原稿 | 实测 / 修正 |
|---|---|---|
| 1 | `talen/src/assets/index.html` | 实际为 `talen/assets/index.html`（`ui/mod.rs:30` `include_str!("../../assets/index.html")`）；表单在 `:48-69`，配置 JS 在 `:149-205` |
| 2 | `core.rs:1340-1414`、`validate_config(:1601)` | 实际 `load_config_from_file` 调用在 `:1382`，`validate_config` 定义 `:1602`、加载调用 `:1615/:1617` |
| 3 | "`tl trace` 补实例选择"（§6/§7/§10） | `trace.rs` 已按路由归属实例并把 `Some(&instance)` 传给 `fetch_trace_path`/`fetch_probe`（`:276-277,310,336`）；删除该任务，改为 `resolve()` 歧义报错这一真实缺口 |
| 4 | `LogOverrides` 在 talen、`ResolvedLogOptions` 在 native，resolver 签名接收 `cli_overrides` | resolver 在 native 却要接收 talen 类型会形成反向依赖；改为两者都定义在 native，talen 重导出 |
| 5 | §10 三个"实施时确认" | 已拍板并移入 §10「已拍板的实施细节」；额外明确不做环境变量展开 |
| 6 | §8 "单实例行为不变" 与 §4.1 就绪门矛盾 | 单实例统一走就绪门，`on_started` 时机后移到就绪之后；对外查询/状态输出不变 |
| 7 | 启动集成测试要求真实双实例进默认门禁 | 仓库无真实节点集成测试且依赖 TUN/端口；拆成纯状态机单测 + 无网络路径测试，真实双实例放手工验收 |
| 8 | 日志个数/大小校验只在合并后 | CLI 显式 flag 的 `count>=1`、`size_mb>=1` 仍在 `parse_run` 即时拒绝，保留现有解析期单测 |
| 9 | manifest 重复路径/自引用未说明归一化 | 明确先 `canonicalize` 再比较 |
| 10 | 缺旧配置坏日志段的迁移动作 | 补充：单实例旧日志段写坏从告警变硬错误，错误信息与发布说明给可操作提示 |
| 11 | 就绪门未说明 `latest_error` 生命周期 | 已核对 `lifecycle.rs:253/:275`，判定条件成立 |
