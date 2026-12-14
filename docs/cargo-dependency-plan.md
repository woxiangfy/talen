# Cargo 依赖治理计划（待办）

| 项目 | 内容 |
|---|---|
| 文档状态 | 只保留未完成项：P2 待决策 2 项、P3 工程化 4 项。已完成项（P0-1、P1-1~P1-9、P2-1/2/3/5/6/7/8/9/10/12）只作结论登记，不再跟踪 |
| 最近更新 | 2026-12-14（归档 P2-6、P2-7） |
| 分析对象 | 根 `Cargo.toml`、`talen/Cargo.toml`、`talen/kernel/{proto,core,native}/Cargo.toml`、`Cargo.lock`、`.cargo/config.toml`、`.github/workflows/*` |
| 判据 | 是否**阻断发布/门禁**、是否**减少实际编译量**、是否**降低版本漂移与构建环境风险**；不按「版本号不好看」排序 |
| 工具现状 | 本机无 `cargo-outdated` / `cargo-machete` / `cargo-udeps` / `cargo-deny`；版本判断只基于仓库内真实依赖树 |
| ID 约定 | 保留历史编号（P2-4/6/7/11）便于与已提交记录对照；**执行顺序以下表序号为准，不看 ID 大小** |

---

## 1. 现状摘要

已完成（归档，不再展开）：发布阻断（根 `LICENSE`）已闭环；构建期瘦身（proto 构建闭包 296 → 243、`Cargo.lock` 691 → 665）；Windows 无用依赖收敛（`nix` 进 `cfg(unix)`、`winapi` 退出自有代码、`thunk-rs` 删除）；版本治理收口（15 个家族进 `[workspace.dependencies]`、`resolver = "3"`、protoc 单一版本 35.1）；低风险替换（删 `byteorder`、`encoding` → `encoding_rs`、`ordered_hash_map` → `indexmap`）；wasm 段落清理；`full` 不再启用 `openssl-crypto`（vendored OpenSSL 退出常规构建，Windows full 闭包 628 → 621，AEAD 回落到已在树中的 ring 后端）；`easytier*` 依赖键与 lib 名改为 `talen-*`（133 个 `.rs` 文件的 crate 路径同步，`Cargo.lock` 无变化）。

RNG 与布局面协同升级（P2-6 + P2-7，2026-12-14）：`rand` 0.8.8 → 0.10.2（自有代码统一到 `rand::rng()`/`RngExt`/`random_range`，密文 nonce 仍走 CSPRNG），`x25519-dalek` 2.0.1 → 3.0.0（`StaticSecret::random_from_rng` 改取 `&mut rand::rng()`；`boringtun` 自带的 x25519 2 用 32 字节随机填充后 `StaticSecret::from` 构造，行为等价），`zerocopy` 0.7.35 → 0.8.57（`AsBytes` → `IntoBytes`、`FromZeroes` 并入 `FromBytes`、`ref_from_*` 返回 `Result` 且补齐 `KnownLayout`/`Immutable` 派生）。产品闭包 436 → 430，Linux musl 413 → 404，proto 构建闭包 243 → 242，同名多版本族 29 → 28。

待办结构：

1. **P2 依赖治理 2 项**：只剩「协议面」（P2-4）；P2-11 只做定期对齐、不主动替换。
2. **P3 工程化 4 项**：MSRV job → `[workspace.lints]` → 依赖健康工具 → 更新自动化。
3. 剩余 28 组同名多版本依赖中，P2-4 直接收敛 2 组（`parking_lot`/`parking_lot_core`）并连带 2 组，其余由平台绑定与构建期工具链带来，不单独处理。

---

## 2. 事实基线（2026-12-14 复核）

| 指标 | 当前值 | 采集方式 |
|---|---|---|
| toolchain | cargo / rustc 1.98.1 | `cargo --version` |
| edition / MSRV / resolver | 2024 / 1.95 / **3** | 根 `Cargo.toml` |
| `Cargo.lock` 包数 | **665** | `Select-String '^name = ' Cargo.lock`；其中 `rand 0.8.8`/`zerocopy 0.7.35` 只剩 `kcp-sys`（git fork）声明，未开 `kcp` 特性时不进图 |
| 产品闭包（Windows x86_64） | **430** | `cargo tree -p talen --target x86_64-pc-windows-msvc -e normal --prefix none` |
| 产品闭包（Linux musl） | **404** | 同上，target 换 `x86_64-unknown-linux-musl`（`nix` 在 musl 仍需要） |
| proto 构建闭包（Windows） | **242** | `cargo tree -p talen-proto --target x86_64-pc-windows-msvc -e normal,build --prefix none` |
| full 特性闭包（Windows） | **624** | `cargo tree -p talen-native --features full --target x86_64-pc-windows-msvc -e normal,build --prefix none`（去重计数；含 `kcp-sys` 的 rand 0.8/zerocopy 0.7 与 x25519-dalek 3 带来的 curve25519-dalek 5/fiat-crypto 0.3） |
| 同名多版本依赖族 | **28** | `cargo tree -d --target all`（明细见附录 A；不要用 `Cargo.lock` 的 name 计数，会把未被任何 feature 激活的可选项也算进去） |
| `winapi` 反向依赖 | 3 条：`network-interface`、`quanta`、`parking_lot_core 0.8`（经 `reed-solomon-erasure`） | `cargo tree -i winapi` |
| 根 `LICENSE` | 存在（LGPL-3.0，与 `talen/kernel/LICENSE` 逐字节一致）+ `NOTICE` | `cmp`；`release.yml` preflight 通过 |
| CI 门禁 | `_gate.yml`（linux+windows），`ci.yml`/`release.yml` 复用，均带 `--locked` | `.github/workflows/` |
| clippy 策略 | 只 `-D clippy::correctness -D clippy::suspicious`；fmt 只查 `-p talen` | `_gate.yml` |

产品（`-p talen`）启用的 kernel 特性：`aes-gcm, dhcp-ipv4, icmp-proxy, logging, proxy-cidr-monitor, smoltcp, tun, management-rpc, endpoint-discovery`，**不含** `magic-dns`/`cli`/`wireguard`/`kcp`/`quic`/`upnp`/`openssl-crypto`。因此涉及 `zbus`/`hickory-server`/`openssl` 的项只影响 kernel 全量构建，不影响产品产物。

---

## 3. 待办：P2 依赖治理（按执行顺序）

| 序号 | ID | 层 | 位置 | 现象 | 动作 | 门槛 / 验证 |
|---|---|---|---|---|---|---|
| 1 | P2-4 | C 协议面 | `core/Cargo.toml:48` | `reed-solomon-erasure 6.0` 拖入 `parking_lot 0.11`→`lru 0.7`→`hashbrown 0.12`→`ahash 0.7`→`getrandom 0.2` | 换 `reed-solomon-simd` 或自维护 | **必须互通验证**：编码产物与旧实现逐字节对比，再在测试机做双端互通；保留旧实现一个版本作回滚开关 |
| — | P2-11 | D 不主动动 | `native/Cargo.toml:99,114,199,201` | 4 个**功能** git 依赖：`tokio-websockets` fork、`tun-easytier`、`service-manager`、`kcp-sys`，rev 固定 | 不替换；只做定期上游对齐检查（看能否切回 crates.io 发版） | 上游有 tag 时再评估，改动走独立提交 |

顺序理由：C 层是唯一碰线上协议的项，需单独在测试机验证；P2-11 只做对齐检查，不排期。

---

## 4. 待办：P3 工程化（按执行顺序）

| 序号 | ID | 事项 | 说明 |
|---|---|---|---|
| 1 | P3-1 | MSRV job | CI 加 `cargo +1.95 check -p talen --locked`（或补 `rust-toolchain.toml`）；否则 `rust-version` 只是注释。若 1.95 已不实际支持，把 `rust-version` 上调到实测最低版本并写下命令 |
| 2 | P3-2 | `[workspace.lints]` | clippy 现只对 `-p talen` 且只开两组；集中到 workspace 后对 kernel 单独放宽（保留理由见 `_gate.yml:91-96`） |
| 3 | P3-3 | 依赖健康工具 | `cargo-deny`（`bans.multiple-versions = "warn"` 正好对应附录 A，先 warn 跑一轮把剩余组登记基线再收紧）、`cargo-udeps`（nightly）、`cargo-outdated`；当前都未装 |
| 4 | P3-4 | 更新自动化 | 可选 `dependabot.yml`：只开 `cargo`、只开 patch 级、只针对 workspace 内直接依赖，排除 vendored 目录涉及的包 |

---

## 5. 执行约定

- 每批结束跑 `_gate.yml` 的本地等价命令：`check --all-targets`（ui/mini）、`check -p talen-native --features cli`、`test -p talen-core --lib`、`test -p talen`、`test -p talen-native --no-run`、`clippy -p talen --all-targets`。
- 涉及 `cfg(windows)` 的改动必须在本机 Windows 上过一遍。
- 改 manifest 导致 `Cargo.lock` 变化时单独一次提交，并在提交信息里写清是「解析变化」还是「纯声明重构」。

---

## 6. 明确不做

- **不追「最新版本号」**：本机没有 `cargo-outdated`，所有版本判断基于仓库内真实依赖树；拿到工具输出后再补升级计划。
- **不动 `[profile.release]`**（`lto=true`、`codegen-units=1`、`panic="abort"`、`strip`）：产物体积与启动特性是刻意选择。
- **不动 kernel 的 vendored 代码风格与 clippy 策略**：上游同步会变成冲突（理由见 `_gate.yml:91-96`）。
- **不做 edition 2024 → 2027 之类的迁移**：没有收益，牵动全仓库。
- **不改 `[[bin]] easytier-core` / `easytier-cli` 的名称与 CLI 品牌文案**：属对外行为，`CARGO_BIN_EXE_easytier-core`、补全脚本与集成测试依赖它；crate 名改到 `talen-*` 为止。
- **P2-11 的 4 个功能 fork 不主动替换**（websocket/tun/service/kcp）。
- **不恢复 `wasm32-unknown-unknown`（浏览器）导出**：本仓库只产出 `rlib` 与 Windows/Linux 二进制；若将来恢复浏览器端，需加回 `wasm-bindgen`、`getrandom` js 后端、`rustls-pki-types` 的 `web` feature 与 wasm-pack 元数据（`wasm32-wasip1` 的 guest 路径不受影响）。

---

## 7. 风险与注意事项

1. 任何特性收敛都会改变**特性统一结果**，表现为「某 crate 缺 feature」的编译错误——按报错逐个显式打开，不要退回 `[patch]`。P2-6/P2-7 即按此处理（`zerocopy` 补 `KnownLayout`/`Immutable`、`from_toml` 等调用点补 `Rng`/`RngExt` 双导入）。
2. P2-4（FEC 替换）是唯一碰线上协议的项，必须双端互通验证，并保留旧实现一个版本作为回滚开关。
3. P2-7 已完成：升级只改派生与 API 形态（`IntoBytes`/`KnownLayout`/`Immutable`），packet 结构体字段、`#[repr]` 与 `ref_from_prefix`/`ref_from_suffix` 的切片语义均未变，字节布局不变；`packet`/FEC 相关单测与 `talen-core` 1009 个 lib 用例全部通过。
4. protoc 的真实下载分支未在本机端到端验证（GitHub release 资产连通性不稳）；CI 的 protoc 由 `setup-protoc` 提供，不走下载。升级 protoc 时需检查生成物 `git diff` 是否只有版本注释变化。
5. CI 的 windows job 覆盖 `cfg(windows)` 编译；本机只跑 Linux 门禁等于没验证。
6. 本机跑 `talen-native` lib 测试有两个前提：`PATH` 需含 `talen/kernel/native/third_party/x86_64`（否则加载不到 `Packet.dll`，报 `STATUS_DLL_NOT_FOUND`），并用 `-j 2` 防 OOM。另有 5 个环境性失败（DNS 端口 10048 占用、加地址 5010 已存在、RPC bind 10049、faketcp 找不到 `Loopback Pseudo-Interface 1`、UDP v6 打洞超时），与依赖改动无关，不要当成回归。
7. crate 改名后日志 target 变成 `talen_core::…` / `talen_native::…`，旧的 `RUST_LOG=easytier_core=debug` 不再命中。协议内常量（`b"easytier credential proof"`）、`easytier.flag` proto 注解、WASI 模块名 `easytier_host` 与内核 bin 名均未改，后续替换时不要顺手改掉。

---

## 附录 A：同名多版本依赖族（28 组，`cargo tree -d --target all`）

按来源分组，格式为 `依赖 并存版本`：

- 密码学/随机（7）：`chacha20 0.9/0.10`、`cpufeatures 0.2/0.3`、`curve25519-dalek 4/5`、`fiat-crypto 0.2/0.3`、`getrandom 0.2/0.3/0.4`、`rand 0.9/0.10`、`rand_core 0.6/0.9/0.10`
- 构建期（4）：`globwalk 0.8/0.9`、`itertools 0.11/0.14`、`prettyplease 0.2/0.3`、`syn 1.0/2.0/3.0`
- 平台绑定（4）：`core-foundation 0.9/0.10`（macOS）、`r-efi 5.3/6.0`（UEFI）、`redox_syscall 0.2/0.5`（Redox）、`windows-sys 0.52/0.59/0.61`
- 容器/同步（3）：`hashbrown 0.12/0.14/0.15/0.17`、`parking_lot 0.11/0.12`、`parking_lot_core 0.8/0.9`
- 配置/序列化/其它（10）：`base64 0.22/0.23`、`bitflags 1.3/2.13`、`nix 0.29/0.31`（仅 unix）、`serde_spanned 0.6/1.1`、`thiserror 1.0/2.0`、`thiserror-impl 1.0/2.0`、`toml 0.8/1.1`、`toml_datetime 0.6/1.1`、`toml_edit 0.22/0.25`、`winnow 0.7/1.0`

P2-6/P2-7 已收敛：`zerocopy 0.7/0.8`、`zerocopy-derive 0.7/0.8`、`rand_chacha 0.3/0.9` 三组消失；`rand 0.8` 退出默认图（仅 `kcp-sys` 声明保留在 lock 中）。新增代价是 `curve25519-dalek 4/5`、`fiat-crypto 0.2/0.3`：`x25519-dalek 3` 用 curve25519 5，而 `snow 0.10` 仍钉 curve25519 4。

收敛预期：P2-4 消掉 `parking_lot 0.11`、`parking_lot_core 0.8`，并连带 `hashbrown 0.12`、`ahash 0.7`（同时清掉 `winapi` 的第三条反向依赖，`getrandom 0.2` 只剩 `rand_core 0.6`/`crypto-common` 一条）。`rand_core 0.6` 由 `boringtun` 的 `x25519-dalek 2` 与 `crypto-common` 持有，无法在不动 `boringtun` 的前提下消除。其余（平台绑定、构建期工具链、两代 `toml`）暂不处理。

## 附录 B：工具缺口

| 工具 | 状态 | 影响 |
|---|---|---|
| `cargo-outdated` | 未安装 | 无法判断「最新版本」，本文只做树内一致性分析 |
| `cargo-machete` | 未安装 | 未使用依赖只能人工核对 |
| `cargo-udeps` | 未安装（需 nightly） | 同上 |
| `cargo-deny` | 未安装 | 许可证/重复/安全公告无自动门禁 |
