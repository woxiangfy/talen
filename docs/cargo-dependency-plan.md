# Cargo 依赖治理计划

| 项目 | 内容 |
|---|---|
| 文档状态 | P0/P1 已闭环；`thunk-rs` 已删除；C 批次低风险三项（`byteorder`/`encoding`/`ordered_hash_map`）已完成；P2 剩余 8 项待决策；P3 未动 |
| 最近更新 | 2026-12-13（P1 复核 + 删除 `thunk-rs` + 完成 C-1~C-3） |
| 分析对象 | 根 `Cargo.toml`、`talen/Cargo.toml`、`talen/kernel/{proto,core,native}/Cargo.toml`、`Cargo.lock`、`.cargo/config.toml`、`.github/workflows/*` |
| 判据 | 是否**阻断发布/门禁**、是否**减少实际编译量**、是否**降低版本漂移与构建环境风险**；不按「版本号不好看」排序 |
| 工具现状 | 本机无 `cargo-outdated` / `cargo-machete` / `cargo-udeps` / `cargo-deny`；版本判断只基于仓库内真实依赖树 |

---

## 0. 结论摘要

1. **发布阻断**（根 `LICENSE` 缺失）已闭环（`6611bcc`）。
2. **构建期瘦身**已完成：proto 构建闭包 296 → 243，`Cargo.lock` 691 → 675。
3. **Windows 无用依赖**已收敛：`nix` 移入 `cfg(unix)`，产品闭包 447 → 445。
4. **版本治理**已收口：15 个家族进 `[workspace.dependencies]`，`resolver = "3"`，protoc 单一版本 35.1。
5. **`thunk-rs` 已删除**（原 P2-12）：它是仅服务 Win7 兼容与 VC-LTL 体积优化的 build-dependency，目标系统为 Win10/11；构建不再需要 `VC_LTL`/`YY_THUNKS` 环境变量或 `curl`+`7z`。
6. **低风险依赖替换已完成**（原 C-1~C-3）：删 `byteorder`、`encoding` → `encoding_rs`、`ordered_hash_map` → `indexmap`；`Cargo.lock` 674 → 665，产品闭包 445 → 436。
7. **待决策 8 项**：P2-3/4/6/7/8/9/10/11。
8. **未动**：MSRV job、`[workspace.lints]`、依赖健康工具（P3）。

---

## 1. 事实基线（2026-12-13 复核）

| 指标 | 当前 | 改前 | 采集方式 |
|---|---|---|---|
| toolchain | cargo / rustc 1.98.1 | 同左 | `cargo --version` |
| edition / MSRV / resolver | 2024 / 1.95 / **3** | resolver 2 | 根 `Cargo.toml` |
| `Cargo.lock` 包数 | **665** | 691 | `Select-String '^name = ' Cargo.lock` |
| 产品闭包（Windows x86_64） | **436** | 447 | `cargo tree -p talen --target x86_64-pc-windows-msvc -e normal --prefix none` |
| 产品闭包（Linux musl） | 413 | 413 | 同上，target 换 `x86_64-unknown-linux-musl`（`nix` 在 musl 仍需要，不变符合预期） |
| proto 构建闭包（Windows） | **243** | 296 | `cargo tree -p talen-proto --target x86_64-pc-windows-msvc -e normal,build --prefix none` |
| 同名多版本依赖族 | **29** | 38 | `cargo tree -d --target all`（明细见附录 A；不要用 `Cargo.lock` 的 name 计数，会把未被任何 feature 激活的可选项也算进去，得 62） |
| 根 `LICENSE` | 存在（LGPL-3.0，与 `talen/kernel/LICENSE` 逐字节一致）+ `NOTICE` | 缺失 | `cmp`；`release.yml` preflight 已通过 |
| CI 门禁 | `_gate.yml`（linux+windows），`ci.yml`/`release.yml` 复用，均带 `--locked` | 同左 | `.github/workflows/` |
| clippy 策略 | 只 `-D clippy::correctness -D clippy::suspicious`；fmt 只查 `-p talen` | 同左 | `_gate.yml` |

产品（`-p talen`）启用的 kernel 特性：`aes-gcm, dhcp-ipv4, icmp-proxy, logging, proxy-cidr-monitor, smoltcp, tun, management-rpc, endpoint-discovery`，**不含** `magic-dns`/`cli`/`wireguard`/`kcp`/`quic`/`upnp`/`openssl-crypto`。因此涉及 `zbus`/`hickory-server`/`openssl` 的项只影响 kernel 全量构建，不影响产品产物。

---

## 2. 已完成（P0/P1 与低风险 P2 登记）

| ID | 位置 | 改动 | 验收 |
|---|---|---|---|
| P0-1 | `talen/Cargo.toml:7` + 仓库根 | 根 `LICENSE` 与 `kernel/LICENSE` 逐字节一致，补 `NOTICE`，两个平台打包均入包 | 临时克隆 + `v0.1.0` tag 跑 preflight → `publish=true` |
| P1-1 | `native/Cargo.toml` | `nix` 从 `[dependencies]` 移到 `[target.'cfg(unix)'.dependencies]`（42 处调用全在 unix/linux/macos/freebsd 分支） | Windows 上 `cargo tree -i nix` 无输出；闭包 447 → 445 |
| P1-2 | `proto/Cargo.toml` | `zip` 只留 `deflate-flate2-zlib-rs`（纯 Rust 后端） | 构建图去掉 `aes 0.9`/`hmac 0.13`/`sha2 0.11`/`pbkdf2`/`bzip2`/`lzma-rust2`/`zstd 0.13` 等 16 包；闭包 296 → 243 |
| P1-3 | `proto/Cargo.toml` | `reqwest` = `blocking,rustls,system-proxy` | 去掉 `charset`(`encoding_rs`/`mime`) 与 `http2`(`h2`)；`tower-http`（`follow-redirect`）非可选、`hyper-rustls` 随 `rustls` 保留；`system-proxy` 有意保留（去掉会让国内下载更易失败） |
| P1-4 | `proto/build/main.rs` | `const PROTOC_VERSION = "35.1"` 单一来源，缓存目录改为 `target/<profile>/protobuf/35.1` | 与 CI 三处 `arduino/setup-protoc` 版本一致；换版本不再复用旧 protoc |
| P1-5 | 根 `Cargo.toml:2` | `resolver = "3"` | 真实增量是 MSRV-aware 解析；实测无版本降级 |
| P1-6 | 根 `Cargo.toml` | 15 个家族进 `[workspace.dependencies]`：`windows-service`/`windows-sys`/`hickory-*`(4)/`prost-build`/`prost-reflect`/`prost-wkt-types`/`pbjson`/`pbjson-build`/`zip`/`quinn`/`quinn-proto`/`nix` | 成员侧只剩 `.workspace = true`（features 除外）；`Cargo.lock` 无版本漂移 |
| P1-7 | `native/Cargo.toml` | `derive_more` 改为 `.workspace = true`，去掉重复的 `full` | `cargo check -p talen-native --features cli --locked` |
| P1-8 | `talen/Cargo.toml` | 删除与包名重复的 `[lib] name`，保留 `path` | 同上 |
| P1-9 | 根 `Cargo.toml` | 删 `[profile.dev]` 默认值行；新增 `[profile.bench]`（`lto=false`、`codegen-units=16`） | bench 不再继承 release 的全量 LTO |
| P2-12 | 根 `Cargo.toml:87`、`native/Cargo.toml:289-295`、`native/build/main.rs:117-122`、`native/Cargo.toml:519-529` | 删除 build-dependency `thunk-rs`（VC-LTL5 + YY-Thunks Win7 shim，仅 Windows MSVC x86/x64 生效）及 build.rs 调用块 | dev/release 链接均通过；`Cargo.lock` 675 → 674；release 产物 13,419,520 → 13,529,088 B（+107 KB），导入表不再有 `msvcrt.dll`（CRT 完全静态） |
| P2-1 | `native/Cargo.toml:138`、`native/src/instance/virtual_nic.rs:163-173` | 删 `byteorder`；`fill_packet_info` 改为直接写字节（`0u16.to_ne_bytes()` + `to_be_bytes()`），移除随之无用的 `zerocopy::{NativeEndian, NetworkEndian}` 导入 | `check -p talen-core --all-targets`、`check -p talen-native --features cli` 通过；新增 packet-info 布局单测（仅非 Windows 执行，Windows 的 `into_pi_field` 本就是 `unimplemented!()`） |
| P2-2 | `native/Cargo.toml:266`、`native/src/utils/string.rs` | `encoding 0.2` → `encoding_rs 0.8`；GBK 严格解码失败时仍回退 UTF-8 lossy | 新增 2 个单测（GBK 中文、非法字节）通过；连带去掉 `encoding-index-*` 等 7 个包 |
| P2-5 | `core/Cargo.toml:49`、`core/src/peers/route/peer_ospf_route.rs`、`core/src/gateway/dataplane/udp_fragments.rs` | `ordered_hash_map` → `indexmap 2`；`remove` → `shift_remove`；更新已有键时显式 `shift_remove + insert` 保留「移到表尾」语义；`pop_front`/`front` → `shift_remove_index(0)`/`first` | `cargo test -p talen-core --lib` 1009 passed；`talen-native --lib` 317 passed / 5 个环境性失败（见 §7.6） |

验证汇总：门禁等价命令全在 Windows 本机通过——`check --all-targets`（ui/mini）、`check -p talen-native --features cli`、`test -p talen-core --lib`（1009 passed）、`test -p talen`、`test -p talen-native --no-run`、`clippy -p talen --all-targets`。

---

## 3. 待决策（P2）

| ID | 位置 | 现象 | 决策点 |
|---|---|---|---|
| P2-3 | `native/Cargo.toml:269`、`talen/Cargo.toml:64` | 三套 Windows 绑定：`winapi 0.3.9`（仅 `ifcfg/win/types.rs`）、`windows 0.62`、`windows-sys 0.61` | 统一到 `windows`/`windows-sys` 其一；需实测 `in_addr` 等类型转换 |
| P2-4 | `core/Cargo.toml:51` | `reed-solomon-erasure 6.0` 拖入 `parking_lot 0.11`→`lru 0.7`→`hashbrown 0.12`→`ahash 0.7`→`getrandom 0.2` | 换 `reed-solomon-simd` 或自维护；**FEC 属线上协议，必须互通验证** |
| P2-6 | 根 `Cargo.toml:73`、`core/Cargo.toml:58` | `rand 0.8.8` 与树内 `rand 0.9.5`/`0.10.2` 并存（`uuid 1.26` 已用 0.10） | 与 `x25519-dalek 3` 迁移一起排期，属协同升级 |
| P2-7 | 根 `Cargo.toml:102` | `zerocopy 0.7.35` 与树内 0.8 并存 | 0.8 需改 packet 布局/cast API，按需排期 |
| P2-8 | `core/Cargo.toml:19-20,103-109` | wasm-pack 配置与 wasm 专用依赖仍在，但 `crate-type` 注释写明本仓库不构建 cdylib/wasm | 若确认不支持 wasm：连 `machete` 白名单里的 `getrandom-02/03`、`rustls-pki-types` 一起清理 |
| P2-9 | `core/Cargo.toml:101` | `openssl`（vendored，重编译），仅 `--features full` 可达 | 确认 `full` 是否仍需要 OpenSSL 路径，否则从 `full` 移除 |
| P2-10 | 根 `Cargo.toml:37-39` | 包名已是 `talen-*`，依赖键仍叫 `easytier`/`easytier-core`/`easytier-proto` | 纯命名重构，diff 大、风险低，视意愿决定 |
| P2-11 | `native/Cargo.toml:99,114,202,204` | 4 个**功能** git 依赖：`tokio-websockets` fork、`tun-easytier`、`service-manager`、`kcp-sys`，rev 固定 | 可复现性 OK；不主动替换，只做定期上游对齐检查（第 5 个 git 依赖 `thunk-rs` 已按 P2-12 删除） |

---

## 4. 工程化（P3）

| ID | 事项 | 说明 |
|---|---|---|
| P3-1 | MSRV job | CI 加 `cargo +1.95 check -p talen --locked`（或补 `rust-toolchain.toml`）；否则 `rust-version` 只是注释 |
| P3-2 | `[workspace.lints]` | clippy 现只对 `-p talen` 且只开两组；集中到 workspace 后对 kernel 单独放宽（保留理由见 `_gate.yml:91-96`） |
| P3-3 | 依赖健康工具 | `cargo-deny`（licenses/bans/advisories/sources）、`cargo-udeps`（nightly）、`cargo-outdated`；当前都未装 |
| P3-4 | 更新自动化 | 可选 `dependabot.yml`，只开 patch 级，只针对 workspace 内直接依赖 |

---

## 5. 执行建议

### 批次 C —— 逐项替换（每项独立提交、独立验证）

| 顺序 | ID | 动作 | 专项验证 |
|---|---|---|---|
| C-1 | P2-3 | `winapi` → `windows`（`ifcfg/win`） | Windows 上跑网络接口枚举相关测试/手工验证 |
| C-2 | P2-4 | `reed-solomon-erasure` → `reed-solomon-simd` | **协议兼容**：编码产物与旧实现逐字节对比，再做双端互通 |
| C-3 | P2-6 | `rand 0.8` 与 `uuid`/`x25519-dalek` 同代 | 打洞/密钥生成路径回归；与 P2-7 一起排期 |
| C-4 | P2-8 | wasm 段落清理（先跑 `cargo check -p talen-core --target wasm32-unknown-unknown` 判定） | 清理后非 wasm 目标全绿 |
| C-5 | P2-9 | 确认 `full` 是否需要 `openssl-crypto` | `cargo check -p talen-native --features full --locked` |
| C-6 | P2-10 | `easytier*` 依赖键改名 `talen-*` | 全量 `cargo check`；diff 只应有键名与 `use` 路径 |

C-2 属于线上协议面，排在所有纯本地替换之后，单独在测试机做双端互通。

### 批次 D —— 工程化门禁

1. **D-1（P3-1）MSRV**：CI 加 `cargo +1.95 check -p talen --locked`；若 1.95 已不实际支持，把 `rust-version` 上调到实测最低版本并写下命令。
2. **D-2（P3-3）依赖健康**：加 `cargo-deny`（`bans.multiple-versions = "warn"` 正好对应附录 A），先 warn 跑一轮，把现存的 29 组登记为基线再收紧。
3. **D-3（P3-4）更新自动化**：可选 `dependabot.yml`，限定 `cargo`、只开 patch、排除 vendored 目录涉及的包。

约定：每批结束跑 `_gate.yml` 的本地等价命令；涉及 `cfg(windows)` 的必须在本机 Windows 上过一遍；改 manifest 导致 `Cargo.lock` 变化时单独一次提交，并在提交信息里写清是「解析变化」还是「纯声明重构」。

---

## 6. 明确不做

- **不追「最新版本号」**：本机没有 `cargo-outdated`，所有版本判断基于仓库内真实依赖树；拿到工具输出后再补升级计划。
- **不动 `[profile.release]`**（`lto=true`、`codegen-units=1`、`panic="abort"`、`strip`）：产物体积与启动特性是刻意选择。
- **不动 kernel 的 vendored 代码风格与 clippy 策略**：上游同步会变成冲突（理由见 `_gate.yml:91-96`）。
- **不做 edition 2024 → 2027 之类的迁移**：没有收益，牵动全仓库。
- **P2-11 的 4 个功能 fork 不主动替换**（websocket/tun/service/kcp）；`thunk-rs` 不在此列，已删除。

---

## 7. 风险与注意事项

1. `resolver = "3"` 与 `zip`/`reqwest` 的特性收敛都会改变**特性统一结果**，表现为「某 crate 缺 feature」的编译错误——按报错逐个显式打开，不要退回 `[patch]`。
2. 升级 protoc 会改变生成代码：必须检查 `git diff` 下生成物是否只有版本注释变化，再决定是否提交生成物。
3. C-2（FEC 替换）是唯一碰线上协议的项，必须双端互通验证，并保留旧实现一个版本作为回滚开关。
4. protoc 的真实下载分支未在本机端到端验证（GitHub release 资产连通性不稳）；CI 的 protoc 由 `setup-protoc` 提供，不走下载。`thunk-rs` 已删除，构建期不再需要 VC-LTL/YY-Thunks 的下载或环境变量。
5. CI 的 windows job 覆盖 `cfg(windows)` 编译；本机只跑 Linux 门禁等于没验证。
6. 本机跑 `talen-native` lib 测试有两个前提：`PATH` 需含 `talen/kernel/native/third_party/x86_64`（否则加载不到 `Packet.dll`，报 `STATUS_DLL_NOT_FOUND`），并用 `-j 2` 防 OOM。另有 5 个环境性失败（DNS 端口 10048 占用、加地址 5010 已存在、RPC bind 10049、faketcp 找不到 `Loopback Pseudo-Interface 1`、UDP v6 打洞超时），与依赖替换无关。

---

## 附录 A：同名多版本依赖族（29 组，`cargo tree -d --target all`）

按来源分组，格式为 `依赖 并存版本`：

- 密码学/随机（8）：`chacha20 0.9/0.10`、`cpufeatures 0.2/0.3`、`getrandom 0.2/0.3/0.4`、`rand 0.8/0.9/0.10`、`rand_chacha 0.3/0.9`、`rand_core 0.6/0.9/0.10`、`zerocopy 0.7/0.8`、`zerocopy-derive 0.7/0.8`
- 构建期（4）：`globwalk 0.8/0.9`、`itertools 0.11/0.14`、`prettyplease 0.2/0.3`、`syn 1.0/2.0/3.0`
- 平台绑定（4）：`core-foundation 0.9/0.10`（macOS）、`r-efi 5.3/6.0`（UEFI）、`redox_syscall 0.2/0.5`（Redox）、`windows-sys 0.52/0.59/0.61`
- 容器/同步（3）：`hashbrown 0.12/0.14/0.15/0.17`、`parking_lot 0.11/0.12`、`parking_lot_core 0.8/0.9`
- 配置/序列化/其它（10）：`base64 0.22/0.23`、`bitflags 1.3/2.13`、`nix 0.29/0.31`（仅 unix）、`serde_spanned 0.6/1.1`、`thiserror 1.0/2.0`、`thiserror-impl 1.0/2.0`、`toml 0.8/1.1`、`toml_datetime 0.6/1.1`、`toml_edit 0.22/0.25`、`winnow 0.7/1.0`

P1-2 裁掉的 9 组：`aes`、`block-buffer`、`cipher`、`crypto-common`、`digest`、`hmac`、`inout`、`sha1`、`sha2` —— 全部来自 proto 构建期 `zip` 的 crypto 分支。剩余多数由「多代密码学/随机栈」（P2-6/P2-7）与「两代 `toml`」引起，替换后自然收敛。

## 附录 B：工具缺口

| 工具 | 状态 | 影响 |
|---|---|---|
| `cargo-outdated` | 未安装 | 无法判断「最新版本」，本文只做树内一致性分析 |
| `cargo-machete` | 未安装 | 未使用依赖只能人工核对（已核对 `byteorder`、`nix`） |
| `cargo-udeps` | 未安装（需 nightly） | 同上 |
| `cargo-deny` | 未安装 | 许可证/重复/安全公告无自动门禁 |
