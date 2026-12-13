# Cargo 依赖治理计划

| 项目 | 内容 |
|---|---|
| 文档状态 | 分析 + 计划；P0-1（根 LICENSE）已于 `6611bcc` 闭环，其余批次仍未执行 |
| 最近更新 | 2026-12-13 |
| 分析对象 | 根 `Cargo.toml`、`talen/Cargo.toml`、`talen/kernel/{proto,core,native}/Cargo.toml`、`Cargo.lock`、`.cargo/config.toml`、`.github/workflows/*` |
| 判据 | 是否**阻断发布/门禁**、是否**减少实际编译量**、是否**降低版本漂移风险**；不按「版本号不好看」排序 |
| 工具现状 | 本机无 `cargo-outdated` / `cargo-machete` / `cargo-udeps`；「是否有更新版本」的判断只基于仓库内真实依赖树，最新版本号需装工具后校准 |

---

## 0. 结论摘要

1. ~~**发布被阻断**：根目录缺 `LICENSE`~~ —— **已闭环**（提交 `6611bcc` 补入根 `LICENSE`，与 `talen/kernel/LICENSE` 逐字节一致；`NOTICE` 一并入包）。下一个 P0 级动作是第 2 条：构建期依赖瘦身。
2. **构建期存在一整套多余的密码学/压缩依赖**，来源是 `talen-proto` 的 Windows 构建依赖 `zip 8.6`（默认特性含 `aes-crypto`/`lzma`/`zstd`/`bzip2`/`ppmd`/`xz`/`deflate64`）和 `reqwest`（默认特性）。它们只在 build script 里解压 protoc，却把 `aes 0.9`/`sha2 0.11`/`hmac 0.13`/`pbkdf2` 拉进图里，造成 24 个依赖族的跨主版本并存。
3. **`nix` 是无条件依赖**，在 Windows 目标上也会被解析并编译（空 crate），属于纯粹的 Windows 构建浪费。
4. **版本治理缺收口**：`windows-service`、`hickory-*`、`prost-reflect`、`zip`、`quinn` 等直接写死在成员里，未进 `[workspace.dependencies]`；`derive_more` 在 native 重复声明；workspace 无 `[workspace.lints]`。
5. **MSRV 是纸面声明**：`rust-version = "1.95"`，CI 用 `stable`，本机 1.98.1，无 `rust-toolchain.toml`，也没有 MSRV job。同时 `resolver = "2"` 让 cargo 不会做 MSRV-aware 选择。
6. **protoc 有两个版本**：build script 硬编码下载 `v26.0-rc1`（RC 版），CI 装 `35.1`。本地与 CI 走不同路径。
7. 需要写代码才能动的替换项（`encoding`/`winapi`/`reed-solomon-erasure`/`ordered_hash_map`/`rand 0.8`）单独列在 P2，不与「只改 manifest」的批次混在一起。

建议顺序：**A（修阻断 + 构建期瘦身）→ B（结构性收口）→ C（逐项替换，每项独立提交）→ D（工程化门禁）**。

---

## 1. 事实基线（本次重新采集）

| 指标 | 值 | 采集方式 |
|---|---|---|
| toolchain | cargo 1.98.1 / rustc 1.98.1 | `cargo --version` |
| edition / MSRV / resolver | 2024 / 1.95 / **2** | `Cargo.toml:2,12,13` |
| `Cargo.lock` 包数 | 691 | `Select-String '^version = ' Cargo.lock` |
| 产品闭包（Windows x86_64） | **447** 个 crate | `cargo tree -p talen --target x86_64-pc-windows-msvc -e normal` |
| 产品闭包（Linux musl） | **413** 个 crate | 同上，target 换成 `x86_64-unknown-linux-musl` |
| 跨主版本并存的依赖族 | **24** 个 | `cargo tree -d`（清单见附录 A） |
| 根 `LICENSE` | **存在**（LGPL-3.0，与 `talen/kernel/LICENSE` 逐字节一致），另有 `NOTICE` | `cmp` 校验；`release.yml` preflight 已通过 |
| CI 门禁 | `_gate.yml`（linux+windows），`ci.yml`/`release.yml` 复用；均带 `--locked` | `.github/workflows/` |
| clippy 策略 | 只 `-D clippy::correctness -D clippy::suspicious`，fmt 只查 `-p talen` | `_gate.yml:89,99` |

产品（`-p talen`）当前启用的 kernel 特性：`aes-gcm, dhcp-ipv4, icmp-proxy, logging, proxy-cidr-monitor, smoltcp, tun, management-rpc, endpoint-discovery`，**不含** `magic-dns`/`cli`/`wireguard`/`kcp`/`quic`/`upnp`/`openssl-crypto`。也就是说，P2 里涉及 `zbus`/`hickory-server`/`openssl` 的问题只影响 kernel 全量构建，不影响产品产物——这决定了它们的优先级。

---

## 2. 问题清单

### P0 阻断

| ID | 位置 | 现象 | 状态 |
|---|---|---|---|
| P0-1 | `talen/Cargo.toml:7`、仓库根 | `license-file = "../LICENSE"` 曾指向不存在的 `d:\talen\LICENSE` | **已修（6611bcc）**：根 `LICENSE` 与 `talen/kernel/LICENSE` 逐字节一致，`NOTICE` 一并入包；preflight 的 LICENSE 分支已通过 |

### P1 结构性问题（只动 manifest 或 build script，不碰业务代码）

| ID | 位置 | 现象 | 预期收益 |
|---|---|---|---|
| P1-1 | `talen/kernel/native/Cargo.toml:118-124` | `nix 0.31.3` 无条件依赖；`cargo tree --target x86_64-pc-windows-msvc -i nix@0.31.3` 证明它在 Windows 图上 | Windows 构建少编译一个 crate；语义上也不再声称 Windows 需要 nix |
| P1-2 | `talen/kernel/proto/Cargo.toml:57` | `zip 8.6.0` 默认特性 = `aes-crypto,bzip2,deflate64,deflate,lzma,ppmd,time,zstd,xz`，只为解压 protoc | 从构建图里去掉 `aes 0.9`/`cipher 0.5`/`crypto-common 0.2`/`digest 0.11`/`hmac 0.13`/`sha1 0.11`/`sha2 0.11`/`pbkdf2`/`lzma-rust2` 等 |
| P1-3 | `talen/kernel/proto/Cargo.toml:56` | `reqwest` 在这里覆盖成 `default-features = true` + `blocking`（workspace 本身是 `default-features = false`）；默认特性含 `charset,http2,system-proxy` | 构建图去掉 `tower-http`/`hyper-rustls` 的非必要部分 |
| P1-4 | `talen/kernel/proto/build/main.rs:74` | protoc 下载 URL 固定 `v26.0-rc1`，CI 装 `35.1`（`_gate.yml:67`、`release.yml:185`） | 消除「本地下载 RC、CI 用 stable」的分叉；版本单一来源 |
| P1-5 | 根 `Cargo.toml:2` | `resolver = "2"` 与 edition 2024 不匹配；不跨平台/跨 dev-deps 统一特性，且不做 MSRV-aware 解析 | 减少「非目标平台特性被并入」的构建；为 P3-1 的 MSRV 校验铺路 |
| P1-6 | 根 `Cargo.toml:15-87` | `windows-service`（2 处）、`hickory-proto/resolver/client/server`（5 处）、`prost-reflect`（2 处）、`prost-build`、`pbjson-build`、`pbjson`、`prost-wkt-types`、`zip`、`quinn`/`quinn-proto`、`nix` 均未进 workspace | 版本漂移从「靠 review」变成「编译器保证」 |
| P1-7 | `talen/kernel/native/Cargo.toml:45` | `derive_more = { version = "2.1.1", features = ["full"] }` 与 `Cargo.toml:35` 重复且重复开 `full` | 去掉一份声明；后续 `full` 可按成员收敛 |
| P1-8 | `talen/Cargo.toml:9-11` | `[lib] name = "talen"` 与包名相同 | 删冗余段 |
| P1-9 | 根 `Cargo.toml:89-98` | `[profile.dev] panic = "unwind"`、`debug = 2` 都是默认值；缺 `[profile.bench]`，`cargo bench` 继承 release 的 `lto = true` + `codegen-units = 1` | 配置意图清晰；bench 不再每次全量 LTO |

### P2 需决策（要改代码或涉及协议/目标平台）

| ID | 位置 | 现象 | 决策点 |
|---|---|---|---|
| P2-1 | `talen/kernel/native/Cargo.toml:146` | `byteorder` 全仓库只剩 `instance/virtual_nic.rs:28` 一处 `WriteBytesExt`（`core/src/packet/mod.rs:20` 用的是 `zerocopy::byteorder`） | 用 `zerocopy`/`to_ne_bytes` 替掉即可删除依赖 |
| P2-2 | `talen/kernel/native/Cargo.toml:264` | `encoding 0.2`（2016 年后基本停更），只用于 `utils/string.rs:11` 的 GBK 解码 | 换 `encoding_rs`；注意保持 GBK 解码行为一致 |
| P2-3 | `talen/kernel/native/Cargo.toml:267`、`talen/Cargo.toml:65` | 三套 Windows 绑定：`winapi 0.3.9`（仅 `ifcfg/win/types.rs`）、`windows 0.62`、`windows-sys 0.61` | 统一到 `windows`/`windows-sys` 其一；需实测 `in_addr` 等类型转换 |
| P2-4 | `talen/kernel/core/Cargo.toml:51` | `reed-solomon-erasure 6.0` 拖入 `parking_lot 0.11`→`lru 0.7`→`hashbrown 0.12`→`ahash 0.7`→`getrandom 0.2` | 换 `reed-solomon-simd` 或自维护；**FEC 属于线上协议，必须做互通验证** |
| P2-5 | `talen/kernel/core/Cargo.toml:49` | `ordered_hash_map 0.6.1` 仅 2 处使用（`peer_ospf_route.rs`、`udp_fragments.rs`） | 换 `indexmap 2` + 保序逻辑自测 |
| P2-6 | 根 `Cargo.toml:60`、`talen/kernel/core/Cargo.toml:58` | `rand 0.8.8` 与树内 `rand 0.9.5`/`0.10.2` 并存（`uuid 1.26` 已用 0.10） | 与 `x25519-dalek 3` 迁移一起规划，属协同升级 |
| P2-7 | 根 `Cargo.toml:87` | `zerocopy 0.7.35` | 0.8 需要改 packet 布局/cast API，按需排期 |
| P2-8 | `talen/kernel/core/Cargo.toml:19-20,103-109` | wasm-pack 配置与 wasm 专用依赖仍在，但 `crate-type` 注释写明「本仓库不构建 cdylib/wasm」 | 若确认不支持 wasm 目标：连 `machete` 白名单里的 `getrandom-02/03`、`rustls-pki-types` 一起清理 |
| P2-9 | `talen/kernel/core/Cargo.toml:101` | `openssl`（vendored，重编译），仅 `--features full` 可达（native `full` 含 `openssl-crypto`） | 确认 `full` 是否仍需 OpenSSL 路径，否则从 `full` 移除 |
| P2-10 | 根 `Cargo.toml:37-39` | 包名已是 `talen-*`，依赖键仍叫 `easytier`/`easytier-core`/`easytier-proto` | 纯命名重构，diff 大、风险低，视意愿决定 |
| P2-11 | `talen/kernel/native/Cargo.toml:99,114,210,212` | 4 个 git 依赖（`tokio-websockets` fork、`tun-easytier`、`service-manager`、`kcp-sys`），rev 固定 | 可复现性 OK；需定期确认 fork 是否还能跟上游对齐 |

### P3 工程化（避免问题回流）

| ID | 事项 | 说明 |
|---|---|---|
| P3-1 | MSRV job | CI 加 `cargo +1.95 check -p talen --locked`（或补 `rust-toolchain.toml` 并声明稳定版）；否则 `rust-version` 只是注释 |
| P3-2 | `[workspace.lints]` | clippy 现在只对 `-p talen` 且只开两组；集中到 workspace 后可对 kernel 单独放宽（保留现状理由写在 `_gate.yml:91-96`） |
| P3-3 | 依赖健康工具 | `cargo-deny`（许可证/重复/安全公告）、`cargo-udeps`（夜间版）、`cargo-outdated`；当前三者都没装，重复依赖只能靠人工看 `cargo tree -d` |
| P3-4 | 依赖更新自动化 | 可选 `dependabot.yml`，只开 patch 级、且只针对 workspace 内直接依赖 |

---

## 3. 执行批次

> 约定：每批结束都要跑 `_gate.yml` 对应的本地等价命令；涉及 `cfg(windows)` 的必须在本机 Windows 上过一遍，不能只靠 Linux。

### 批次 A —— 修阻断 + 构建期瘦身（只改 manifest / build script）

**A-1（P0-1）补根 LICENSE —— 已完成（6611bcc）**

1. 仓库根已有 `LICENSE`，与 `talen/kernel/LICENSE` 逐字节一致（LGPL-3.0 全文，`cmp` 校验）。
2. `license-file = "../LICENSE"` 路径未动，`proto`/`core` 的 `../LICENSE` 指向 `talen/kernel/LICENSE` 也未动。
3. 同时新增 `NOTICE`（上游出处、随包二进制清单、静态链接可重链接说明），两个平台的打包步骤都会把它放进产物。
4. 验收结果：临时克隆 + `v0.1.0` tag 跑 preflight → `publish=true` exit 0；Windows 打包端到端跑通，zip 内含 `LICENSE`/`NOTICE`。

**A-2（P1-1）`nix` 移到 Unix 目标**

1. `talen/kernel/native/Cargo.toml:118-124` 整段移到 `[target.'cfg(unix)'.dependencies]`。
2. 已确认使用点全部在 `cfg(unix)` / linux / darwin 文件（`core.rs:1428+` 是 `tokio::signal::unix`，与 nix 无关）。
3. 验证：Windows 上 `cargo check -p talen-native --features cli --locked`；`cargo tree --target x86_64-pc-windows-msvc -i nix@0.31.3` 应输出 `nothing to print`。
4. 验收：Windows 闭包 447 → 446。
5. 风险：低。若 Linux 侧漏了 target 表会直接编译失败，门禁能立刻发现。

**A-3（P1-2）`zip` 只留 deflate 解压**

1. `talen/kernel/proto/Cargo.toml:57` → `zip = { version = "8.6.0", default-features = false, features = ["deflate-flate2-zlib-rs"] }`（纯 Rust 后端，不引 C 依赖）。
2. 先本地验证 protoc 压缩包算法：删除 `target/tools/pbc` 与 proto 的 build 缓存后重建，确认能正常解压。
3. 验证：`cargo tree -p talen-proto --target x86_64-pc-windows-msvc -e build -i sha2@0.11.0` 应无输出；`cargo check -p talen-proto --locked`。
4. 验收：构建图中不再出现 `aes 0.9` / `hmac 0.13` / `pbkdf2` / `lzma-rust2` / `zstd` / `bzip2` 的 zip 分支。
5. 回滚：还原单行即可。

**A-4（P1-3）`reqwest` 收敛特性**

1. `talen/kernel/proto/Cargo.toml:56` → `reqwest = { workspace = true, default-features = false, features = ["blocking", "rustls"] }`（0.13 的 `default-tls` 已等同 `rustls`，但显式列出避免默认集合变化）。
2. 验证：同 A-3 的下载路径实测；`cargo tree -p talen-proto --target x86_64-pc-windows-msvc -e build -i tower-http` 应无输出。
3. 验收：构建依赖闭包下降，GitHub 证书校验仍正常（实测下载成功）。
4. 风险：低；若失败表现为 TLS 握手错误，回滚单行。

**A-5（P1-4）protoc 版本单一来源**

1. `talen/kernel/proto/build/main.rs:74`：URL 改为与 CI 一致的 `35.1`（如 `protoc-35.1-win64.zip`），并把版本号抽成 `const PROTOC_VERSION`，在 `cargo:info` 里打印。
2. 同步检查 CI 三处引用（`_gate.yml:67`、`release.yml:185`）。
3. 验证：清 `target/tools/pbc` 后重建；`protoc --version` 输出与 CI 一致。
4. 验收：本地与 CI 使用同一 protoc 版本；无 RC 版本残留。
5. 风险：中（下游 protobuf 发行包命名/内容可能变），必须实测解压与 codegen 通过。

**A-6（P1-7/P1-8）小清理**

1. `talen/kernel/native/Cargo.toml:45` → `derive_more.workspace = true`。
2. 删除 `talen/Cargo.toml:9-11` 的 `[lib]` 段。
3. 验证：`cargo check -p talen --features ui --locked`、`cargo check -p talen-native --features cli --locked`。

**A-7（P1-9）profile 整理**

1. 删除 `Cargo.toml:90-91` 两行默认值（或保留但加注释说明是显式声明）。
2. 新增 `[profile.bench]`：`lto = false`、`codegen-units = 16`（bench 只关心相对性能，不需要发布级优化）。
3. 可选：`[profile.dev.package."*"] opt-level = 1`，本地依赖编译提速。
4. 验证：`cargo bench -p talen-native --no-run --locked` 的编译时间对比；门禁命令不受影响。
5. 风险：低。`[profile.release]` 完全不动，发布产物不受影响。

### 批次 B —— 结构性收口

**B-1（P1-5）`resolver = "3"`**

1. 根 `Cargo.toml:2` 改 `resolver = "3"`。
2. 验证全套：`cargo check -p talen --no-default-features --all-targets --locked`、`--features ui`、`cargo check -p talen-native --features cli --locked`、`cargo test -p talen-core --lib --locked`、`cargo test -p talen --features ui --locked`。
3. 验收：门禁全绿；`cargo tree -d` 家族数不上升；产品闭包不上升。
4. 风险：中。若某处依赖「dev-dep 特性被并入」，会以编译错误暴露，按错误逐个显式打开特性即可。

**B-2（P1-6）workspace 收口**

1. 依次把 `windows-service`、`hickory-proto`、`hickory-resolver`、`hickory-client`、`hickory-server`、`prost-reflect`、`prost-build`、`pbjson-build`、`pbjson`、`prost-wkt-types`、`zip`、`quinn`、`quinn-proto`、`nix` 提到 `[workspace.dependencies]`。
2. 成员里保留各自的 features / optional 标记，只把 version 换成 `.workspace = true`。
3. 验证：`cargo metadata` 无解析差异；门禁全绿；`git diff Cargo.lock` 应为空。
4. 验收：`Cargo.lock` 不变（纯重构）；两项检查：`Select-String -Path talen\**\Cargo.toml -Pattern 'windows-service|hickory-'` 只剩 `.workspace = true`。

**B-3（P3-2）`[workspace.lints]`（可选，与 B-2 同批）**

1. 先在 workspace 声明 `[workspace.lints.rust]`/`[workspace.lints.clippy]` 的现状集合（`correctness`/`suspicious` 失败，其余 warn），成员用 `lints.workspace = true`。
2. 验收：`cargo clippy -p talen --all-targets --features ui --locked` 输出与改前一致（逐条比对 warn 数）。

### 批次 C —— 逐项替换（每项独立提交、独立验证）

| 顺序 | ID | 动作 | 专项验证 |
|---|---|---|---|
| C-1 | P2-1 | 删 `byteorder`，改用 `to_ne_bytes` / `zerocopy` | `cargo test -p talen-native --features cli --locked`（virtual_nic 相关） |
| C-2 | P2-5 | `ordered_hash_map` → `indexmap` | OSPF 路由表顺序与 UDP 分片两条用例；`cargo test -p talen-core --lib` |
| C-3 | P2-2 | `encoding` → `encoding_rs`（GBK） | 构造 GBK 配置文本解析用例，覆盖非法字节 |
| C-4 | P2-3 | `winapi` → `windows`（`ifcfg/win`） | Windows 上跑网络接口枚举相关测试/手工验证 |
| C-5 | P2-4 | `reed-solomon-erasure` → `reed-solomon-simd` | **协议兼容**：编码产物与旧实现逐字节对比，再做双端互通 |
| C-6 | P2-6 | `rand 0.8` → 与 `uuid`/`x25519-dalek` 同代 | 打洞/密钥生成路径回归；需与 P2-7 一起排期 |
| C-7 | P2-8 | wasm 段落清理（先跑 `cargo check -p talen-core --target wasm32-unknown-unknown` 判定是否还有维护需求） | 清理后非 wasm 目标全绿 |
| C-8 | P2-9 | 确认 `full` 是否需要 `openssl-crypto` | `cargo check -p talen-native --features full --locked` |
| C-9 | P2-10 | `easytier*` 依赖键改名为 `talen-*`（纯命名） | 全量 `cargo check`；diff 只应有键名与 `use` 路径 |

C-5 属于线上协议面，建议排在所有纯本地替换之后，并且单独在测试机做双端互通。

### 批次 D —— 工程化门禁

1. **D-1（P3-1）MSRV**：CI 增加 `cargo +1.95 check -p talen --locked`（或改为双 toolchain：stable 跑门禁，MSRV 只做 `check`）。若 1.95 已不实际支持，就把 `rust-version` 上调到实测可用的最低版本，并写下实测命令。
2. **D-2（P3-3）依赖健康**：加 `cargo-deny`（`licenses`/`bans`/`advisories`/`sources`，其中 `bans` 的 `multiple-versions = "warn"` 正好对应本文附录 A）。先在 warn 模式跑一轮，把现存 24 个重复族登记为基线，再逐步收紧。
3. **D-3（P3-4）更新自动化**：可选 `dependabot.yml`，限定 `cargo` 生态、只开 patch、排除 kernel vendored 目录涉及的包。
4. 验收：CI 上新增 job 全绿；`deny.toml` 的 `bans` 基线条目与附录 A 一致。

---

## 4. 验收总表

| 项 | 目标 | 验证手段 |
|---|---|---|
| 发布不再被阻断 | preflight 通过 | `cargo package -p talen --no-verify --allow-dirty --list`；本地复刻 `release.yml:128` 的判断 |
| 构建期瘦身 | proto build 图中不再出现 `aes 0.9`/`hmac 0.13`/`sha2 0.11`/`lzma-rust2`/`bzip2`/`zstd` 的 zip 分支 | `cargo tree -p talen-proto --target x86_64-pc-windows-msvc -e build -i <crate>` |
| Windows 不必要的依赖 | `nix` 不再出现在 Windows 图 | `cargo tree --target x86_64-pc-windows-msvc -i nix@0.31.3` |
| 产品闭包 | 447（Windows）/ 413（musl）→ 持续下降，并在每批后记录 | `cargo tree -p talen --target <t> -e normal --prefix none \| Sort-Object -Unique \| Measure-Object` |
| 重复族 | 24 → 分阶段下降 | `cargo tree -d` |
| 版本收口 | 成员 manifest 中不再出现裸 `version =` 的直接依赖（kernel 内部 vendored 代码除外） | 人工 review + `Select-String` |
| 门禁 | `_gate.yml` 全部命令在 Windows 本机等价复现通过 | 见 §3 各批「验证」 |

---

## 5. 明确不做 / 暂缓

- **不动 `[profile.release]`**（`lto = true`、`codegen-units = 1`、`panic = "abort"`、`strip`）：发布产物的体积与启动特性是刻意选择，本轮不碰。
- **不动 kernel 的 vendored 代码风格与 clippy 策略**：`_gate.yml:91-96` 已写明理由（上游同步会变成冲突）。
- **不做 `edition 2024 → 2027` 之类的 edition 迁移**：没有收益，且会牵动全仓库。
- **不追「最新版本号」**：本机没有 `cargo-outdated`，本文所有版本判断都基于仓库内真实依赖树；拿到工具输出后再补一轮版本升级计划。
- **P2-11 的 git fork 不主动替换**：4 个 fork 是功能依赖（websocket/tun/service/kcp），替换成本远高于收益，只做定期对齐提醒。

---

## 6. 风险与注意事项

1. `resolver = "3"` 与 `zip`/`reqwest` 特性收敛都会改变**特性统一结果**，表现为「某个 crate 缺 feature」的编译错误，不是逻辑错误。按报错逐个显式打开即可，不要退回 `[patch]`。
2. `A-5`（protoc 升级）会改变生成的 PB 代码；必须检查 `git diff` 下生成代码是否只有版本注释变化，再决定是否提交生成物。
3. `C-5`（FEC 替换）是唯一会碰线上协议的项，必须双端互通验证，且保留回滚开关（旧实现保留一个版本）。
4. 所有批次都应在 `--locked` 下验证；改 manifest 后如果需要更新 `Cargo.lock`，单独一次提交，并在提交信息里写清是「解析变化」还是「纯声明重构」。
5. CI 的 windows job 覆盖 `cfg(windows)` 编译；本机改动若只跑 Linux 门禁等于没验证。

---

## 附录 A：跨主版本并存的依赖族（2026-12-13 快照）

| 依赖 | 并存版本 | 主要来源 |
|---|---|---|
| `aes` | 0.8 / 0.9 | `aes-gcm 0.10` / `zip`(构建期) |
| `base64` | 0.22 / 0.23 | 本体 / `reqwest`、`rust-i18n-support` |
| `bitflags` | 1.3 / 2.13 | `smoltcp`、`globwalk 0.8` / 其余 |
| `block-buffer` | 0.10 / 0.12 | digest 0.10 / 0.11 |
| `chacha20` | 0.9 / 0.10 | `chacha20poly1305 0.10` / `rand 0.10` |
| `cipher` | 0.4 / 0.5 | `aes-gcm`/`snow` / `aes 0.9` |
| `cpufeatures` | 0.2 / 0.3 | 同上两代密码学栈 |
| `crypto-common` | 0.1 / 0.2 | 同上 |
| `digest` | 0.10 / 0.11 | 同上 |
| `getrandom` | 0.2 / 0.3 / 0.4 | wasm 目标声明 / `rand` 各代 |
| `globwalk` | 0.8 / 0.9 | `rust-i18n-support` / native build |
| `hashbrown` | 0.12 / 0.14 / 0.15 / 0.17 | `lru 0.7`(FEC) / 中间依赖 / `ordered_hash_map` / 最新 |
| `hmac` | 0.12 / 0.13 | 本体 / `zip`(构建期) |
| `inout` | 0.1 / 0.2 | cipher 0.4 / 0.5 |
| `itertools` | 0.11 / 0.14 | 构建期与传递依赖 |
| `parking_lot` | 0.11 / 0.12 | `reed-solomon-erasure` / 本体 |
| `parking_lot_core` | 0.8 / 0.9 | 同上 |
| `prettyplease` | 0.2 / 0.3 | 构建期 |
| `rand` | 0.8 / 0.9 / 0.10 | 本体 0.8 / 其他 / `uuid 1.26` |
| `rand_chacha` | 0.3 / 0.9 | 对应 rand 各代 |
| `rand_core` | 0.6 / 0.9 / 0.10 | 对应 rand 各代 |
| `serde_spanned` | 0.6 / 1.1 | 两代 `toml` |
| `sha1` | 0.10 / 0.11 | `stun_codec`/`zip` |
| `sha2` | 0.10 / 0.11 | 本体 / `zip`(构建期) |

## 附录 B：工具缺口

| 工具 | 状态 | 影响 |
|---|---|---|
| `cargo-outdated` | 未安装 | 无法判断「最新版本」，本文只做树内一致性分析 |
| `cargo-machete` | 未安装 | 未使用依赖只能人工核对（已核对 `byteorder`、`nix`） |
| `cargo-udeps` | 未安装（需 nightly） | 同上 |
| `cargo-deny` | 未安装 | 许可证/重复/公告无自动门禁 |
