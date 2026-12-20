# Cargo 依赖待办（2026-12-15 更新）

| 项目 | 内容 |
|---|---|
| 范围 | 根 `Cargo.toml`、`talen/Cargo.toml`、`talen/kernel/{proto,core,native}/Cargo.toml`、`Cargo.lock`、`.cargo/config.toml`、`.github/workflows/*` |
| 状态 | 只列未完成项：P3 2 项；P2-11 仅定期对齐、不排期。已完成项不再登记 |
| 判据 | 是否阻断发布/门禁、是否减少实际编译量、是否降低版本漂移风险；不按「版本号不好看」排序 |
| 工具 | 仍无 `cargo-outdated`/`cargo-machete`/`cargo-udeps`/`cargo-deny`；判断只基于仓库内真实依赖树 |

## 1. 待办（按执行顺序）

| 序号 | ID | 事项 | 位置 | 现状 | 动作 | 验证 |
|---|---|---|---|---|---|---|
| 1 | P3-2 | `[workspace.lints]` | 根 `Cargo.toml` | lints 只写在 `_gate.yml` 的 clippy 步骤，且仅 `-p talen` + `correctness`/`suspicious` 两组；`talen-native`/`talen-core` 无配置继承 | 收敛到 workspace，对 vendored kernel 单独放宽（理由保留在 `_gate.yml` 的 clippy 注释） | `clippy -p talen --all-targets` 与 kernel 检查均通过 |
| 2 | P3-3 | 依赖健康工具 | 开发环境 | 四个工具都未安装 | `cargo-deny`（先 `bans.multiple-versions = "warn"` 跑一轮，把第 3 节 26 组登记基线再收紧）、`cargo-udeps`（nightly）、`cargo-outdated` | 能产出基线报告 |

P3-4（已完成）：`.github/dependabot.yml` 已落地，只开 `cargo`、只开 patch 级
（`ignore` 拦掉 semver-major / semver-minor），周频、单次最多 5 个 PR。四个 git
依赖 Dependabot 本身不处理，故未单列 ignore。首轮 PR 到达后需确认它是否也会
对 kernel 成员 manifest 提 patch PR——若噪声过大，再按包名逐个 ignore，而不是
关掉整条通道。

P2-11（不排期）：`native/Cargo.toml` 的 4 个功能 fork——`tokio-websockets`、`tun-easytier`、`service-manager`、`kcp-sys`，rev 固定。不替换，只做定期上游对齐检查（看能否切回 crates.io 发版），有 tag 时再评估，改动走独立提交。

## 2. 复核基线（2026-12-14）

| 指标 | 值 |
|---|---|
| toolchain（本机） | cargo/rustc 1.98.1；edition 2024 / MSRV 1.95 / resolver 3 |
| MSRV | 1.95 已由 `_gate.yml` 的 `msrv` job 与本机 `cargo +1.95 check -p talen --locked` 实测通过 |
| `Cargo.lock` 包数 | 663（2026-12-15 移除 `git-version` / `git-version-macro` 后由 665 减少；`reed-solomon-erasure` 仅剩 dev 依赖，仍计入 lock） |
| 产品闭包 Windows / Linux musl | 420 / 394 |
| proto 构建闭包（Windows） | 242 |
| kernel `full` 闭包（Windows） | 615 |
| 同名多版本族（`cargo tree -d --target all`） | 26 |
| `winapi` 反向依赖 | 2：`network-interface`、`quanta` |

产品（`-p talen`）启用的 kernel 特性：`ring-crypto, dhcp-ipv4, icmp-proxy, logging, proxy-cidr-monitor, smoltcp, tun, management-rpc, endpoint-discovery`（2026-12-20 由 `aes-gcm` 切换为 `ring-crypto`；ring 本已由 `endpoint-discovery` 编入，依赖闭包不变）；不含 `magic-dns`/`cli`/`wireguard`/`kcp`/`quic`/`upnp`/`openssl-crypto`，故 `zbus`/`hickory-server`/`openssl` 只影响 kernel 全量构建。

## 3. 剩余 26 组同名多版本：归属与不排期原因

- **上游钉死**：`rand 0.9/0.10`、`rand_core 0.6/0.9/0.10`、`getrandom 0.2/0.3/0.4`（hickory 0.25 + `boringtun` 的 `x25519-dalek 2`/`crypto-common` 持有 0.2）、`thiserror(-impl) 1.0/2.0`（`tun-easytier` fork）、`toml 0.8/1.1` 与 `base64 0.22/0.23`（`rust-i18n-support`、`reqwest` 构建期）。这些只能等上游。
- **密码学代际**：`chacha20 0.9/0.10`、`cpufeatures 0.2/0.3`、`curve25519-dalek 4/5`、`fiat-crypto 0.2/0.3`、`bitflags 1.3/2.13`（`x25519-dalek 3` 用 curve25519 5，`snow 0.10` 仍钉 4）。
- **平台绑定**：`core-foundation 0.9/0.10`（macOS）、`r-efi 5.3/6.0`、`windows-sys 0.52/0.59/0.61`、`nix 0.29/0.31`（仅 unix）。
- **构建期工具链**：`globwalk 0.8/0.9`、`itertools 0.11/0.14`、`prettyplease 0.2/0.3`、`syn 1.0/2.0/3.0`、`winnow 0.7/1.0`、`serde_spanned 0.6/1.1`、`toml_datetime 0.6/1.1`、`toml_edit 0.22/0.25`、`hashbrown 0.14/0.15/0.17`。随 `prost-build`/`pbjson-build` 与各上游传递依赖被动变化。

## 4. 执行约定

- 每批结束跑门禁等价命令：`check -p talen --no-default-features --all-targets`、`check -p talen --all-targets --features ui`、`check -p talen-native --features cli`、`test -p talen-core --lib`、`test -p talen --features ui`、`test -p talen-native --features cli --no-run`、`clippy -p talen --all-targets`。
- `cfg(windows)` 相关改动必须在本机 Windows 上过一遍；只跑 Linux 门禁等于没验证。
- 改了 manifest 导致 `Cargo.lock` 变化时单独提交，提交信息里写清是「解析变化」还是「纯声明重构」。

## 5. 明确不做

- 不追「最新版本号」：没有 `cargo-outdated` 就不排升级，拿到工具输出后再补计划。
- 不动 `[profile.release]`（`lto`/`codegen-units=1`/`panic="abort"`/`strip`）与 `.cargo/config.toml` 的 `crt-static`、mold 配置。
- 不动 kernel vendored 代码风格与 clippy 策略（上游同步会冲突）。
- 不做 edition 迁移。
- 不改 `[[bin]] easytier-core` / `easytier-cli` 的名称与品牌文案（`CARGO_BIN_EXE_*`、补全脚本、集成测试依赖）。
- 不替换 P2-11 的 4 个功能 fork。
- 不恢复 `wasm32-unknown-unknown` 浏览器导出（只产出 `rlib` 与 Windows/Linux 二进制）。

## 6. 风险与注意

1. 特性收敛会改变特性统一结果，表现为「某 crate 缺 feature」的编译错误——按报错逐个显式打开，不要退回 `[patch]`。
2. FEC 的 GF(2^8) 运算已是仓库内实现（`fec/galois.rs`），wire 格式不变；`fec::galois::tests` 对全部 65536 个乘法/除法组合与 256 个系数逐字节比对旧实现，改这块必须先过该测试。
3. 本机跑 `talen-native` lib 测试需 `PATH` 含 `talen/kernel/native/third_party/x86_64`（否则 `Packet.dll` 加载失败）并用 `-j 2` 防 OOM；另有 5 个环境性失败（DNS 端口 10048、地址 5010 已存在、RPC bind 10049、faketcp 找不到 `Loopback Pseudo-Interface 1`、UDP v6 打洞超时），与依赖改动无关，不要当回归。
4. crate 改名后日志 target 是 `talen_core::…`/`talen_native::…`，旧的 `RUST_LOG=easytier_core=debug` 不再命中；协议常量、`easytier.flag` 注解、WASI 模块名与 bin 名未改。
