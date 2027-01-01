# 上游残留清单与清理记录

| 项目 | 内容 |
|---|---|
| 文档状态 | 维护中（每轮清理后更新） |
| 最近更新 | 2027-01-01（补记 2026-12-30 Phase 3 清理；`secure-mode-migration.md` 归档到 `docs/legacy/`） |
| 基线 | EasyTier 2.7.1 的 fork（`kernel/` 为受控拷贝） |
| 判据 | 「能不能改」看**是否改变对外行为或协议**，不看「名字像不像别人的」 |

> 这份文档只做三件事：记录**已清理**什么、**明确保留**什么及理由、**待决策**什么及卡点。
> 新增残留一律先在此登记，再决定动不动。

---

## 1. 已清理

### 1.1 默认 STUN 服务器（2026-12-12，第一轮）

`kernel/core/src/config/mod.rs` 的 4 个 `DEFAULT_*_STUN_SERVERS` 由 14 个主机名（10 家第三方 + 4 条上游 `txt:` 记录）改为**空数组**。附带的必要改动：`collector.rs` 三条探测循环在空列表时不再 10 秒空转，改为长睡 / 等待重探测；`start_stun_routine` 起点打一条 `WARN`，避免静默失去打洞能力。

行为变化：开箱不打洞，`nat_type` 恒 `Unknown`，节点间按 `[[peer]]` 或中继走。启用需在 TOML 配 `stun_servers` / `tcp_stun_servers`，且**至少两个可解析地址**（`nat_type_udp()` 要求 `stun_server_count() >= 2`，配一条等于没配）。

2026-12-23 带内直连 Phase 1（`83e743f`，见 `docs/inband-direct-design.md`）：公网地址观测优先走已认证成员间的 `ReflectProbe` + `TLP1` 探测（不再依赖 STUN 列表），无认证 STUN responder 默认关闭（仅 `flags.legacy_stun_responder` 开启）；打洞决策与 NAT 分类仍沿用旧逻辑，Phase 2/3 未实施。

2026-12-30 带内直连 Phase 3 清理（全网已统一 0.1.22，无旧版节点）：移除 `connectivity/stun`（常驻 NAT 分类器、外部 STUN 查询与 STUN responder 实现）、旧 UDP NAT 矩阵客户端/服务端（`client.rs`、`common.rs`、`punch_listener.rs`、`socket_array.rs` 及 `SelectPunchListener`/`SendPunchPacket*`/`get_punch_hole_method`）、`DirectConnector` 实现与 `DirectConnectorRpc` 服务；`stun_servers*` 配置保留解析但忽略（启动 WARN 一次），socket 层对 STUN 探测不再响应。`e2e.sh` 补齐 `passive-udp`/`passive-tcp`/`passive-reflector` 并接入 `release.yml` 发版门禁。

### 1.2 用户可见品牌（2026-12-12，第二轮）

| 位置 | 原值 | 现值 |
|---|---|---|
| `assets/index.html` | `网络内核：EasyTier 2.7.1` | `网络内核：talen`（去掉硬编码版本，避免腐化） |
| `native/src/core.rs` clap | `name = "easytier-core"` | `name = "talen"`（影响 `--help` / `--version` / 补全脚本） |
| 同上，补全输出 | `print_*_completions(..., "easytier-core")` | `"talen"` |
| 同上，启动日志 | `Official config website: https://easytier.cn/web` | **整行删除**（talen 无官方站点） |
| 同上，启动/停止日志 | `Starting easytier from config file` / `from cli` / `Stopping easytier...` | `Starting talen ...` / `Stopping talen...` |
| `native/src/common/log/file.rs` | 默认日志名 `easytier.log` | `talen.log` |
| `native/src/utils/panic.rs` | `easytier-panic.log` | `talen-panic.log`（`.gitignore` 同步新增，旧名保留一行） |
| `native/src/arch/windows.rs` ×2 | 防火墙分组 `"EasyTier"` | `"talen"`（Windows 高级防火墙按组显示） |
| `core/.../manual/mod.rs` ×2 | `EasyTier-managed IPv6 ...` | `Talen-managed IPv6 ...` |
| `core/.../gateway/dataplane/mod.rs`、`route.rs` ×3 | `the EasyTier data plane ...` / `no EasyTier overlay route` | 同句改 `talen` |

`native/src/core.rs` 内 7 处测试用 `argv[0]` 占位 `"easytier-core"` 一并改为 `"talen"`（纯占位，不参与断言）。

### 1.3 出站标识（2026-12-12，第二轮）

| 位置 | 原值 | 现值 | 说明 |
|---|---|---|---|
| `core/src/instance/config.rs` | UA `easytier/{version}` | `talen/{version}` | HTTP endpoint discovery 请求头，只影响本端自称 |
| `core/.../manual/discovery.rs` | 默认 UA `"easytier-core"` | `"talen"` | 同上，默认值兜底 |
| `core/.../manual/discovery/implementation.rs` | 测试假值 `easytier/test`、`easytier/facade-test` | `talen/...` | 测试自造值，无行为影响 |
| `native/src/common/dns.rs` | 联网测试域名 `github-ci-test.easytier.cn` | `example.com` | 不再依赖上游域名的存续 |

UA 改动**不涉及握手内容**，对端不会因此不认——真正会互认失败的字段是 `easytier_version`（见 §2.3），本轮未动。

### 1.4 仓库内的上游附属物（2026-12-12，第二轮）

| 项 | 处理 | 依据 |
|---|---|---|
| `kernel/native/third_party/*/Packet.dll` + `Packet.lib`（6 个，1.8 MB 目录中的 0.6 MB） | **未删，已回滚** | 两者都是 `talen-native` 默认构建的硬依赖（`faketcp` → `pnet_datalink`）：`.lib` 是链接期输入，`.dll` 是生成 exe 的静态导入。实测删 `.lib` → `LNK1181`；删 `.dll` → 测试二进制 `exit=127 / packet.dll not found`。对 `-p talen` 产物无用，但**在不动 feature 的前提下仓库里删不掉**，见 §3.5 |
| `.github/ISSUE_TEMPLATE/bug_report.yml`、`feature_request.yml` | 删除 | 正文与链接全部指向上游 `github.com/EasyTier/EasyTier`，且版权头写 Apache-2.0（与本仓 LGPL-3.0 不一致） |
| `.github/SECURITY.md`、`SECURITY.zh-CN.md` | 删除 | 安全报告渠道指向上游私密报告表单，留着会误导 |
| `docs/legacy/easytier-web-managed-config-sync-plan.md` | 重命名为 `web-managed-config-sync-plan.md` | 唯一文件名带品牌的存档 |

`third_party` 体积：1.8 MB，另加 2026-12-14 补入的 `WINTUN-LICENSE.txt`（5,431 B，wintun 驱动的许可文本，见 `docs/release.md` §5）；`Packet.dll`/`.lib` 因下述约束未能移除，详见 §3.5。

### 1.5 测试修复（2026-12-12，第二轮）

`native/src/common/dns.rs` 的 `test_socket_addrs` 原断言 `assert_eq!(2, addrs.len())` 依赖上游测试域名恰好解析出 2 个地址。实测（改动前的基线二进制）该域名已只解析出 1 个地址，**测试在改动前就失败**。域名换成 `example.com` 后实际返回 4 条记录，断言改为 `assert!(!addrs.is_empty())`——被测契约是「系统解析器返回可用地址」，不是数量。

---

## 2. 明确保留（不是漏掉）

### 2.1 协议 / 兼容契约 — 改了会断

| 项 | 位置 | 后果 |
|---|---|---|
| proto 扩展名 `easytier.flag` | `core/src/config/api_input.rs:1103` | 改 = 改协议，老节点读不了新配置 |
| magic-dns 默认区 `et.net.` | `core/src/config/toml.rs:19`（`DEFAULT_ET_DNS_ZONE`） | 客户端解析与网关都依赖此默认区 |
| Wintun 适配器 GUID 派生 `https://easytier.rs/wintun/{name}` | `native/src/arch/windows/tun_name.rs:56` | 改 = 换设备身份，已有网卡认不回来 |
| 网卡名互斥体 `Global\EasyTier.TunName.{identity}` | 同上 `:23` | 跨进程名字预留，改后新旧版本互不认 |
| WASI 宿主模块 `easytier_host` 及 `easytier_*` 函数名 | `core/src/wasi/abi.rs:16` 起 | 宿主/客机 ABI，客机侧按名解析 |

### 2.2 代码标识符 — 对外不可见

| 项 | 说明 |
|---|---|
| 枚举 `UdpSessionMode::EasyTierMux` / `UdpSessionKind::EasyTierMux` | 内部类型名，不出现在日志/协议里 |
| 常量 `EASYTIER_VERSION` | 内部命名；其值现在由 `talen/Cargo.toml` 产品版本 + git 短哈希生成（见 `docs/release.md` §1），会随 peer info 报给对端，但全仓无任何比较/解析，仅展示 |
| crate 包名 `tun-easytier`（`tun` 的 package rename） | 上游 fork 包名，换源才涉及 |

> 原 lib 名 `easytier` / `easytier_core` / `easytier_proto` 会出现在每行日志的 target 里，已按 §3.0 改为 `talen_native` / `talen_core` / `talen_proto`。

### 2.3 配置字段 `easytier_version`

`core/src/config/peers.rs:237`，`PeerRuntimeSnapshot` 字段。它既是 TOML key，其值又随握手报给对端。**改名会同时破坏已有配置文件与对端互认**，属协议面，需要与对端约定兼容期才能动。本轮只把 UA 换了，字段未动。

### 2.4 法律归属 — 去掉是风险不是干净

- `LICENSE`、`kernel/native/LICENSE` 均为 **LGPL-3.0**（不是 Apache）。LGPL 要求保留上游版权声明与许可文本，**删除 "EasyTier" 署名属违约风险**。
- 三个包的 `authors = ["kkrainbow"]` 与 `license-file` 同属版权归属。
- `docs/core-architecture.md` 里「kernel is a pinned copy of EasyTier 2.7.1」一句是唯一讲清 fork 关系的说明，保留。

### 2.5 `docs/legacy/` 15 篇历史设计文档

内容是上游当时的设计与验证记录（含已废弃的 secure_mode 迁移方案），属**存档**。改写内容等于篡改历史轨迹，只做了文件名层面的清理（§1.4）与已废弃文档归档。若将来要对外发布文档，再决定是否整体移出仓库。

---

## 3. 待决策

### 3.0 lib 名（日志 target）— 已完成

原实测证据（`tlm` 空 STUN 启动日志）：

```
2026-12-12T08:23:46.974Z INFO  easytier_core::peers::acl::processor: ACL rules built: 0 inbound, 0 outbound, 0 forward
2026-12-12T08:23:46.981Z WARN  easytier_core::connectivity::stun::collector: no STUN servers configured: ...
```

每行日志的 target 就是 crate 名，因此 `easytier_core::` 会出现在**所有**日志行里。

已按路径 A 执行（2026-12-13）：

- `[lib] name`：`talen_core` / `talen_proto` / `talen_native`。native 用 `talen_native` 而非 `talen`，因为产品 crate 的 lib 名已是 `talen`，同名会在同一依赖图里冲突；
- workspace 依赖键 `easytier` / `easytier-core` / `easytier-proto` 改为 `talen-native` / `talen-core` / `talen-proto`，成员侧（`talen`、`core`、`native`）同步，feature 路径（`talen-core/...`、`talen-proto/...`）一并更新；
- 全仓 `easytier_core::` / `easytier_proto::` / `easytier::` → `talen_core::` / `talen_proto::` / `talen_native::`，涉及 133 个 `.rs` 文件；
- `[[bin]] easytier-core` / `easytier-cli`、CLI 品牌文案、`easytier.flag` proto 注解、`easytier_host` WASI 模块名与协议内常量**未动**（见 §3.2），`CARGO_BIN_EXE_easytier-core` 与 `NEXTEST_BIN_EXE_easytier_core` 仍有效。

验证：`check -p talen --all-targets --features ui`、`check -p talen-native --features cli`、`check -p talen-native --features full`、`check -p talen --no-default-features --all-targets`、`test -p talen-core --lib`（1009 passed）、`test -p talen`、`test -p talen-native --features cli --no-run`、`clippy -p talen --all-targets` 均通过；`Cargo.lock` 无变化。

备选路径 B（只改展示层）不再需要：日志 target 现在直接是 `talen_core::…`，与 `RUST_LOG` 过滤值一致。


### 3.1 四个 git 依赖指向上游 org

| 依赖 | 位置 |
|---|---|
| `tokio-websockets`（`EasyTier/tokio-websockets`） | `native/Cargo.toml:98` |
| `tun-easytier`（`EasyTier/rust-tun`） | `native/Cargo.toml:113` |
| `service-manager`（`EasyTier/service-manager-rs`） | `native/Cargo.toml:198` |
| `kcp-sys`（`EasyTier/kcp-sys`） | `native/Cargo.toml:200` |

原第 5 个 `thunk-rs` 已删除（仅服务 Win7 兼容与 VC-LTL 体积优化，见 `talen/kernel/README.md` 变更记录）。

卡点：这四个都 pin 了具体 `rev`，**能编译不代表上游不会删库/改 rev**。彻底解绑需自己 fork 或用 crates.io 版本，涉及构建可复现性，不是字符串替换。

### 3.2 遗留二进制

`native/Cargo.toml` 仍声明 `[[bin]] easytier-core` / `easytier-cli`，源文件 `src/easytier-core.rs`(37 行)、`src/easytier-cli.rs`(4320 行，48 行含品牌)。默认不编译，但 `cargo build -p talen-native` 或 `--workspace` 会编出来，且 `tests/config_logging.rs` 用 `CARGO_BIN_EXE_easytier-core` 依赖它。

卡点：删 bin 要同步删测试或改测试目标；而 `-p talen` 路径完全用不到它们。**清理成本低、收益也低**，优先级排在最后一档。

### 3.3 `archive/upstream/`

27 MB / 769 文件，整份上游（easytier-web、gui、contrib、android/ios/magisk、tauri 插件）。`.gitignore` 已排除，`docs/core-architecture.md` 写明是本地冷存，**不进版本库**。删不删只是本地磁盘占用的取舍。

### 3.4 内核自带文档的品牌

`kernel/native/docs/credential_peer.md`（37 处）、`peer_conn_secure_mode_v3.md`（1 处）、`kernel/CONTEXT.md`（3 处，2026-12-15 复核）。这些是内核内联设计文档，与 §2.5 同理属存档，未清洗正文。

### 3.5 `faketcp` → `pnet` → `Packet.dll` 的绑定

`talen-native/Cargo.toml` 的 `default` 与 `full` 两个 feature 集都包含 `faketcp`，它启用 `dep:pnet_datalink`。这一条链路产生两个硬依赖，且都由**编译期**决定：

| 删除对象 | 实测结果 |
|---|---|
| `Packet.lib` | `cargo test -p talen-native` → `LINK : fatal error LNK1181: 无法打开输入文件 "Packet.lib"` |
| `Packet.dll` | 链接成功。但生成的测试二进制带静态导入表，运行即 `error while loading shared libraries: packet.dll` / `exit=127` |

也就是 `.dll` 不是「运行时可选」，而是 `Packet.lib` 导入库的对应实件，缺了连 `--list` 都跑不起来。

对 talen 产物没有影响：`-p talen` 走的是产品层的 feature 集，不含 `faketcp`，产物无此导入表（冒烟已验证：`tlm.exe` 在无 `packet.dll` 的环境下正常启动）。

**本轮结论**：`third_party` 下的 `Packet.dll` / `Packet.lib`（6 个）保持原样，删除动作已回滚，字节级核对一致；目录中另有三个架构的 `wintun.dll` 与 2026-12-14 补入的 `WINTUN-LICENSE.txt`。另：跑 `cargo test -p talen-native` 需把 `third_party/x86_64/Packet.dll` 拷到 `target/debug/`（导入表搜索的是 exe 同目录，不搜 `third_party`），否则测试二进制 `exit=127`。

**若要彻底解绑**需两步：① 从 `default` / `full` 移除 `faketcp`；② 删除 `third_party` 下 `Packet.dll` / `Packet.lib`。代价是 `talen-native` 默认构建不再具备 faketcp 能力（talen 从未使用），并需检查 `cfg(feature = "faketcp")` 下的测试与遗留 bin。这属产品功能集裁剪，需要单独决策。

### 3.6 `cargo test -p talen-native --lib` 的环境性失败基线

2026-12-12 实测：**313 passed / 7 failed / 9 ignored**。7 个失败全部与本轮改动无关——用改动前编译的基线二进制（12:36 构建）复跑，其中 5 个同样失败，错误一致；其余 3 个的错误类型也不在改动路径上：

| 测试 | 错误 | 归因 |
|---|---|---|
| `instance::dns_server::*` ×3 | `TunError(Io("The file is not signed."))` | 本机 wintun.dll 未签名（Wintun 0.14 驱动加载校验），环境性 |
| `instance::virtual_nic::tests::tun_test` | 同上 | 同上（基线二进制同样失败） |
| `socket::fake_tcp::tests::faketcp_socket_pingpong` | `Network interface 'Loopback Pseudo-Interface 1' not found` | 上游测试按 Linux loopback 命名找接口，Windows 必失败 |
| `proto::tests::test_bidirect_rpc_manager` | os error 10049（bind 地址无效） | 环境/平台（基线二进制同样失败） |
| `socket::udp::tests::runtime_v6_hole_punch_control_packet_is_forwarded` | v6 打洞包超时 | 本机 IPv6 环境（基线二进制同样失败） |

基线二进制还失败 `instance::factory::tests::hot_added_port_forwards_outlive_the_callers_runtime`、`proto::tests::rpc_basic_test`（ConnectionRefused / 10049），改动后反而通过。`--lib` 总测试数两代二进制不同（230 vs 329），说明基线是更早的构建缓存。

---

## 4. 当前品牌残留量化

口径：`git grep -n -i easytier -- 'talen/**/*.rs'` 的匹配行数（2026-12-17 复核）。

| 分类（互斥） | 行数 |
|---|---|
| 遗留 bin 源码内（`easytier-cli.rs` / `easytier-core.rs`） | 30 |
| 其余（标识符、注释、测试数据、§2 保留项） | 480 |
| **合计** | **510** |

`kernel/core/src` 内已无实际使用中的第三方域名：唯一一处 `easytier.cn` 出现在
`config/mod.rs` 的注释里，作为「默认 STUN 必须为空」的反例。

---

## 5. 以后要动 §2 项时的做法

1. **协议类**（§2.1、§2.3）：不做静默改名。必须同版本双向兼容——新字段双写、旧字段读兼容、给出至少一个版本的过渡期，并在 `docs/core-architecture.md` 记录迁移窗口。
2. **归属类**（§2.4）：任何清洗前先确认 LGPL 义务，署名与许可文本不可删。
3. 每轮改完必须给出可复核证据：`cargo test -p talen-core` 全通过、`cargo build --release -p talen` 零警告，并在本文档 §1 追加一行。
