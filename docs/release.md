# 发版

面向维护者的发版规程。实现只有三个文件：
`_gate.yml`（门禁）、`ci.yml`（门禁的调用方）、`release.yml`（构建与发布）。

## 1. 版本与 tag

- **产品版本只有一个来源**：`talen/Cargo.toml` 的 `[package] version`
  （`tl --version` / `tlm --version` 直接打印它）。
- **tag 形式**：`v<major>.<minor>.<patch>`，与产品版本逐字一致，例如
  `version = "0.1.0"` 对应 tag `v0.1.0`。预发布用 `v0.1.0-rc.1` 形式，会被
  发布为 GitHub 的 pre-release，不会显示为 latest。
- **内核版本独立**：`talen-native` / `talen-core` / `talen-proto` 跟随上游语义
  走 2.7.x，不参与 tag 校验。发版只认产品版本。
- **运行时版本串**：内核上报的 `EASYTIER_VERSION`（对端 `peers` 的 version 列、
  panic 报告、内核 CLI 的 `--version`；产品 `tl --version` / `tlm --version`
  直接打印产品版本，`tl --kernel-version` / `tlm --kernel-version` 打印这个
  运行时版本串）由 `native/build/main.rs` 在构建期生成：HEAD 正好在
  `v<产品版本>` tag 上且工作树干净时为 `<产品版本>`，否则为
  `<产品版本>+g<8位短哈希>`，有未提交改动再加 `.dirty`；无 git 时退回纯产品版本。
  它只是展示字段，不参与任何协议比较。
- 版本不一致由 `preflight` 拦下，构建不会开始：
  `tag v0.2.0 指向 0.2.0，但 talen/Cargo.toml 是 0.1.0`。

## 2. 发一次版

```bash
# 1) 改版本号（唯一需要人工改的地方）
#    talen/Cargo.toml -> [package] version
# 2) 提交后打 tag 并推送
git commit -am "release: 0.1.0"
git tag v0.1.0
git push origin main --tags
```

也可以不打 tag：在 `Actions → release → Run workflow` 里取消 `dry_run`，由
manifest 版本推导出 tag，不存在时由 `preflight` 自动创建并推送后再构建发布
（见第 4 节）。两条路的产物与校验完全一致，区别只是 tag 由谁打。

`release.yml` 在 tag 推送后按顺序执行：

| 阶段 | 做什么 | 失败意味着 |
| --- | --- | --- |
| `preflight` | 解析版本、校验 tag 与 manifest 一致、校验许可材料、检出 tag 指向的提交 | 版本/合规问题，不需要等构建 |
| `gate` | 在**该 tag 的提交**上跑完整门禁（`_gate.yml`，双平台） | 这个提交本来就不过门禁 |
| `build` | Windows 与 Linux 两平台 release 构建 + 冒烟 + 打包 | 构建、链接或运行时问题 |
| `publish` | 合并校验和、`sha256sum -c` 复核、创建 GitHub Release | 上传或权限问题 |

门禁与构建分开的意义：Release 只可能指向跑过完整门禁的提交，而不是"刚好被
打了 tag"的提交。

## 3. 产物

每个平台出**两个**压缩包，按变体拆分：不带后缀的是 full（默认下载的那个），
`talen-mini-*` 是 mini。两个二进制是不同产品（full 内嵌管理页、mini 只做查询），
放在同一个包里只会逼用户从包里挑对 exe。

| 平台 | 文件 | 内容 |
| --- | --- | --- |
| Windows x86_64 | `talen-<version>-windows-x86_64.zip` | `tl.exe`（full）、`config.example.toml`、`wintun.dll`、`wintun-LICENSE.txt`、`BUILD-INFO.txt`、`LICENSE`、`NOTICE` |
| Windows x86_64 | `talen-mini-<version>-windows-x86_64.zip` | `tlm.exe`（mini，无 `ui` 特性）、`config.example.toml`、`wintun.dll`、`wintun-LICENSE.txt`、`BUILD-INFO.txt`、`LICENSE`、`NOTICE` |
| Linux x86_64 | `talen-<version>-linux-x86_64-musl.tar.gz` | `tl`（full）、`config.example.toml`、`BUILD-INFO.txt`、`LICENSE`、`NOTICE` |
| Linux x86_64 | `talen-mini-<version>-linux-x86_64-musl.tar.gz` | `tlm`（mini，无 `ui` 特性）、`config.example.toml`、`BUILD-INFO.txt`、`LICENSE`、`NOTICE` |

- 两个变体用**两次构建**产出：`tl` 用默认特性（含 `ui`），`tlm` 用
  `--no-default-features`，否则 mini 包里会带着用不到的管理页代码。构建共用
  `target/`，依赖只编译一次。
- Windows 是 MSVC + 静态 CRT（`.cargo/config.toml` 的 `crt-static`），目标机
  不需要 VC 运行库；`wintun.dll` 必须与 exe 同目录才能启用真实网卡模式，两个
  变体都启用它，所以两个包都携带，并把 `wintun-LICENSE.txt` 一起打进 stage
  （驱动适用 WireGuard LLC 的 prebuilt-binaries licence，见第 5 节）。
- Linux 是 musl 静态链接，不依赖发行版 glibc 版本。
- `Packet.dll` 虽与 `wintun.dll` 一起存放在上游 `third_party`，但产品路径
  （`-p talen`）不引用它，**不随包发布**。
- 四个包各产出一份 `.sha256`，`publish` 合并为 `SHA256SUMS.txt` 并逐个复核
  后再上传，所以 Release 里的校验和是下载回来验过的。
- 每个包在打包**之前**会执行其中二进制，断言两个版本串：`tl --version` /
  `tlm --version` 等于 `tl <version>` / `tlm <version>`，`--kernel-version`
  等于 `<version>`（正式发布）或 `<version>[+g<8位哈希>]`（干跑）；版本串与
  tag 不一致时，校验和与发布说明都发现不了。`--kernel-version` 这一条是补上
  之前只查 `--version` 的漏检：内核上报给对端的版本串走另一条 git 推导路径，
  曾经在旧 tag 提交上发出 `2.7.1-v0.1.5-20261215` 而 `tl --version` 仍显示
  `tl 0.1.5`。

## 4. 手动触发（干跑 / 直接发布）

`Actions → release → Run workflow` 只有一个输入 `dry_run`，**没有 `tag` 输入**：
tag 一律由 `talen/Cargo.toml` 的版本推导，手工填 tag 正是「tag 名与二进制自称的
版本不一致」的来源。

| 输入 | 行为 |
| --- | --- |
| `dry_run` 勾选（默认） | 构建当前分支 HEAD，tag 取 manifest 版本（如 `v0.1.5`）仅供参考，产物留在本次 run 的 artifacts，**不创建 tag、不创建 Release** |
| `dry_run` 取消 | 构建当前提交；若该版本对应的 tag 还不存在，`preflight` 当场创建并推送（注解 tag），随后照常发布 |
| 推送一个 `v*` tag | 检出 tag 指向的提交构建发布；tag 不存在不可能发生（推送即存在），不匹配则直接报错 |

干跑只构建不发布，但**不检查「这个提交有没有过门禁」以外的任何捷径**：门禁与
构建都是同一套 workflow，所以干跑通过基本等于发布能过。

## 5. 发布前置：许可材料

对外分发要满足 LGPL-3.0 与随包二进制的许可义务（见
[talen-design.md](talen-design.md) §12），因此 `preflight` 检查两份许可材料，
缺任一份时**正式发布会被拒绝**（构建不开始），干跑只报警告并继续。

1. 仓库根的 `LICENSE` —— `talen/Cargo.toml` 声明 `license-file = "../LICENSE"`，
   缺文件意味着即将发布的包不合规。
2. `talen/kernel/native/third_party/WINTUN-LICENSE.txt` —— Windows 两个包都随发
   `wintun.dll`，而该驱动适用 WireGuard LLC 的 prebuilt-binaries licence（不是
   LGPL-3.0），许可文本必须随二进制一起分发。

仓库根另有 `NOTICE`，它被打进全部四个产物，记录上游出处（派生自 EasyTier 2.7.1，
保留原作者与上游版权声明）、随包二进制清单，以及 LGPL-3.0 对静态链接单文件的可
重链接说明。

- `LICENSE` 是 LGPL-3.0 全文，与 `talen/kernel/LICENSE` **逐字节相同**
  （`cmp` 校验），不另写一份变体。
- `WINTUN-LICENSE.txt` 取自 `wintun-0.14.1.zip`（wintun.net 公布的 SHA-256 已
  核对），与 DLL 逐字节未改；`third_party` 下三个架构的 `wintun.dll` 均与该官方
  包里同名文件哈希一致（amd64 `E5DA8447…0DAFCE`）。

仍未闭环的一项：`Packet.dll`（仅保留在源码树 `third_party/`，**不进发布包**）的
独立许可文本尚未随包提供，`NOTICE` 里已如实列为已知缺口。它只影响源码树的完整性，
不影响对外产物；补齐需先确认其来源与分发条件。

## 6. 失败排查

- `collect2: fatal error: cannot find 'ld'`：Linux 缺 `mold`。`.cargo/config.toml`
  对 gnu 目标强制 `-fuse-ld=mold`，缺了以后报错指向 `ld` 而非 `mold`。门禁的
  `Toolchain and linker` 步骤会用一行 `gcc -fuse-ld=mold` 冒烟链接提前暴露。
- `tag ... 与 talen/Cargo.toml 不一致`：先改 manifest 版本再打 tag，不要重打
  已发布的 tag。
- `tl --version 输出 '...'，期望 'tl 0.1.0'`：构建产物与 tag 版本不符，通常是有
  未提交的版本改动或缓存污染；release 构建用 `--locked`，依赖解析不会漂移。
- `tl 依赖动态链接器（存在 PT_INTERP）`：musl 目标配置被覆盖，检查
  `.cargo/config.toml` 的 `x86_64-unknown-linux-musl` 段。
- `缺少 talen/kernel/native/third_party/WINTUN-LICENSE.txt`：Windows 两个包都随发
  `wintun.dll`，许可文本缺失即不合规，`preflight` 拒绝发布。补文件，不要靠从包里
  去掉 DLL 绕过——真实网卡模式需要它。
- `release already exists`：不会出现 —— 同 tag 重跑会走 `gh release upload
  --clobber` 覆盖资产；但如果只是想修一个包，优先用干跑验证后再推送 tag。
