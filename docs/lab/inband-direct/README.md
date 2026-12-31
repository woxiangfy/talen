# 带内直连（In-band Direct）实验室

本目录保存带内直连 Phase 2 的端到端验证资产。

| 文件 | 用途 |
|---|---|
| `e2e.sh` | **自动化端到端用例**：单机 netns + iptables 模拟拓扑，跑 3 个 UDP 场景（cone↔cone、cone↔sym、sym↔sym）、3 个 TCP 场景（tcp-cone-cone、tcp-cone-sym、tcp-sym-sym）与 3 个被动模式场景（passive-udp、passive-tcp、passive-reflector）并断言结果（root 运行，全量约 2 分钟） |
| `lab.sh` | 手工交互式实验脚本：`up` / `start` / `status` / `ping` / `watch` / `down`，便于抓包和观察日志 |
| `r.toml` / `a.toml` / `b.toml` | 三节点配置：R 为公网中继 + 反射点（`tcp://` + `udp://` 11010 双 listener），A/B 为 NAT 后节点；**不配置 `stun_servers`**。TCP 场景由 `e2e.sh` 在副本上追加 `udp_method = false` / `tcp_method = true` |

## 1. 自动化用例（e2e.sh）

### 前置条件

- Linux，root 权限；`iproute2`、`iptables`、`iputils-ping`、`python3`
- `/dev/net/tun` 可用（数据面 ping 断言需要；无 TUN 时可用 `ALLOW_NO_TUN=1` 跳过 ping，仅验证控制面）
- 已构建 `tlm`（mini 或 full 均可），三节点使用同一个二进制

### 运行

```bash
# 例：使用仓库 release 产物
sudo BIN="$PWD/target/release/tlm" bash docs/lab/inband-direct/e2e.sh

# 只跑某个场景
sudo BIN="$PWD/target/release/tlm" bash docs/lab/inband-direct/e2e.sh cone-sym

# 保留日志到指定目录（默认 /tmp/inband-direct-e2e）
sudo BIN="$PWD/target/release/tlm" LOG_DIR=/tmp/inband-direct-e2e \
  bash docs/lab/inband-direct/e2e.sh
```

脚本使用的 netns 名称固定为 `ad_node_{a,b,r}`、`ad_nat_{a,b}`，网桥 `ad_br`，与手工 `lab.sh` 的 `lab*` 名称隔离；退出时会 stop 全部节点并清理 netns/网桥。失败时自动输出 `r/a/b.log` 尾部与 `in-band` 日志，退出码非 0。

### 场景与断言

| 场景 | 拓扑 | 断言 |
|---|---|---|
| `cone-cone` | A/B 均为 full-cone NAT | A、B 互相看到路由且 `direct=true`；A↔B 双向 ping 3/3；**杀掉 R 后**双向 ping 仍 3/3 且仍 `direct=true`；双方日志有 `in-band direct check connected/accepted/admitted` |
| `cone-sym` | A 为 cone，B 为对称 NAT（映射端口 40000–49999 随机） | 同上（验证 peer-reflexive 路径） |
| `sym-sym` | A/B 均为对称 NAT | 20 秒后双方仍 `direct=false`；经 R 中继双向 ping 3/3；每端 `in-band direct` 日志行数在 1..60 之间（有重试但无日志风暴） |
| `tcp-cone-cone` | A/B 均为 full-cone NAT；A/B `udp_method=false tcp_method=true` | 同 `cone-cone`，且 `tunnel=tcp`；日志有 `tcp reflect probe observed` 与 `tcp direct check admitted a peer connection` |
| `tcp-cone-sym` | A 为 cone，B 为对称 NAT（TCP 映射端口 40000–49999 随机） | 同上（对称侧主动拨号到锥形侧观测到的映射） |
| `tcp-sym-sym` | A/B 均为对称 NAT | 20 秒后双方仍 `direct=false`、无 admitted 日志；经 R 中继双向 ping 3/3；每端 `tcp hole punch`/`tcp direct` 日志行数在 1..120 之间 |
| `passive-udp` | A 改为 `mode="off"` + `passive=true`（只接受 UDP），B 保持主动 `mode="direct"` | 同 `cone-cone`：A/B `direct=true`、`tunnel=udp`，停 R 后双向 ping 仍 3/3 |
| `passive-tcp` | A 改为 `mode="off"` + `passive=true` + `udp_method=false` + `tcp_method=true`，B 保持主动 TCP 直连 | 同 `tcp-cone-cone`：A/B `direct=true`、`tunnel=tcp`，停 R 后双向 ping 仍 3/3 |
| `passive-reflector` | R 改为 `mode="reflector"` + `passive=true`，A/B 保持主动 UDP 直连 | 同 `cone-cone`：反射与直连均正常，A/B `direct=true`、`tunnel=udp`，停 R 后双向 ping 仍 3/3 |

TCP 场景说明：

- e2e.sh 把 A/B 配置副本的 `[p2p]` 改为 `mode = "direct"` + `udp_method = false` + `tcp_method = true`，只走 TCP 直连以隔离 UDP 路径；R 保持 `mode = "reflector"` 与 `tcp://` + `udp://` 11010 双 listener，同时提供 UDP 与 TCP 观测（`tcp://` listener 上的 `TLT1` 探针由 `poll_peek` 分类，普通隧道连接不受影响）。
- NAT 规则：cone 增加 TCP 入向 DNAT（任意来源 SYN 转给节点，端口不变）；sym 的 TCP 出向改为 `40000-49999` 随机 SNAT 且仅放行 `ESTABLISHED,RELATED` 回包，与 UDP 对称 NAT 同语义。
- 固定发起方是 peer id 较小的一端（`tcp hole punch task collect add peer` 只在发起方出现），但双方都会在候选端口 `P` 上同时监听并轮转 dial 对端候选，因此 `tcp-cone-sym` 无论哪端 peer id 较小都应直连成功（对称侧出向拨号穿过自身 NAT，锥形侧 listener 接受入向 SYN）。

### GitHub Actions

专用 workflow：`.github/workflows/inband-direct-e2e.yml`（job `netns-nat`，`ubuntu-24.04`）。

- 触发：PR / push 到 `main` 且改动涉及 `talen/**`、`Cargo.*`、`.cargo/config.toml`、本目录或该 workflow；也可手动触发：
  ```bash
  gh workflow run inband-direct-e2e.yml --ref <branch>
  gh run watch
  ```
- 流程：安装 `mold`/`iptables`/`iproute2`/`python3` 与固定版本 `protoc` → `cargo build -p talen --no-default-features --locked`（只编 `tlm`）→ 准备 `/dev/net/tun` → `sudo ... e2e.sh` → 失败时上传 `inband-direct-e2e-logs` artifact（7 天）。
- workflow 和本地跑的是同一个 `e2e.sh`，避免 CI 与手工验证两套拓扑漂移。
- **发版门禁**：`release.yml` 的 `netns-e2e` job 通过 `workflow_call` 调用同一 workflow，作为 `build` 的前置依赖；发版前必跑全部 9 个场景。

## 2. 三台真实机器手工复验

> **复验状态（2026-12-30）**：已完成真实组网验证——用户侧 0.1.22 全网部署，P2P 直连可用。以下步骤保留作为后续版本发版前的参考手册。
>
> **版本要求**：Phase 3 清理后，旧 STUN 分类器、`SelectPunchListener` / `SendPunchPacket*` 与 `DirectConnectorRpc` 已移除；新版本的带内直连只与同代（清理后版本）节点互通，旧版本节点仍可经中继通信但不会建立直连。

目的：在真实 NAT 环境（家宽 / 办公网 / 手机热点 / 云主机）复验 Phase 2 直连。三台机器必须使用**同一版本**二进制（含 `support_inband_direct` 能力位）。

### 2.1 拓扑与准备

```
        A（家宽/办公网 NAT 后）──┐
                                  ├──→  R（公网 IP，TCP+UDP 11010，中继 + 反射点）
        B（另一网络 NAT 后）────┘
```

1. **构建**（任一机器上）：
   ```bash
   cargo build --release -p talen --features ui --locked
   # Linux 产物：talen/target/release/tlm（mini，无界面）或 tl（full）
   # Windows 产物：talen\target\release\tlm.exe，需将 wintun.dll 放到 exe 同目录（真实网卡模式）
   ```
   把 `tlm`（或 `tl`/`tlm.exe`）和配置分发到三台机器。
2. **R（公网节点）**：
   - 有公网 IPv4；云安全组 / 本机防火墙放行 **TCP 11010 和 UDP 11010**（两者都要，UDP 用于 `TLP1` 反射和 `TLD1` 直连检查）。
   - 配置：`hostname = "lab-r"`、`ipv4 = "10.144.144.3/24"`、`listeners = ["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"]`、`[network_identity]` 与 A/B 相同、**不写 `[[peer]]`、不写 `stun_servers`**。
   - 验证监听：`ss -ltnup | grep 11010`（TCP 与 UDP 都在）。
3. **A、B（NAT 后节点）**：
   - 分别在两个不同网络（例：A 接家宽路由器，B 接手机热点/另一宽带/另一云主机 NAT 后）；各自能访问 `<R_PUBLIC_IP>:11010`。
   - 配置与 `docs/lab/inband-direct/a.toml`、`b.toml` 相同，仅把
     ```toml
     [[peer]]
     uri = "tcp://<R_PUBLIC_IP>:11010"
     ```
     改成 R 的**公网 IP**；A 虚拟 IP `10.144.144.1/24`，B 为 `10.144.144.2/24`。**不要配置 `stun_servers`，不要开 `legacy_stun_responder`**。配置里保留 `[p2p]` 段：A/B 写 `mode = "direct"`（默认 UDP 直连），R 写 `mode = "reflector"`（反射服务），否则新版本不会响应 `ReflectProbe`、也不会打洞（详见 `docs/p2p-configuration.md`）。
   - 权限：Linux 需要 root（创建 TUN）；Windows 需要管理员 + 同目录 `wintun.dll`。只想先测控制面可在 `[flags]` 加 `no_tun = true`（此时不能 ping 虚拟 IP，只能看 `peers`）。
   - 若 A/B 本机防火墙默认拒绝出站 UDP，需要放行到 R 的 UDP 11010，否则反射观测和直连检查都会失败。
4. 日志：手工复验建议保留 debug 日志，例如 Linux：
   ```bash
   sudo ./tlm --config a.toml --pipe a --log-level debug > a.log 2>&1 &
   ```
   （`r.toml` 默认 `[console_logger] level = "debug"`、`[file_logger] level = "off"`；也可用 `--log-level debug` 覆盖。）Windows 可直接看控制台输出或 `talen-<pipe>.log`。

### 2.2 启动顺序

```bash
# R 上
sudo ./tlm --config r.toml --pipe r --log-level debug > r.log 2>&1 &
# 稍等 1~2 秒确认 R 就绪
./tlm status --pipe r

# A、B 上分别
sudo ./tlm --config a.toml --pipe a --log-level debug > a.log 2>&1 &
sudo ./tlm --config b.toml --pipe b --log-level debug > b.log 2>&1 &
```

### 2.3 逐项验证

1. **节点上线**：在 A 上 `./tlm peers --pipe a`，应能看到 `lab-r`（`tunnel=tcp`）和 `lab-b`；B 上对称。初始 `lab-b` 可能是 `direct=relay`、`cost=2`（经 R 中继 TCP/UDP 隧道），属正常，直连会在几秒内升级。`status` 中 `direct=` 计数也会增加。
2. **直连建立**：等待 10–30 秒，A/B 两侧 `tlm peers --pipe a` 的 `lab-b` 行应变为 `tunnel=udp`、`direct=yes`（`cost=1`）；`tlm routes --pipe a` 中到 B 的下一跳应为 B 自己。使用 `--json` 可脚本化检查：`tlm peers --pipe a --json | python3 ...`（字段 `hostname`/`direct`/`tunnel`）。
3. **数据面**：A 上 `ping -c 3 10.144.144.2`，B 上 `ping -c 3 10.144.144.1`，应 3/3、无丢包（Windows：`ping -n 3 10.144.144.2`）。
4. **不依赖中继（最关键）**：在 R 上停止节点（`kill` / Ctrl+C / `tlm service stop`），或临时在安全组/防火墙封禁 R 的 11010。等待 2–5 秒后，A↔B 双向 ping 仍 3/3，`peers` 仍显示 `direct=yes`。确认后恢复 R。
5. **确认走了带内直连**（任选）：
   - 日志：A/B 的 debug 日志中应有
     - `in-band reflect probe observed mapped_addr=...`（反射观测到公网映射地址）
     - `in-band direct check connected remote_addr=...` 或 `in-band direct check accepted a peer session remote_addr=...`
     - `in-band direct check admitted a transport`（transport 被加入 peer）
   - 抓包：在 R 的公网口抓 `TLP1`（20 字节）：`sudo tcpdump -ni any 'udp[0:4] = 0x544c5031' -c 10`；在 A 或 B 上抓 `TLD1`（45 字节）：`sudo tcpdump -ni any 'udp[0:4] = 0x544c4431' -c 20`（Windows 用 Wireshark 过滤器 `udp[0:4] == 0x544c4431`）。直连建立后，A↔B 的加密业务流量不再经过 R。
6. **多 NAT 组合复验**（可选但建议）：
   - cone ↔ cone、cone ↔ 对称 NAT：期望 `direct=yes`。cone↔对称场景中对称侧会临时新建映射端口，peer-reflexive 地址不在候选列表中，日志能看到对端 `remote_addr=<对称 NAT 新端口>` 被接受。
   - 对称 ↔ 对称（如两端都是 4G/5G 热点）：期望保持 `direct=relay`、经 R 中继 ping 正常；日志出现 `in-band direct responder check timed out` 与 `did not connect; retrying after backoff`；16 秒内每端约 8 条 `in-band direct` 日志，无刷屏。若两端实际都是 cone/端口受限型，可能直接成功，按实际 `peers` 结果记录。
   - 说明：运营商/热点是否严格对称 NAT 不一定可控，以 `peers` 的 `direct` 与抓包/日志为准。

#### TCP 直连复验（可选）

1. **R（公网节点）**：`listeners` 保留 `tcp://0.0.0.0:11010`（可同时保留 `udp://`），`[p2p] mode = "reflector"`；防火墙/安全组放行 **TCP 11010**（TCP 观测探针与直连 SYN 都走 TCP）。R 的 `peers` 里 A/B 的 `p2p` 列应能看到 R 声明了 `reflector`（`tcp://` + `udp://` 都配时为 `reflector`）。
2. **A、B（NAT 后节点）**：把 `[p2p]` 改为
   ```toml
   [p2p]
   mode = "direct"
   udp_method = false
   tcp_method = true
   preconnect = true
   ```
   想同时保留 UDP 直连可去掉 `udp_method = false`，两种手段会各自尝试；不要配置 `stun_servers`。
3. **验证**：等待 10–30 秒，`tlm peers --pipe a` 中 `lab-b` 应为 `tunnel=tcp`、`direct=yes`、`p2p=direct(tcp)`；A↔B 双向 ping 3/3；停掉 R 后仍 3/3 且 `direct=yes`。
4. **日志（A/B debug）**：`tcp reflect probe observed`（调用方经反射点观测到自己的公网映射）、`tcp hole punch rpc responding with candidates`（响应方收到候选交换并开始检查）、`tcp direct check admitted a peer connection`（检查入网）、`tcp hole punch initiator admitted a transport`（发起方成功）。
5. **R 日志与抓包**：R 的 debug 日志应出现 `in-band TCP reflect probe recorded`；在 R 上抓包可见 20 字节 `TLT1` 探针连接：
   ```bash
   sudo tcpdump -ni any 'tcp port 11010 and tcp[((tcp[12:1] & 0xf0) >> 2):4] = 0x544c5431' -c 10
   ```
6. **预期失败场景**：两端都是严格对称 NAT（TCP 映射按目的地址分配且仅放行已建立连接）时，TCP 直连无法建立，应保持中继 ping 正常，日志出现 `tcp hole punch attempt failed; retrying after backoff` 且退避生效（不会刷屏）；这是预期行为，与 UDP 双对称一致。

### 2.4 常见问题对照

| 现象 | 可能原因 / 检查 |
|---|---|
| 连不上 R、`peers` 里没有对端 | R 的 TCP 11010 未放行；A/B 的 `[[peer]] uri` 地址写错；三台 `network_identity` 不一致 |
| 只有 `direct=relay`，停 R 后不通 | 直连未建立；看日志是否 `prepared candidate check socket`、`starting candidate check`。若没有 `in-band direct check` 日志，确认三台二进制均包含 Phase 2（能力位 `support_inband_direct`）；确认 A/B 出站 UDP 11010 未被阻断 |
| 候选里没有 Reflected / `TLP1` 抓不到 | R 未监听 UDP 11010 或被防火墙/安全组拦截（只放行 TCP 不够） |
| 候选有 Reflected，但始终不 connected/accepted | NAT/防火墙阻止入向 UDP；双对称 NAT 属预期失败，保留中继 |
| `sym-sym` 期望直连却失败 | 对称 NAT 需要两端同时打洞且对端映射可预测，双对称通常应保持中继；若两端实际为 cone/限制锥形，可能成功 |
| 日志里没有 debug 细节 | 未加 `--log-level debug` 或配置 `[console_logger] level` 不是 `debug` |
| TCP 直连不建立，`peers` 里 `p2p=direct(tcp)` 但只有中继 | 确认 R 有 `tcp://` listener 且安全组/防火墙放行 TCP 11010；A/B 均配置 `tcp_method = true`；看日志是否有 `tcp reflect probe observed`（没有则是反射点不可达或未声明 `inband_tcp_reflector`） |
| TCP 场景没有任何 `tcp hole punch` 日志 | 发起方是 peer id 较小的一端（`tcp hole punch task collect add peer` 只在发起方出现）；确认 `preconnect = true` 或双方有流量触发；确认两端都声明 `tcp_direct` 能力位（`tcp_method = true`） |
| TCP 直连始终连不上且两端都是严格对称 NAT | 预期失败：对称 NAT 的 TCP 映射按目的地址分配，反射点观测到的端口对 peer 无效；保留中继即可 |

### 2.5 清理

- 三台机器上结束 `tlm` 进程（`kill <pid>` 或 `tlm service stop`）。
- 如为手工测试临时创建的防火墙规则/安全组放行按需恢复。
- 不需要保留日志时删除 `*.log` 与临时配置。

## 3. 回到 netns 交互实验（lab.sh）

需要手动抓包或改 NAT 规则时可用 `lab.sh`：

```bash
/root/lab/lab.sh up cone sym          # cone | sym，分别对应 A、B
/root/lab/lab.sh start
/root/lab/lab.sh status               # 或直接 tlm peers --pipe laba
/root/lab/lab.sh watch 30             # 每秒轮询 laba 的 peers
/root/lab/lab.sh down                 # 停进程并清理 netns
```

`lab.sh` 的默认路径是 `/root/lab` 与 `/root/talen/target/release/tlm`，可用 `BIN=` 覆盖；自动化回归请优先使用 `e2e.sh` 或其 GitHub workflow。
