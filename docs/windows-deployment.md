# Talen · Windows 部署手册

| 项目 | 内容 |
|---|---|
| 适用版本 | Talen 0.1.23（内核 talen-native 2.7.1） |
| 适用系统 | Windows 10 / 11 x86_64 |
| 产物 | `tl.exe`（约 13 MB，带内嵌管理页）、`tlm.exe`（无界面，不含 `ui` 特性） |
| 文档范围 | 仅 Windows 单机与多机部署；Linux 产物不在本文范围 |

---

## 1. 两个版本怎么选

| 版本 | 适用场景 | 差异 |
|---|---|---|
| `tlm.exe` | 服务器、无人值守节点、只需要状态输出 | 无监听端口、无管理页；用 `status` / `peers` / `routes` 子命令**按需查询**运行中的节点 |
| `tl.exe` | 需要页面上看实例、节点、路由、改配置 | 额外起一个**仅回环**的 HTTP 管理页（随机端口 + token） |

两者网络能力完全一致，可以混部互连。发版时两个变体**分开发包**：
`talen-<version>-windows-x86_64.zip` 只含 `tl.exe`（默认下载的全功能版），
`talen-mini-<version>-windows-x86_64.zip` 只含 `tlm.exe`。

---

## 2. 部署前置条件

1. **系统**：Windows 10/11 x86_64，NTFS 文件系统。
2. **权限**：
   - 控制面测试（`no_tun = true`）：普通用户即可。
   - 真实虚拟网卡（`no_tun = false`）：**必须以管理员身份运行**，且 exe 同目录需要 `wintun.dll`。
3. **端口**：至少放行一个监听端口（示例用 `11010`，TCP + UDP）。
4. **时间**：保持系统时间同步；日志与事件时间戳取自本机时钟。
5. **目录**：建议独立目录，例如 `C:\talen\`，配置、日志、token 文件都放这里。

> `wintun.dll` **不内嵌在 exe 里**，但两个发布包
> （`talen-<version>-windows-x86_64.zip` 与 `talen-mini-<version>-windows-x86_64.zip`）
> 都已经随附，解压后与对应 exe 同目录即可。包里的 `wintun-LICENSE.txt` 是该驱动的
> 许可文本（WireGuard LLC，非 LGPL-3.0），分发时请与 `wintun.dll` 一同保留。
> 自行编译的构建需要从
> `talen/kernel/native/third_party/x86_64/` 取一份放过去。真实网卡模式尚未在本构建实测；如果暂时只验证组网控制面，请使用
> `no_tun = true`（见第 4 节），不需要驱动。

> 状态查询走本机命名管道（`\\.\pipe\talen-<名称>`），**不监听任何端口、不需要放行防火墙**，也只有本机进程能连。

---

## 3. 目录与文件

```
C:\talen\
├─ tl.exe               # full 版本
├─ tlm.exe          # mini 版本（二选一即可）
├─ config.example.toml     # 配置模板（随发布包提供，字段与默认值说明见注释）
├─ config.toml             # 节点配置
├─ talen.log               # 运行日志（默认自动写入，滚动 100 MB × 10 个）
├─ talen.ui.token          # full 的管理页 token（运行期间生成，权限受限，退出时删除）
├─ wintun.dll              # 仅真实网卡模式需要
└─ talen-state.json        # 可选：只有显式指定 --state-file 才导出
```

三个默认值（都不需要额外参数）：

- **日志**默认写到配置文件所在目录，文件名 `talen.log`；用 `--pipe` 改了端点名则自动变成 `talen-<pipe>.log`，两个节点共用同一目录也不会互相覆盖。
- **状态默认不落盘。** 需要看的时候用 `status` / `peers` / `routes` 现查正在运行的进程，空闲时零磁盘写入。
- **状态文件只在显式给 `--state-file`（或环境变量 `TALEN_STATE_FILE`）时才生成**，供外部监控采集；不给就不写。环境里残留了 `TALEN_STATE_FILE` 又不想写盘时，加 `--no-state-file` 压掉它。

---

## 4. 快速部署：mini（无界面）

### 4.1 准备配置

发布包内自带 `config.example.toml`（完整字段模板与注释说明），可复制为 `config.toml` 后修改；也可以直接新建 `C:\talen\config.toml`，最小配置如下：

```toml
instance_name = "node-a"
hostname = "node-a"
ipv4 = "10.144.144.1/24"
listeners = ["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"]

[network_identity]
network_name = "talen-prod"
network_secret = "请替换为至少 16 位的随机字符串"

[flags]
# 控制面测试用 no_tun = true；真实网卡模式改为 false
no_tun = true
bind_device = false
mtu = 1380
```

### 4.2 启动

```powershell
cd C:\talen
.\tlm.exe --pipe node-a
```

`--config` 省略时默认读**可执行文件所在目录**的 `config.toml`（不是当前工作目录），所以双击 exe 也能直接启动；同一个目录放多份配置时才需要显式 `--config .\other.toml`。日志已经默认写文件，**不需要再重定向**：进程跑起来后 `C:\talen\talen-node-a.log` 会实时追加。想让窗口关掉也继续跑：

```powershell
Start-Process -FilePath .\tlm.exe `
  -ArgumentList '--pipe','node-a' `
  -WindowStyle Hidden
```

启动日志里会出现端点地址，这就是后面查询要用的名字：

```
query endpoint: \\.\pipe\talen-node-a  (tlm status | peers | routes)
```

### 4.3 查看状态

```powershell
.\tlm.exe status --pipe node-a
.\tlm.exe peers  --pipe node-a
.\tlm.exe routes --pipe node-a
.\tlm.exe events --pipe node-a --limit 50
```

前三条命令都是**现查运行中的进程**，不读文件、不依赖任何后台刷新；`events` 读取节点进程内最近 1024 条生命周期事件（最新在前，默认 50 条、上限 1024）。都支持 `--json` 得到机器可读输出。

正常输出示例：

```
pid=9352 updated=1796889098 instances=1
- node-a [2b59567f-...] running=true ipv4=10.144.144.1/24 peers=1 direct=1 listeners=ring://...,tcp://0.0.0.0:11010
```

`peers` 给出每个对端的明细（第一行固定是本机）：

```
ipv4              hostname  cost  lat(ms)  loss  rx       tx       tunnel  p2p          version  direct
10.144.199.11/24  node-a    0     -        -     -        -        -       direct(udp)  0.1.23   yes
10.144.199.12/24  hub-b     1     1.3      0.00  4.8 KiB  5.3 KiB  tcp     both(udp)    0.1.23   yes
10.144.199.13/24  leaf-c    2     501.0    0.00  0 B      0 B      -       direct(udp)  0.1.23   relay
```

`peers` 列的是**网络里所有对端**，不只是直连的。第三行就是经 `hub-b` 中继到达的 `leaf-c`：

- **第一行是本机**：`cost=0`、`ipv4` 就是本机地址，`lat` / `loss` / `rx` / `tx` / `tunnel` 一律是 `-`（这些列描述的是「本机到对端」的连接，本机自己没有连接，写 0 会读成「测过且为零」）。它就是 `easytier-cli peer` 里 `cost=Local` 那一行，所以两边行数不再差 1
- `direct=yes` = 一跳可达（`cost=1`），**包括 NAT 打洞成功**的情况 —— 打洞成功走的就是直连，别看 `tunnel` 是不是 `udp` 去判断
- `direct=relay` = 要经过别的节点，`cost≥2`；具体经过谁看 `routes` 的 `next_hop` 列
- `p2p` 是该节点自报的直连角色（`off`、`direct(udp)`、`both(udp+tcp)`、`reflector`、`passive(udp)` 等；老版本节点为 `legacy`），与实际是否直连无关——`p2p=direct(...)` 却 `direct=relay` 才说明打洞或反射点有问题；JSON 输出仍保留兼容的 `nat` 字段
- `tunnel` / `rx` / `tx` 为空或 0 → 中继流量不计在本机连接上，这是正常的，不是采集失败
- `cost` 显示 `-` → 连接已建立但路由还没收敛，这时 `ipv4` / `hostname` 也会是 `-`，几秒后自愈
- 表里不打印内部 peer id：`peers` 用 `hostname` + `ipv4` 认节点，`routes` 的 `next_hop` 也按同样方式显示下一跳（`hostname (ip)`，例如 `hub-b (10.144.199.12)`），两张表能直接对着看（`routes` 同样把本机放第一行，`cost=0`）

> `lat(ms)` 对**直连**对端是这条连接实测的往返时延；对**中继**对端是路由表里的路径代价，单位毫秒，由各段链路时延累加而来。链路上只要有一段还没被中心节点测到时延，那一段就记 `500`，所以 `501.0` 这类数字的真实含义是「一跳 500（未测量）+ 一跳 1 ms」，不是真的 501 毫秒。想知道中继对端到底多快，用 `trace`（见 4.4）现测一次。

表里除了本机那一行，其余都是对端；本机行由节点自身的快照拼出来（内核的路由表本身就跳过 `my_peer_id`，连接表更只有对端）。单实例配置只跑一个实例，不显示 `instance` 列；manifest 多实例模式（§4.5）下两张表都会自动多出这一列，用来区分同名对端。

`status` 里的 `peers=` 是**对端数**，所以比表行数少 1（那张表多了本机行），且同样含中继对端；`direct=` 才是直连数（口径与 `direct` 列相同，打洞成功也算直连）。关键字段：`running=true`、`ipv4` 正确、`peers` / `direct` 符合预期。

> 进程没起来时命令只回一行 `not running (no node is listening on pipe "node-a")`，`--json` 时是 `{"running":false,"pipe":"node-a"}`；这种情况退出码是 0（节点不在不算命令失败），脚本判断请认这行输出而不是退出码。**权限不足则是另一种结果**：输出 `access to ... was denied ... may not connect to it`、退出码 1，详见第 9.2 节。
> 进程活着但 5 秒内没回话，会报 `the node did not answer within 5s; it may be wedged (check its log)` 并以非 0 退出——这是故意留的：宁可报错，也不要让监控脚本无限等下去。
> 端点名默认是 `talen`（`--pipe` 或环境变量 `TALEN_PIPE` 可改），同一台机器上跑多个节点时必须各不相同。

### 4.4 测试到某个节点的链路（trace）

`routes` 告诉你目标在哪、下一跳是谁，`trace` 再往前一步：把到某个对端的**整条链路逐跳列出来，并现测每一跳的往返时延**。

```powershell
.\tlm.exe trace leaf-c --pipe node-a
.\tlm.exe trace 10.144.199.13 --pipe node-a     # 用地址
.\tlm.exe trace 3209478344 --pipe node-a        # 用 peer id
.\tlm.exe trace leaf-c --pipe node-a --count 10 # 每跳 10 次采样
.\tlm.exe trace leaf-c --pipe node-a --json
```

输出示例（四节点链式拓扑 `chain-p1 → chain-p2 → chain-p3 → chain-p4`，目标三跳）：

```
from    chain-p1 (423450165) 10.144.199.11/24
target  chain-p4 (1330226326) 10.144.199.14/24
hops    3

hop  peer_id     hostname  ipv4              link    rtt min/avg/max (ms)  +hop (ms)  loss
1    1191171804  chain-p2  10.144.199.12/24  direct  0.14/0.28/0.51        0.28       0%
2    3245825728  chain-p3  10.144.199.13/24  relay   0.17/0.21/0.24        0.00       0%
3    1330226326  chain-p4  10.144.199.14/24  relay   0.22/0.27/0.30        0.05       0%

3 probes per hop; end to end 0% loss, min 0.22 / avg 0.27 / max 0.30 ms
```

怎么读：

- **`hop` 从上到下就是流量实际走的顺序**，中间节点一个不漏
- **`rtt` 是到这一跳的累计往返**（和 `tracert` 一样）。`+hop` 是相对上一跳的增量，也就是**这一段链路自己的时延**——排「哪一跳慢」看这一列
- **`link=direct`** 表示这一段是本机直接握着的连接；`relay` 表示这一段是别人替它转的
- **`loss`** 是这一跳的丢包率。整条链路 0% 而某一跳 100%，说明问题就出在那一段
- 每跳默认采样 3 次（`--count`，上限 20）；`--count 0` 只看路径不探测，不产生任何流量

**路径是怎么来的**：路由表回答不了这个问题。每个对端的 `next_hop` 都是**本机**把包交给谁，所以远端对端的 `next_hop` 全都指向同一个第一跳——只按它倒推，三跳路径会缩成「第一跳 → 目标」，中间节点凭空消失。真正的中转顺序来自**中心节点维护的全局拓扑**（每个节点上报自己的直连邻居和实测时延），本机缓存了这份数据、每 10–15 秒刷新一次，`trace` 在本地按内核同一套规则（先最少跳数、同跳数取时延最小、并避开 `disable_relay_data` 的节点）重算一遍，**不发任何查询包**。

**这条路径在什么情况下可能不等于实际转发路径**（都会在输出里提示，不会静默）：

| 情况 | 表现 | 原因 |
|---|---|---|
| 全局拓扑还没同步 | `hops 2 (incomplete; ...)` + note | 节点刚启动，缓存为空，退化成只看第一跳 |
| 拓扑落后一次同步 | note：内核走 X、搜索选了 Y | 缓存里少一条边（刚连上或刚断开） |
| 跨网络路由（foreign network） | 路径里缺跨网络的中间节点 | 全局拓扑只覆盖本网络 |
| 配置了 `latency_first = true` | **路径按跳数优先算，与内核不符** | 内核此时按纯延迟选路，`trace` 仍按跳数优先 |

前三种会打印 note 并说明以 `routes` 的 `next_hop` 列为准。第四种需要自查配置——`trace` 目前固定按跳数优先（内核默认），开了 `latency_first` 就要以 `routes` 为准。

如果这份拓扑还没同步好（节点刚启动、或网络里没有可用的中心节点），命令会退化成只显示第一跳，并明确标出来，不会让你把不完整的路径当成完整的：

```
hops    2 (incomplete; the route table advertises 3)
...
note: the peer center has not synced a topology yet, so only the first hop is
known — any node between it and the target is missing from this list. The path is
complete again once the global peer map fills in (10–15 s after the network settles).
```

`--json` 里对应三个字段：`source` 是 `topology` 或 `first_hop_only`，`advertised_cost` 是路由表声称的跳数，`kernel_next_hop` 是内核自己记录的第一跳。`hops[0].peer_id` 与 `kernel_next_hop` 不一致时会额外提示——这是最强的自检信号，说明缓存拓扑与路由表已经分叉。

探测走的是**对端之间本来就在用的 peer RPC 通道**（只读、不改任何状态），所以中继对端也照样能测——中继转发 RPC 包不受 `disable_relay_data` 影响，不需要额外配置。

> 全部跳都测不通（`loss=100%`）时，命令会额外打印最后一条错误并提示原因：最常见的是对端 ACL 拦了 peer RPC，或对端是更老的、没有这个只读 RPC 的版本。这时路径本身仍然可信——它来自全局拓扑（见上文），和探测是两条独立的信息。
> 探测总耗时上限 6 秒，超过就把剩余跳标成 `skipped`，不会让命令看起来像卡死。

### 4.5 日志与入口配置双模式

`config.toml` 是唯一的入口文件，按顶层是否出现 `instance` 键分两种模式：

- **单实例模式**（没有 `instance` 键）：就是 4.1 的网络配置，可附加进程级日志段；
- **manifest 多实例模式**（`instance = ["a.toml", "b.toml"]`）：入口只放实例清单与日志段，每个条目是普通网络配置文件（字段与 4.1 相同、**不含日志段**，必须显式写非空且互不重复的 `instance_name`）。`instance` 条目相对 `config.toml` 所在目录解析；实例文件内其它相对路径字段（如 `card_store_file`）相对该实例文件自身所在目录解析。manifest 顶层出现网络字段、未知键、空数组、重复路径、自引用都会直接报错，任一实例文件不合法则一个实例都不启动。

日志默认行为：控制台 + 文件都输出 `info`，文件写到配置文件同目录的 `talen.log`，单文件 100 MB、保留 10 个滚动文件。日志只属于入口 `config.toml`，进程级单文件（多实例混写，用 `instance_name` 区分）：

```toml
[console_logger]
level = "info"          # 可选；off 直接关闭控制台

[file_logger]           # 可选；整段缺省为 level = "info"
level = "info"          # off = 不写文件、不建目录
dir = "logs"            # 缺省：config.toml 所在目录；相对路径相对 config.toml 所在目录
file = "talen.log"      # 缺省：talen.log；非默认 pipe 时为 talen-<pipe>.log
size_mb = 100           # >= 1
count = 10              # >= 1
```

字段与 `--log-*` 命令行参数按**字段独立合并**，优先级 **显式命令行 > 配置文件 > 内置默认**；`--log-dir` 相对当前工作目录，`file_logger.dir` 相对 `config.toml` 所在目录。

| 参数 | 默认 | 对应配置 | 说明 |
|---|---|---|---|
| `--log-level` | `info` | `console_logger.level` | 控制台级别：`off`/`error`/`warn`/`info`/`debug`/`trace` |
| `--log-file-level` | `info` | `file_logger.level` | 文件级别；设成 `off` 则完全不写文件 |
| `--log-dir` | 配置文件所在目录 | `file_logger.dir` | 日志目录，不存在会自动创建 |
| `--log-file` | `talen.log` / `talen-<pipe>.log` | `file_logger.file` | 文件名（不自动补 `.log`） |
| `--log-size-mb` | `100` | `file_logger.size_mb` | 单个文件上限，`>= 1` |
| `--log-count` | `10` | `file_logger.count` | 保留的滚动文件数，`>= 1` |

> 文件级别只认 `file_logger.level` / `--log-file-level`。环境变量 `RUST_LOG` **只影响控制台**——否则服务环境里一个残留的 `RUST_LOG=warn` 会把排障日志压成空的，而且看不出原因。配置里把控制台设为 `off` 时 `RUST_LOG` 也不生效。
>
> 日志段与 manifest 都是**重启生效**（`service restart` 或重启进程），不是热加载。
> 显式 `--log-*` 仍会覆盖同名配置；`service install` 只把显式传入的日志参数写进服务定义，没传的留给 `config.toml`。
>
> **升级注意**：旧版本服务定义里冻结了默认 `--log-*`，升级后请重新执行一次 `service install`；旧单实例配置里的 `[console_logger]`/`[file_logger]` 以前只告警忽略，现在**真的生效**（写坏的段如 `file_logger = "ignored"` 会直接报错，删掉或改合法即可）。

排查时临时开详细日志：

```powershell
.\tlm.exe --config .\config.toml --pipe node-a --log-file-level debug
```

> 写日志目录失败会让进程**直接退出**而不是静默不写——宁可起不来，也不要跑着一个没有任何证据的节点。

---

## 5. 部署 full（带管理页）

### 5.1 启动

```powershell
cd C:\talen
.\tl.exe --config .\config.toml --pipe node-a
```

`--ui-token-file` 可省略，默认就是配置文件同目录的 `talen.ui.token`。启动日志会出现两行地址：

```
query endpoint: \\.\pipe\talen-node-a  (tl status | peers | routes)
management UI: http://127.0.0.1:52341  (token file: C:\talen\talen.ui.token)
```

### 5.2 打开管理页

1. 读取 token：

```powershell
Get-Content .\talen.ui.token
```

2. 浏览器访问（把端口和 token 换成日志里的实际值）：

```
http://127.0.0.1:52341/?token=<TOKEN>
```

3. 首次访问成功后服务端会下发会话 Cookie，后续同一浏览器直接访问首页即可；无凭据访问返回 `401`。

### 5.3 页面能力

- 只读：实例状态、节点（直连/延迟/丢包/流量）、路由（地址、开销、代理网段）
- 配置：网络名称、网络密钥、本机地址、监听、主机名、MTU
- 保存配置：产品层校验 → 原子写回 TOML → 停止旧实例并按新配置重启；非法 IPv4 / MTU / 监听会被拒绝且不改文件；单实例配置里的日志段在写回前按同一解析器校验并保留
- **manifest 多实例模式：配置页只读**，页面显示实例清单并提示直接编辑 `config.toml` 与实例文件，`POST /api/config` 被拒绝且不改任何文件

> 管理页只监听 `127.0.0.1` 的随机端口，不对外暴露；不要尝试用 `0.0.0.0` 方式远程访问。

---

## 6. 配置字段说明

| 字段 | 说明 |
|---|---|
| `instance_name` | 实例名，查询输出与日志里显示 |
| `hostname` | 节点主机名，参与路由展示 |
| `ipv4` | 本节点虚拟地址，格式 `x.x.x.x/前缀`，同网段内不可重复 |
| `listeners` | 监听地址；示例 `tcp://0.0.0.0:11010`、`udp://0.0.0.0:11010` |
| `flags.mtu` | 虚拟网卡 MTU，建议 1380；真实网卡模式不要超过链路 MTU |
| `network_identity.network_name` | 网络名，所有节点必须一致 |
| `network_identity.network_secret` | 网络密钥，所有节点必须一致，建议 16 位以上随机串 |
| `flags.no_tun` | `true` 表示不创建虚拟网卡，仅控制面/中继测试 |
| `flags.bind_device` | 是否绑定物理网卡；控制面测试建议 `false` |
| `flags.dev_name` | 虚拟网卡名；留空自动分配 `et_1`、`et_2`…（见第 7 节验证命令） |
| `[[peer]].uri` | 主动连接的对端地址，例如 `tcp://10.0.0.2:11010` |
| `[p2p]` | 直连角色与打洞开关，见下方「直连与打洞」 |
| `[e2e]` | 端到端加密（默认关闭）；`require = true` 声明即用，详见 `docs/e2e-encryption-plan.md` |
| `[access_control]` | 节点本地发卡准入（默认关闭），卡库由内核 `easytier-cli access-card` 管理，详见 `docs/access-cards-plan.md` |

`flags` 里还有 `enable_ipv6` 等通用开关；旧的 `disable_p2p`、`disable_tcp_hole_punching`、`disable_udp_hole_punching`、`inband_direct`、`inband_reflector`、`lazy_p2p`、`p2p_only`、`disable_upnp` 已由 `[p2p]` 配置段取代（未写 `[p2p]` 时仍按迁移规则换算）。**不要照抄冒烟测试里的 `disable_* = true`**，那会让节点只能按 `[[peer]]` 直连，不适合生产。

### 直连与打洞（`[p2p]`，默认关闭）

talen **不内置也不要求外部 STUN 服务器**——公网地址观测由同网络中 `mode` 含 `reflector` 的公网节点完成。开箱不写 `[p2p]` 时 `mode = "off"`：不直连、不提供反射服务，节点间按 `[[peer]]` / 中继通信。

需要直连时：

```toml
# A、B 等想直连的节点（双方都要写）
[p2p]
mode = "direct"

# 网内至少一台公网节点作为反射点（保留 udp:// listener 并放行 UDP）
listeners = ["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"]
[p2p]
mode = "reflector"
```

启动日志会打印 `p2p: mode=... passive=... udp_method=... tcp_method=... preconnect=... fallback=... udp_port_mapping=... udp_listeners=...`，以它为准。可选的 `passive`、`preconnect`、`fallback`、`udp_port_mapping`、`udp_method`、`tcp_method` 与旧配置迁移见 `docs/p2p-configuration.md`。

---

## 7. 真实网卡模式（wintun）

1. 确认 `wintun.dll` 与 exe 同目录：发布包已随附；自行编译时从
   `talen/kernel/native/third_party/x86_64/` 取。
2. 配置改为：

```toml
[flags]
no_tun = false
bind_device = true
```

3. **以管理员身份**启动：

```powershell
Start-Process -FilePath .\tl.exe `
  -ArgumentList '--config','.\config.toml','--pipe','node-a' `
  -Verb RunAs
```

4. 验证：

```powershell
Get-NetAdapter | Where-Object Name -Like 'et_*'   # 未显式指定名称时驱动网卡为 et_1、et_2…
Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -Like '10.144.144.*'
ping 10.144.144.2
```

> 这个进程是提权运行的，普通权限的终端执行 `status --pipe <NAME>` 会被拒，报 `access to \\.\pipe\talen-<NAME> was denied: account ... may not connect to it`（退出码 1）。查询请用同样提权的终端，详见第 9.2 节与第 11 节。

> 状态：真实网卡模式尚未在本构建上完成实测。若驱动缺失或权限不足，进程会在日志中报错退出；此时先用 `no_tun = true` 完成控制面验收。

---

## 8. 双节点验收（不需要 TUN）

准备两个目录 `C:\talen\a` 与 `C:\talen\b`，各放一个 exe 和配置。

A 节点 `config.toml`：

```toml
instance_name = "node-a"
hostname = "node-a"
ipv4 = "10.144.144.1/24"
listeners = ["tcp://0.0.0.0:11010"]

[network_identity]
network_name = "talen-test"
network_secret = "test-secret-please-change"

[flags]
no_tun = true
bind_device = false
```

B 节点 `config.toml`：

```toml
instance_name = "node-b"
hostname = "node-b"
ipv4 = "10.144.144.2/24"
listeners = ["tcp://0.0.0.0:11011"]

[network_identity]
network_name = "talen-test"
network_secret = "test-secret-please-change"

[flags]
no_tun = true
bind_device = false

[[peer]]
uri = "tcp://127.0.0.1:11010"
```

分别启动（两个端点名必须不同，各开一个终端窗口）：

```powershell
# 终端 1
cd C:\talen\a
.\tlm.exe --config .\config.toml --pipe node-a
```

```powershell
# 终端 2
cd C:\talen\b
.\tlm.exe --config .\config.toml --pipe node-b
```

然后在第三个终端查询：

```powershell
.\tlm.exe status --pipe node-a
.\tlm.exe status --pipe node-b
.\tlm.exe peers  --pipe node-a
```

两个节点都应出现 `peers=1`，`peers` 里能看到对端地址与 `direct=yes`。full 版本还可以在管理页的“节点”表里看到同样的直连对端、延迟与流量。

---

## 9. 防火墙与开机自启

### 9.1 放行监听端口

```powershell
New-NetFirewallRule -DisplayName "Talen TCP 11010" -Direction Inbound -Protocol TCP -LocalPort 11010 -Action Allow
New-NetFirewallRule -DisplayName "Talen UDP 11010" -Direction Inbound -Protocol UDP -LocalPort 11010 -Action Allow
```

### 9.2 注册为系统服务（开机自启）

程序内置服务注册，不需要计划任务或 NSSM。**以管理员身份**执行一次：

```powershell
cd C:\talen
.\tlm.exe service install --pipe talen
```

安装会把可执行文件注册成 SCM 服务，服务名为 `Talen` / `Talen-mini`（两个变体互不覆盖，且不会与 `tl` 这类两字母服务重名），默认随开机自动启动，并配置崩溃后自动重启。`--config` 省略时同样默认取 exe 同目录的 `config.toml`。服务命令行记录**安装时显式给出的节点参数**（`--config`、`--pipe`、`--state-file`，full 变体另记录 `--ui-token-file`，以及只在你显式传入时才记录的 `--log-*`），相对路径按执行安装时的当前目录转为绝对路径；未给 `--state-file` 时会显式写入 `--no-state-file`，避免机器级环境变量让服务意外写盘。日志配置默认不冻结进服务定义：改 `config.toml` 的日志段或实例清单后 `service restart` 即可生效。

日常管理：

```powershell
.\tlm.exe service start
.\tlm.exe service stop
.\tlm.exe service restart
.\tlm.exe service status
.\tlm.exe service uninstall
```

- `service install` 重复执行是**原地更新**：只改服务命令行与启动类型，不会先删服务（避免留下"服务不存在"的窗口），服务原本在运行会自动停一次再拉起。
- 安装前会做与启动一致的完整校验（入口解析、日志段、manifest 展开、全部实例网络配置）：任一不通过直接报错，不会注册一个起不来的服务。默认配置路径是 exe 同目录的 `config.toml`，**移动 exe 目录后需要重新执行一次 `service install`**。
- `--start-type manual` 表示只注册、不设置开机自启，之后仍需手动 `service start`。
- 服务以 `LocalSystem` 运行，`status` / `peers` 查询需要**管理员终端**，否则会报权限错误（见第 7 节与第 11 节）；也可以给 `--state-file` 让外部监控读导出文件。
- 日志、token 仍按第 3 节落在配置文件目录，不写系统目录。
- 卸载会先停服务再删除注册，不会删除 exe、配置与日志。

> Linux 下同一套命令走 systemd（`talen.service` / `talen-mini.service`），`service install` 需要 root：
>
> ```bash
> sudo ./tl service install --config /etc/talen/config.toml --pipe talen
> systemctl status talen
> ```
>
> 单元文件只保留 `CAP_NET_ADMIN` / `CAP_NET_RAW`，`systemctl stop` 发送 SIGTERM，节点按正常流程收尾。


---

## 10. 升级与回滚

1. 停止进程：`Stop-Process -Name tlm,tl -Force`
2. 备份 `config.toml` 与 token 文件（`talen-state.json` 只是运行期导出，不用备份；日志按需留档）。
3. 替换 exe（单实例网络配置格式未变，无需迁移）。
4. 若之前注册过服务，建议重新执行一次 `service install`，让旧定义里冻结的默认 `--log-*` 不再盖住 `config.toml`（见 4.5）。
5. 启动并执行第 4.3 或第 8 节验收。
6. 回滚：换回旧 exe，保留原配置即可。

---

## 11. 排障

| 现象 | 可能原因 | 处理 |
|---|---|---|
| 启动即退出，日志提示网卡/驱动 | 缺少 `wintun.dll` 或未提权 | 放驱动到同目录并以管理员运行；或改 `no_tun = true` |
| `peers=0` | 网络名/密钥不一致、对端地址错、端口未放行 | 核对 `network_name`、`network_secret`、`[[peer]].uri`、防火墙 |
| `status` 回 `not running` | 进程没起，或启动与查询用的 `--pipe` 不是同一个名字 | `Get-Process tlm,tl` 确认；两处 `--pipe` 保持一致 |
| 启动报 `[file_logger].level` / `[console_logger]` | 旧配置里写坏的日志段现在会直接报错 | 按 4.5 修正日志段或删除该段 |
| manifest 启动失败提示 `instance[0]` | 实例文件缺失、TOML 非法、缺少 `instance_name` 或含日志段 | 按 4.5 逐个核对实例文件；任一项失败不会启动任何实例 |
| `status` 报 `access to ... was denied ... may not connect to it` | 节点以更高权限（管理员/SYSTEM）运行，当前账号无权访问端点 | 用管理员终端或启动节点的账号查询；或换专用服务账号；退出码为 1，不是「未运行」 |
| `trace` 显示路径正常但每跳 `loss=100%` | 对端 ACL 拦了 peer RPC，或对端版本更老、没有这个只读 RPC | 检查对端 ACL；路径本身仍可信（来自全局拓扑，不是探测结果），只是测不到时延 |
| `trace` 提示 `first_hop_only` / `incomplete` | 中心节点的全局拓扑还没同步到本机（刚启动、或网络里没有可用中心节点） | 等 10–15 秒重试；一直这样就查 `status` 里 `peers=` 是否已稳定，以及各节点版本是否一致 |
| `trace` 提示「内核走 X、搜索选了 Y」 | 缓存拓扑与路由表分叉（少一条边或有一条过期边） | 以 `routes` 的 `next_hop` 列为准；等一次同步后重试，一直这样就说明该边从未上报到中心节点 |
| `trace` 报 `no peer matches ...` | 目标不在路由表里（还没收敛 / 名字写错） | 命令会列出已知对端；先跑 `peers` 确认目标已在网络中 |
| 启动报 `another node is already serving ...` | 同名端点已被占用 | 换一个 `--pipe` 名字，或先停掉旧进程 |
| 日志文件不存在 / 0 字节 | `--log-file-level off`，或日志目录不可写 | 检查启动参数与目录权限；目录不可写时进程会直接退出 |
| 状态文件不更新 | 只有显式给 `--state-file` 才会生成；正常退出时会被删除，被强杀则残留 | 没有文件说明没启用导出或已正常退出；残留文件靠 30 秒陈旧告警识别；日常改用 `status --pipe` |
| 管理页 401 | token 过期或未带凭据 | 重启后 token 会重新生成，用新 token 访问 |
| 管理页打不开 | 端口不是日志里的那个 / 用了外网地址 | 只访问 `127.0.0.1:<日志端口>` |
| 端口被占用 | 已有实例或其他程序监听 | `Get-NetTCPConnection -LocalPort 11010` 查占用 |
| 页面保存配置后实例没起来 | 新配置非法（IPv4/MTU/监听） | 页面会报错；改正后重试，文件不会被写坏 |
| 杀软拦截/隔离 | 单文件未签名 | 加白名单；分发时校验 SHA-256 |

常用检查：

```powershell
Get-Process tlm,tl -ErrorAction SilentlyContinue
Get-NetTCPConnection -LocalPort 11010 -ErrorAction SilentlyContinue
Get-Content .\talen-node-a.log -Tail 50
.\tlm.exe status --pipe node-a
.\tlm.exe trace <对端> --pipe node-a
```

---

## 12. 安全建议

1. `network_secret` 使用 16 位以上随机串，不要提交到代码库或发到聊天工具。
2. 管理页只绑定回环地址；token 文件已是权限受限文件，不要复制到共享目录。
3. 控制面测试用普通用户运行；只有真实网卡模式才提权，且用完即退。
4. 只放行必要端口；不要把 `11010` 直接暴露到公网，跨公网请配合中继/ACL。
5. 分发前记录 exe 的 SHA-256，升级时比对。

---

## 13. 验收清单

- [ ] `.\tlm.exe -V` 输出 `tlm 0.1.23`，`.\tl.exe -V` 输出 `tl 0.1.23`
- [ ] `.\tlm.exe --help` 首行显示 `Talen (mini)`，`.\tl.exe --help` 首行显示 `Talen (full)`
- [ ] `status --pipe <NAME>` 显示 `running=true`、`ipv4` 正确
- [ ] `peers --pipe <NAME>` 能列出对端明细（地址、延迟、流量、`direct`）
- [ ] `routes --pipe <NAME>` 能列出路由
- [ ] `trace <对端> --pipe <NAME>` 能逐跳列出链路，且每跳 `loss=0%`、`rtt` 有数
- [ ] 双节点 `peers=1`
- [ ] full 管理页带 token 返回 200，无 token 返回 401
- [ ] 页面修改配置后实例按新配置重启，非法值被拒绝
- [ ] 防火墙规则生效（对端可主动连入）
- [ ] 日志实时落在配置文件同目录且非空
- [ ] 不指定 `--state-file` 时目录里**没有**状态文件，空闲时无周期性写入
- [ ] 真实网卡模式（如启用）：网卡存在、虚拟地址正确、跨节点 `ping` 通
