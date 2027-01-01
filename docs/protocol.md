# Talen 协议参考

| 项目 | 内容 |
|---|---|
| 文档状态 | 现行规范 |
| 日期 | 2027-01-01（同步 P2P Phase 3 清理后的 RPC 服务、TCP 直连与反射、查询字段与超时） |
| 适用代码 | `talen/`（产品层）与 `talen/kernel/`（内核，EasyTier 2.7.1 基线） |
| 文档定位 | 线协议与接口契约的速查手册，回答“字节长什么样、字段什么含义、谁负责处理” |

本文只描述**已经实现并正在使用**的协议。线格式以上游 EasyTier 2.7.1 为兼容基线，
本仓新增语义（接入卡、`require_e2e`、带内反射）均为 additive，不改变旧路径；与代码冲突时
以代码为准，并按 §11 的规则同步修正本文。

---

## 1. 分层总览

```text
应用/呈现      内嵌静态页面（full）         CLI: status / peers / routes / events / probe / trace
                 |                              |
产品查询通道    talen 本机 IPC（JSON 行协议，命名管道 / unix socket）      ← 第 6 章
                 |
管理面          api.* 服务（protobuf / JSON 呈现，经管理监听器）          ← 第 5 章
                 |
对等 RPC        RpcPacket（分片、压缩、descriptor 寻址）                  ← 第 4 章
                 |
对等包          PeerManagerHeader + PacketType（数据/握手/心跳/跨网/中继） ← 第 3 章
                 |
端到端加密      require_e2e 会话：X25519 + HKDF + AEAD + epoch/seq 重放窗口 ← 第 5.6 节
                 |
传输隧道        TCP 长度帧 / UDP conn 帧 / WS / QUIC / WireGuard / Ring    ← 第 1 章
```

阅读顺序建议：先看第 1、2 章的字节布局，再看第 3、4 章的消息语义，最后按需查第 5、6 章。

实现位置：

| 层 | 主要文件 |
|---|---|
| 隧道帧 / UDP 会话 | [framed.rs](../talen/kernel/core/src/tunnel/framed.rs)、[udp.rs](../talen/kernel/core/src/socket/udp/session.rs)、[packet.rs](../talen/kernel/core/src/socket/udp/packet.rs)、[inband.rs](../talen/kernel/core/src/socket/udp/inband.rs)、[direct.rs](../talen/kernel/core/src/socket/udp/direct.rs) |
| 对等包头 / 包类型 | [packet/mod.rs](../talen/kernel/core/src/packet/mod.rs) |
| 握手 / 心跳 | [peer_conn.rs](../talen/kernel/core/src/peers/conn/peer_conn.rs)、[peer_conn_ping.rs](../talen/kernel/core/src/peers/conn/peer_conn_ping.rs) |
| 接入卡 | [access_card_manager.rs](../talen/kernel/core/src/peers/access_card_manager.rs)、[peer_conn.rs](../talen/kernel/core/src/peers/conn/peer_conn.rs) |
| 端到端加密 | [secure_datagram.rs](../talen/kernel/core/src/tunnel/secure_datagram.rs)、[e2e/manager.rs](../talen/kernel/core/src/e2e/manager.rs)、[e2e/wire.rs](../talen/kernel/core/src/e2e/wire.rs)、[e2e/rpc.rs](../talen/kernel/core/src/e2e/rpc.rs) |
| 加密算法 | [tunnel/encrypt/](../talen/kernel/core/src/tunnel/encrypt/mod.rs) |
| RPC | [rpc/packet.rs](../talen/kernel/core/src/rpc/packet.rs)、[rpc/service_registry.rs](../talen/kernel/core/src/rpc/service_registry.rs) |
| 协议消息定义 | [talen/kernel/proto/proto/](../talen/kernel/proto/proto/peer_rpc.proto) |
| 管理面 | [management/](../talen/kernel/core/src/management/server.rs) |
| 产品查询通道 | [ipc.rs](../talen/src/ipc.rs)、[query.rs](../talen/src/query.rs) |

---

## 2. 通用约定

- 除特别标注外，整数字段均为**小端**（`LittleEndian`）。
- `common.UUID` 是 4 个 `uint32`（part1..part4），不是 RFC 文本形式。
- 地址类型一律用 protobuf 包装：`Ipv4Addr{addr:u32}`、`Ipv6Addr{part1..4}`、`SocketAddr{ip,port}`。
- `network_secret_digest` 固定 32 字节；无密钥时填全零。
- 字符串在 protobuf 内为 UTF-8；隧道/跨网头中的 `network_name` 为原始 UTF-8 字节。
- 协议层不承诺“未知枚举值可安全忽略”，但**未知 protobuf 字段必须透传**（§10.2）。

---

## 3. 传输隧道

一个 Tunnel 是“裸通信端点 + 分帧 + 元数据 + 握手”。下面按承载方式列出线格式。

### 3.1 TCP / QUIC 流式隧道帧

TCP 与 QUIC 流之上的 EasyTier 隧道共用同一种长度帧（WS/WSS 不同，见 §3.3）：

| 偏移 | 长度 | 字段 | 说明 |
|---|---|---|---|
| 0 | 4 | `len` (u32 LE) | 后续 body 长度，不含本字段 |
| 4 | 16 | `PeerManagerHeader` | 见 §4.1 |
| 20 | `len-16` | payload | 类型由 `packet_type` 决定 |

约束（[framed.rs](../talen/kernel/core/src/tunnel/framed.rs)）：

- `len` 必须 `>= 16`（至少容纳一个 `PeerManagerHeader`），否则判为 `body too short` 并关闭连接。
- `len` 不得超过该传输的上限：TCP 为 2000；QUIC 为 4500 或 2000（取决于具体路径）。超过即 `body too long`。
- 写侧按 `len = 16 + payload_len` 回填；读侧不做粘包假设，长度不足则继续读。
- TCP listener 在读取长度帧前用 `poll_peek` 检查前 4 字节：为 `TLT1` 时按带内 TCP 反射探测处理（`TLT1` + 16 字节 nonce，共 20 字节），记录来源地址后以 FIN 关闭；半包/超时或非 `TLT1` 均不消费字节，直通正常隧道协议（§6.3 `ReflectProbe`）。

### 3.2 UDP 隧道帧

UDP 上先有会话层（Syn/Sack/Data/Fin），再有隧道负载：

| 偏移 | 长度 | 字段 | 说明 |
|---|---|---|---|
| 0 | 4 | `conn_id` (u32 LE) | 会话标识；打洞/定向包语义见下 |
| 4 | 1 | `msg_type` (u8) | 见下表 |
| 5 | 1 | `padding` | 保留，置 0 |
| 6 | 2 | `len` (u16 LE) | body 长度 |
| 8 | `len` | body | `Data` 时为 `PeerManagerHeader` + payload |

`msg_type`（[packet/mod.rs](../talen/kernel/core/src/packet/mod.rs)）：

| 值 | 名称 | body | 语义 |
|---|---|---|---|
| 0 | Invalid | — | 非法 |
| 1 | Syn | 8 字节随机 `magic` (u64 LE) | 建链请求 |
| 2 | Sack | 8 字节 `magic` (u64 LE) | 建链确认 |
| 3 | Data | 隧道负载 | 数据/控制包 |
| 4 | Fin | — | 关闭会话 |
| 5 | HolePunch | 16 字节随机内容 | 打洞探测包，`conn_id` 为 transaction id |
| 6 | V4HolePunch | `[u8;4] ip + u16 port`（6 字节） | 仅接受回环来源；请求本机向该地址发打洞包 |
| 7 | V6HolePunch | `[u8;16] ip + u16 port + [u8;16] src + u32 ifindex`（40 字节） | 同上，IPv6 版本；`conn_id` 为对端端口 |

补充规则：

- `Syn`/`Sack` 的 `magic` 必须成对一致，用于确认“对端确实收到并回了这个会话”。
- 打洞包（5）必须是 16 字节体，长度不符即丢；`conn_id` 用于匹配发起方事务。
- V4/V6 重定向包只从回环接口接受，避免被远端当作“打洞放大器”。
- 无隧道头的裸 UDP 报文若为 `TLP1` + 16 字节 nonce（共 20 字节），按带内反射探测处理：
  listener 只记录已登记 nonce 的来源地址、绝不回包；未登记或格式不符直接丢弃（§6.3 `ReflectProbe`）。
- 无隧道头的裸 UDP 报文若以 `TLD1` 开头且总长为 45 字节，按带内直连检查包处理：
  `magic(4) | kind(1: 1=Probe, 2=Reply) | target attempt_id(4) + target token(16) | source attempt_id(4) + source token(16)`。
  候选检查 socket 仅对携带本机存活 attempt 凭证且 `source` 与已绑定对端凭证一致的包回 Reply；
  Reply 携带的源地址即对端验证地址（可为 peer-reflexive）。其余一律静默丢弃，不分配状态（§6.3 `ExchangeDirectCandidates`）。

### 3.3 WebSocket / WireGuard / Ring / Host 隧道

- WS/WSS：每个 `ZCPacket` 作为一条 WebSocket 二进制消息发送，不再套 4 字节长度头；消息边界即包边界。
- WireGuard 隧道头为 20 字节 IPv4 头（`WGTunnelHeader`），其后同样是 `PeerManagerHeader` + payload。
- Ring 隧道（进程内）无线上格式，仅在同一进程内传递 `ZCPacket`，不参与互通性承诺。
- Host 隧道（宿主自带传输）每次接收产生一个完整 `DummyTunnel` 负载，不额外分帧。

### 3.4 FEC 独立帧（UDP，可选）

UDP FEC 不新增传输头，而是复用 `PeerManagerHeader` 的 **byte 8** 作为判别字节：

```text
plain  : byte8 = packet_type，取值 0..=63
source : byte8 = 0x40
repair : byte8 = 0x80 | count
```

布局（`tunnel_payload()` 起点，即 PeerManagerHeader 位置）：

| 帧 | 布局 |
|---|---|
| Source | `id: u64 LE` + `kind: u8 (0x40)` + 原始 peer 包（`PeerManagerHeader`+payload） |
| Repair | `first: u64 LE` + `kind: u8 (0x80\|count)` + `reserved: u8 (0)` + `repair_index: u32 LE` + symbol |

约束（[fec/wire.rs](../talen/kernel/core/src/peers/conn/fec/wire.rs)）：

- `count` 取值 `1..=20`（`WINDOW = 20`），`first + count` 不得溢出。
- source 的 `id` 不得为 `u64::MAX`。
- symbol 为 `u16 LE 原始长度` + peer 包；原始长度描述的是**压缩/加密前**的负载长度。
- 只有 `Data/KcpSrc/KcpDst/QuicSrc/QuicDst` 参与 FEC；控制包不参与。
- 判别不以协商状态为条件：FEC 帧可能先于握手完成到达，普通包也可能在启用后到达。

---

## 4. 对等包层

### 4.1 PeerManagerHeader（16 字节）

| 偏移 | 长度 | 字段 | 说明 |
|---|---|---|---|
| 0 | 4 | `from_peer_id` (u32 LE) | 源 peer id |
| 4 | 4 | `to_peer_id` (u32 LE) | 目的 peer id；0 表示“本连接对端”或未指定 |
| 8 | 1 | `packet_type` (u8) | 见 §4.2 |
| 9 | 1 | `flags` (u8) | 见 §4.3 |
| 10 | 1 | `forward_counter` (u8) | 转发计数，新建包置 1，用于环路/跳数控制 |
| 11 | 1 | `reserved` | 通常为 0；liveness 标记时携带 token |
| 12 | 4 | `len` (u32 LE) | payload 长度（不含 16 字节头） |

### 4.2 PacketType

| 值 | 名称 | 方向 | 用途 |
|---|---|---|---|
| 0 | Invalid | — | 非法 |
| 1 | Data | 双向 | TUN 数据（IP 包） |
| 2 | HandShake | 双向 | 兼容握手（§5.1） |
| 3 | RoutePacket | — | 已废弃 |
| 4 | Ping | 双向 | 心跳请求，4 字节 seq（§5.4） |
| 5 | Pong | 双向 | 心跳应答，回显 seq |
| 6 | TaRpc | — | 已废弃 |
| 7 | Route | — | 已废弃 |
| 8 | RpcReq | 双向 | 对等 RPC 请求（§6） |
| 9 | RpcResp | 双向 | 对等 RPC 响应 |
| 10 | ForeignNetworkPacket | 双向 | 跨网封装（§4.4） |
| 11 / 12 | KcpSrc / KcpDst | 双向 | KCP 代理流，源/目的方向 |
| 13–15, 20 / 21 | （保留） | — | 原 Noise / 中继握手，已随 secure_mode 栈删除，编号不得复用 |
| 16 / 17 | QuicSrc / QuicDst | 双向 | QUIC 代理流 |
| 18 / 19 | DataWithKcpSrcModified / DataWithQuicSrcModified | 内部 | 数据包 + 源地址已改写标记，不上线到非代理对端 |
| 22 / 23 / 24 | CardAuthChallenge / CardAuthResponse / CardAuthResult | 双向 | 接入卡认证（§5.2） |

约束：普通包类型必须 `< 64`；`byte 8` 的高两位被 FEC 占用。新增类型不得跨入该区间。

### 4.3 flags 位

| 位 | 名称 | 语义 |
|---|---|---|
| 0x01 | ENCRYPTED | 负载已加密，尾部带 AEAD tail |
| 0x02 | LATENCY_FIRST | 该包按低延迟路由选择 |
| 0x04 | EXIT_NODE | 出口节点标记 |
| 0x08 | NO_PROXY | 不做代理/子网转发 |
| 0x10 | COMPRESSED | 负载已压缩，尾部带 1 字节算法标记 |
| 0x20 | LIVENESS_PROBE | 探活请求，`reserved` 为 token |
| 0x40 | NOT_SEND_TO_TUN | 不写入本机 TUN |
| 0x80 | LIVENESS_ECHO | 探活回声，`reserved` 为 token |

`0x20/0x80` 当前仍由 liveness 探活使用（需双方声明 `liveness-echo-v1`）；标记在进入普通处理前清除。复用前必须同步本表与实现。

### 4.4 跨网封装（ForeignNetworkPacket）

当包要进入“另一个 network_name”的节点集合时，外层再套一个头：

| 偏移 | 长度 | 字段 |
|---|---|---|
| 0 | 2 | `header_len` (u16 LE)，= 10 + network_name 长度 |
| 2 | 4 | `dst_peer_id` (u32 LE) |
| 6 | 2 | `network_name_offset` (u16 LE)，当前固定 10 |
| 8 | 2 | `network_name_len` (u16 LE) |
| 10 | n | `network_name`（UTF-8，无 NUL） |
| 10+n | — | 内层：`PeerManagerHeader` + payload |

规则：

- 外层 `packet_type = 10`，外层头不加密；内层可能已带 `ENCRYPTED` 标记。
- 外层 `from_peer_id/to_peer_id` 是“跨网网关视角”的 peer id，需要重写。
- 拆包时按 `header_len` 截断，得到内层完整 peer 包后再走正常处理路径。

### 4.5 压缩

`COMPRESSED` 置位时，payload 尾部追加 1 字节算法标记：

| 值 | 算法 |
|---|---|
| 0 | 未压缩（不出现该标记） |
| 1 | Zstd 默认级别 |
| 2 | LZO |

只有“压缩后长度 + 1 字节不超过原负载长度”才真正压缩，否则保留原文；解码端读尾部 1 字节，未知值视为错误。
压缩先于加密执行，因此线序为 `[压缩后密文][tag 16][nonce 12]`，标志位在包头里。

---

## 5. 连接建立与对等会话

### 5.1 基础握手

双方各发一个 `HandShake` 包，payload 为 `peer_rpc.HandshakeRequest`：

| 字段 | 说明 |
|---|---|
| `magic` | 固定 `0xd1e1a5e1` |
| `my_peer_id` | 发起方自身 peer id |
| `version` | 固定 `1` |
| `features` | 能力字符串列表；本仓固定声明 `talen-e2e-v1`、`access-card-v1`、`liveness-echo-v1`，启用 FEC 时另附 FEC 能力串 |
| `network_name` | 本网络名；回包在不匹配时用 `fg-<对端声明的名字>`，避免泄露真实网络名 |
| `network_secret_digest` | 32 字节；仅在“网络身份一致”时填真实摘要，否则全零 |
| `card_auth_required` | 可选；发送方将在基础握手后要求对端完成接入卡认证（按连接角色取 `require_card` / `verify_card_on_outbound`，§5.2） |
| `e2e_required` | 可选；发送方声明本端要求 E2E 数据面会话（§5.6） |

流程：

1. 主动方发送 `HandShake`（`to_peer_id = 0`），并在 5 秒内循环等待对端 `HandShake`。
2. 被动方收到首包后先做接入判定（分配 peer id、校验 network），再回一个 `HandShake`。
3. 双方以“对端包里的 peer id”作为该连接的对端标识；若与本机 peer id 相同则报 `peer id conflict`。
4. 超时 5 秒未完成即握手失败。
5. 握手通过后按 §5.3 顺序完成直连准入。

### 5.2 接入卡认证（access card）

每个节点可独立签发准入卡；要求验卡的一方在基础握手后、`PeerMap` 注册前验证对端出示的卡，
不依赖 `network_secret`，也不通过 OSPF 传播卡状态（设计见 [access-cards-plan.md](access-cards-plan.md)）。

- 能力串 `access-card-v1`；动态需求位为 §5.1 的 `card_auth_required`（不是能力）。本端或对端任一方要求时执行；双方可同时发起，全双工收发。attached ring 连接豁免。
- 三种包的 payload 为 protobuf（PacketType 22 / 23 / 24）：

| 包 | 消息 | 字段 |
|---|---|---|
| 22 `CardAuthChallenge` | `CardAuthChallengePb` | `issuer_id`（16B UUID）、`challenge`（32B 随机数） |
| 23 `CardAuthResponse` | `CardAuthResponsePb` | `card_id`（空表示无匹配出站卡）、`proof`（32B）、`challenge_echo`（回显所应答的 challenge） |
| 24 `CardAuthResult` | `CardAuthResultPb` | `ok`、`reason`、`retryable` |

- proof 计算：

```text
LP(x) = u32_be(byte_len(x)) || x
context = LP("talen-card-auth-v1") || LP(network_name) || LP(issuer_id)
        || LP(holder_peer_id BE u32) || LP(issuer_peer_id BE u32)
        || LP(card_id) || challenge          // challenge 固定 32B，不加长度前缀
proof = HMAC-SHA256(card_secret, context)
```

- 验卡方检查：`card_id` 由本节点签发、状态 `active` 且未过期、challenge 属于本连接且未使用未超时、proof 恒定时间比较通过。失败且 `retryable=true` 时换发新 challenge（旧 challenge 作废）；单 challenge TTL 5 秒、整阶段 10 秒、每方向最多 3 次，超限或不可重试即关闭连接。
- 失败原因码：`no_card`、`card_unknown`、`card_revoked`、`card_expired`、`invalid_proof`、`issuer_mismatch`、`challenge_invalid`、`timeout`、`unsupported_peer`、`malformed`、`too_many_attempts`。
- 通过后验卡连接登记 `card_id → (peer_id, conn_id)` 绑定；撤销或到期会关闭绑定连接。卡库与签发/导入/撤销命令由内核 `easytier-cli access-card` 管理，产品 `tl` / `tlm` 不暴露该命令。

### 5.3 直连准入顺序

1. 基础握手完成，校验 network identity（`network_name` / `network_secret_digest`）与 peer id 冲突。
2. E2E 直连准入：本地 `[e2e] require = true` 且对端握手未声明 `talen-e2e-v1` → 拒绝连接（attached ring 豁免）。
3. 接入卡认证（§5.2，attached ring 豁免）；未通过不注册。
4. 注册进 `PeerMap`，之后才参与 OSPF 路由与数据面。

### 5.4 心跳（Ping/Pong）

| 包 | payload | 语义 |
|---|---|---|
| `Ping` | `seq: u32 LE`（4 字节） | 心跳请求 |
| `Pong` | 回显同一 `seq` | 心跳应答 |

- 单次等待 2 秒；连续 5 次失败且失败窗口达到 30 秒才判定连接不可用。
- 心跳包走独立高优先级队列，不受数据队列拥塞影响。
- 间隔随吞吐自适应并带退避；`LIVENESS_PROBE/ECHO` 是心跳的补充探活（位见 §4.3，`reserved` 携带 token），可让对端不回 `Pong` 而用回声位回应；双方未声明 `liveness-echo-v1` 时不使用。

### 5.5 中继转发

中继不单独握手，也不建立逐跳会话：发送端按路由解析下一跳，由 `relay_peer_map` 逐跳转发。
E2E 会话在源与目的端之间生效，中继只见密文且不解密/不改写载荷；未启用 E2E 时包只受网络密钥加密（§5.6）。

### 5.6 数据加密

**网络密钥加密（基线路径）**

- 密钥由 `network_secret` 直接派生：`key_128 = DefaultHasher(secret)` 迭代生成 16B；`key_256 = DefaultHasher(secret || "easytier-256bit-key")` 迭代生成 32B；具体算法见 [encrypt/mod.rs](../talen/kernel/core/src/tunnel/encrypt/mod.rs) 的 `derive_key_128/256`。
- 算法：产品默认后端 `ring-crypto`，AES-256-GCM 为默认算法，AES-128-GCM 可选；ChaCha20 等为编译特性。整网成员共享同一密钥。
- 加密后包布局（`payload` 区域）：

```text
[密文][tag 16][nonce 12]
```

- `ENCRYPTED` 位标记是否已加密；压缩先于加密，线序为 `[压缩后密文][tag 16][nonce 12]`。
- legacy nonce 为 12 字节：每个加密器实例随机生成 8 字节前缀 + 32 位计数器；计数回绕时改写前缀，线格式不变。
- 中继、同网成员均可解密该层（网络级密钥），不提供端点隔离。

**端到端加密（`[e2e] require = true`，可选）**

- 仅保护数据类包（`Data(1)`、`KcpSrc/Dst(11/12)`、`QuicSrc/Dst(16/17)`、`18/19`）；控制面（握手、心跳、接入卡、路由、RPC）走原路径，协商本身依赖 network-key 加密的 RPC 传输。
- 声明与传播：能力串 `talen-e2e-v1` 无条件声明；`HandshakeRequest.e2e_required` 与 `PeerFeatureFlag.require_e2e = 13` 传播动态策略。`must_e2e(peer) = local.require || advertised_require`；直连时声明节点拒绝无能力串的对端。
- 会话协商：`peer_rpc.E2eSessionRpc.Negotiate`，1 个 RTT。`auth_key = HMAC-SHA256(network_secret, "talen-e2e-auth-v1")`；请求 proof 用 `"talen-e2e-req-v2"` 覆盖请求前缀，应答 proof 用 `"talen-e2e-resp-v2"` 覆盖完整 transcript（域标签、`network_name`、双方 peer id、双方临时公钥/nonce、`session_id`、`generation`、双方 `e2e_required`、算法列表与所选算法）。先验 proof 再生成临时 X25519 密钥。
- 密钥派生：`shared = X25519(临时私钥, 对端临时公钥)`（拒绝全零/低阶点）；`root_key = HKDF-SHA256(salt=SHA-256(transcript), ikm=shared, info="talen-e2e-session-v1")`；会话内每方向每个 epoch 的流量密钥沿用 `HKDF-SHA256(salt=0^32, ikm=root_key, info="et-traffic" || epoch(BE u32) || dir(u8))`，`dir=0` 为 `AToB`（发起方→应答方）、`1` 为反向。临时私钥、`shared`、`root_key` 用后 `zeroize`。
- 算法：`aes-256-gcm`（默认、优先）与 `aes-128-gcm`，由应答方从发起方列表中选第一个可用项；无交集失败，不降级。
- 数据面线格式：

```text
plaintext_payload
  || inner_meta(14B: from_peer_id u32 | to_peer_id u32 | packet_type u8 | immutable_flags u8 | session_generation u32)
  -> SecureDatagramSession AEAD 封装（尾部追加 tag 16B + nonce 12B）
  || suffix_magic(8B "TE2Ev1\0\0")
```

- 相对 plaintext 共增 50 字节（`inner_meta` 14 + AEAD tail 28 + magic 8）；`hdr.len` 保持原 payload 长度语义不变。`immutable_flags = outer_flags & (EXIT_NODE|NO_PROXY|COMPRESSED|NOT_SEND_TO_TUN)`，解密后逐字段比对 `inner_meta`，不一致即丢。
- 强制点：`must_e2e=true` 时发送侧无 Active 会话即丢弃（不回退 legacy），接收侧只接受 E2E 包，禁止进入 network-key 解密分支；`must_e2e=false` 时带 magic 且有会话走 E2E 解密，失败直接丢弃。本机回环与 attached ring 豁免；foreign 上下文不协商、不携带 `require_e2e`。
- 重放保护：每方向 256 位滑动窗口，保留当前与前一个 epoch，只接受领先不超过 3 个 epoch 的包；发送满 1,000,000 包或 10 分钟轮换 epoch；空闲 30 秒的接收槽位回收。legacy 会话连续 10 次解密失败会作废；E2E 会话不因解密失败自动失效，仅丢弃并计数。
- 生命周期（默认）：`session_max_lifetime_sec = 3600`，到期前剩余 10%（最多 5 分钟）预协商 `generation+1`；旧会话保留 `rekey_grace_sec = 30` 秒宽限；协商期间受保护 Data 进有界首包队列（16 包 / 64KB / 2s）。重试复用同一 `(session_id, generation)`，应答方幂等重发同一应答；并发发起时 `peer_id` 较小者胜出。

---

## 6. 对等 RPC（Peer RPC）

`RpcReq`/`RpcResp` 的 payload 是 `common.RpcPacket`：

| 字段 | 类型 | 说明 |
|---|---|---|
| `from_peer` | u32 | 源 peer id |
| `to_peer` | u32 | 目的 peer id |
| `transaction_id` | i64 | 请求/响应配对 |
| `descriptor` | `RpcDescriptor` | 仅首片携带 |
| `body` | bytes | 该片的负载（序列化后的请求/响应消息） |
| `is_request` | bool | 请求或响应 |
| `total_pieces` | u32 | 总片数；`0` 且 `piece_idx=0` 表示未分片 |
| `piece_idx` | u32 | 片序号，从 0 开始 |
| `trace_id` | i32 | 调用链跟踪 |
| `compression_info` | `RpcCompressionInfo` | 仅首片携带 |

`RpcDescriptor` 寻址三元组 + 方法序号：

```text
domain_name  实例/网络作用域（对等 RPC 通常为 network_name，管理面为 ""）
proto_name   protobuf package（如 "api.instance"）
service_name 生成后的服务名（如 "PeerManageRpcService"）
method_index u8 范围的方法序号
```

### 6.1 分片与压缩

- UDP 预算：编码后的 `RpcPacket` 不超过 `1300 - 隧道开销`，其余传输按同规则切分，便于统一实现。
- 首片携带 `descriptor` 与 `compression_info`；后续片只在“未压缩”时重复携带 `descriptor`。
- `total_pieces` 上限 32768；`piece_idx >= total_pieces` 或首片缺 `descriptor` 判为 `MalformatRpcPacket`。
- 压缩协商：请求方在 `compression_info.algo` 声明希望使用的算法，接收方在响应里用 `accepted_algo` 回应；
  压缩后不变小则回退 `None`。当前实现默认接受 Zstd（编译启用时），否则 `None`。

### 6.2 错误模型

响应里的 `error.Error` 是 oneof，共 8 种：

| 分支 | 含义 |
|---|---|
| `other_error` | 未分类错误文本 |
| `invalid_method_index` | 方法序号越界 |
| `invalid_service` | 服务未注册 |
| `prost_decode_error` / `prost_encode_error` | 编解码失败 |
| `execute_error` | 处理函数返回错误 |
| `malformat_rpc_packet` | 包结构不合法（分片、descriptor） |
| `timeout` | 处理超时 |

### 6.3 对等 RPC 服务清单

| 服务（proto） | 方法 | 用途 |
|---|---|---|
| `peer_rpc.OspfRouteRpc` | `SyncRouteInfo` | 路由/拓扑同步（§6.4） |
| `peer_rpc.UdpHolePunchRpc` | `ReflectProbe`、`ExchangeDirectCandidates`、`ReportReflectProbeFailure` | 带内反射观测、UDP 直连候选交换与检查凭证下发、反射点健康反馈（[inband-direct-design.md](inband-direct-design.md)） |
| `peer_rpc.TcpHolePunchRpc` | `ExchangeDirectCandidates` | TCP 直连候选交换（固定发起方与握手角色；method index 1，旧 `ExchangeMappedAddr` 已删除） |
| `peer_rpc.PeerCenterRpc` | `ReportPeers`、`GetGlobalPeerMap` | 上报直连邻居与延迟、拉取全局邻居图（带 digest 增量） |
| `peer_rpc.PeerEndpointObservationRpc` | `GetObservedEndpoint` | 返回调用方本机在其直连链路上被观测到的可达 IPv4 端点，供反射点学习自身公网地址 |
| `peer_rpc.PublicIpv6AddrRpc` | `AcquireLease`、`RenewLease`、`ReleaseLease`、`GetLease` | 公网 IPv6 前缀租约 |
| `peer_rpc.E2eSessionRpc` | `Negotiate` | 端到端加密会话协商（§5.6） |
| `magic_dns.MagicDnsServerRpc` | `Handshake`、`Heartbeat`、`UpdateDnsRecord`、`GetDnsRecord` | Magic DNS 记录同步 |

旧版打洞信令（`DirectConnectorRpc`、`SelectPunchListener`、`SendPunchPacket*`）已随 P2P Phase 3 清理删除，编号不复用。

打洞与反射 RPC 的关键语义：

- `ReflectProbe`：请求携带 16 字节随机 `nonce`、`timeout_ms`（服务端夹取 200–5000ms）、`reflector_endpoint_ipv4s`（调用方已拨通的反射点端点，供反射点学习自身可达地址）与 `observe_tcp`；服务端按认证调用方 `src_peer_id` 登记有界观测表（上限 256 条），返回本机 `udp_listeners`/`interface_ipv4s`/`tcp_listeners`、仅本人可读的已观测源地址，以及 `udp_probe_degraded`/`unstable_reason`。UDP 探测包为 `TLP1` + nonce（20 字节），listener 只记录已登记 nonce 的来源地址、绝不回包；无认证 STUN responder 已停用（`flags.legacy_stun_responder` 仅保留字段，配置规范化强制为 `false`）。服务端仅在 `[p2p] mode` 启用反射角色时响应（UDP 需 `udp://` listener，TCP 需 `tcp://` listener），否则 `RemoteRejected`；`observe_tcp = true` 使用独立 TCP 反射表（不污染 UDP claim 表），探测包为 `TLT1` + 16 字节 nonce（共 20 字节，见 §3.1），无 TCP 反射服务时返回空 `tcp_listeners`。候选来自同网络内声明 `PeerFeatureFlag.inband_reflector`（UDP）或 `inband_tcp_reflector`（TCP）的成员，不要求直连，公网成员优先。`ExchangeDirectCandidates` 等直连入站方法在 `inband_direct_enabled()` 为 false 时一律拒绝（`in-band direct disabled`）。
- `ReportReflectProbeFailure`（method index 9）：调用方上报已登记但未观测到探测包；反射点只对匹配本调用方、未观测 claim 的 `nonce` 计 1 次失败，60s 内累计 3 次有效上报后临时置 `PeerFeatureFlag.inband_reflector_degraded`，并返回当前健康视图。
- `ExchangeDirectCandidates`（`UdpHolePunchRpc` method index 7）：请求/响应均为 `{ uint32 attempt_id; bytes token(16); repeated DirectCandidate candidates }`；`DirectCandidate { Kind kind(0=HOST,1=MAPPED,2=REFLECTED); common.SocketAddr addr; uint32 priority; optional uint32 source_peer_id }`。服务端校验 `token` 必须 16 字节且调用方有认证 `src_peer_id`，主动节点只接受 peer id 更小的对端（固定发起方）且已直连时拒绝；绑定候选检查 socket 后返回本端候选与凭证，同时并行向请求方候选发 `TLD1` 探测；候选经过滤（端口非 0、非未指定/回环/组播/链路本地、剔除本机虚拟网段地址）按 `priority` 排序、按地址去重并截断至 8 条。RPC 超时 5000 ms。
- `TcpHolePunchRpc.ExchangeDirectCandidates`（method index 1）：复用同一组请求/响应消息做 TCP 直连候选交换；同样固定低 peer id 为发起方、握手角色由 peer id 决定（低 id = server），要求本端启用 `tcp_method` 且对端未直连，否则 `RemoteRejected`。
- `PeerEndpointObservationRpc.GetObservedEndpoint`：每个节点无条件注册的只读 RPC；只返回调用方自身在应答方视角下的可达 IPv4 端点（直连拨号端点或连接源地址），反射点在 NAT/EIP/端口转发后可据此学习自身公网地址。

### 6.4 路由同步（SyncRouteInfo）

请求：

| 字段 | 说明 |
|---|---|
| `my_peer_id` / `my_session_id` | 发送方标识与本次会话号 |
| `is_initiator` | 是否主动发起方（回包需 echo） |
| `peer_infos` | `RoutePeerInfo` 列表，每个条目含 `peer_id`、`inst_id`、`cost`、`ipv4_addr`、`proxy_cidrs`、`hostname`、`udp_nat_type` / `tcp_nat_type`、`version`、`easytier_version`、`feature_flag`、`peer_route_id`、`network_length`、`quic_port`（已弃用）、`ipv6_addr`、`groups`、`ipv6_public_addr_prefix` / `ipv6_public_addr_lease`；18/19 及其旧字段名已 `reserved` |
| `conn_info` (oneof) | `conn_bitmap`（位图压缩的邻居集合）或 `conn_peer_list`（显式列表，旧对端兼容） |
| `foreign_network_infos` | 本节点已知的跨网条目（key=peer_id+network_name，value 含 foreign_peer_ids、secret digest、本网 peer id） |

响应：

| 字段 | 说明 |
|---|---|
| `is_initiator` / `session_id` | echo 请求值 |
| `error` | `DuplicatePeerId` / `Stopped` 时终止同步 |
| `missing_peer_ids` | 拓扑中被引用但本端缺失的节点 |
| `missing_conn_peer_ids` | 缺失邻接信息的节点 |

规则：

- 稳态下 `missing_*` 为空；非空表示对端需要补齐，按缺失集合追加同步。
- `RoutePeerInfo.version` 用于丢弃过期条目；`peer_route_id` 用于区分同一 peer 的不同代际。
- 中继转发路由信息时，只允许修改凭据过滤规则允许的字段，其余字段（含未知字段）原样保留
  （[route_peer_wire.rs](../talen/kernel/core/src/peers/route/route_peer_wire.rs)）。

---

## 7. 管理面

### 7.1 传输与寻址

- 管理面复用第 1、2 章的隧道与 RPC 帧，监听地址由 `--rpc-portal` 指定（如 `tcp://127.0.0.1:15888`）。
- `tcp://` 监听要求具体端口并登记“受保护端口”，避免同进程其他实例重复绑定。
- 可配置 CIDR 白名单（`--rpc-portal-whitelist`）；本地非 IP 传输不套用该白名单。
- 进程只有一个管理入口；实例与实例管理器不依赖管理面的返回投影。

### 7.2 服务分组

| 服务名（JSON 呈现） | 定义 | 职责 |
|---|---|---|
| `api.instance.PeerManageRpcService` | [api_instance.proto](../talen/kernel/proto/proto/api_instance.proto) | 对端、路由、节点信息、跨网列表、公网 IPv6 列表 |
| `api.instance.PeerCenterManageRpcService` | 同上 | peer center 视图 |
| `api.instance.ConnectorManageRpcService` | 同上 | 连接器状态 |
| `api.instance.MappedListenerManageRpcService` | 同上 | 映射后的监听地址 |
| `api.instance.VpnPortalRpcService` | 同上 | VPN Portal 客户端状态 |
| `api.instance.TcpProxyRpcService` | 同上 | TCP 代理会话表 |
| `api.instance.AclManageRpcService` | 同上 | ACL 统计与白名单 |
| `api.instance.PortForwardManageRpcService` | 同上 | 端口转发列表 |
| `api.instance.StatsRpcService` | 同上 | 指标快照 / Prometheus 文本 |
| `api.instance.AccessCardManageRpcService` | 同上 | 接入卡签发、列表、撤销、更新与出站卡导入/移除（§5.2） |
| `api.config.ConfigRpcService` | [api_config.proto](../talen/kernel/proto/proto/api_config.proto) | 配置补丁与读取 |
| `api.logger.LoggerRpcService` | [api_logger.proto](../talen/kernel/proto/proto/api_logger.proto) | 文件日志级别读写 |
| `api.manage.WebClientService` | [api_manage.proto](../talen/kernel/proto/proto/api_manage.proto) | 实例创建/保留/删除/采集/元信息 |

- protobuf 定义里的服务名不带 `Service` 后缀，生成代码与 JSON 呈现统一加 `Service`。
- 实例选择用 `api.instance.InstanceIdentifier`：`id`（`common.UUID`）或 `instance_selector.name`。
- JSON 呈现把 `service_name + method_name + domain + JSON payload` 映射到同一个服务实现，
  不引入第二套业务逻辑；`api.manage.WebClientService` 不经由该通用 JSON 通道暴露。

### 7.3 配置补丁语义

`api.config.InstanceConfigPatch` 的集合类字段用 `ConfigPatchAction` 表达增量：

| 值 | 语义 |
|---|---|
| `ADD` | 追加一项，已存在则视为幂等 |
| `REMOVE` | 删除指定项，不存在则无操作 |
| `CLEAR` | 清空该集合 |

- 手工路由三态：字段缺失 = 自动路由；存在且为空 = 不安装任何远端子网路由；存在且非空 = 显式路由。
- `enable_manual_routes` 与 `routes` 在同一子补丁内生效：`true` 保留空手工列表，`false` 恢复自动路由；
  缺省时保持旧 `RoutePatch` 行为（列表被清空即回到自动路由）。
- `dns` 补丁只写配置，不重建已在运行的 DNS 权威。
- 多字段补丁保持“有序局部提交”契约，不提供跨字段回滚。

### 7.4 心跳能力位

`web.HeartbeatRequest` 是控制器判断对端能力的方式，缺失字段按 `false` 处理：

| 字段 | 含义 |
|---|---|
| `support_config_source` | 支持配置来源标记 |
| `support_heartbeat_policy` | 支持控制器下发心跳间隔/超时 |
| `support_manual_routes_patch` | 支持显式手工路由补丁与“空列表”读回 |
| `support_dns_config_patch` | 支持 DNS 配置补丁（离线元信息不设该位） |

`HeartbeatResponse` 可回 `heartbeat_interval_ms` / `heartbeat_timeout_ms`；未回则用控制器默认值。

---

## 8. 产品本机查询通道（talen）

这是 talen 产品层自有协议，用于 `status` / `peers` / `routes` / `events` / `probe` / `trace_path`，不参与节点互通。

### 8.1 端点与生命周期

| 平台 | 端点 |
|---|---|
| Windows | 命名管道 `\\.\pipe\talen-<name>`，首个实例独占 |
| Unix | `$TMPDIR/talen-<name>.sock`，权限 `0600` |

- `<name>` 只允许字母、数字、`-`、`_`、`.`，拒绝路径分隔符。
- 服务端在每个连接上读一行、写一行；请求超时 5 秒，应答超时 5 秒。
- 空闲时不写磁盘；快照按需采集。

### 8.2 帧格式

```text
请求：一行 UTF-8 JSON + "\n"
响应：一行 UTF-8 JSON + "\n"
```

请求是带 `op` 标签的枚举（`snake_case`）：

```json
{"op":"status"}
{"op":"peers"}
{"op":"routes"}
{"op":"events"}
{"op":"probe","peer_id":42,"instance":"node-a"}
{"op":"trace_path","peer_id":42}
```

`probe` / `trace_path` 的 `instance` 可省略；省略时取第一个运行中的实例。指定名称但不存在时，`probe` 报错、`trace_path` 返回 `null`。`events` 没有 `instance` 参数，返回进程级事件环（所有实例，最新在前，容量 1024 条）。

响应统一信封：

```json
{"ok":true,"data": ...}
{"ok":false,"error":"..."}
```

### 8.3 响应数据

| op | `data` |
|---|---|
| `status` | `{pid, updated_unix, instances:[{instance_id, instance_name, peer_id, hostname, running, ipv4, peer_count, direct_peer_count, listeners, error?}]}`（`error` 仅在实例未运行时出现） |
| `peers` | `[{instance, peer_id, ipv4, hostname, cost, latency_ms, loss_rate, rx_bytes, tx_bytes, tunnel, p2p, nat, version, direct, next_hop}]`（`p2p` 为从能力位还原的自报角色，如 `direct(udp)`、`reflector`、`both(udp+tcp)`、`passive(udp)`、`legacy`；`nat` 仅保留兼容，不参与直连决策） |
| `routes` | `[{instance, peer_id, hostname, ipv4, next_hop_peer_id, cost, path_latency_ms, proxy_cidrs, version}]` |
| `events` | `[{seq, unix_ms, instance, instance_id, category, kind, summary, peer_id?, error?, detail?}]`（最新在前；`peer_id`/`error`/`detail` 按需省略） |
| `probe` | `{rtt_us}`（一次往返的微秒数） |
| `trace_path` | `[peer_id...]`（由近及远的跳数序列）或 `null`（不可达） |

语义约定：

- `peers` / `routes` 数组的**第一项固定是本机**：内核的路由表跳过 `my_peer_id`，所以这一行由节点自身快照拼出（`cost=0`、`next_hop`/`next_hop_peer_id` 指向自身），与 `easytier-cli` 的 `Local` 行对应。
- `status.peer_count` 取“路由表 ∪ 连接表”的并集，避免中继节点缺席；`direct_peer_count` 只统计一跳可达，两者都**不含**本机——所以它们比 `peers` 数组长度少 1。
- `peers[].cost` 为 `null` 表示“已连接但路由未通告”，与 `cost=0`（本机）区分；本机行的 `latency_ms`/`loss_rate`/`rx_bytes`/`tx_bytes` 恒为 0，表格层渲染为 `-`。
- `trace_path` 的路径由本机缓存的全局邻居图重建，转发顺序与内核 `gen_next_hop_map_with_least_hop` 一致；
  `probe` 的延迟是逐跳采样，由客户端决定采样次数与节奏。

---

## 9. 超时与资源上限汇总

| 项 | 值 | 位置 |
|---|---|---|
| 基础握手等待 | 5 s | peer_conn |
| 接入卡认证 | challenge 5 s / 整阶段 10 s / 每方向最多 3 次 | access_card_manager、peer_conn |
| 心跳等待 | 单次 2 s；连续 5 次失败且窗口达 30 s 断链 | peer_conn_ping |
| TCP 帧上限 | 2000 B | framed |
| UDP RPC 预算 | 1300 B（含隧道开销） | rpc/packet |
| RPC 分片上限 | 32768 片 | rpc/packet |
| 会话重放窗口 | 256 位，2 个 epoch；领先不超过 3 个 epoch | secure_datagram |
| epoch 轮换 | 1,000,000 包 或 10 min | secure_datagram |
| 接收槽位空闲回收 | 30 s | secure_datagram |
| 解密失败阈值 | 10 次（E2E 会话不因此失效） | secure_datagram |
| 带内反射 claim TTL / 上限 | 200–5000 ms（夹取）/ 256 条 | socket/udp/inband |
| 带内直连检查超时 / 探测间隔 | 5 s / 200 ms | connectivity/hole_punch/udp/direct |
| 带内直连 attempt 表 TTL / 上限 | 10 s / 8 条（每检查 socket） | socket/udp/direct |
| 带内直连候选上限 | 8 条/方向 | connectivity/hole_punch/udp/direct |
| 带内直连并发检查 socket | 32 | connectivity/hole_punch/udp/binding |
| `ReflectProbe` / `ExchangeDirectCandidates` RPC 超时 | 1500 ms / 5000 ms | connectivity/hole_punch/udp/rpc |
| TCP 直连检查 | attempt 5 s；connect 1 s；握手 2 s；并发 32（握手准入 4） | connectivity/hole_punch/tcp |
| E2E 会话生命周期 | 1 h（默认）；旧会话宽限 30 s；首包队列 16 包 / 64 KiB / 2 s | config/e2e |
| E2E 协商限速 | 全局 100 次/s；每 peer 应答缓存 8 条 | e2e/manager |
| 本机查询超时 | 请求 5 s / 应答 5 s | talen/ipc |

---

## 10. 兼容性与演进规则

### 10.1 不可破坏的线格式

1. `PeerManagerHeader` 的 16 字节布局与字段顺序。
2. `packet_type` 在 byte 8，普通类型必须 `< 64`；`0x40/0x80` 属于 FEC。
3. `flags` 已分配位不得改义；新语义使用新位或新包类型。
4. TCP 帧、UDP 隧道头的字段顺序与字节序。
5. 握手消息的字段号；已发布字段只能新增，不能换号或改类型。
6. AEAD 尾部顺序（tag 在前、nonce 在后）与两套 nonce 构造：legacy 为 8B 前缀 + 4B 计数器，E2E 为 `epoch(BE u32) || seq(BE u64)`。

### 10.2 protobuf 前向兼容

- 未知字段必须原样透传，尤其是路由信息在中继与凭据过滤路径上（`route_peer_wire`）。
- 新增可选字段时，缺失语义必须在文档与实现中同时写明（例如 `support_*` 能力位缺失即 `false`）。
- 不为已删除字段复用字段号；确需复用须同步给出迁移窗口。

### 10.3 能力协商

- 连接级：`HandshakeRequest.features`（`talen-e2e-v1`、`access-card-v1`、`liveness-echo-v1` 等）。
- 拓扑级：`common.PeerFeatureFlag`（是否公网服务器、是否接受 KCP/QUIC、是否可中继、是否要求 E2E `require_e2e`、是否支持带内直连 `support_inband_direct`、是否开启打洞 `inband_direct`、是否允许 TCP 打洞 `tcp_direct`、是否提供 UDP 反射服务 `inband_reflector`、是否提供 TCP 观测 `inband_tcp_reflector` 等；`flags.inband_direct` / `flags.inband_reflector` 为显式 opt-in 开关，默认 `false`）。
- 控制级：`HeartbeatRequest` 的 `support_*` 位。
- 新增能力必须“未声明即按最保守行为处理”，不允许“未声明却默认启用”。

### 10.4 版本号

- 握手 `magic = 0xd1e1a5e1`，`version = 1`。
- `RoutePeerInfo.easytier_version` 是字符串，仅用于展示与排障，不参与协议分支。

---

## 11. 变更流程

修改协议时按顺序完成：

1. 先改 `talen/kernel/proto/proto/*.proto` 并在本文对应章节更新字段表。
2. 补/改单元测试：包布局（`packet/mod.rs`）、FEC 判别（`fec/wire.rs`）、会话重放与轮换
   （`secure_datagram.rs`）、E2E 协商与封装（`e2e/`）、接入卡（`access_card_manager.rs`、`peers/tests.rs`）、
   RPC 分片（`rpc/packet.rs`）。
3. 运行校验：

```text
cargo fmt -p talen -- --check
cargo check -p talen-core -p talen-proto
cargo test -p talen-core --lib
```

4. 涉及多节点、TUN、命名空间或真实打洞的改动，在测试机补跑对应的 Docker 集成用例。
5. 破坏性改动必须在本文 §10 记录迁移窗口，并在 [core-architecture.md](core-architecture.md) 的兼容性约束处同步。
   改造项的兼容等级、旧版行为与回滚方式见 [protocol-review.md](protocol-review.md)。

---

## 12. 已知限制

- IPv4 分片与 IPv6 扩展头的地址翻译不受支持；ICMP 错误报文不回译（影响 PMTU 发现）。
- FEC 只对数据类包生效，控制包始终按普通包发送。
- legacy 网络密钥加密对同网成员与中继可见；需要端点隔离时须启用 `[e2e] require`。E2E 不防元数据（头部/包长/时序）与端点身份冒充。
- 管理面 JSON 通道不暴露 `api.manage.WebClientService`，实例生命周期操作需走 protobuf RPC 或产品层。
- 本文不覆盖 `docs/legacy/` 下的历史设计，也不承诺与已删除的上游 secure_mode 行为一致。
