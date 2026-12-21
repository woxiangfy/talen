# P1-3 UDP 代理路径分配/拷贝优化方案（审查稿）

> 状态：**Phase 1 已实施并通过分配探针复测 + Linux 端到端 A/B 实测（D8 门槛已过）**（2026-12-21）。日期 2026-12-21。
> 对应：`docs/kernel-resource-optimization.md` P1-3。本文自包含，可在不阅读其他文档的情况下单独审查；与 `docs/udp-proxy-path-optimization-plan.md` 为同一方案，**审查以本文为准**（原文件保留作过程记录）。
> 范围：`talen/kernel/core/src/gateway/proxy/`（`udp_proxy_engine.rs`、`udp_proxy_service.rs`、`udp_socket_runtime.rs`、`traits.rs` 及同模块测试替身）。

---

## 0. 审查导读（5 分钟）

**一句话**：UDP NAT 代理路径每包往返产生 **10 次堆分配 / 71.4 KB 分配 / 4 次 payload 拷贝**，其中 ~65.5 KB 是接收循环每收到一个响应包就新分配并清零一个 64 KB 缓冲。方案把往返压到 **3 次事件 / 1.42 KB**（Phase 1），可选 Phase 2 压到 **1 次 / 1.3 KB**。

**需要审查者拍板的 8 个点**（详见 §9，均有推荐项）：

| 编号 | 决策点 | 推荐 |
|---|---|---|
| D1 | 本轮落地范围（完整 Phase 1 / 最小子集） | 完整 Phase 1 |
| D2 | 接收缓冲常驻许可预算（8 MB 上限） | 128 许可（≤8 MB） |
| D3 | 响应返回类型 `UdpProxyResponsePackets` 枚举 vs 保留 `Vec` | 用枚举 |
| D4 | UDP 校验和实现策略 | 统一 `udp_checksum` helper + 位精确测试 |
| D5 | 请求方向 `UdpProxyRuntime` 去 `#[async_trait]` 是否纳入本轮 | 纳入（仅 2 个 impl） |
| D6 | 响应 sink 改同步 + 借用 `&[u8]` | 接受 |
| D7 | Phase 2 `VirtualUdpSocket` 去 `#[async_trait]` | 推迟到 Phase 1 实测之后 |
| D8 | 合并门槛是否要求 Linux 端到端实测 | 是（至少一轮小包 + 一轮分片） |

---

## 1. 背景与范围

### 1.1 现状调用链（1232 B payload 单包往返）

```
请求（peer → 目标 socket）
  PeerManagerCore pipeline
    → UdpProxyServiceFilter::try_process_packet_from_peer
    → UdpProxyService::handle_peer_packet            (udp_proxy_service.rs:127)
    → UdpProxyEngine::handle_peer_packet             (udp_proxy_engine.rs:192)
    → UdpProxyRuntime::send_udp_to_socket            (udp_proxy_engine.rs:149 接口 / service:151 调用)
    → UdpSocketProxyRuntime::send_udp_to_socket      (udp_socket_runtime.rs:541)
    → VirtualUdpSocket::send_to                      (udp_socket_runtime.rs:554)

响应（目标 socket → peer）
  每个 NAT entry 一个接收任务 start_receive_task   (udp_socket_runtime.rs:231)
    → UdpProxyResponseSink::handle_socket_response   (udp_socket_runtime.rs:319 → service:171)
    → UdpProxyEngine::handle_socket_response         (udp_proxy_engine.rs:300)
    → compose_udp_ipv4_response                      (udp_proxy_engine.rs:343)
    → response_tx.try_send（容量 1024）              (udp_proxy_service.rs:195)
    → 独立响应任务 send_msg_for_proxy                (udp_proxy_service.rs:56)
```

### 1.2 范围

- **包含**：`gateway/proxy/` 的 UDP NAT 代理请求/响应数据面（上链）。
- **不包含**：
  - `socket/udp/layer.rs`（UDP 会话/隧道层：`udp_session_layer_recv_task`、`classify_udp_datagram`、STUN 分支 clone 等）——另一条路径，不在本项范围，需单独评估；
  - 上游 peer 收包构包、下游 `send_msg_for_proxy`（隧道头转换/加密/队列）；
  - `PeerPacketFilter` 通用 pipeline 的 `#[async_trait]` 装箱；
  - NAT 表查找合并、`mark_active()` 锁（B7，留待 profile）。

---

## 2. 实测基线

### 2.1 方法（已执行，探针已移除，仓库干净）

- 在 `talen-core` 内临时挂计数 `#[global_allocator]`，统计 `alloc` / `alloc_zeroed` / `realloc` 的事件数、字节数，并逐次 trace 单次分配的字节尺寸；
- 四个探针：
  1. `handle_peer_packet` 稳态（entry 已存在）；
  2. `handle_socket_response`（1232 B → 1 片；4000 B → 4 片）；
  3. `UdpSocketProxyRuntime::send_udp_to_socket`（1232 B）；
  4. `start_receive_task` 接收循环（脚本 socket 连发 K 个 datagram + 空 sink）。
- 命令：`cargo test -p talen-core --features proxy-packet --lib alloc_probe -- --nocapture --test-threads=1`。debug 用于核对分配次数与尺寸（1 000 次逐点 trace 核对单分片结构），release 用于取耗时。
- 环境：Windows x86_64，release；`udp_response_ipv4_mtu` 默认 1280（`config/gateway.rs:78`），对应分片 payload MTU 1256。

### 2.2 请求方向（1232 B payload）

| # | 位置 | 成本 | 实测 |
|---|---|---|---|
| A1 | `udp_proxy_engine.rs:296` `Bytes::copy_from_slice(udp_packet.payload())` | 1 alloc + 1 copy | `handle_peer_packet` 稳态：1 event / 1232 B / 194 ns |
| A2 | `udp_proxy_service.rs:151` `send_udp_to_socket(...).await`；`UdpProxyRuntime` 标 `#[async_trait]` → 每次装箱 future | 1 alloc | 456 B（A2+A3 合计：`send_udp_to_socket` 2 events / 520 B / 166 ns） |
| A3 | `udp_socket_runtime.rs:554` `entry.socket.send_to(...).await`；`VirtualUdpSocket` 标 `#[async_trait]` → 装箱 future | 1 alloc | 64 B |
| A4 | `udp_proxy_engine.rs:265-292` `nat_table.entry()` + `mark_active()`（`Mutex<Instant>`） | 无 alloc，锁开销 | 本项不改（留待 profile） |

请求合计：**3 events / 1752 B / 1 次拷贝（1232 B）**。

### 2.3 响应方向（1232 B payload，1 片）

| # | 位置 | 成本 | 实测 |
|---|---|---|---|
| B1 | `udp_socket_runtime.rs:253` **循环体内** `let mut buffer = vec![0; 64 * 1024]` | 1 zeroed alloc + 64 KB memset / datagram | 65536 B；独立微测 **1776 ns**（alloc+zero+free） |
| B2 | `udp_socket_runtime.rs:322` `Bytes::copy_from_slice(&buffer[..length])` | 1 alloc + 1 copy | 1232 B |
| B3 | `udp_socket_runtime.rs:256` `recv_from` + `:319` `handle_socket_response`，两处 `#[async_trait]` 装箱 | 2 alloc | 2 × 64 B（接收循环合计 4 events / 66896 B） |
| B4 | `udp_proxy_engine.rs:354` `vec![0; 20 + 8 + payload.len()]` 临时缓冲 | 1 zeroed alloc | 1260 B |
| B5 | `udp_proxy_engine.rs:381` `ZCPacket::new_with_payload(buf)`（`packet/mod.rs:677`：另分配 36 + 1260、清零 36 B 头区、再拷 1260 B） | 1 alloc + 1 copy | 1296 B |
| B6 | `udp_proxy_engine.rs:369` `Vec::new()` + `push` | 1 alloc | 224 B |
| B7 | `udp_proxy_engine.rs:307-311` `nat_ids.get` + `nat_table.get` 两次 DashMap 查找 + `Arc::clone` | 无 alloc；2 次读锁 + 哈希 | 本项不改 |

`handle_socket_response` 稳态实测：

- 1232 B → 1 片：**3 events / 2780 B** = `[1260 zeroed, 1296 alloc, 224 alloc]`，**346 ns**；
- 4000 B → 4 片：**6 events / 8484 B** = `[4028 zeroed, 224, 1312, 1312, 1312, 296]`，**702 ns**。

接收循环每 datagram：**4 events / 66896 B**。注：release 测试里该探针显示 23 µs，是 `cfg(test)` 下 `foundation::time` 走 `wasi::time::timeout` 的 deadline 注册开销（生产环境为 `tokio::time::timeout`），不代表生产；按分项微测相加（zero 1776 ns + copy 45 ns + 2×box）真实开销约 **1.9 µs / 响应包**。

### 2.4 单包往返合计

| 方向 | 分配事件 | 分配字节 | payload 拷贝 |
|---|---|---|---|
| 请求 | 3 | 1 752 | 1（`Bytes` 副本 1232 B） |
| 响应 | 7 | 69 676 | 3（recv→Bytes 1232、Bytes→tmp 1232、tmp→ZCPacket 1260） |
| **合计** | **10** | **71 428** | **4** |

### 2.5 单项微测参照（独立优化二进制）

| 操作 | 耗时 |
|---|---|
| `vec![0u8; 65536]`（alloc+zero+free） | 1776 ns |
| `vec![0u8; 1260]` | 47 ns |
| `Vec::with_capacity(1296)`（raw alloc） | 32 ns |
| alloc + copy 1232 B | 45 ns |

**基线的解读**：瓶颈不是算法，而是四类小操作叠加——每响应包重分配 64 KB 零初始化缓冲（单项 ~1.8 µs）、同一 payload 被拷贝 3~4 次、`#[async_trait]` 每次调用 heap 装箱 future、临时 `Vec`/`Bytes` 中转。因此预期收益最有把握的是 B1（-1.8 µs/包），其余单次 30~200 ns 量级，主要价值是减少分配次数与字节数（对 malloc 竞争/缓存/RSS 更友好），而不是显著降低单核 CPU%。**总体 CPU% 收益以 Linux 端到端实测为准**（§7.4）。

---

## 3. 方案总览

| 编号 | 位置 | 做法 | 实测/推算收益（每往返） | 风险 | 依赖 |
|---|---|---|---|---|---|
| B1 | `udp_socket_runtime.rs` | 64 KB 接收缓冲移出 `loop` 复用 + 全局许可预算（推荐 128 个，≤8 MB） | −1 event / −65536 B / −1776 ns / 响应包 | 低 | 无 |
| B2 | `traits.rs`、`udp_socket_runtime.rs`、`udp_proxy_service.rs`、测试替身 | `UdpProxyResponseSink::handle_socket_response` 改同步、payload 改 `&[u8]` | −1 alloc / −1232 B / −1 copy / −64 B box | 低 | 无 |
| A1 | `udp_proxy_engine.rs`、`udp_proxy_service.rs` | `UdpProxyAction` 请求 payload 改为 `InPacket{offset,len} \| Owned(Bytes)`，Forward 消费 packet 后 `payload_bytes → advance → split_to → freeze` 零拷贝 | −1 alloc / −1232 B / −1 copy / 请求包 | 中（借用了 packet 内部 `BytesMut` 的所有权语义） | 需服务侧消费 packet |
| B4–B6 | `udp_proxy_engine.rs` | 响应每个分片直接构造最终 `ZCPacket`（去掉临时 `vec` + `new_with_payload` 二次拷贝），新增 `udp_checksum` helper，返回枚举替代 `Vec` | 1 片：−2 alloc / −1484 B；4 片：−4 events / −4252 B | 中高（校验和/分片字段需位精确） | 无 |
| A2 | `traits.rs`、`udp_socket_runtime.rs`、`udp_proxy_engine.rs` 测试 | `UdpProxyRuntime` 去 `#[async_trait]` 改 RPITIT（仅 2 个 impl） | −1 alloc / −456 B / 请求包 | 低 | 无 |
| Phase 2（可选） | `socket/udp/virtual_socket.rs` 等 | `VirtualUdpSocket` 去 `#[async_trait]` | 往返再 −2 events / −128 B | 中（23 个 impl / 20 个文件） | Phase 1 实测后决定 |

所有 Phase 1 改动限制在 `gateway/proxy/` 目录内；不触碰 `ip_reassembler.rs`（`compose_ipv4_packet` 仍供 ICMP 代理使用）。

---

## 4. Phase 1 分项设计

### 4.1 B1 接收缓冲复用（最大项）

文件：`udp_socket_runtime.rs::start_receive_task`（:231）。

- 把 `let mut buffer = vec![0; UDP_PROXY_RECEIVE_BUFFER_SIZE]` 从 `loop` 内移到 `loop` 外，每个接收任务只分配一次并复用；
- **不无条件常驻**：每条 NAT entry 一个 64 KB，entry TTL 180 s（`udp_proxy_engine.rs:153`），1 000 条就是 64 MB，而现状是瞬时分配，只在上次 `recv_from` 返回后才重新分配。加 `Arc<Semaphore>` 许可预算：
  - `UdpSocketProxyRuntime` 持 `Arc<Semaphore>`，许可数 `UDP_PROXY_RECEIVE_BUFFER_PERMITS = 128`（常驻上限 8 MB）；
  - 接收任务启动时 `try_acquire_owned()`：拿到 → 分配缓冲并持许可在循环外复用（`let _permit` 随任务存活，任务 abort/退出自动释放）；拿不到 → 回退现状（每轮 `vec![0; 64KB]`，行为与内存均不放大）。
- **不缩小缓冲**：UDP 对端回包可达 65507 B，`recv_from` 对超长数据报会静默截断，缩小尺寸会改变行为。当前常量 `UDP_PROXY_RECEIVE_BUFFER_SIZE = 64 * 1024`。
- 预期：每响应 datagram −1 zeroed alloc / −65536 B / −1776 ns；常驻内存 ≤ 8 MB（上限可调，见 D2）。

### 4.2 B2 响应 sink 改同步 + 借用 payload

现状（`traits.rs:43-50`）：

```rust
#[async_trait::async_trait]
pub(crate) trait UdpProxyResponseSink: Send + Sync {
    async fn handle_socket_response(&self, entry_id: UdpNatEntryId, src: SocketAddr, payload: Bytes);
}
```

改为：

```rust
pub(crate) trait UdpProxyResponseSink: Send + Sync {
    fn handle_socket_response(&self, entry_id: UdpNatEntryId, src: SocketAddr, payload: &[u8]);
}
```

- 唯一生产实现 `UdpProxyService`（`udp_proxy_service.rs:170`）内部本无 `await`（engine 调用 + `response_tx.try_send`），改同步无行为变化；且同步签名允许 sink 直接借用接收缓冲切片、无需跨 `await` 持有引用。
- 接收任务调用处：`if let Some(sink) = response_sink.upgrade() { sink.handle_socket_response(entry_id, source, &buffer[..length]); }`。
- 测试替身需同步改签名：`NoopResponseSink`（`udp_socket_runtime.rs:672`）、`RecordingResponseSink`（`:688`），以及 engine 测试里的调用（`:496`）。
- 收益：−1 alloc / −1232 B copy（B2）+ −1 次 64 B 装箱（B3 中 sink future）；`Weak<dyn UdpProxyResponseSink>` 的对象安全保留（trait 仍仅含对象安全方法）。

### 4.3 A1 请求 payload 零拷贝

现状 `UdpProxyAction` 的 Forward 分支携带 `payload: Bytes`，由 `udp_proxy_engine.rs:296` 的 `Bytes::copy_from_slice(udp_packet.payload())` 生成——虽然后续 `handle_peer_packet` 直接丢弃 `packet`，这次拷贝仍不可避免，因为 engine 只持有 `&ZCPacket`。

改为（仅 Forward 方向；`Pass`/`Drop` 不变）：

```rust
pub enum UdpProxyPayload {
    /// 非分片：相对 `packet.payload()`（IP 头起）的偏移与长度
    InPacket { offset: usize, len: usize },
    /// IP 分片重组：局部 Vec 必须持有（少见路径）
    Owned(Bytes),
}

// UdpProxyAction::ForwardToSocket { entry_id, dst, payload: UdpProxyPayload }
```

- engine：非分片路径 `offset = ipv4.header_len() as usize + smoltcp::wire::UDP_HEADER_LEN`（IPv4 可带选项，必须用 `ipv4.header_len()` 而非常量 20）、`len = udp_packet.payload().len()`；分片重组路径仍 `Owned(Bytes::copy_from_slice(udp_packet.payload()))`。
- 服务侧（`udp_proxy_service.rs:127`）Forward 分支改为消费 packet：
  ```rust
  let payload: Bytes = match payload {
      UdpProxyPayload::InPacket { offset, len } => {
          let mut buf = packet.payload_bytes(); // 消费 packet，inner 前进到 payload 起点
          buf.advance(offset);
          buf.split_to(len).freeze()             // 共享原 allocation，0 alloc / 0 copy
      }
      UdpProxyPayload::Owned(bytes) => bytes,
  };
  ```
  `Pass` 分支原样返回 `Some(packet)`，不消费；`Drop` 不变。
- **batch 守卫**：`payload_bytes()` 只取首个包的 inner，`ZCPacket` 可能带 batch 尾链（`batch_len() > 1`）。数据面 peer 包目前不 batch，加 `debug_assert_eq!(packet.batch_len(), 1)`；若 debug 断言放开或未来出现 batch，engine 侧直接返回 `Owned(Bytes::copy_from_slice(...))` 回退（也可以在服务侧判断 `batch_len() > 1` 时走拷贝）。
- 语义：Forward 分支现状返回 `None`（packet 被丢弃），消费 packet 不改变返回值。

### 4.4 B4–B6 响应直写 ZCPacket（`compose_udp_ipv4_response`）

现状三层中转：临时 `vec![0; 20+8+len]`（B4）→ 写 UDP 头/负载/校验和 → `compose_ipv4_packet` 对每个分片回调 `ZCPacket::new_with_payload(buf)`（B5，另分配 36+len、清零 36 B 头区、再拷一遍）→ `Vec<ZCPacket>`（B6）。

改为每个分片直接构造最终 `ZCPacket`：

1. **头部布局**：`payload_off = ZCPacketType::NIC.get_packet_offsets().payload_offset`（当前实现为 36，动态取、不硬编码）。每个分片分配 `BytesMut::with_capacity(payload_off + 20 + frag_len)`，`unsafe { set_len(...) }`，`inner[..payload_off].fill(0)`（与 `new_with_payload` 相同的「头区清零、payload 每字节显式写」约定，避免未初始化字节影响 `peer_manager_header()` 分类）。
2. **UDP 流**：`udp_len = 8 + payload.len()`；`udp_stream` = 8 B UDP 头 + payload。写入时按分片偏移取 `udp_stream[off..off+frag_len]` 直接拷进 `inner[payload_off + 20..]`。
3. **校验和**：先算 `checksum = udp_checksum(src_ip, dst_ip, src_port, dst_port, udp_len, payload)`，再把 16 位校验和写入 UDP 头的 offset 6..8；由于 `payload_mtu ≥ 8` 且为 8 的倍数，UDP 头 8 B 必在首片内。
   - `fill_checksum` / `verify_checksum` 以 smoltcp 语义为准（`smoltcp-0.14.0/src/wire/udp.rs:194-208`）：校验和字段置 0 后，对伪首部（src IP、dst IP、零、协议 17、UDP 长度）+ UDP 头 + payload 做 16 位大端反码求和、最后取反，结果为 0 时写 `0xFFFF`（奇数字节按高位补零）；
   - 测试必须覆盖长度 0/1/7/8/1232/1247/1248/1249/4000 与 smoltcp `UdpPacket::fill_checksum` 位精确对比、以及分片重组后 `UdpPacket::verify_checksum` 通过（见 §7.2）。
4. **分片规则原样保留**：
   - `payload_mtu = (mtu.saturating_sub(20)).max(8); payload_mtu -= payload_mtu % 8;`（默认 `mtu=1280` → 1256）；
   - `total_pieces = udp_len.div_ceil(payload_mtu)`（`udp_len` 作为 IP 负载长度 `payload_len` 传入原 `compose_ipv4_packet`）；`frag_len_i = min(payload_mtu, udp_len - off)`；
   - 每个分片写入的 IPv4 字段与 `compose_ipv4_packet`（`ip_reassembler.rs:189-233`）逐项一致：version=4、ihl=5、total_len=20+frag_len、ident=ip_id（同一响应所有分片同 id）、`total_pieces > 1` 时 `MF = (i != last)` 且 `frag_offset = off`、单片时 `DF=1, frag_offset=0`、dscp=0、ecn=0、hop_limit=32、src=src_v4、dst=nat_src_v4、next_header=UDP、最后 `fill_checksum()`。
   - 分片偏移：smoltcp 0.14 的 `Ipv4Packet::set_frag_offset(value)` 以**字节**为单位，内部写 `value >> 3`（`ipv4.rs:463-468`），故直接传字节偏移 `off` 即可；`off` 是 `payload_mtu` 的整数倍、必为 8 的倍数（`payload_mtu % 8 == 0`），与现状完全一致。
5. **封装与返回**：
   - `ZCPacket::new_from_buf(inner, ZCPacketType::NIC)` → `fill_peer_manager_hdr(entry.my_peer_id, entry.src_peer_id, PacketType::Data as u8)` → `mut_peer_manager_header().set_no_proxy(true)`，与现状一致；
   - 返回类型 `Vec<ZCPacket>` → `pub enum UdpProxyResponsePackets { Single(ZCPacket), Fragmented(Vec<ZCPacket>) }`，实现 `IntoIterator<Item = ZCPacket>`（供 `udp_proxy_service.rs:194` 的 `for mut packet in packets` 使用）；单片（默认 MTU 下 payload ≤ 1248 B）不再分配 224 B 的 `Vec`。
6. `compose_ipv4_packet`（`ip_reassembler.rs`）保留，供 `icmp_proxy_engine.rs` 使用，不动。

### 4.5 A2 `UdpProxyRuntime` 去 `#[async_trait]`

- 该 trait（`traits.rs:58-72`）只有泛型使用，无 `dyn` 调用：impl 仅 `UdpSocketProxyRuntime`（`udp_socket_runtime.rs:528`）与测试 `TestRuntime`（`udp_proxy_engine.rs:420`）。
- 方法改为 RPITIT：`fn send_udp_to_socket(&self, ...) -> impl Future<Output = Result<(), ProxyRuntimeError>> + Send;`（实现侧继续写 `async fn`）；edition 2024 会自动捕获 `&self` 与 `payload: Bytes` 等生命周期，无需手写 `+ '_`。
- 收益：−1 alloc（456 B）/ 请求包。

### 4.6 Phase 1 明确不做

- B7：`nat_ids`/`nat_table` 两次查找、`mark_active()` 的 `Mutex`、`ensure_socket_entry` 每次请求的 DashMap entry（需 profile 证据后再定）；
- `PeerPacketFilter::try_process_packet_from_peer` 的 `#[async_trait]` 装箱（通用 pipeline，非 proxy 专属）；
- `udp_response_ipv4_mtu` 之外的缓冲可配置化；
- 缩缓冲 / 调整 TTL / 改队列容量。

### 4.7 Phase 2（可选，跨 crate）

`VirtualUdpSocket`（`socket/udp/virtual_socket.rs`）去 `#[async_trait]` 改 RPITIT（`recv_from`/`send_to` 等热方法）。实测受影响面：**23 个 impl，分布在 20 个文件**（`talen-core` 19 文件 22 impl、`talen-native/src/socket/udp.rs` 1 个），无 `dyn VirtualUdpSocket` 使用者。收益仅为 proxy 往返再省 2 次 64 B 装箱（recv 循环 + send 路径）。建议等 Phase 1 实测收益出来后再决定是否值得。

---

## 5. 预期收益（1232 B、单分片往返，默认 MTU 1280）

> 下表「基线」为实测；「Phase 1 / Phase 2」为按分项删减推算的目标值，实施后须用同一探针复测确认。

| 指标 | 基线（实测） | Phase 1（推算目标） | +Phase 2（推算目标） |
|---|---|---|---|
| 分配事件 | 10 | 3（1×1296 ZCPacket + 2×64 装箱） | 1 |
| 分配字节 | 71 428 | 1 424 | 1 296 |
| payload 拷贝次数 | 4 | 1（仅 compose 拷入 UDP payload） | 1 |
| 响应接收循环 | ~1.9 µs/包 | ~0.06 µs/包（仅 `recv_from` 装箱） | ~0 |
| compose（1232 B 1 片） | 346 ns | 预估 ~100–150 ns | 同 |
| compose（4000 B 4 片） | 6 events / 8484 B / 702 ns | 4 events / 4232 B / 预估 ~350–450 ns | 同 |

子集选项的推算（供 D1 选择）：只做 B1+B2 → 7 events / 4596 B；只做 B1 → 9 events / 5892 B（原始 10 / 71428）。

---

## 6. 风险与语义边界

- **Forward 与 Pass 的所有权**：只有 Forward 可以消费 packet；`Pass` 必须原样返回、字节不变。需单测。
- **零初始化内存安全**：`BytesMut::with_capacity + set_len` 遵循与 `new_with_payload` 相同约定——`[..payload_off]` 清零，`[payload_off..]` 全部由 IPv4 头 / UDP 头 / 分片 payload 显式写满，不得读未写区域。
- **校验和位精确**：`udp_checksum` 与 smoltcp `fill_checksum` 必须逐位一致（0→`0xFFFF`、奇长度、跨分片），并有对比测试；分片重组后必须通过 `verify_checksum`。
- **分片字段一致**：`total_len / ident / flags / frag_offset` 与旧实现逐字节一致（同 `ip_id`、非末片 MF、末片 offset、单片 DF）；由「新旧实现同输入逐字节对比」测试兜底（见 §7.2）。
- **header_len**：请求 IPv4 可带选项，A1 的 `offset` 必须用 `ipv4.header_len()`；响应侧固定 20 与现状一致。
- **内存上限**：接收缓冲许可预算（128 × 64 KB = 8 MB）避免空闲 entry 线性驻留内存；超限自动回退现状每包分配，任务 abort/退出归还许可。
- **同步 sink 约束**：实现内不得阻塞/await；目前生产实现只做同步 compose + `try_send`（非阻塞）。若未来 sink 需要异步 I/O，不能直接沿用同步签名，需要重新设计（届时可走「拷贝到 Bytes 后异步」）。
- **测试影响面**：2 个测试 sink impl + engine 测试里 `handle_socket_response` 调用与 `packets.len()`/索引需改用 `UdpProxyResponsePackets`；`TestRuntime` 改 RPITIT。
- **可回归点**：`UdpProxyAction` / `UdpProxyResponsePackets` 类型仅 proxy 模块内部使用；`send_msg_for_proxy` 仍接收 `ZCPacket`；`response_tx` 通道与 1024 容量不变；`ip_reassembler.rs` 不改。

---

## 7. 验证计划（实施时必须实测，不接受仅靠推断）

### 7.1 分配计数回归（同基线方法复跑）

重新挂临时计数 allocator 探针（或落为 opt-in `alloc-probe` feature + `#[ignore]` 测试，默认不启用），逐项核对：

| 探针 | 基线（实测） | Phase 1 目标 | Phase 2 目标 |
|---|---|---|---|
| `handle_peer_packet` 请求路径 | 1 event / 1232 B | 0 event | 0 |
| `send_udp_to_socket` | 2 events / 520 B | 1 event / 64 B（A3 装箱） | 0 |
| `handle_socket_response` 1 片 | 3 events / 2780 B | 1 event / 1296 B | 同 |
| `handle_socket_response` 4 片 | 6 events / 8484 B | 4 events / 4232 B | 同 |
| 接收循环 / datagram | 4 events / 66896 B | 1 event / 64 B | 0 |
| **单包往返合计** | **10 events / 71428 B** | **3 events / 1424 B** | **1 event / 1296 B** |

同时确认：接收循环内不再出现 65536 B 分配；超许可回退路径仍能正确接收（构造 >128 个活跃接收任务的测试或直接单测许可耗尽分支）。

> **Phase 1 实测复测结果（2026-12-21，Windows，探针 debug 计数/release 计时，3 次运行一致）**：
>
> | 探针 | 基线 | 实测（Phase 1 后） |
> |---|---|---|
> | `handle_peer_packet` 请求路径 | 1 event / 1232 B | **0 event / 0 B** |
> | `send_udp_to_socket` | 2 events / 520 B | **1 event / 64 B** |
> | `handle_socket_response` 1 片 | 3 events / 2780 B | **1 event / 1296 B** |
> | `handle_socket_response` 4 片 | 6 events / 8484 B | **5 events / 4456 B**（含 Fragmented Vec 224 B） |
> | 接收循环 / datagram | 4 events / 66896 B（含 65536 B zeroed） | **1 event / 104 B**（0 zeroed） |
> | **单包往返合计** | **10 events / 71428 B** | **3 events / ~1464 B**（box 尺寸随实现浮动） |
>
> 探针为临时改动，采集后已移除，仓库干净（改动仅限 4 个 proxy 文件）。

### 7.2 功能回归

- `cargo test -p talen-core --features proxy-packet --lib gateway::proxy`（更新 sink 签名与返回类型后的全部既有用例）。
- 新增用例：
  1. `Pass` 不消费、不改动 packet（字节不变）；
  2. 分片重组 Forward：重组后的 payload 等于原 UDP payload；
  3. UDP 校验和与 smoltcp 位精确对比（长度 0/1/7/8/1232/1247/1248/1249/4000），重组分片 `verify_checksum` 通过；
  4. 新 `compose_udp_ipv4_response` 与旧实现逐字节对比（旧逻辑保留在测试中作参照）：1 片、2 片、4 片、正好边界（payload 1248 / 1249 / 4000）；
  5. 接收缓冲复用 + 许可耗尽回退；
  6. `UdpProxyResponsePackets` 的 `Single`/`Fragmented` 迭代行为与数量。
- `cargo test -p talen-core`、`cargo test -p talen-native` 相关项（Phase 1 不改 native；若做 Phase 2 需全跑）。

### 7.3 耗时微测（release）

复测 `handle_peer_packet`、`handle_socket_response`（1232 B / 4000 B）、接收循环；注意 `recv_loop` 的测试态耗时受 `cfg(test)` 下 `time` facade 影响，以分项（zero/copy/box）与 Linux 端到端为准。

### 7.4 Linux 端到端（最终验收）

在 Linux 测试机（Debian 13 / 4 vCPU）用 netns + iperf3 UDP 经 UDP proxy（开启 exit node / CIDR 映射）跑固定场景：

- 场景 A：小包 ~2000 pps（payload 1232 B，单分片）；
- 场景 B：大包 ~50000 pps（payload 1280 B 以上，触发分片，覆盖 >1248 B 路径）；
- 对比修改前后：`perf stat` / `pidstat` 的 CPU%、pps、丢包、p50/p99 延迟、RSS、`malloc`/`mcount` 次数；
- `perf record` 确认 `memcpy`/`memset`/`__rust_alloc` 占比下降且无新热点；
- 分别构造 100 / 500 / 1000 条活跃 NAT entry 观察 RSS，验证许可预算效果（常驻 ≤8 MB，超出回退不崩）。

---

## 8. 实施顺序与提交切分（建议）

按「独立、易回滚、每步可测」排列：

1. **A2**（`UdpProxyRuntime` RPITIT）：纯机械，2 个 impl + `TestRuntime`，测试通过即可。
2. **B2**（同步 sink + `&[u8]`）：trait 签名 + 3 个 impl + 调用点 + 测试替身。
3. **B1**（接收缓冲 hoist + 许可预算）：`UdpSocketProxyRuntime` 加 `Arc<Semaphore>` 字段并在构造/启动处传入；`start_receive_task` 改造；加回退测试。
4. **A1**（`UdpProxyPayload` + 服务侧消费 packet 零拷贝）：engine 返回偏移/长度，服务侧 `BytesMut` 切片；加 Pass 不变 / batch 守卫测试。
5. **B4–B6**（compose 直写 + `udp_checksum` + `UdpProxyResponsePackets`）：先写 helper 及位精确测试，再写逐字节对比测试，最后替换生产实现。

每步提交独立、可单独 revert；第 4、5 步是风险集中点，建议分开提交。

---

## 9. 审查决策点

> 每项给出选项与推荐；可在本文或回复中直接标注选择。

**D1 本轮落地范围**
- A（推荐）：完整 Phase 1（B1 + B2 + A1 + B4–B6 + A2）→ 目标 3 events / 1424 B。
- B：最小低风险（B1 + B2，不动 compose 与 trait 返回类型）→ 7 events / 4596 B（收益主项 B1 的 1.8 µs 已拿到，但 payload 仍拷 3 次）。
- C：只做 B1 → 9 events / 5892 B。

**D2 接收缓冲许可预算**
- A（推荐）：128 个许可 → 常驻上限 8 MB；B：64 个（4 MB）；C：256 个（16 MB）；D：不设上限（不推荐，空闲 entry 会线性驻留内存）。
- 另需确认：该上限应写死常量还是加配置项（当前配置面 `udp_response_ipv4_mtu` 在 `config/gateway.rs`）。

**D3 B4–B6 返回类型**
- A（推荐）：`UdpProxyResponsePackets { Single | Fragmented }` 枚举，省 224 B/单分片响应；
- B：保留 `Vec<ZCPacket>`，测试与调用点改动最小。

**D4 校验和实现策略**
- A（推荐）：单分片与多分片统一走新 `udp_checksum` helper，测试与 smoltcp 位精确对比；
- B：单分片继续用 smoltcp `fill_checksum`，仅多分片用 helper（代码少一处替换，但两条路径需各测）。

**D5 A2 是否纳入本轮**
- A（推荐）：纳入（仅 2 个 impl，去 456 B/请求包）；
- B：推迟，减少 trait 改动面。

**D6 响应 sink 同步化**
- A（推荐）：`fn handle_socket_response(..., payload: &[u8])` 同步；
- B：拒绝改 trait → 放弃 B2（保留 1232 B 拷贝 + sink 装箱）。

**D7 Phase 2（`VirtualUdpSocket` RPITIT）**
- A（推荐）：Phase 1 实测收益出来后再评估；B：本轮同步做（涉及 23 impl / 20 文件，收益仅 128 B/往返）。

**D8 合并门槛**
- A（推荐）：cargo 测试 + 分配探针复测 + Linux netns/iperf3 至少场景 A/B 各一轮全绿；
- B：先合入、端到端后补。

---

## 10. 审查记录（留空待填写）

| 项 | 结论/批注 |
|---|---|
| D1 范围 | A：完整 Phase 1 已落地（A2→B2→B1→A1→B4–B6，5 步全部实施） |
| D2 许可预算 | A：128 许可（≤8 MB），写死常量 `UDP_PROXY_RECEIVE_BUFFER_PERMITS`；超限回退路径有测试覆盖 |
| D3 返回类型 | A：`UdpProxyResponsePackets { Single, Fragmented }` + 零分配迭代器 |
| D4 校验和策略 | A：统一 `udp_checksum` helper；与 smoltcp `fill_checksum` 位精确对比测试通过（长度 0/1/7/8/1232/1247/1248/1249/4000） |
| D5 A2 | A：已纳入（RPITIT，edition 2024） |
| D6 同步 sink | A：已同步化 + `&[u8]` |
| D7 Phase 2 | A：推迟，待实测收益评估 |
| D8 合并门槛 | cargo 全量测试 1143 通过；探针复测全达标（见 §7.1 表，实测值写回下表）；**Linux netns/iperf3 场景 A/B 尚未执行，为剩余验收项** |
| 其他意见 | ①探针实测 4 分片 compose 为 5 events/4456 B（本文 §5/§7.1 的 "4 events/4232 B" 漏算了 `Fragmented(Vec)` 的 224 B 分配，基线 −1 event/−4028 B 依然成立）；②多分片逐字节与旧实现对比测试通过（保留旧实现于测试中作参照）；③接收 box 尺寸随 socket 实现变化（探针夹具 104 B），事件数指标不受影响 |

---

## 附录 A：基线与复测方法

- 计数分配器：`#[global_allocator]` 包装 `System`，在 `alloc` / `alloc_zeroed` / `realloc` 中累加事件数与字节数（`Ordering::Relaxed`），可选 trace 记录尺寸；探针结束后打印 `events / bytes / ns per iter`。
- 探针构造：直接调用 `UdpProxyEngine::handle_peer_packet` 与 `handle_socket_response`（构造带 `PeerManagerHeader` 的 `ZCPacket`、向 `UdpProxyEngine` 预置 entry）；`start_receive_task` 用一个返回预设 datagram 的 `VirtualUdpSocket` 脚本 + 空 sink（`NoopResponseSink`）。
- 注意：`cfg(test)` 下 `foundation::time::timeout` 走 `wasi::time::timeout`（deadline 注册开销），接收循环耗时按分项微测评估或看 Linux 端到端数字，不要直接用测试里的循环耗时做对比。
- 本次实测的探针与计数 allocator 均为临时改动，采集后已全部移除（`git status` 干净），不上库。

## 附录 B：关键代码位置

| 内容 | 位置 |
|---|---|
| 接收循环与 64 KB 缓冲 | `udp_socket_runtime.rs:253` |
| sink 调用（Bytes 拷贝） | `udp_socket_runtime.rs:319-324` |
| `send_udp_to_socket` | `udp_socket_runtime.rs:541-556` |
| `UdpSocketProxyRuntime` 结构体 | `udp_socket_runtime.rs:342` |
| `UdpProxyResponseSink` / `UdpProxyRuntime` | `traits.rs:43-72` |
| 请求 payload 拷贝 | `udp_proxy_engine.rs:296` |
| 响应 compose | `udp_proxy_engine.rs:343-394` |
| 响应发送链路 | `udp_proxy_service.rs:43-69, 170-200` |
| `compose_ipv4_packet`（保留给 ICMP） | `ip_reassembler.rs:189-233` |
| `ZCPacket::new_with_payload` / `new_from_buf` / `payload_bytes` | `packet/mod.rs:668 / 677 / 803` |
| `ZCPacketType::NIC` 偏移 | `packet/mod.rs:539` |
| 默认响应 MTU 1280 | `config/gateway.rs:78` |
| entry TTL 180 s / idle timeout 120 s | `udp_proxy_engine.rs:153` / `service.rs:41` |

## 11. Linux 端到端 A/B 实测（D8 门槛，2026-12-21 已执行）

环境：Debian 13 / Ryzen 7 8745HS 4vCPU（root@10.10.13.8 同机 bj1），netns 三段拓扑：
`ta(A,client 10.144.144.1) → tun0 → UDP proxy → tb(B,CIDR owner 172.30.0.254) → vd → ts(iperf3 server 172.30.0.1)`。
二进制：`tlm-base`（commit ad868e6 工作区前 HEAD）vs `tlm-opt`（含 Phase 1 四文件改动），同一 target 增量构建。
每场景固定负载 20 s，`measure.sh` 采 CPU%/vctx/RSS，iperf3 报丢包/抖动。

| 场景 | 指标 | 基线 | 优化 | Δ |
|---|---|---|---|---|
| small：2 Mbps / 120 B（≈2083 pps 小包请求） | A CPU | 13.70% | 13.70% | 持平 |
| | B CPU | 8.55% | 8.35% | −2.3% |
| | 丢包 | 0 (0/41668) | 0 (0/41667) | = |
| rev1280：512 Mbps / 1280 B 反向（≈50000 pps 响应） | A CPU | 117.80% | 119.80% | +2%（噪声内） |
| | B CPU | 55.55% | 51.65% | **−7.0%** |
| | 丢包 | 0.03% (299) | 0.014% (145) | 噪声内 |
| rev4000：400 Mbps / 4000 B 反向（响应分片路径） | A CPU | 74.75% | 74.50% | 持平 |
| | B CPU | 37.70% | 36.30% | **−3.7%** |
| | 丢包 | 0 | 0 | = |
| NAT entry RSS（flood 100/500/1000 端口） | B RSS @1000 | 67/72 MB（两轮） | 65 MB | 持平 |

结论：
- **B 节点（UdpSocketProxyRuntime 接收 + 响应 compose 的落点）CPU −3.7%~−7.0%**，与分配探针（往返 71428 B→~1464 B、64 KB memset 消除）一致；
- A 节点 CPU 持平，符合预期——A 的时间大头在 tun 收包/IP 栈/响应注入 ta（非本方案范围），请求方向零拷贝收益被淹没；
- 三场景丢包/抖动两版均在噪声内互有胜负，无回归；
- 128 许可预算未推高 RSS（1000 entry 时与基线持平），验证 D2 设计。

D8 判定：**通过**（一轮小包 + 一轮分片均已实测）。遗留：perf record 热点对比未做（CPU%/分配计数已足够支撑结论）；改动尚未 commit。
