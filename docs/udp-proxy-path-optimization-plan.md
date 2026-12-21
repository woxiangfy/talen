# UDP 代理路径每包分配/拷贝优化方案（P1-3）

> 状态：2026-12-21 分析 + 基线实测完成；**Phase 1 已实施并通过 Linux 端到端 A/B 验收（D8 门槛已过）**，以 `udp-proxy-path-optimization-plan-review.md` §10-§11 为准。
> 关联：`docs/kernel-resource-optimization.md` P1-3。
> 范围：`talen/kernel/core/src/gateway/proxy/` 下的 `udp_proxy_engine.rs`、`udp_proxy_service.rs`、`udp_socket_runtime.rs`、`traits.rs`（含测试替身），必要时在 `udp_socket_runtime.rs` 内新增私有 helper。
> 不在范围：`socket/udp/layer.rs`（UDP 隧道/会话层：`recv_session_datagram`、`classify_udp_datagram`、STUN 分支 clone 等，另一条路径，待单独评估）；上游 peer 收包构包与下游 `send_msg_for_proxy`（隧道头转换/加密/队列）。

## 1. 结论

- 代理路径的每包成本不是算法，而是四类小操作叠加：**每响应包重分配 64KB 零初始化缓冲**（单项约 1.8µs）、**同一 payload 被拷贝 3~4 次**、**`#[async_trait]` 每次调用装箱 future**、**临时 `Vec`/`Bytes` 中转**。
- 实测基线（Windows x86_64 release，1232B UDP payload 单包往返）：

  | 方向 | 分配事件 | 分配字节 | 拷贝 |
  |---|---|---|---|
  | 请求 peer→socket | 3 | 1 752 B | 1 次（1 232 B） |
  | 响应 socket→peer | 7 | 69 676 B | 3 次（1 232 + 1 232 + 1 260 B） |
  | **合计** | **10** | **71 428 B** | **4 次** |

  其中 65 536 B 是接收循环里每收到一个响应包就 `vec![0; 64*1024]` 重新分配 + 清零。
- **Phase 1（只改 proxy 目录 4 个文件）**：往返 10 次事件 / 71.4KB → **3 次 / 1.42KB**（事件 −70%，字节 −98%），拷贝 4 → 1；预计每响应包省 ~2µs CPU（主项是 64KB 清零）。
- **Phase 2（可选，跨 crate 机械改动）**：`VirtualUdpSocket` 去 `#[async_trait]` → 3 次 / 1.42KB → **1 次 / 1.296KB**。

## 2. 调用链与逐点清单

### 2.1 请求方向：peer → 目标 socket

`PeerManagerCore` packet pipeline → `UdpProxyServiceFilter::try_process_packet_from_peer` → `UdpProxyService::handle_peer_packet`（`udp_proxy_service.rs:127`）→ `UdpProxyEngine::handle_peer_packet`（`udp_proxy_engine.rs:192`）→ `UdpProxyRuntime::send_udp_to_socket`（`:149`）→ `UdpSocketProxyRuntime::send_udp_to_socket`（`udp_socket_runtime.rs:541`）→ `VirtualUdpSocket::send_to`（`:554`，native `RuntimeUdpSocket` → tokio `UdpSocket::send_to`）。

| # | 位置 | 成本 | 实测（1232B payload） |
|---|---|---|---|
| A1 | `udp_proxy_engine.rs:296` `Bytes::copy_from_slice(udp_packet.payload())` | 1 alloc + 1 copy | `handle_peer_packet` 稳态 1 event / 1 232 B / 194 ns |
| A2 | `udp_proxy_service.rs:149-152` `send_udp_to_socket(...).await`；`UdpProxyRuntime` 是 `#[async_trait]` → 每次装箱 future | 1 alloc | 456 B（与 A3 合计 `send_udp_to_socket` 2 events / 520 B / 166 ns） |
| A3 | `udp_socket_runtime.rs:554` `entry.socket.send_to(...).await`；`VirtualUdpSocket` 是 `#[async_trait]` → 每次装箱 future | 1 alloc | 64 B（同上） |
| A4 | `udp_proxy_engine.rs:265-292` `nat_table.entry()` + `mark_active()`（`Mutex<Instant>`） | 无 alloc，锁开销 | 本项不改，留待 profile |

### 2.2 响应方向：目标 socket → peer

每 NAT entry 一个接收任务（`udp_socket_runtime.rs:249-326`）→ `UdpProxyResponseSink::handle_socket_response`（`UdpProxyService`）→ `UdpProxyEngine::handle_socket_response`（`udp_proxy_engine.rs:300`）→ `compose_udp_ipv4_response`（`:343`）→ `response_tx.try_send`（1024 槽）→ 独立 response 任务 `send_msg_for_proxy`。

| # | 位置 | 成本 | 实测（1232B payload，1 片） |
|---|---|---|---|
| B1 | `udp_socket_runtime.rs:253` **循环体内** `let mut buffer = vec![0; 64 * 1024]` | 1 zeroed alloc + 64KB memset / datagram | 65 536 B；单独微测 **1 776 ns**（alloc+zero+free，release） |
| B2 | `udp_socket_runtime.rs:322` `Bytes::copy_from_slice(&buffer[..length])` | 1 alloc + 1 copy | 1 232 B |
| B3 | `:254-257` `socket.recv_from(&mut buffer).await` + `:318-324` `response_sink.handle_socket_response(...).await`（均 `#[async_trait]` 装箱） | 2 alloc | 2 × 64 B（接收循环合计 4 events / 66 896 B） |
| B4 | `udp_proxy_engine.rs:353-354` `vec![0; IPV4+UDP+payload.len()]` 临时缓冲 | 1 zeroed alloc | 1 260 B |
| B5 | `udp_proxy_engine.rs:381` `ZCPacket::new_with_payload(buf)`（`packet/mod.rs:677`：另分配 36+1 260、清零 36B 头、再拷贝 1 260 B） | 1 alloc + 1 copy | 1 296 B |
| B6 | `udp_proxy_engine.rs:369` `let mut packets = Vec::new()` + `push`（容量按 4 计） | 1 alloc | 224 B |
| B7 | `udp_proxy_engine.rs:307-311` `nat_ids.get` + `nat_table.get` 两次 DashMap 查找 + `Arc::clone` | 无 alloc；2 次分片读锁 + 哈希 | 本项不改 |

实测 `handle_socket_response` 稳态（entry 已建）：

- 1 232 B → 1 片：**3 events / 2 780 B** = `[1260 zeroed, 1296 alloc, 224 alloc]`，**346 ns**
- 4 000 B → 4 片（`payload_mtu=1256`）：**6 events / 8 484 B** = `[4028 zeroed, 224, 1312, 1312, 1312, 296]`，**702 ns**
- 接收循环每 datagram：4 events / 66 896 B。release 测试里该项显示 23µs，是 `cfg(test)` 下 `foundation::time` 走 `wasi::time::timeout` 的 deadline 注册开销（生产是 `tokio::time::timeout`），不代表生产；按分项微测真实循环开销 ≈ 1.78µs(zero) + 0.05µs(copy) + ~0.1µs(2×box) ≈ **1.9µs/响应包**。

### 2.3 单包往返合计（1232B，单分片）

| 方向 | events | bytes | payload 拷贝 |
|---|---|---|---|
| 请求 | 3 | 1 752 | 1（`Bytes` 副本 1 232 B） |
| 响应 | 7 | 69 676 | 3（recv→Bytes 1 232、Bytes→tmp 1 232、tmp→ZCPacket 1 260） |
| **合计** | **10** | **71 428** | **4** |

**实测方法**（探针为临时 crate 内测试，采集后已移除）：在 `talen-core` 内临时加计数 `#[global_allocator]`（按 `alloc`/`alloc_zeroed`/`realloc` 计数事件与字节，并记录单次操作分配尺寸）+ 四个探针：`handle_peer_packet` 稳态、`handle_socket_response`（1232B/4000B）、`UdpSocketProxyRuntime::send_udp_to_socket`、`start_receive_task` 接收循环（脚本 socket 连发 K 个 datagram + 空 sink）。命令：`cargo test -p talen-core --features proxy-packet --lib alloc_probe -- --nocapture --test-threads=1`（debug 校验次数、release 取耗时；单分片结构用 1 000 次逐点 trace 核对尺寸）。独立微测 `vec![0u8; 65536]`：1 776 ns；`vec![0u8; 1260]`：47 ns；`alloc 1296`：32 ns；`alloc+copy 1232`：45 ns。

## 3. 方案

### Phase 1（建议落地，全部在 `gateway/proxy/` 内）

#### B1 接收缓冲复用（`udp_socket_runtime.rs::start_receive_task`）— 最大项

- 把 64KB 缓冲从 `loop` 内移到 `loop` 外复用；**并加全局许可预算控制常驻内存**：
  - `UdpSocketProxyRuntime` 持 `Arc<Semaphore>`，许可数 `UDP_PROXY_RECEIVE_BUFFER_PERMITS`（建议 128 → 常驻上限 8MB）。
  - 接收任务启动时 `try_acquire_owned()`：拿到许可 → `let mut buffer = vec![0u8; 64*1024]` 放循环外复用，许可随任务存活、任务结束/abort 释放；拿不到 → 回退现状（每轮 `vec![0; 64KB]`），行为一致、内存不放大。
  - 不缩缓冲：UDP 对端回包可到 65 507B，`recv_from` 超长静默截断，缩尺寸会改变行为（现有 `MAX_UDP_DATAGRAM_SIZE = 65535`）。
- 为什么不无条件 hoist：每条 NAT entry 一个常驻 64KB，空闲 entry（TTL 180s，15s 清扫）与恶意构造的多流都会线性放大内存（1 000 entry ≈ 64MB）；现状是瞬时分配。许可预算把常驻内存封顶 ≤8MB，超出自动退回现状。
- 收益：每个响应 datagram −1 zeroed alloc / −65 536 B / −1 776 ns；净常驻内存 ≤ 8MB。

#### B2 sink 改同步 + 借用 payload（`traits.rs`、`udp_socket_runtime.rs`、`udp_proxy_service.rs`、测试替身）

```rust
pub(crate) trait UdpProxyResponseSink: Send + Sync {
    fn handle_socket_response(&self, entry_id: UdpNatEntryId, src: SocketAddr, payload: &[u8]);
}
```
- 唯一生产实现 `UdpProxyService` 内部本无 `await`（engine 调用 + `try_send`）；测试实现只记录/计数；`Weak<dyn UdpProxyResponseSink>` 的对象安全保留。
- 接收任务：`if let Some(sink) = response_sink.upgrade() { sink.handle_socket_response(entry_id, source, &buffer[..length]); }`
- 收益：−1 alloc/−1 232 B copy（B2）+ −1 次 64B 装箱（B3 中的 sink future）；无 yield 语义变化。

#### A1 请求负载借用（零拷贝）（`udp_proxy_engine.rs::UdpProxyAction`、`udp_proxy_service.rs`）

```rust
pub enum UdpProxyPayload {
    /// 非分片：相对 ZCPacket::payload()（IP 头起）的偏移/长度
    InPacket { offset: usize, len: usize },
    /// IP 分片重组（局部 Vec 必须持有，少见路径）
    Owned(Bytes),
}
```
- engine：非分片 `offset = ipv4.header_len() as usize + smoltcp::wire::UDP_HEADER_LEN`（UDP 头固定 8B）、`len = udp_packet.payload().len()`；分片重组仍 `Owned(Bytes::copy_from_slice(...))`。
- 服务侧 Forward 分支消费 packet 取共享 `Bytes`（`ZCPacket::payload_bytes(self)` → `advance(offset)` → `split_to(len).freeze()`，引用同一块原始 allocation，0 alloc / 0 copy）；`Pass` 原样返回 packet；`Drop` 不变。
  - `payload_bytes()` 仅在 `batch` 为空时用；数据面 peer 包不 batch，加 `debug_assert_eq!(packet.batch_len(), 1)` 兜底（若未来批量走此路径，回退 `Bytes::copy_from_slice`）。
- 收益：−1 alloc / −1 232 B / −1 copy（1232B）/ 请求包。

#### B4-B6 响应直写 ZCPacket（`udp_proxy_engine.rs::compose_udp_ipv4_response`）

- 去掉「临时 `vec![0; 28+len]` + `compose_ipv4_packet` 回调里 `new_with_payload` 拷一次」；每个分片直接构造最终 `ZCPacket` 缓冲：
  1. `payload_off = ZCPacketType::NIC.get_packet_offsets().payload_offset`（现 36）；
  2. `let mut inner = BytesMut::with_capacity(payload_off + ip_len); unsafe { inner.set_len(payload_off + ip_len) }; inner[..payload_off].fill(0);`（与 `new_with_payload` 相同的「只清零头区、payload 每字节显式写」约定）；
  3. 在 `inner[payload_off..]` 上写 IPv4 头（version=4, ihl=5, total_len, ident=ip_id, DF 或 MF+frag_offset, dscp=0, ecn=0, hop_limit=32, src, dst, next_header=UDP, header checksum），`inner[payload_off+20 .. +20+udp_len]` 写 UDP 头并把该分片的 UDP 流字节直接拷入；
  4. `ZCPacket::new_from_buf(inner, ZCPacketType::NIC)` → `fill_peer_manager_hdr(my_peer_id, src_peer_id, Data)` → `mut_peer_manager_header().set_no_proxy(true)`；字段与现状逐项一致。
- 分片规则原样沿用：`payload_mtu = (mtu.saturating_sub(20)).max(8); payload_mtu -= payload_mtu % 8;` 对 `udp_stream = UDP头(8)+payload`（`udp_len = 8+payload.len()`）按 `payload_mtu` 切片，`total_pieces>1` 时 MF/offset、否则 DF；各分片缓冲大小 `payload_off + 20 + frag_len`（与现状 `new_with_payload(frag)` 完全同尺寸）。
- UDP 校验和：单分片可直接在连续 `inner` 上用 `UdpPacket::fill_checksum`；多分片 UDP 流跨分片，需新增 `udp_checksum(src, dst, udp_hdr8, payload) -> u16`（伪首部 + UDP 头 + payload 按 16 位大端求和、奇字节补零、`!sum` 且 0 写 `0xFFFF`）。建议所有情况统一走该 helper，并用测试与 smoltcp `fill_checksum` 位精确对比。
- 返回类型：`Vec<ZCPacket>` → `pub enum UdpProxyResponsePackets { Single(ZCPacket), Fragmented(Vec<ZCPacket>) }`（`IntoIterator`），单分片（payload ≤1248B，默认 MTU 1280）不再分配 224B Vec。
- 保留 `compose_ipv4_packet`（`ip_reassembler.rs`）给 `icmp_proxy_engine.rs` 用，不动。
- 收益：1 片 3 events/2 780B → **1 event/1 296B**（−2 alloc、−1 copy 1 260B、−1 260B zeroed）；4 片 6 events/8 484B → **4 events/4 包**（−4 028B zeroed、−224B、去掉临时缓冲的第二次拷贝）。

#### A2 `UdpProxyRuntime` 去 `#[async_trait]`（`traits.rs`、`udp_socket_runtime.rs`、`udp_proxy_engine.rs` 测试 `TestRuntime`）

- 该 trait 只有泛型使用（`UdpProxyService<R: UdpProxyRuntime>`、`UdpSocketProxyRuntime` 的实现、测试 `TestRuntime`），无 `dyn` 使用。
- trait 方法改 `fn send_udp_to_socket(...) -> impl Future<Output = Result<(), ProxyRuntimeError>> + Send;`，实现侧 `async fn` / `async move`；edition 2024 自动捕获生命周期（含 `payload: Bytes` 的所有权）。
- 收益：−1 alloc 456B / 请求包。

#### 改动后的预期（1232B 单分片往返）

| 指标 | 基线（实测） | Phase 1（预期） | +Phase 2（预期） |
|---|---|---|---|
| 分配事件 | 10 | 3（1 296 B ZCPacket + 2×64 B 装箱） | 1 |
| 分配字节 | 71 428 | 1 424 | 1 296 |
| payload 拷贝次数 | 4 | 1（仅 compose 拷入 UDP payload） | 1 |
| 响应接收循环 | ~1.9µs/包 | ~0.06µs/包（仅 `recv_from` 装箱） | ~0 |
| compose（1232B 1 片） | 346 ns | 预估 ~100–150 ns（1 alloc + 校验和） | 同 |
| 4 片 compose | 6 events / 8 484 B / 702 ns | 4 events / 4 232 B（4 包，同尺寸 1312×3+296）/ 预估 ~350–450 ns | 同（`VirtualUdpSocket` 装箱与分片数无关） |

### Phase 1 明确不做（留待 profile）

- B7：`nat_ids`/`nat_table` 两次查找（可把 `nat_ids` 值改为 `(UdpNatKey, Arc<UdpNatEntry>)` 合并为一次）、`mark_active()` Mutex、`ensure_socket_entry` 每请求 DashMap entry。
- `PeerPacketFilter::try_process_packet_from_peer` 的 `#[async_trait]` 装箱（通用 pipeline，非 proxy 专属）。
- `udp_response_ipv4_mtu` 之外的可配置缓冲上限等。

### Phase 2（可选，跨 crate 机械改动）

- `VirtualUdpSocket`（`socket/udp/virtual_socket.rs`，~35 个 impl 分布于 core/native/tests）去 `#[async_trait]` 改 RPITIT（`fn recv_from(...) -> impl Future<Output = io::Result<...>> + Send` 等热方法）。当前无 `dyn VirtualUdpSocket` 使用者，技术可行；但该 trait 被会话层/hole-punch/DNS/STUN 等共用，文件面大，而收益仅去掉 proxy 往返的 2×64B 装箱。放到 Phase 1 实测之后再决定。

## 4. 风险与注意

- **语义一致**：`Pass`/`Drop` 路径不得消费或改动 packet；只有 Forward 消费。增加「Pass 返回 packet 字节不变」「分片重组 Forward payload 等于原 UDP payload」两个单测。
- **零初始化内存**：`BytesMut::with_capacity + set_len` 与 `ZCPacket::new_with_payload` 同一约定——`[..payload_off]` 清零，`[payload_off..]` 每字节由 IPv4 头/UDP 头/分片 payload 写满；不得读未写区域。
- **校验和位精确**：新 `udp_checksum` 与 smoltcp `fill_checksum` 必须逐位一致（0→0xFFFF、奇长度、跨分片）；测试覆盖长度 0/1/7/8/1232/1247/1248/1249/4000，并重组分片用 `UdpPacket::verify_checksum` 验证。
- **分片字段**：`total_len/ident/flags/frag_offset` 与现状一致（同 `ip_id`、非末片 MF、末片 offset、单片 DF）；`payload_mtu` 推导保留。
- **header_len**：请求 IPv4 可带选项，`offset` 用 `ipv4.header_len()`；响应侧固定 20 与现状一致。
- **接收缓冲内存**：许可预算（128×64KB=8MB 上限）避免空闲 entry 线性占内存；超限回退现状每包分配。许可获取在接收任务创建时（`create_socket_entry`），任务 abort/结束自动归还。
- **同步 sink**：生产实现无 await，改同步语义等价；`wait_for_responses` 类测试仍成立。
- **测试影响面**：`UdpProxyResponseSink` 的测试实现（`NoopResponseSink`、`RecordingResponseSink`、`ScriptedSocket` 相关）签名更新；engine 测试 `packets.len()`/索引改按 `UdpProxyResponsePackets`。
- **可回归点**：`UdpProxyAction`/`UdpProxyResponsePackets` 的类型变更只在 proxy 模块内部；`send_msg_for_proxy` 仍接收 `ZCPacket`；`response_tx` 通道与 1024 容量不变。

## 5. 验证计划（实施时执行，必须实测）

1. **分配计数回归（同基线方法）**：重新加临时探针（或落为 opt-in `alloc-probe` feature + `#[ignore]` 测试，默认不启用、只影响 lib test 二进制），复跑 4 组探针，核对：
   - `request_path_1232B`：1 → 0 events；`send_udp_to_socket`：2 → 1 event（Phase 2 后 0）；
   - `response_path_1232B_x1frag`：3 事件/2 780B → 1 事件/1 296B；`x4frag`：6 事件 → 4 事件；
   - `recv_loop_per_datagram`：4 事件/66 896B → 1 事件/64B（Phase 2 后 0）；循环内不再出现 65 536 B 分配；`send_udp_to_socket`（若探针含 release 栈）同 A2。
   - 单包往返总计 10 事件/71 428B → 3 事件/1 424B（Phase 2 后 1/1 296）。
2. **功能回归**：
   - `cargo test -p talen-core --features proxy-packet --lib gateway::proxy`（引擎、socket runtime 全部现有用例；更新 sink 签名）。
   - 新增：Pass 不消费 packet；分片重组 Forward；UDP 校验和与 smoltcp 位对比（多长度/奇偶/多片）；多分片字节与旧实现对比（可在测试里保留旧 compose 逻辑作参照）；接收循环缓冲复用与许可耗尽回退。
   - `cargo test -p talen-core`、`cargo test -p talen-native` 相关项（UDP proxy 只在 core；native 仅 socket 未改）。
3. **耗时（release）**：复测 `handle_peer_packet`、`handle_socket_response`（1232B/4000B）、`recv_loop`；`recv_loop` 的 release 测试耗时受测试态 `time` facade 影响，用分项（zero/copy/box）与 Linux 端到端为准。
4. **Linux 端到端（最终验收）**：在既有 Linux 测试机（Debian 13 / 4vCPU）用 netns + iperf3 UDP 经 UDP proxy（开启 exit node / CIDR 映射）跑固定场景（2 000 pps 小包、50 000 pps 1280B 响应，含 >1248B 触发分片），对比修改前后：CPU%（`perf stat`/`pidstat`）、pps、丢包、p50/p99 延迟、RSS、`malloc`/`mcount` 次数；`perf record` 确认 `memcpy`/`memset`/`__rust_alloc` 占比下降，无新热点；同时观察 100/500/1 000 活跃 NAT entry 时 RSS（验证许可预算效果）。

## 6. 实施清单（文件 → 改动）

| 文件 | 改动 |
|---|---|
| `gateway/proxy/udp_socket_runtime.rs` | 接收缓冲 hoist + 许可预算（`Arc<Semaphore>` 字段，传入 `start_receive_task`）；sink 同步调用；`UdpProxyRuntime` impl 改 RPITIT；测试替身签名 |
| `gateway/proxy/traits.rs` | `UdpProxyResponseSink::handle_socket_response` 同步 + `&[u8]`；`UdpProxyRuntime::send_udp_to_socket` RPITIT（去 `#[async_trait]`） |
| `gateway/proxy/udp_proxy_engine.rs` | `UdpProxyAction`/`UdpProxyPayload`；`handle_peer_packet` 返回范围或 Owned；`compose_udp_ipv4_response` 直写 ZCPacket + `udp_checksum` + `UdpProxyResponsePackets`；测试 `TestRuntime` 改 RPITIT |
| `gateway/proxy/udp_proxy_service.rs` | Forward 分支消费 packet 取零拷贝 `Bytes`；`UdpProxyResponseSink` 同步 impl + 适配 `UdpProxyResponsePackets` |
| `gateway/proxy/ip_reassembler.rs` | 不改（`compose_ipv4_packet` 仍供 ICMP 使用） |
