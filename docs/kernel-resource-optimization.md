# 内核层性能与资源消耗优化清单

> 范围：`talen/kernel/core`（`talen-core`）、`talen/kernel/native`（`talen-native`），必要时涉及 `talen/kernel/proto`（`talen-proto`）。
> 目标：降低 CPU 占用、内存占用/分配次数、锁与原子争用、后台唤醒与定时器功耗、系统调用与数据拷贝。
> 状态：2026-12-20 基于只读静态分析整理，**尚无已实施项**；实施后请在文末「实施记录」登记。
> 约定：优先级 P0 = 高收益低风险、局部改动；P1 = 中等收益、需基准/回归验证；P2 = 结构性、按部署形态评估。

---

## 0. 总体判断

内核消耗的主要来源不是大块算法，而是高频小操作的叠加：

1. **每包分配/拷贝**：每包新建 `LabelSet`、`BytesMut::clone` 深拷贝、跨 `ZCPacketType` 重分配、压缩/代理/收包缓冲二次拷贝。
2. **每包取锁/查表**：每包 `NonceGenerator` 互斥锁、指标 `get_counter` DashMap 写锁、每包 semaphore `try_acquire_owned`。
3. **定时轮询与后台任务**：大量 1s 级 `reap` 轮询、每 peer 无条件 5s 清理任务、空闲仍在跑的 GC/STUN/会话任务。
4. **加密/压缩后端选择**：默认 AES-GCM 为 RustCrypto 纯软件后端，未启用硬件加速后端；zstd 上下文按线程重复建立、解压靠多轮试错。
5. **线程/运行时模型**：每个实例独立 runtime + 线程，多实例部署线程数线性叠加。

---

## 1. P0：高收益、低风险（优先实施）

### P0-1 指标/计数热路径缓存 `CounterHandle`（✅ 已实施 2026-12-20）

- **位置**：`talen/kernel/core/src/foundation/stats.rs`（`StatsManager::get_counter`、`UnsafeCounter`、`MetricData`、`CounterHandle`）、`talen/kernel/core/src/peers/context.rs`（`record_control_metric`、`send_queue_full_counter`、`card_auth_reject_counter`）、`talen/kernel/core/src/peers/traffic_metrics.rs`
- **现状**：
  - 每个控制包（Ping/Pong 等）都 `LabelSet::new()` 并拼 `NetworkName`，再两次 `get_counter`；每次 `get_counter` 走 DashMap `entry`（写锁）并 clone `Arc<MetricData>`。
  - `CounterHandle` 还内嵌一份 `MetricKey`（含 `LabelSet` 的 `Vec`+`String`），每次 `get_counter`/`clone()` 都会克隆分配。
  - `send_queue_full_counter` / `card_auth_reject_counter` 同样每次构造 `LabelSet` 后查表。
- **优化方向**：
  - 按 peer / connection 级缓存 `CounterHandle`（或直接缓存 `Arc<MetricData>`），热路径只做 `UnsafeCounter` 原子加。
  - `touch()` 改为按时间桶/采样周期刷新（或仅在指标读出时判断活跃），避免每次计数写 epoch。
  - 低频异常的 `LabelSet` 构造保持原样即可，不必缓存。
- **实施（2026-12-20）**：
  - `CounterHandle` 移除未使用的 `_key` 字段（`MetricKey` 留在 `StatsManager` 映射中），克隆退化为纯 `Arc` 引用计数；`get_counter` 不再克隆 `MetricKey`。
  - `CorePeerContext` 新增 `metric_counters: Mutex<CoreMetricCounters>`，按 network_name 缓存控制流量四个 `CounterHandle`（tx/rx 各一对），按 `(network_name, reason)` 缓存拒绝计数、按 network_name 缓存队列满计数；缓存有容量上限（控制指标 8、事件类 16），超限清空防止无限增长。
  - `UnsafeCounter::touch()` 暂未改动（仅 1 load + 1 store，留待后续 profiling 判断）。
- **预期收益**：控制包热路径由「每包 2 次 LabelSet（约 4 次 String 分配 + 2 次 Vec 分配）+ 2 次 `get_counter`（DashMap 写锁 + clone）+ 1 次 LabelSet clone」降为「1 次短 mutex 加锁 + 两个原子计数」。
- **风险与验证**：缓存 key 包含 network_name（tx/rx 维度分别缓存），标签维度与原实现一致；新增单测 `cached_control_metrics_accumulate_and_separate_network_names`，既有 `records_control_traffic_in_core_owned_metrics` 通过。

### P0-2 `NonceGenerator` 去每包互斥锁（✅ 已实施 2026-12-20）

- **位置**：`talen/kernel/core/src/tunnel/encrypt/mod.rs`
- **现状**：`NonceGenerator { state: Mutex<NonceState> }`，每个加密包 `next_nonce()` 加锁取计数器。
- **优化方向**：
  - 改为 `AtomicU64` 计数器 + `fetch_add`（每连接/每 key 一个），按需在边界检查回绕；
  - 多线程压缩/加密场景可考虑 per-thread 或分片计数器（注意 nonce 唯一性语义与重放/重启规则）；
  - 保留现有 `with_prefix` / `with_prefix_and_counter` 行为与测试。
- **实施（2026-12-20）**：
  - `state: AtomicU64` 打包 `(generation << 32) | counter`，`next_nonce` 用 CAS 循环每次只递增一次；读取 `generation` 与 `counter` 来自同一原子字，96-bit nonce 映射保持单射。
  - 有效前缀 = `boot_prefix XOR generation`（boot_prefix 仍是构造时随机 64-bit）；`counter == u32::MAX` 槽位照旧跳过并推进 generation，线格式仍为 `prefix(8B) || counter(4B)` 12 字节不变。`generation` 用尽前（2^64 包）会 `assert!`。
  - 新增多线程唯一性/回绕单测 `network_nonce_rotation_is_unique_across_threads`；原有前缀/回绕测试保持通过。
- **预期收益**：消除数据面每包一次互斥锁；高 PPS 多线程场景减少争用。
- **风险与验证**：nonce 唯一性/回绕语义已由单测覆盖；加密互通测试通过（AES-GCM 现有用例）。与旧版互通不受影响（nonce 仅随包携带）。

### P0-3 `Peer::new` 无条件 5s 任务按需启动（✅ 已实施 2026-12-20）

- **位置**：`talen/kernel/core/src/peers/conn/peer.rs`（`default_conn_clear_task`）
- **现状**：`Peer::new` 无条件 spawn 每 5s 循环，遍历 `conns` 并更新 `fast_ping`；只有一条连接或长期空闲的 peer 也会持续唤醒。
- **优化方向**：
  - 连接集合变化时再启动/重武装 timer，或改用 `ArcSwapOption` / 事件通知驱动；
  - 空 `conns` 时不轮询，等待连接建立事件。
- **实施（2026-12-20）**：
  - `default_conn_clear_task` 改为 `Arc<Mutex<Option<AbortOnDropHandle<()>>>>`，创建 peer 时不再 spawn。
  - `add_peer_conn` 在 `conns.len() > 1` 时调用 `ensure_default_conn_clear_task()` 惰性启动（5s 周期逻辑保持不变：>1 连接清 `default_conn` 缓存、按近 5s 数据活跃度设置 `fast_ping`）。
  - 关闭事件监听器移除连接后若 `conns.len() <= 1`，或收到 shutdown 通知时，abort 任务并清零 `data_active` 与剩余连接的 `fast_ping`。
  - 新增单测 `default_conn_clear_task_runs_only_while_multiple_conns_exist`。
- **预期收益**：单连接/空闲 peer 不再每 5s 唤醒与遍历 `conns`；每 peer 省一个常驻定时任务。
- **风险与验证**：仅影响 `fast_ping`/默认连接缓存刷新起点（从创建后 5s 变为第二条连接建立后 5s），语义与周期不变；peer 相关测试通过。

### P0-4 `AesGcmCipher::decrypt` 失败路径去掉 `println!`（✅ 已实施 2026-12-20）

- **位置**：`talen/kernel/core/src/tunnel/encrypt/aes_gcm.rs`
- **现状**：解密失败直接 `println!`，绕开日志级别/过滤，异常或恶意丢包下可能刷屏 stdout。
- **优化方向**：改为受控日志（限频/计数指标）或静默计数；复用现有错误统计路径。
- **实施（2026-12-20）**：移除 `println!`，失败仅返回 `Error::DecryptionFailed`；调用方已有受控处理（`peer_manager.rs` 的 `tracing::error!(?e, "decrypt failed")`，`secure_datagram.rs` 的限频 trace + 自动失效计数），不改变可观测性。
- **预期收益**：消除异常路径的 stdout 锁与格式化开销，同时避免日志风暴。
- **风险与验证**：低风险；全量 `talen-core` 单测通过（1041 passed）。

---

## 2. P1：中等收益，需基准/回归验证

### P1-1 日志路径分配与写入系统调用（✅ 已实施 2026-12-20）

- **位置**：`talen/kernel/native/src/common/log/mod.rs`、`file.rs`、`tracing_backend.rs`、`common/tracing_rolling_appender/*`
- **现状**：
  - `Logger::emit` 每条日志 `record.args().to_string()` 一次，再 `format_line()` 拼一次 `String`（两条分配）；
  - 控制台直接 `io::stderr()/stdout().lock().write_all(...)`，无缓冲，每条一次写系统调用；
  - 文件 sink 用 `LineWriter<File>`（行缓冲），每行一次 `write` syscall，且整个 appender 位于 `parking_lot::Mutex` 内；
  - `EventSubscriber::enabled` / `max_level_hint` 每事件读 `state.read()` 或 `max_level.load`；默认级别 `Info`。
- **优化方向**：
  - 复用线程局部 `String` 缓冲，`write!` 直接拼行；控制台外包 `BufWriter` 批量 flush；
  - 文件 sink 改大块缓冲（如 64KB）按阈值/定时 flush（权衡崩溃丢失窗口）；
  - 先做 level 短路再取锁/读状态；热模块按 target 静态过滤或缓存 target 匹配结果。
- **实施（2026-12-20）**：
  - **格式化为零稳态分配**：`log/mod.rs` 新增线程局部复用缓冲（`EVENT_SCRATCH`：message/fields；`LINE_SCRATCH`：timestamp/line）。`emit_event` 用 `write!`/`push_str` 直接写入复用缓冲，字段与 message 直接拼成一行，不再 `to_owned`/`format!` 两次；`log::Log::log` 直接以 `record.args()` 格式化进行缓冲（仅 WINTUN 错误降级路径保留 `to_string()`）；时间戳用 `now.format(...)` 写入复用缓冲，`Local::now()` 每行只取一次并复用给文件 sink（不再二次取时钟）；`chrono` 格式与 `to_rfc3339_opts(Millis)` 等价（既有时间戳长度/解析测试通过）。复用缓冲用 `try_borrow_mut`，重入时回退临时缓冲避免 panic。
  - **热路径去锁**：`FileSink::enabled` 不再每事件 `state.read()`（文件 sink 始终是单一默认级别、无 target 前缀），只用原子 `max_level` rank；`Logger::max_level` 改用预存的 console rank + 文件原子 rank（`max_level_hint` 不再读锁）；文件 `FileState` 只保留 `level`。
  - **静态 callsite 兴趣缓存**：`EventSubscriber::register_callsite` 在文件 sink 不可动态 reload（`file.dynamic() == false`，产品默认路径）时按当前固定级别返回 `Interest::always`/`Interest::never`，使 tracing 在 callsite 层直接跳过默认 Info 下被禁用的 debug/trace 事件（免每事件 enabled 检查）；可 reload 时仍返回 `Interest::sometimes` 保证运行时改级别生效。
  - **文件 sink 批量写 + 定时 flush**：`tracing_rolling_appender` 的 writer 由 `LineWriter<File>` 改为 64KB `BufWriter<File>`；`FileAppenderWrapper` 增加 dirty 标记与进程级 `talen-log-flush` 线程：有脏数据时按 100ms 间隔合并 flush，无脏数据时在 condvar 上无限等待（空闲零唤醒；`Weak` 注册表、不持有 appender 强引用）。显式 `flush()`（`log::Log::flush` / 新增 `common::log::flush()`）仍立即落盘。为规避 100ms 崩溃丢失窗口：`utils/panic.rs` 在 panic 退出前调用 `log::flush()`；产品 `talen/src/run.rs` 在 `init_logging` 后用 `FlushLogOnDrop` 守卫保证所有退出/错误路径 flush。
  - **未做（有意保留）**：控制台仍逐行 `write_all`（终端/重定向的行实时可见性与 `println!` 交错顺序优先；控制台默认仅 CORE target 的 Info，量级小）。如需进一步降控制台 syscall，可后续按“非 TTY 才批量 + 定时 flush”单独评估。
  - **测试**：新增 `file_sink_flushes_buffered_lines_on_timer_without_explicit_flush`、`static_callsite_interest_matches_fixed_levels`、`reloadable_file_sink_keeps_callsites_runtime_filtered`；日志/滚动 appender 既有单测全部通过。
- **预期收益**：稳态日志每事件堆分配由约 5~6 次（message/fields/finish/timestamp/line；控制台+文件时两条 line）降为 0；文件写 syscall 由每行 1 次降为每 100ms 或 64KB 一次；默认 Info 下 debug/trace callsite 在 tracing 层直接短路；每事件文件 sink 的 RwLock 读消除。
- **风险与验证**：滚动/命名策略、`RUST_LOG` 过滤语义、时间戳格式由既有单测覆盖（`cargo test -p talen-native --lib common::log`、`tracing_rolling_appender` 全部通过）；100ms 内强制终止（SIGKILL/abort 绕过 panic hook）最多丢尾部 100ms 日志，属已记录的权衡。

### P1-2 压缩就地写 + zstd 解压优化

- **位置**：`talen/kernel/core/src/packet/compressor.rs`、`compressor/zstd.rs`、`compressor/lzo.rs`
- **现状**：
  - 压缩接口返回 `Vec`，调用方再 `extend_from_slice` 进包（二次拷贝）；
  - zstd 解压按 `len * 2^1 .. 2^5` 多轮试错，用字符串匹配 `"buffer is too small"` 判断扩容；
  - zstd `CTX_MAP` 为线程局部 `RefCell<DashMap<CompressorAlgo, bulk::Compressor>>`，多线程 runtime 下每线程重建上下文并持有内存。
- **优化方向**：
  - 提供 `compress_into(&mut BytesMut)`（或 `&mut [u8]`）就地写，避免中间 `Vec`；
  - 解压优先读取 zstd 帧头内容大小，或一次按 `max(4*len, 64KB)` + 上限推进；以类型化错误/状态码替代字符串匹配；
  - 上下文池改为进程级受限共享（分片 `Mutex` 或每 worker 上限），控制并发上下文数量与内存峰值。
- **预期收益**：降低压缩/解压路径分配与重试；多线程场景减少每线程上下文内存。
- **风险与验证**：压缩互操作性/帧格式不变；单测覆盖大小边界、不可压缩数据、损坏输入；压测对比吞吐与 RSS。

### P1-3 UDP/代理路径缓冲与拷贝

- **位置**：`talen/kernel/core/src/gateway/proxy/udp_proxy_engine.rs`（`compose_udp_ipv4_response`）、`udp_socket_runtime.rs`、`talen/kernel/core/src/socket/udp/layer.rs`、`talen/kernel/native/src/socket/udp_src/unix.rs`、`talen/kernel/native/src/socket/udp.rs`
- **现状**：
  - `compose_udp_ipv4_response` 先 `vec![0; 28+payload.len()]`，再 `ZCPacket::new_with_payload(buf)` 二次拷贝；
  - `udp_socket_runtime` 每任务常驻 `vec![0; 64*1024]`；
  - `recv_datagram_with_dst_ip` 每次 `BytesMut::with_capacity(8192)`（`MAX_UDP_SESSION_DATAGRAM_SIZE`），`recvmsg` 后 `set_len`；
  - `udp_session_layer_recv_task` 每包先 `classified_sessions.contains_key(&quic_key)`，再 `classify_udp_datagram` 解析，STUN 分支 `datagram_payload.clone()`。
- **优化方向**：
  - 直接按偏移构造 `BytesMut` 写入响应头+负载，消除中间 `Vec` 与二次拷贝；
  - 读缓冲池化（复用 `BytesMut`/`Vec`）或按实际 MTU 分配；
  - 分类结果只解析一次并复用；STUN 回包走借用/共享，避免整包克隆；
  - 任务常驻缓冲按实际 MTU 调整。
- **预期收益**：降低 UDP 转发每包分配次数与临时峰值内存。
- **风险与验证**：报文偏移/校验和/分片边界错误风险中等；需 UDP 代理、STUN、NAT 穿越集成测试 + 大流量压测。

### P1-4 smoltcp reactor 锁与 socket 扫描

- **位置**：`talen/kernel/core/src/gateway/smoltcp/tokio_smoltcp/reactor.rs`、`socket_allocator.rs`、`socket.rs`、`mod.rs`
- **现状**：
  - 单 reactor loop 每轮同时持 `iface` + `tcp_listeners` + `sockets` 三把锁；
  - 每轮 `for (_, socket) in sockets.iter_mut()` 遍历全部 socket 做关闭清理；
  - `BufferSize` 默认 tcp/udp rx/tx 各 8192；`MAX_BURST_SIZE = 100`；
  - `socket.rs` 多处 `sleep(1ms/10ms)` 轮询。
- **优化方向**：
  - 已关闭 socket 通过注册/注销队列或事件驱动清理，避免每轮全量扫描；
  - 评估锁粒度（将 listener/socket 状态访问拆短临界区，或合并到 reactor 自有结构减少跨锁）；
  - 按产品场景调整 `BufferSize`（低并发/代理实例可下调），并暴露可配置项；
  - 轮询型 `sleep` 改为 `Notify`/waker 驱动。
- **预期收益**：减少每轮锁竞争与无谓扫描；降低空闲与低并发下的唤醒次数和常驻内存。
- **风险与验证**：smoltcp 集成是数据面关键路径，改动需回归 TCP/UDP 代理、端口转发、DHCP/ICMP 等；用 `BufferSize` 调整需压测确认不降吞吐。

### P1-5 路由表增量更新与去克隆

- **位置**：`talen/kernel/core/src/peers/route/peer_ospf_route.rs`（`OspfRouteTable::build_from_snapshot`、`route_snapshot`、`gen_next_hop_map_with_least_hop/least_cost`、`build_route_info`）、`talen/kernel/core/src/peers/conn/peer_map.rs`（`get_gateway_peer_id`、`get_route_peer_info`）
- **现状**：
  - 路由更新时 `route_snapshot()` 克隆全部 `RoutePeerInfo` 到新集合，`build_from_snapshot` 再 clone 进 `peer_infos`，全量重建 `petgraph` 图、两张 next-hop map 与两个 `PrefixMap`，并以新 `Arc` 写入 `ArcSwap`；
  - `get_gateway_peer_id` 每次 `routes.read().await` 后线性迭代查找。
- **优化方向**：
  - 按变化 peer 做增量更新（局部重算下一跳与 CIDR 前缀条目），全量重建仅作为兜底/拓扑变更时路径；
  - 快照直接持有 `Arc` 共享数据，不在每轮同步时深拷贝；
  - `get_gateway_peer_id` 加轻量缓存（按目的/规模失效）或前置索引。
- **预期收益**：peer 数量大或路由抖动频繁时，降低同步任务 CPU 与分配峰值。
- **风险与验证**：需严格保证与全量重建结果一致（可保留全量路径做影子对比测试）；现有 OSPF 路由测试 + 拓扑抖动压测。

### P1-6 心跳与周期任务收敛（功耗）

- **位置**（部分示例，非全部）：
  - `talen/kernel/core/src/foundation/task.rs`（`reap_joinset_background` 1s 轮询，被 hole punch、udp socket_array、dataplane、port_forward、socks5、foreign_network、rpc server 等多处使用）；
  - `talen/kernel/core/src/peers/peer_manager.rs`（`PeerMaintenanceTasks`：access card GC 1s、clean_peer_without_conn 3s、recent_traffic GC 30s、traffic metrics GC 10ms sleep；E2E 同步 500ms ticker + 250ms pending sleep）；
  - `talen/kernel/core/src/peers/route/peer_ospf_route.rs`（`SyncRouteSession::session_task` 1s select + 50ms..5s 退避；`maintain_sessions` 1s）；
  - `talen/kernel/core/src/connectivity/stun/collector.rs`（10s/60s/600s/3600s 多档，无 STUN server 仍按长周期唤醒）；
  - `talen/kernel/core/src/connectivity/manual/mod.rs`（1s tick + 线性扫描全部 connectors）、`connectivity/direct/mod.rs`（30ms）、`listener/mod.rs`（1s reap + 20ms 重试）、`peers/peer_center/*`（1s/3s）。
- **优化方向**：
  - 合并 1s 级 reaper 为单个进程级 reaper 或改为 `JoinSet::join_next` 事件驱动；
  - 空闲期降频（指数退避到分钟级），状态变化用 notify/channel 唤醒；
  - 无 STUN server/无连接/无活跃会话时停止或拉长轮询；
  - 多个固定 ticker 合并到统一调度点，减少定时器数量与唤醒次数。
- **预期收益**：显著降低待机/空闲时的 CPU 占用与定时器唤醒（对移动端/后台常驻部署功耗最直接）。
- **风险与验证**：清理延迟、探测实时性可能略降；需逐项确认超时语义（如连接关闭、路由收敛时间）并通过长时空闲功耗/RSS 对比验证。

### P1-7 `TunStream` 头部与缓冲处理

- **位置**：`talen/kernel/native/src/instance/virtual_nic.rs`
- **现状**：
  - `poll_next` 用 `cur_buf.set_len(payload_offset)` 留出头部再读入，之后 `split()` 出 `BytesMut`；
  - 缓冲保留 2500/4KiB，超限时 `reserve` 重分配。
- **优化方向**：
  - 复核 `set_len` 头部未初始化是否会被后续逻辑读取（潜在 UB 面），改为明确的头空间预留/按目标类型一次构造；
  - 按 MTU（含 AEAD/ FEC 开销）预分配稳定容量，避免每包 `reserve` 抖动。
- **预期收益**：减少重分配与潜在未初始化读取问题；TUN 路径更可控。
- **风险与验证**：TUN 收包偏移与各 `ZCPacketType` 偏移表强相关，改动需覆盖所有类型转换测试 + 真机联调。

---

## 3. P2：结构性/按部署形态评估

### P2-1 加密后端硬件加速

- **位置**：`talen/Cargo.toml`（产品 feature 组合）、`talen/kernel/core/Cargo.toml`、`talen/kernel/core/src/tunnel/encrypt/{mod.rs,ring.rs,chacha20.rs}`
- **现状**：产品 `talen` 启用默认 `aes-gcm`（RustCrypto 纯软件实现），未启用 `ring-crypto` / `openssl-crypto` / `chacha20`；`RingCipherKind::clone` 在克隆时会重建 key（注意 Arc clone 时的开销）。
- **优化方向**：
  - 评估启用 `ring-crypto` 或 `openssl-crypto` 后端（硬件 AES-NI 加速），量化吞吐/CPU 收益与包格式兼容性（`StandardAeadTail` 16B tag + 12B nonce 布局一致）；
  - 修复 `RingCipherKind` 克隆重建 key 的问题（用 `Arc` 共享 key 调度）。
- **预期收益**：高吞吐场景加密 CPU 显著下降；移动/低功耗设备收益更大。
- **风险与验证**：跨平台构建（openssl 依赖）、协议兼容、密钥/重放语义；需双端互通与吞吐基准。

### P2-2 副本/深拷贝治理

- **位置**：`talen/kernel/core/src/packet/mod.rs`（`ZCPacket::clone`、`convert_type`）、`talen/kernel/core/src/host/packet.rs`、`talen/kernel/core/src/host/socket/udp.rs`（`HostUdpDatagram { data: Vec<u8> }`）等 guest/host seam
- **现状**：`ZCPacket::clone` 因 `BytesMut::clone` 为深拷贝；跨类型 `convert_type` 分配新 `BytesMut` 并拷贝 payload；host 侧 `HostUdpDatagram`/`HostPacket` 在 seam 上整包复制。
- **优化方向**：梳理真正需要克隆的点，改用 `Bytes`/`Arc` 共享或所有权移动；host seam 传递 `BytesMut`/`Bytes` 而非 `Vec`；明确哪些路径可零拷贝。
- **预期收益**：降低每包拷贝字节数与分配次数。
- **风险与验证**：涉及所有权与生命周期改动面大；需分阶段、以 profile 定位最热点优先。

### P2-3 每实例 runtime/线程模型

- **位置**：`talen/kernel/native/src/instance/runtime_executor.rs`、`instance/factory.rs`
- **现状**：`NativeInstanceExecutor` 每实例创建独立 runtime 与线程（默认 current_thread；`multi_thread` 时 `count.max(2)`）；多实例部署下线程数与调度开销叠加；已有 `--shared-runtime` 可共享。
- **优化方向**：
  - 评估默认共享 runtime 或按实例数自动合并；
  - 确保关闭实例时线程/runtime 正确释放。
- **预期收益**：多实例场景降低线程数、内存与调度开销。
- **风险与验证**：隔离性/阻塞任务相互影响需评估；实例生命周期与测试回归。

### P2-4 `MpscTunnel` 每包 semaphore 与批量发送

- **位置**：`talen/kernel/core/src/tunnel/mpsc.rs`（`MpscTunnelSender::prepare`、`MpscTunnel` 写任务）
- **现状**：每包 `try_acquire_owned()` 获取 network 队列槽位（480 槽），写任务每轮最多 feed 8 个后 flush；`prepare` 中还有 `Instant::now` 与过期检查。
- **优化方向**：按批预留槽位、减少每包原子 CAS；评估 feed 批量与 flush 阈值参数。
- **预期收益**：高 PPS 下降低队列操作开销；延迟/吞吐权衡需实测。
- **风险与验证**：背压语义与超时行为必须保持；隧道层单测 + 压测。

### P2-5 其他候选

- `RpcTransport::send` / `peer_advertisement`（`peer_manager.rs`）：每包/每次同步都查 `get_route_peer_info` 并可选加密、走 `send_msg_directly` 回环，评估缓存与合并。
- FEC（`peers/conn/fec/`）：RX 延迟分配 decoder 的行为确认；`FEC_MAX_OVERHEAD` 对 MTU 的影响已有处理。
- OSPF `build_route_info` 遍历 peer 时 clone 每个 info，评估直接借用或 `Arc` 共享。
- `socket/udp/layer.rs` 中频繁 `Arc::clone`（`socket`/`sessions`/`classified_sessions` 等）在每包/每 accept 路径上的成本，可减少临时 clone。

---

## 4. 建议实施顺序与验证方式

1. **先做 P0-1 / P0-2 / P0-3 / P0-4**：改动局部、易测试，直接减少每包锁/分配与固定唤醒。
2. **再做 P1-6（周期任务收敛）**：对功耗收益最大，但需逐项核对超时语义。
3. **P1-1 日志、P1-2 压缩、P1-3 UDP/代理、P1-4 smoltcp、P1-5 路由**：各自独立，可按 profile 结果选择。
4. **P2 视部署形态推进**：多实例/高吞吐/低功耗目标不同，优先级不同。

**验证基线建议**：
- 功能：`cargo test -p talen-core`、`cargo test -p talen-native`、产品 `cargo test --locked`；涉及协议/加密的补充双端互通测试。
- 性能：固定拓扑（空载、单 peer 低 PPS、多 peer 高 PPS、大包/小包、压缩开/关）对比 CPU%、RSS、线程数、上下文切换/唤醒次数；空闲态另测待机 CPU 与定时器唤醒。
- 资源：用 `perf`/`pprof` 火焰图确认热点变化；关注分配次数（如 jemalloc/mimalloc 统计或 `dhat`）。

---

## 5. 实施记录

| 日期 | 项 | 状态 | 说明/提交 |
|---|---|---|---|
| 2026-12-20 | 全量只读分析建档 | 完成 | 本文档，无代码改动 |
| 2026-12-20 | P0-1 指标热路径缓存 `CounterHandle` | 完成 | `stats.rs` 移除 `_key`、`get_counter` 去克隆；`context.rs` 缓存控制/队列满/拒绝计数 |
| 2026-12-20 | P0-2 `NonceGenerator` 无锁化 | 完成 | `encrypt/mod.rs` 单 `AtomicU64` 打包 generation+counter，CAS 递增；新增并发唯一性单测 |
| 2026-12-20 | P0-3 `Peer` 5s 清理任务惰性启动 | 完成 | `peer.rs` 仅多连接时启动，回落单连接/shutdown 时停止并清状态；新增单测 |
| 2026-12-20 | P0-4 `AesGcmCipher` 解密失败去 `println!` | 完成 | `encrypt/aes_gcm.rs` 仅返回错误，依赖调用方受控日志/计数 |
| 2026-12-20 | 验证 | 通过 | `cargo fmt --check`、`cargo test -p talen-core --lib`（1041 passed, 1 ignored）、`cargo check -p talen-native --all-targets`、`cargo clippy -p talen-core --all-targets`（改动文件无新告警） |
| 2026-12-20 | P1-1 日志路径分配与写入系统调用 | 完成 | 线程局部零分配格式化（tracing/log）；文件 sink 原子级别检查；静态 callsite Interest 缓存；64KB `BufWriter` + 100ms 定时 flush（`talen-log-flush` 线程，空闲零唤醒）+ panic/产品退出 flush；控制台保持逐行写 |
| 2026-12-20 | P1-1 验证 | 通过 | `cargo fmt --check`、`cargo test -p talen-native --lib common::log`（14 passed）、`tracing_rolling_appender`（9 passed）、`cargo check -p talen --all-targets`、`cargo clippy -p talen-native --lib --tests`（改动文件无告警） |
