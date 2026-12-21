# 内核层性能与资源消耗优化清单

> 范围：`talen/kernel/core`（`talen-core`）、`talen/kernel/native`（`talen-native`），必要时 `talen/kernel/proto`。
> 目标：降低 CPU 占用、内存占用/分配次数、锁与原子争用、后台唤醒与定时器功耗、系统调用与数据拷贝。
> 状态：2026-12-21 精简重整（事实截至 2026-12-20 静态分析 + Linux 实测）。P0 全部完成，P1-1 / P1-7 / P2-1 完成，P1-6 完成第一批；P1-2 暂缓；其余见第 4 节。

## 0. 总览

内核消耗主要来自高频小操作叠加：每包分配/拷贝、每包取锁查表、定时轮询与后台任务、加密/压缩后端、线程/runtime 模型。

| 项 | 主题 | 状态 | 结论/依据 |
|---|---|---|---|
| P0-1 | 指标热路径缓存 `CounterHandle` | ✅ | 控制包热路径去掉每包 `LabelSet` 分配与 DashMap 写锁 |
| P0-2 | `NonceGenerator` 无锁化 | ✅ | 单 `AtomicU64` 打包 generation+counter，每包一次 `fetch_add` |
| P0-3 | `Peer` 5s 清理任务惰性启动 | ✅ | 仅多连接时运行；单连接/空闲 peer 不再每 5s 唤醒 |
| P0-4 | AES-GCM 解密失败去 `println!` | ✅ | 异常路径不再绕过日志级别刷 stdout |
| P1-1 | 日志零分配格式化 + 缓冲落盘 | ✅ | 每事件堆分配约 5~6 次→0；文件写每行 1 次→按 64KB / 100ms 合并 |
| P1-2 | 压缩就地写 + zstd 解压 | ⏸ 暂缓 | 复审不成立/收益不可观测，保留触发条件与已知问题 |
| P1-3 | UDP/代理路径缓冲与拷贝 | 方案已出 | 实测往返 10 事件/71.4KB（含每响应包 64KB 零初始化）；方案见 `udp-proxy-path-optimization-plan.md` |
| P1-4 | smoltcp reactor 锁与扫描 | 待做 | 每轮三把锁 + 全量 socket 扫描，无 profile 证据 |
| P1-5 | 路由表增量更新与去克隆 | 待做 | 路由同步时全量克隆重建 |
| P1-6 | 心跳与周期任务收敛 | 🟡 第一批 | 空闲 CPU 0.12%→0.05%，vctx/s 24.5→14.6（Linux）；剩余 1s 任务绝对值已小 |
| P1-7 | `TunStream` 头部与缓冲 | ✅ | 修未初始化头部与紧容量越界 |
| P2-1 | 加密后端切 ring | ✅ | AEAD seal/open 快 2.84x~3.73x |
| P2-2 | 副本/深拷贝治理 | 待做 | 需 profile 定位热点，改动面大 |
| P2-3 | 每实例 runtime/线程模型 | 待做 | `--shared-runtime` 已存在，评估默认合并 |
| P2-4 | `MpscTunnel` 每包 semaphore | 待做 | 高 PPS 队列操作开销 |
| P2-5 | RingSocket 跨 runtime 唤醒 | 待做 | **下一步推荐**；200M UDP 实测两侧合计约 20%~30% CPU |
| P2-6 | 其他候选 | 顺手 | 若干零散小点 |

## 1. 下一步：P2-5 RingSocket 跨线程唤醒（第一步：批量投递 + 单次唤醒）

- **为什么是它**：剩余项中唯一有实测证据的大头。Linux 200Mbit/s UDP（1280B / 19531pps）perf：
  - 发送侧 `_raw_spin_unlock_irq` 19.8%（`RingSink::start_send → async_ringbuf 唤醒 → tokio current_thread Handle::schedule → eventfd_write`）；
  - 接收侧 `try_to_wake_up/futex_wake` 14.7%（主要来自 `do_forward_peers_to_nic → RingSink::start_send → wake_by_val`）；
  - 顶层 task：`SharedVirtualNicDispatcherTask::run` 30.7%、`do_forward_nic_to_peers_task` 11.4%、`MpscTunnel` 43.2%。
  - 含义：dispatcher 与成员实例分属不同 runtime/线程，数据面每包经 RingSocket 投递一次即一次跨线程唤醒，两侧合计粗估约 20%~30% CPU。
- **适用边界**：`RingSocket` / `RingTunnel` 仅用于 `shared_virtual_nic/dispatcher.rs`（多实例共享一张虚拟网卡）；单实例独占 TUN 不经过该路径，P2-5 不命中。
- **第一步（低侵入，先做这个）**：dispatcher 把连续读到的包合并为一次投递。`ZCPacket::batch` 已有（`MpscTunnelReceiver::dequeue`、RPC bidirect 会展开），需要让 `tunnel/ring.rs::RingStream` 等消费侧展开 batch，或在 `RingSocketSender` 增 `push_many`（一次推进 write_index、只唤醒一次）；保持 reserved capacity、背压与保序语义。先加唤醒计数或微基准确认实际唤醒次数下降再动结构。
- **第二步（视第一步结果）**：waker coalescing（仅消费侧已 park 时唤醒；`async_ringbuf` 目前每次 `set_write_index` 都 `AtomicWaker::wake`），或与 P2-3 合并评估同线程调度（跨线程调度退化为同线程任务，无 eventfd/futex 系统调用）。
- **验证**：perf 对比 `eventfd_write` / `futex_wake` 占比与 dispatcher 任务占比；200M UDP 的 CPU% / pps / 丢包 / 延迟 / vctx；`RingSocket`、`RingTunnel`、`MpscTunnel`、`shared_virtual_nic` 单测；可先加 `RingSocketSender` 批量推送/唤醒次数微基准做前后对比。
- **如果不做 multi-instance 共享 NIC 形态**：剩余项都没有 profile 证据，先跑一轮单实例 perf 再选型；候选中 P1-3 最局部（UDP 代理路径每包分配/拷贝），可先做。P1-6 剩余的 1s 任务绝对值已很小（空闲 CPU 0.05%、单项 <0.02ms/s），只对移动端/后台常驻功耗有边际价值。

## 2. 已完成项（简）

### P0（2026-12-20，`414b620`；复审修正 `e7706fc`）

- **P0-1 指标热路径**：`stats.rs` 的 `CounterHandle` 移除未使用的 `_key`（`MetricKey` 留在 `StatsManager` 映射），`get_counter` 不再克隆；`CorePeerContext` 按 `network_name` 缓存控制流量 4 个句柄、按 `(network_name, reason)` 缓存拒绝计数、按 `network_name` 缓存队列满计数（容量上限 8/16，超限清空）。热路径由每包 2 次 `LabelSet` + 2 次 `get_counter`（DashMap 写锁）降为短 mutex + 原子加。`UnsafeCounter::touch()` 未改（1 load + 1 store，留待 profile）。
- **P0-2 Nonce 无锁**：`tunnel/encrypt/mod.rs` 用单个 `AtomicU64` 打包 `(generation << 32) | counter`，`next_nonce` 一次 `fetch_add(1)`（wait-free，自然进位换前缀）；有效前缀 = `boot_prefix XOR generation`，线格式仍为 12B；耗尽 panic（实际不可达）。并发唯一性单测 8 线程 × 64 次跨回绕精确集合比对，另有耗尽分支单测。
- **P0-3 `Peer` 清理任务**：`peer.rs` 的 `default_conn_clear_task` 改为惰性任务槽；`add_peer_conn` 仅在 `conns.len() > 1` 时启动，回落单连接或 shutdown 时停止并清 `data_active` / `fast_ping`。状态迁移在任务锁内判定并串行化（消除连接数 TOCTOU），stop 用 `abort` + `await` 后再清理（避免 tick 写回残留）。
- **P0-4 解密失败**：`encrypt/aes_gcm.rs` 移除 `println!`，仅返回 `Error::DecryptionFailed`，由调用方限频日志/计数。

### P1-1 日志路径（`f9b95d3`；复审修正 `e7773b3`）

- **零分配格式化**：`common/log/mod.rs` 线程局部复用缓冲（事件级 `EVENT_SCRATCH` + 行级 `LINE_SCRATCH`），`write!` 直接拼行；时间戳一次取时钟并复用于双 sink；缓冲 >16KB `shrink_to(16KB)`；重入时回退临时缓冲。
- **过滤与锁**：文件 sink 只用原子 level rank（`FileSink::enabled` 不再每事件 `state.read()`）；文件 sink 不可动态 reload 时 `register_callsite` 返回固定 `Interest`（禁用 callsite 直接短路），可 reload 时仍 `sometimes`。`feature = "tracing"` 诊断构建有意不做全局过滤（会屏蔽 `ConsoleLayer`）。
- **落盘**：`tracing_rolling_appender` 改 64KB `BufWriter<File>` + 脏标记；进程级 `talen-log-flush` 线程按 100ms 合并 flush，空闲在 condvar 上无限等待；显式 `flush()` 立即落盘。崩溃窗口（100ms）用 `panic.rs` 的有界 `try_flush()` 和 `FlushLogOnDrop` 覆盖（`run.rs`、Windows 服务、native CLI 入口、服务事件循环）。
- **有意保留**：控制台仍逐行 `write_all`（实时性与交错顺序）；双 sink 非彩色时单次渲染共用行字节。硬杀进程（SIGKILL/abort）最多丢尾部 100ms 日志。

### P1-7 `TunStream`（`f305779`）

- `virtual_nic.rs` 抽出 `poll_next_tun_packet`；头部前缀用 `resize(payload_offset, 0)` 替代未初始化 `set_len`（原实现转发路径会读到残留字节）；容量判断改为 `capacity() - len() < READ_LEN + TAIL_RESERVED_SIZE` 并断言余量（修 2500 ≤ capacity < 2500+offset 的越界）；尾部 `TAIL_RESERVED_SIZE` 预留语义不变；新增两项单测。

### P1-6 第一批：E2E 热路径与周期任务（`8db1e87`）

- **配置去分配**：新增 `Copy` 的 `E2eHotConfig`（`config/e2e.rs`，含 `rekey_deadline_after_install`），热路径不再每包/每轮克隆含 `Vec` 的 `E2eConfig`。
- **策略短路**：`requires_protection` / `outbound_mode` 先判本地 `require`、`must_e2e`、`has_policy`，非候选直接返回，不查 attached ring。
- **周期任务收敛**：500ms ticker 在 `needs_periodic_sync()` 为假时不 spawn `sync_all`；`update_peer_remote_flags` 标志不变时不写 `ArcSwap`；pending flush 在队列为空时 `notified().await`（原 250ms 轮询），`notify_waiters` 改 `notify_one`。
- **Linux 实测**（Debian 13 / Ryzen 7 8745HS 4vCPU，两 netns veth，peer 经 TCP 直连，iperf3 UDP 200Mbit/s 1280B）：

  | 指标 | 修改前 | 第一轮 | 第一批后 |
  |---|---|---|---|
  | 空闲 CPU | 0.12% | 0.08% / 0.07% | 0.05% / 0.05% |
  | vctx/s | 24.5 | 14.5 | 14.6 / 14.8 |
  | RSS / 线程 | 13.3MB / 3 | 13.2MB / 3 | 13.2MB / 3 |

  - 空闲 profile：500ms ticker 7.3% → 8.79% → 3.16%；250ms pending 轮询 6.9% → 2.53% → 跌出前 25；剩余热点 `maintain_session_tasks` 3.0%、`update_my_peer_info_routine` 2.6%、`session_task` 2.6% 等（绝对值 <0.02ms/s）。
  - 负载：A/B 62.67% / 67.20%（修改前 62% / 66.5%，波动内），0/273440 丢包，无回归。

### P2-1 加密后端切 ring（`07e8954`）

- `talen/Cargo.toml` 产品 feature `aes-gcm` → `ring-crypto`（ring 已由 `endpoint-discovery` 编入，无新增依赖、`Cargo.lock` 不变）；线格式不变；同步更新 `docs/talen-design.md`、`docs/cargo-dependency-plan.md`。
- bench `e2e_datagram`（Windows x86_64，criterion point estimate）：seal/open aes128/aes256 在 1280B/1500B 上由 900~1105ns 降至 249~389ns，加速 2.84x~3.73x（两轮复跑 −65%~−73%，p<0.05）。

## 3. 暂缓：P1-2 压缩就地写 + zstd 解压（不立项）

- **结论**：不做 `compress_into(&mut BytesMut)` 就地写，也不做进程级压缩上下文共享池。
- **理由**：① 输入 payload 与输出同在 `BytesMut` 尾部且要求压缩增大时保留原文（`buf.len() + COMPRESSOR_TAIL_SIZE > pm_header.len` 回退），中间缓冲消不掉，最多省每包一次 `Vec::with_capacity`，CPU 由 zstd 主导；② 解压重试仅在 `data_compress_algo` 开启且压缩率 >2 时进入，默认关闭，RPC 压缩量级低、非 profile 热点；③ `CTX_MAP`/`DCTX_MAP` 已是线程局部每线程一份，`multi_thread_count=2` 时有界，共享池是负优化；④ 错误文案匹配（`contains("buffer is too small")`）由 lockfile 固定 zstd 版本 + `test_zstd_compress`（4096 个 `'a'`）兜底。
- **已知问题（暂不修）**：接收端解压重试上限 = `max(32 × 压缩后长度, 64 KiB)`，而 `compress_packet` 只要压缩后更小就发送。当 RPC body > 64KiB 且压缩率 > 32x（高重复 JSON / 配置导出 / 事件日志等）时发送端成功、接收端 5 轮都装不下，确定性失败（`Failed to decompress data after multiple attempts`）。数据面单包 ≤ MTU 不受影响。
- **重新评估触发条件**（任一）：① 有部署实际开启 `data_compress_algo` 且 profile 显示 zstd 解压占比可观；② 计划升级 zstd crate；③ 出现 RPC 解压失败现场；④ 做「跳过不可压流量」策略时顺带统一压缩模块。届时用 `zstd_safe::get_frame_content_size` 单次到位（数据面直接用 `pm_header.len`）并改类型化错误判断，同时消除 >32x 上限问题。

## 4. 其余待做项

### P1-6 剩余：1s 级周期任务（功耗）

- **位置**：`foundation/task.rs`（`reap_joinset_background` 1s 轮询，多模块共用）、`peer_ospf_route.rs`（`maintain_sessions` 1s、`sync_all` 1s select）、`peer_manager.rs`（`maintain_session_tasks`、`update_my_peer_info_routine`、`run_accepted_task_runner`）、`connectivity/{manual,direct,listener}`、`peers/peer_center/*`。
  - 已订正：traffic metrics GC 已为事件驱动（非 10ms 轮询），不计入。
- **方向**：合并为进程级 reaper 或 `JoinSet::join_next` 事件驱动；空闲期指数退避 + notify 唤醒；无 STUN server / 无连接 / 无活跃会话时停表；多个固定 ticker 合并到统一调度点。
- **现状评估**：profile 剩余单项均 <0.02ms/s，空闲 CPU 已 0.05%，中等收益；对移动端/后台常驻有意义。
- **风险**：清理延迟、探测实时性、超时语义（连接关闭、路由收敛）需逐项核对 + 长时空闲功耗/RSS 对比。

### P1-3 UDP/代理路径缓冲与拷贝（方案 + 基线实测已完成，未实施）

- **详案**：`docs/udp-proxy-path-optimization-plan.md`（逐点清单、实测数据、分阶段方案、验证口径）。
- **实测基线**（Windows x86_64 release，1232B payload 单分片往返）：10 次分配 / 71 428 B / 4 次拷贝；其中接收循环每响应 datagram `vec![0; 64KB]`（alloc+zero+free 微测 1.78µs），compose 3 次分配（临时 1 260B 零初始化 + `ZCPacket` 1 296B + `Vec` 224B）。
- **Phase 1**（仅 `gateway/proxy/` 四个文件）：接收缓冲复用 + 许可预算（常驻 ≤8MB，超限回退现状）、sink 改同步 + `&[u8]`、请求 payload 零拷贝借用（`payload_bytes` → `freeze`）、响应直写 ZCPacket + `UdpProxyResponsePackets`、`UdpProxyRuntime` 去 `#[async_trait]`。预期往返 → 3 次分配 / 1 424 B（字节 −98%），拷贝 4 → 1；每响应包省 ~2µs（主要为 64KB 清零）。
- **Phase 2**（可选，跨 crate）：`VirtualUdpSocket` 去 `#[async_trait]` → 1 次 / 1 296 B。
- **范围**：仅 `gateway/proxy` 的 UDP NAT 代理路径；`socket/udp/layer.rs`（UDP 会话/隧道层）不在内，另行评估。

### P1-4 smoltcp reactor 锁与 socket 扫描

- **位置**：`gateway/smoltcp/tokio_smoltcp/{reactor.rs, socket_allocator.rs, socket.rs, mod.rs}`。
- **现状**：单 reactor 每轮同时持 `iface` + `tcp_listeners` + `sockets` 三把锁；每轮遍历全部 socket 做关闭清理；`BufferSize` 默认 rx/tx 各 8192、`MAX_BURST_SIZE = 100`；多处 `sleep(1ms/10ms)` 轮询。
- **方向**：关闭 socket 走注册/注销队列或事件驱动；拆短临界区或收进 reactor 自有结构；`BufferSize` 暴露可配置并按场景下调；`sleep` 轮询改 `Notify`/waker。
- **收益/风险**：减少锁竞争与无谓扫描、降空闲唤醒和常驻内存；数据面关键路径，需回归 TCP/UDP 代理、端口转发、DHCP/ICMP，并压测确认不降吞吐。

### P1-5 路由表增量更新与去克隆

- **位置**：`peers/route/peer_ospf_route.rs`（`build_from_snapshot`、`route_snapshot`、`gen_next_hop_map_*`、`build_route_info`）、`peers/conn/peer_map.rs`（`get_gateway_peer_id`、`get_route_peer_info`）。
- **现状**：路由更新时 `route_snapshot()` 克隆全部 `RoutePeerInfo`，`build_from_snapshot` 再 clone 进 `peer_infos`，全量重建 petgraph、两张 next-hop map 与两个 `PrefixMap` 并以新 `Arc` 写 `ArcSwap`；`get_gateway_peer_id` 每次读锁后线性查找。
- **方向**：按变化 peer 增量更新（局部重算下一跳与 CIDR 条目），全量重建仅作兜底/拓扑变更路径；快照共享 `Arc` 不深拷贝；`get_gateway_peer_id` 加轻量缓存或前置索引。
- **收益/风险**：大 peer 规模/路由抖动时降 CPU 与分配峰值；需与全量结果一致（可保留全量路径做影子对比），现有 OSPF 测试 + 拓扑抖动压测。

### P2-2 副本/深拷贝治理

- **位置**：`packet/mod.rs`（`ZCPacket::clone`、`convert_type`）、`host/packet.rs`、`host/socket/udp.rs`（`HostUdpDatagram`）等 guest/host seam。
- **现状**：`ZCPacket::clone` 为 `BytesMut` 深拷贝；`convert_type` 分配新 `BytesMut` 再拷贝 payload；host seam 整包复制。
- **方向**：梳理真正需要克隆的点，改 `Bytes`/`Arc` 共享或所有权移动；host seam 传 `BytesMut`/`Bytes`。涉及所有权与生命周期，需分阶段、按 profile 热点优先。

### P2-3 每实例 runtime/线程模型

- **位置**：`instance/runtime_executor.rs`、`instance/factory.rs`。
- **现状**：每实例独立 runtime + 线程（默认 current_thread；`multi_thread` 时 `count.max(2)`）；多实例线性叠加；已有 `--shared-runtime` 可共享。
- **方向**：评估默认共享或按实例数自动合并；确保关闭实例时线程/runtime 释放。需评估隔离性/阻塞任务相互影响。

### P2-4 `MpscTunnel` 每包 semaphore 与批量发送

- **位置**：`tunnel/mpsc.rs`（`MpscTunnelSender::prepare`、写任务）。
- **现状**：每包 `try_acquire_owned()` 取槽（480 槽），写任务每轮最多 feed 8 个后 flush；`prepare` 还做 `Instant::now` 与过期检查。
- **方向**：按批预留槽位、减少每包 CAS；评估 feed 批量与 flush 阈值。背压与超时语义必须保持，需隧道层单测 + 压测。

### P2-5 RingSocket 跨线程唤醒（详见第 1 节）

- 顶层证据与三步方向见第 1 节；涉及 `socket/ring.rs`、`tunnel/ring.rs`、`shared_virtual_nic/dispatcher.rs`、`instance/virtual_nic.rs`。

### P2-6 其他候选

- `RpcTransport::send` / `peer_advertisement`（`peer_manager.rs`）：每包查 `get_route_peer_info`、可选加密、走 `send_msg_directly` 回环，评估缓存与合并。
- FEC（`peers/conn/fec/`）：确认 RX 延迟分配 decoder 的行为。
- OSPF `build_route_info` 遍历 peer 时 clone 每个 info，评估借用或 `Arc`。
- `socket/udp/layer.rs` 每包/每 accept 的 `Arc::clone`（`socket`、`sessions`、`classified_sessions`），减少临时 clone。

## 5. 推进顺序与验证基线

1. **P2-5 第一步**（shared virtual NIC 形态）：唯一有实测证据的剩余大项；视结果做第二步或与 P2-3 合流。
2. **单实例/通用形态**：先单实例 200M UDP perf 定位，再在 P1-3（最局部）与 P2-2 之间选。
3. **功耗目标（移动端/常驻）**：P1-6 剩余 1s 任务，按 profile 逐项核对超时语义后收敛。
4. **场景触发**：大 peer 规模/路由抖动 → P1-5；smoltcp 代理并发高 → P1-4；多实例部署 → P2-3；高 PPS → P2-4。

**验证基线**：
- 功能：`cargo test -p talen-core`、`cargo test -p talen-native`、产品 `cargo test --locked`；涉及协议/加密补双端互通测试。
- 性能：固定拓扑（空载、单 peer 低 PPS、多 peer 高 PPS、大包/小包、压缩开/关）对比 CPU%、RSS、线程数、vctx/唤醒次数；空闲态另测待机 CPU 与定时器唤醒。
- 资源：`perf`/`pprof` 火焰图确认热点变化；`dhat`/jemalloc 统计分配次数。

## 6. 实施记录

| 日期 | 项 | 提交 | 结果/验证 |
|---|---|---|---|
| 2026-12-20 | 全量只读分析建档 | — | 本文档前身 |
| 2026-12-20 | P0-1 ~ P0-4 | `414b620` | `talen-core --lib` 1041 passed, 1 ignored；`cargo check -p talen-native --all-targets` |
| 2026-12-20 | P0 复审修正（P0-2 打包进位 + 耗尽单测；P0-3 锁内迁移 / abort+await / shutdown 无条件） | `e7706fc` | `peers::conn::peer` 12 passed；`network_nonce` 4 passed；`talen-core --lib` 1043 passed |
| 2026-12-20 | P1-1 日志零分配 + 缓冲 | `f9b95d3` | `common::log` 14 passed；`tracing_rolling_appender` 9 passed |
| 2026-12-20 | P1-1 复审修正（单次渲染、panic 有界 flush、退出守卫、16KB 回收） | `e7773b3` | `common::log` 16 passed；appender 12 passed |
| 2026-12-20 | 文档订正与复审记录 | `27e03a4` | 文档 |
| 2026-12-20 | P2-1 加密后端切 ring | `07e8954` | bench 2.84x~3.73x；`tunnel::encrypt` 17 passed；`talen` 128 passed |
| 2026-12-20 | P1-7 `TunStream` | `f305779` | `instance::virtual_nic` 4 passed, 2 ignored |
| 2026-12-20 | P1-6 第一批（E2E） | `8db1e87` | Linux 空闲 CPU 0.12%→0.05%、vctx/s 24.5→14.6；200M UDP 0/273440 丢包 |
| 2026-12-20 | P1-2 复审暂缓 | — | 无代码改动 |
| 2026-12-20 | 记录 Linux 实测与 P2-5 证据 | `60b056d` | 文档 |
| 2026-12-21 | 精简重整 + 下一步建议 | — | 文档 |
