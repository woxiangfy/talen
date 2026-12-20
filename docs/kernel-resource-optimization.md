# 内核层性能与资源消耗优化清单

> 范围：`talen/kernel/core`（`talen-core`）、`talen/kernel/native`（`talen-native`），必要时涉及 `talen/kernel/proto`（`talen-proto`）。
> 目标：降低 CPU 占用、内存占用/分配次数、锁与原子争用、后台唤醒与定时器功耗、系统调用与数据拷贝。
> 状态：2026-12-20 基于只读静态分析整理；截至 2026-12-20 已实施 P0-1 / P0-2 / P0-3 / P0-4 / P1-1（含复审后小修）、P1-7 复核修正、P2-1（产品切换 ring-crypto，基准实测）、P1-6 第一批（E2E 热路径与周期任务收敛，Linux 实测），P1-2 复审后暂缓/不做，其余未实施；实施后请在文末「实施记录」登记。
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
- **实施（2026-12-20，含复审修正）**：
  - `state: AtomicU64` 打包 `(generation << 32) | counter`，`next_nonce` 每包一次 `fetch_add(1)`（wait-free；`(g, u32::MAX) + 1` 自然进位为 `(g+1, 0)`，正好完成换前缀），读取 `generation` 与 `counter` 来自同一原子字，96-bit nonce 映射保持单射；`Relaxed` 对单原子修改序足够。
  - 有效前缀 = `boot_prefix XOR generation`（boot_prefix 仍是构造时随机 64-bit）；`counter == u32::MAX` 槽位照旧跳过并推进 generation，线格式仍为 `prefix(8B) || counter(4B)` 12 字节不变。`generation` 用尽（2^64 包）时 panic（旧实现为无限换随机前缀、不 panic；该边界实际不可达）。
  - 语义差异说明：generation 只改变前缀低 32 位（高 32 位在实例生命周期内固定），与旧实现“回绕时重新随机 64-bit 前缀”不同；但单实例内保证无碰撞（旧实现有约 `G^2/2^65` 生日碰撞），跨实例/重启碰撞期望与旧实现同阶（约 `G_A*G_B/2^64`），且 nonce 明文随包携带，确定性不构成安全问题。
  - 单测：`network_nonce_rotation_is_unique_across_threads` 加强为 8 线程 × 64 次、跨一次回绕并逐项比对精确 nonce 集合；新增 `network_nonce_exhaustion_panics_instead_of_reusing_nonces` 覆盖耗尽分支；原有前缀/回绕测试保持通过。
- **预期收益**：消除数据面每包一次互斥锁；高 PPS 多线程场景减少争用（无竞争互斥锁本身约 10–20ns，收益有限；CAS 循环在多线程争用时可能自旋，故用 `fetch_add`）。
- **风险与验证**：nonce 唯一性/回绕/耗尽语义已由单测覆盖；加密互通测试通过（AES-GCM 现有用例）。与旧版互通不受影响（nonce 仅随包携带）。

### P0-3 `Peer::new` 无条件 5s 任务按需启动（✅ 已实施 2026-12-20）

- **位置**：`talen/kernel/core/src/peers/conn/peer.rs`（`default_conn_clear_task`）
- **现状**：`Peer::new` 无条件 spawn 每 5s 循环，遍历 `conns` 并更新 `fast_ping`；只有一条连接或长期空闲的 peer 也会持续唤醒。
- **优化方向**：
  - 连接集合变化时再启动/重武装 timer，或改用 `ArcSwapOption` / 事件通知驱动；
  - 空 `conns` 时不轮询，等待连接建立事件。
- **实施（2026-12-20）**：
  - `default_conn_clear_task` 改为 `Arc<Mutex<Option<AbortOnDropHandle<()>>>>`，创建 peer 时不再 spawn。
  - `add_peer_conn` 在 `conns.len() > 1` 时调用 `ensure_default_conn_clear_task()` 惰性启动（5s 周期逻辑保持不变：>1 连接清 `default_conn` 缓存、按近 5s 数据活跃度设置 `fast_ping`）。
  - 关闭事件监听器移除连接后若 `conns.len() <= 1`，或收到 shutdown 通知时，调用 `stop_default_conn_clear_task` 停止任务并清零 `data_active` 与剩余连接的 `fast_ping`。
  - 新增单测 `default_conn_clear_task_runs_only_while_multiple_conns_exist`。
  - **复审修正（2026-12-20）**：① `ensure_default_conn_clear_task` 启动任务前先 `data_active.store(false)`，避免单连接期间积累的 `data_active=true`（当时无人消费）让首个 5s tick 把全部连接的 `fast_ping` 误置 true；② shutdown 分支改调 `stop_default_conn_clear_task`，使代码与文档一致（实际清零 `data_active` 与剩余连接 `fast_ping`）；新增单测 `starting_clear_task_discards_stale_activity_and_shutdown_clears_fast_ping`。
  - **复审修正二（2026-12-20）**：③ `conns.len()` 与任务槽迁移存在 TOCTOU：原实现 `add_peer_conn` 与 close 监听都在锁外判长度、锁内改槽，二者交错时可能「2 连接却把任务停掉」（`default_conn` 不再每 5s 刷新、`fast_ping` 冻结）或「单连接却把任务启起」（5s 唤醒常驻，部分抵消优化）；现 `ensure_*` 在任务锁内重查 `len > 1`，`stop_*` 在任务锁内以 `len <= 1` 决定是否摘除句柄，两侧共用同一把锁串行化；④ stop 改为 `abort` 后 `await` 被中止任务，再在 `len <= 1 && slot.is_none()` 下清理 `data_active`/`fast_ping`，避免 abort 是异步的——tick 恰在执行中时可在 stop 清零后把 `fast_ping` 写回 true 并因任务已中止而永久残留（单连接退化为 1s 快 ping）；⑤ shutdown 改用无条件 `shutdown_default_conn_clear_task`（不受 `len > 1` 守卫约束）；close 监听循环把可能 `await` 的状态迁移移出 `select!` 分支；新增单测 `clear_task_transitions_are_guarded_by_connection_count`（覆盖单连接调 ensure 不启动、多连接调 stop 不停止、2→1→2 停止与干净重启）。
- **预期收益**：单连接/空闲 peer 不再每 5s 唤醒与遍历 `conns`；每 peer 省一个常驻定时任务。
- **风险与验证**：仅影响 `fast_ping`/默认连接缓存刷新起点（从创建后 5s 变为第二条连接建立后 5s），语义与周期不变；peer 相关测试通过（12 passed）。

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
  - `Logger::emit` 每条日志 `record.args().to_string()` 一次，再 `format_line()` 拼一次 `String`（两条分配，双 sink 时控制台与文件各拼一份）。
  - 控制台直接 `io::stderr()/stdout().lock().write_all(...)`，无缓冲，每条一次写系统调用。
  - 文件 sink 用 `LineWriter<File>`（行缓冲），每行一次 `write` syscall，且整个 appender 位于 `parking_lot::Mutex` 内。
  - `EventSubscriber::enabled` 每事件进 `FileSink::enabled`：级别通过 `max_level` 原子检查后还要读 `state` RwLock 再做 target 过滤；`max_level_hint` 只在订阅者注册/兴趣缓存重建时读取 `file.max_level()`（读 `state` 锁，非每事件）；默认级别 `Info`。
- **优化方向**：
  - 复用线程局部 `String` 缓冲，`write!` 直接拼行；控制台外包 `BufWriter` 批量 flush；
  - 文件 sink 改大块缓冲（如 64KB）按阈值/定时 flush（权衡崩溃丢失窗口）；
  - 先做 level 短路再取锁/读状态；热模块按 target 静态过滤或缓存 target 匹配结果。
- **实施（2026-12-20）**：
  - **格式化为零稳态分配**：`log/mod.rs` 新增线程局部复用缓冲（`EVENT_SCRATCH`：message/fields；`LINE_SCRATCH`：timestamp/line）。`emit_event` 用 `write!`/`push_str` 直接写入复用缓冲，字段与 message 直接拼成一行，不再 `to_owned`/`format!` 两次；`log::Log::log` 直接以 `record.args()` 格式化进行缓冲（仅 WINTUN 错误降级路径保留 `to_string()`）；时间戳用 `now.format(...)` 写入复用缓冲，`Local::now()` 每行只取一次并复用给文件 sink（不再二次取时钟）；`chrono` 格式与 `to_rfc3339_opts(Millis)` 等价（既有时间戳长度/解析测试通过）。复用缓冲用 `try_borrow_mut`，重入时回退临时缓冲避免 panic。
  - **热路径去锁**：`FileSink::enabled` 不再每事件 `state.read()`（文件 sink 始终是单一默认级别、无 target 前缀），只用原子 `max_level` rank；`Logger::max_level` 改用预存的 console rank + 文件原子 rank（`max_level_hint` 不再读锁）；文件 `FileState` 只保留 `level`。
  - **静态 callsite 兴趣缓存**：`EventSubscriber::register_callsite` 在文件 sink 不可动态 reload（`file.dynamic() == false`，产品默认路径）时按当前固定级别返回 `Interest::always`/`Interest::never`，使被禁用的 callsite 免每事件 enabled 检查；可 reload 时仍返回 `Interest::sometimes` 保证运行时改级别生效。**适用边界（2026-12-20 复核结论）**：仅对 `not(feature = "tracing")` 的 `EventSubscriber` 生效；`feature = "tracing"` 构建的订阅者是 `registry().with(ConsoleLayer).with(EventLayer)`，`ConsoleLayer`（tokio-console 诊断）是普通 layer，对全部 span/event（含 debug/trace）返回 `Interest::always()`，因此全局 callsite/级别过滤无法只作用于本 logger——给 `EventLayer` 加 `enabled`/`max_level_hint`/`register_callsite` 会全局屏蔽 `ConsoleLayer` 的 instrumentation（且与 `ConsoleLayer` 求并后也不产生静态捷径）；改用 per-layer `Filtered` 时事件仍需为 `ConsoleLayer` 构造并派发，只能省掉 `on_event` 内的 `enabled` 复检，收益与额外过滤开销相抵。结论：诊断用 `tracing` 构建有意不做额外过滤（`tracing_backend.rs` 注释说明），仅由 `emit_event` 的 `Logger::enabled` 过滤；该 feature 未被任何产品构建启用。默认全局 Info 时 debug/trace 已由 `max_level_hint` 全局过滤，缓存的增量收益主要在混合级别配置（如 file Debug + console Info、`RUST_LOG` 分 target）。
  - **文件 sink 批量写 + 定时 flush**：`tracing_rolling_appender` 的 writer 由 `LineWriter<File>` 改为 64KB `BufWriter<File>`；`FileAppenderWrapper` 增加 dirty 标记与进程级 `talen-log-flush` 线程：有脏数据时按 100ms 间隔合并 flush，无脏数据时在 condvar 上无限等待（空闲零唤醒；`Weak` 注册表、不持有 appender 强引用）。显式 `flush()`（`log::Log::flush` / 新增 `common::log::flush()`）仍立即落盘。为规避 100ms 崩溃丢失窗口：`utils/panic.rs` 在 panic 退出前调用有界 `log::try_flush()`（最多等 appender 锁 100ms 后放弃，避免 panic 线程自身持锁时死锁）；`common::log` 提供公共 RAII 守卫 `FlushLogOnDrop` 覆盖所有正常/错误退出路径。**panic hook 内的日志行也不再阻塞（2026-12-20 复审修正）**：两条 `log::error!` 改走 `common::log::panic_error(format_args!(...))` → `FileSink::try_emit_line` → `FileAppenderWrapper::try_write_line`（`try_lock` 最多等 100ms、不触碰 flush registry 锁，与 `try_flush` 共用 `PANIC_LOCK_GIVE_UP`）；超时则跳过主日志行（panic 信息仍由 hook 直接写 stderr 与 `talen-panic.log`），写成功时由末尾 `try_flush` 落盘。
  - **flush 失败重试与缓冲峰值回收（2026-12-20 复审补齐）**：① `flush_locked` 在 `appender.flush()` 失败时恢复 `dirty=true`，`flush_inner` 重新注册并唤醒定时线程按 100ms 重试，不再出现“标记已净但未落盘”；② 线程局部格式化缓冲超过 16KB 保留上限时 `shrink_to(16KB)`，避免单次大日志把峰值容量长期钉在长驻 worker 线程上；③ 双 sink 且非彩色（非 TTY/服务/`NO_COLOR`）时只 `render_line` 一次，同一行字节同时写控制台与文件（产品默认 console=Info、file=Info 下每行不再渲染两次，`log::Log` 路径的用户 `Arguments` 也不再求值两次；终端彩色场景仍分别渲染）。
  - **退出 flush 覆盖（2026-12-20 复审补齐）**：① 产品 `talen/src/run.rs` 在 `init_logging` 后持有 `FlushLogOnDrop`（覆盖 `run_until` 内所有返回/错误路径）；② Windows 服务入口 `service/windows/runtime.rs::service_main` 持有守卫，覆盖 `run_until` 返回之后的 `service stopped` / `service failed` 末行日志；③ native CLI（`easytier-core`）`kernel/native/src/core.rs::main` 持有守卫，覆盖末尾 `Stopping talen...` 与错误日志；④ Windows 服务事件循环 `win_service_event_loop` 在 `std::process::exit(0/1)` 前显式 `log::flush()`（`process::exit` 不执行 Drop）。
  - **未做（有意保留）**：控制台仍逐行 `write_all`（终端/重定向的行实时可见性与 `println!` 交错顺序优先；库默认仅 CORE target 的 Info，但产品入口 `resolve_log_options` 未显式配置时控制台默认为全部 target 的 Info，因此双 sink 下靠单次渲染复用行缓冲抵消控制台写入的格式化开销）。如需进一步降控制台 syscall，可后续按“非 TTY 才批量 + 定时 flush”单独评估。`pub mod tracing_rolling_appender` 的 `RollingFileAppender::write` 缓冲语义变化（外部直接使用者需显式 flush）已在代码注释注明，仓库内仅 logger 使用。
  - **测试**：新增 `file_sink_flushes_buffered_lines_on_timer_without_explicit_flush`、`static_callsite_interest_matches_fixed_levels`、`reloadable_file_sink_keeps_callsites_runtime_filtered`、`oversized_thread_local_buffers_are_shrunk_after_use`、`try_flush_gives_up_when_appender_lock_is_held`、`try_write_line_gives_up_when_appender_lock_is_held`、`try_write_line_is_committed_by_try_flush_without_registry`、`panic_error_is_written_through_bounded_path`；日志/滚动 appender 既有单测全部通过。
- **预期收益**：稳态日志每事件堆分配由约 5~6 次（message/fields/finish/timestamp/line；控制台+文件时两条 line）降为 0（每线程首次使用、重入回退与 WINTUN 错误降级路径除外）；文件写 syscall 由每行 1 次降为每次 flush 合并 1 次（连续/突发日志按 100ms 或 64KB 触发；低于 10 行/s 时仍约每行 1 次）；被禁用的 callsite 在 tracing 层直接短路（默认全局 Info 时已由 `max_level_hint` 过滤，缓存主要惠及混合级别）；`max_level_hint` 不再读文件状态锁（注册/重建时调用），每事件文件 sink 的 RwLock 读消除。
- **风险与验证**：滚动/命名策略、`RUST_LOG` 过滤语义、时间戳格式由既有单测覆盖（`cargo test -p talen-native --lib common::log`、`tracing_rolling_appender` 全部通过）；100ms 内强制终止（SIGKILL/abort 绕过 panic hook）最多丢尾部 100ms 日志，属已记录的权衡；panic 路径 `try_write_line` / `try_flush` 各在锁/registry 被占用超过 100ms 时放弃（优先保证进程退出；此时主日志可能缺 panic 提示行，但 stderr 与 `talen-panic.log` 仍有完整记录）；`feature = "tracing"` 诊断构建不做全局 callsite/级别过滤以免屏蔽 `ConsoleLayer`（见上）。

### P1-2 压缩就地写 + zstd 解压优化（⏸ 暂缓/不做，2026-12-20 复审）

- **位置**：`talen/kernel/core/src/packet/compressor.rs`、`compressor/zstd.rs`、`compressor/lzo.rs`
- **现状（2026-12-20 基于 HEAD `f9b95d3` 复核）**：
  - 压缩接口返回 `Vec`，调用方再 `extend_from_slice` 进包（一次中间 `Vec` 分配 + 一次拷贝）；
  - zstd 解压按 `len * 2^1 .. 2^5` 最多 5 轮试错，用 `error.to_string().contains("buffer is too small")` 判断扩容（zstd 实际错误名为 "Destination buffer is too small"，当前文案可命中但不稳定）；lzo 已是 `decompress_all_bounded` 单次有界解压，无需改动；
  - zstd `CTX_MAP` / `DCTX_MAP` 为线程局部 `RefCell<DashMap<CompressorAlgo, _>>`：每线程首次使用时建立一份并复用，**不是每包/每线程重复重建**。
- **优化方向（原提案）**：`compress_into(&mut BytesMut)` 就地写；解压读帧头内容大小/一次到位；上下文改进程级共享池。
- **复审结论（2026-12-20）**：**整项暂缓/不做**，原因：
  1. **「就地写」不成立**：输入 payload 与输出目标同在 `BytesMut` 尾部，zstd 无法原地压缩；且当前语义要求压缩结果增大时保留原文（`buf.len() + COMPRESSOR_TAIL_SIZE > pm_header.len` 直接回退）。中间缓冲无法消除，最多用 thread-local scratch + `bulk::Compressor::compress_to_buffer` 省每包一次 `Vec::with_capacity(compress_bound)`；但该路径 CPU 由 zstd 压缩主导，收益个位数%，不值得为它增加 scratch 生命周期/重入管理。
  2. **解压重试的性能收益在默认部署不可观测**：① 数据面压缩默认关闭（`data_compress_algo` 默认 `None`，仓库内无配置模板开启），只有显式开启且压缩率 > 2（首轮 `2×len` 失败）才进入多轮重试；② 常开的 RPC 压缩（`compress_packet` / `decompress_packet`，protobuf 控制消息）量级低，每次省微秒级 CPU 与 KB 级分配，profile 中不是热点。整体优先级低于 P1-3 / P1-4 / P1-6。
  3. **字符串匹配的脆弱性有 CI 兜底**：zstd 版本由 lockfile 固定；现有 `test_zstd_compress`（4096 个 `'a'`，压缩率远大于 2）必然走多轮重试分支，若 zstd 升级导致错误文案变化会在单测直接失败，不是静默雷。
  4. **上下文池方向相反**：thread-local 每线程只建一次并复用；产品默认 `multi_thread=true`、`multi_thread_count=2`，每实例最多 2 个 worker 线程 → 每实例至多 2 套 CCtx/DCtx，有界。改成进程级共享池是用压缩热路径的 `Mutex` 争用换每线程一份上下文，属负优化。把 `RefCell<DashMap<CompressorAlgo, _>>`（单算法还要哈希）换成直挂 slot 只是代码整洁，不单独立项。
- **已知问题（暂不修，待触发）**：
  - 现有解压重试的输出上限 = `max(32 × 压缩后长度, 64 KiB)`。而 `compress_packet` 只要压缩后更小就发送：当 RPC body **> 64 KiB 且压缩率 > 32x**（极重复的 JSON / 配置导出 / 事件日志 / 大节点列表等）时，发送端压缩成功、接收端 5 轮都装不下 → RPC 确定性失败（`Failed to decompress data after multiple attempts`）。数据面单包 ≤ MTU，不受影响；触发面很窄。
  - **重新评估的触发条件**（任一满足再捡起）：① 有部署实际开启 `data_compress_algo` 且 profile 显示 zstd 解压占比可观；② 计划升级 zstd crate；③ 出现 RPC 解压失败（大 body / 高压缩率）的现场或 issue；④ 后续做「跳过不可压流量」策略时顺带统一压缩模块。
  - **届时备选方案**：解压优先取精确长度单次到位——数据面直接用已有的 `pm_header.len`（原始 payload 长度），RPC 面用 `zstd_safe::get_frame_content_size`（`compress2` 写入帧内容大小），并设合理上限（如 16 MiB）；`None` / `Err` 回退现有重试循环；同步用类型化错误判断替代字符串匹配，可一并消除上面的 >32x 上限问题。
- **明确不做**：`compress_into(&mut BytesMut)` 就地写、进程级上下文共享池。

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

### P1-6 心跳与周期任务收敛（功耗）（🟡 部分实施 2026-12-20：E2E 热路径与周期任务）

- **位置**（部分示例，非全部）：
  - `talen/kernel/core/src/foundation/task.rs`（`reap_joinset_background` 1s 轮询，被 hole punch、udp socket_array、dataplane、port_forward、socks5、foreign_network、rpc server 等多处使用）；
  - `talen/kernel/core/src/peers/peer_manager.rs`（`PeerMaintenanceTasks`：access card GC 1s、clean_peer_without_conn 3s、recent_traffic GC 30s；**订正 2026-12-20：traffic metrics GC 已改为 `PeerContextEvent` 事件驱动**（`spawn_traffic_metrics_gc_routine`），不再有 10ms sleep，不计入本项收益；E2E 同步 500ms ticker + 250ms pending sleep）；
  - `talen/kernel/core/src/peers/route/peer_ospf_route.rs`（`SyncRouteSession::session_task` 1s select + 50ms..5s 退避；`maintain_sessions` 1s）；
  - `talen/kernel/core/src/connectivity/stun/collector.rs`（10s/60s/600s/3600s 多档，无 STUN server 仍按长周期唤醒）；
  - `talen/kernel/core/src/connectivity/manual/mod.rs`（1s tick + 线性扫描全部 connectors）、`connectivity/direct/mod.rs`（30ms）、`listener/mod.rs`（1s reap + 20ms 重试）、`peers/peer_center/*`（1s/3s）。
- **优化方向**：
  - 合并 1s 级 reaper 为单个进程级 reaper 或改为 `JoinSet::join_next` 事件驱动；
  - 空闲期降频（指数退避到分钟级），状态变化用 notify/channel 唤醒；
  - 无 STUN server/无连接/无活跃会话时停止或拉长轮询；
  - 多个固定 ticker 合并到统一调度点，减少定时器数量与唤醒次数。
- **已实施（2026-12-20，E2E 第一批）**：
  - **配置读取去分配**：新增 `#[derive(Copy)] E2eHotConfig`（`config/e2e.rs`），`PeerContext`/`E2eSessionHost` 新增默认方法 `e2e_hot_config()`，`CorePeerContext` 实现为在 `config.with_snapshot` 内直接提取标量（`E2eConfig` 含 `Vec<E2eAlgorithm>`，原实现每包/每轮 `e2e_config()` 都克隆一份）。`requires_protection`、`outbound_mode`、`local_require`、`compress_min_payload_bytes`、`enqueue_pending`、`take_ready_pending`、`sync_peer` 均改读 `e2e_hot_config()`；`rekey` 截止时间抽为 `E2eHotConfig::rekey_deadline_after_install()`，计算式保持不变，`sync_peer` 只在上一会话确实过期时才 `prune_expired` 并重读快照。
  - **策略判定短路**：`requires_protection` 先读本地 `require` 与 peer 快照的 `must_e2e`，非候选直接返回（常见非 E2E 路径不再查 attached ring）；`outbound_mode` 同样先判 `has_policy`（无 active 会话、无 must_e2e、非本地 require）直接 `Legacy`，避免为未启用 E2E 的 peer 做快照与 attached 查询。
  - **500ms 周期同步冷热判定**：`E2eSessionManager::needs_periodic_sync()` 仅当 `local_require()` 或任一 peer 存在 `must_e2e / active / previous / negotiating` 时为真；`start_e2e_tasks` 的 500ms ticker 在冷态只判断一次布尔值，不再 spawn `sync_all`（任务本身仍按 500ms 唤醒一次；如后续 profile 仍显著，可进一步改为 notify 驱动）。
  - **无变化不写快照**：`update_peer_remote_flags` 先比较当前 `local_required / remote_supports_e2e / remote_required`，三者均未变化时跳过 `ArcSwap` 写回（原实现每次周期同步都为每个 peer 重写新 `Arc<PeerE2eState>`）。
  - **pending 队列事件驱动**：`start_e2e_tasks` 的 pending flush 任务在队列为空时 `notify.notified().await` 无限等待（原实现每 250ms 醒来轮询一次）；队列非空时 `notify` 或 250ms 兜底 select（保留 TTL 到期语义）。三处 `notify_waiters()` 改为 `notify_one()`，避免单等待者场景漏通知。
  - **单测**：`pending_tracking_reflects_buffered_packets_only`、`periodic_sync_skips_state_rewrite_when_flags_are_unchanged`、`periodic_sync_goes_cold_only_without_require_or_e2e_state`。
- **Linux 实测（2026-12-20，提交 `8db1e87`）**：
  - 环境：Debian 13（内核 6.12）/ AMD Ryzen 7 8745HS 4 vCPU / 3.9GB；`tlm` release（`-C force-frame-pointers=yes`、保留符号、mold 链接）；两 netns 经 veth 直连，两实例 peer 经 tcp 11010 直连，`dev_name=tun0`；iperf3 UDP 200 Mbit/s、1280B（19531 pps）、0 丢包。
  - 空闲（60s `/proc/PID/stat` + `status`，每实例）：

    | 指标 | 修改前 | 第一轮后（E2eHotConfig+pending 阻塞） | 第二轮后（本提交） |
    |---|---|---|---|
    | CPU | 0.12% | 0.08% / 0.07% | 0.05% / 0.05% |
    | vctx/s | 24.5 | 14.5 | 14.6 / 14.8 |
    | RSS / 线程 | 13.3MB / 3 | 13.2MB / 3 | 13.2MB / 3 |

  - 空闲 `perf record -e cpu-clock -F 100000 -g -p <pid>`（30s，按 tokio task 聚合）：500ms ticker `start_e2e_tasks::{closure#0}::{closure#1}` 由基线 7.3% → 第一轮 8.79% → 本提交 **3.16%**；250ms pending 轮询 `{closure#0}::{closure#2}` 由基线 6.9% → 第一轮 2.53% → 本提交已跌出前 25（<0.7%）。剩余空闲热点为 `maintain_session_tasks` 3.0%、`update_my_peer_info_routine` 2.6%、`session_task` 2.6%、`run_accepted_task_runner` 1.5%、`reap_joinset_background` 1.3% 等（绝对量已 <0.02ms/s 每项）。
  - 负载（200 Mbit/s UDP）：A 62.67% / B 67.20%（修改前 62% / 66.5%，波动范围内），吞吐 200 Mbit/s、0/273440 丢包，无回归。
- **未做**：`maintain_session_tasks`（1s 轮询）、`update_my_peer_info_routine`（1s 定时刷新）、`session_task`（1s 路由同步）、`run_accepted_task_runner`（1s 空转 reap）、`reap_joinset_background`（1s 空转）、`PeerCenter`/`ManualConnectorManager`/`PeerTaskManager` 等 1s 级任务（均有 profile 证据但涉及路由收敛/清理超时语义，需逐项评估）。
- **预期收益**：显著降低待机/空闲时的 CPU 占用与定时器唤醒（对移动端/后台常驻部署功耗最直接）。
- **风险与验证**：清理延迟、探测实时性可能略降；需逐项确认超时语义（如连接关闭、路由收敛时间）并通过长时空闲功耗/RSS 对比验证。

### P1-7 `TunStream` 头部与缓冲处理（✅ 复核修正 2026-12-20）

- **位置**：`talen/kernel/native/src/instance/virtual_nic.rs`
- **现状（2026-12-20 复核结论）**：原 `poll_next` 有三处问题：
  1. `cur_buf.set_len(payload_offset)` 留出的头部区是未初始化内存，而 `ZCPacket::new_from_buf().peer_manager_header()` 会在转发路径填充前读取它（与 `ZCPacket::new_with_payload` 注释同源：残留字节可能把包误判为 Ping/Pong 等类型，且读取未初始化内存属 UB 面）；
  2. `reserve_buf(cur_buf, 2500, 4*1024)` 只看 `capacity()`，但 `set_len(payload_offset)` 后头部已计入 `len()`：当 `2500 <= capacity < 2500 + payload_offset`（split 后尾部余量可能落在该区间）时不 reserve，随后 `from_raw_parts_mut(chunk_mut, 2500)` 与 `advance_mut(len + TAIL_RESERVED_SIZE)` 会越界；
  3. 头部初始化、容量预留与读入混在 `Stream` 实现里，无法脱离 TUN 设备做单测。
- **实施（2026-12-20）**：
  - 抽出 `poll_next_tun_packet(dev, cur_buf, payload_offset, cx)`；`cur_buf.is_empty()` 时改 `resize(payload_offset, 0)`，头部前缀显式为 0（默认 `PacketType::Invalid`）；
  - 容量判断改为 `cur_buf.capacity() - cur_buf.len() < READ_LEN + TAIL_RESERVED_SIZE` 才 `reserve(4 * 1024)`，`assert!(spare.len() >= READ_LEN)` 后再构造 2500B 读缓冲，`const` 断言 `READ_LEN + TAIL_RESERVED_SIZE <= RESERVE_CHUNK`；
  - 尾部 `TAIL_RESERVED_SIZE` 预留语义不变（返回包尾部保留可原地 AEAD/压缩追加的空闲，截断后再交出）。
  - 单测：`tun_stream_exposes_zeroed_header_before_payload_arrives`（首次 poll Pending 时 `cur_buf.len() == payload_offset` 且全 0；读到数据后 payload、`payload_offset()` 与默认 `packet_type == 0` 正确）、`tun_stream_reads_full_mtu_when_spare_capacity_is_tight`（`with_capacity(2500)` 的紧余量场景读满 2500B）。
- **未做**：按 MTU 预分配/固定容量（保持 2500 固定读 + 4KiB 预留粒度，收益未测）；`ZCPacket::new_for_tun` 同类 `set_len` 无调用点（仅定义），未改。
- **风险与验证**：读路径偏移、尾部 spare、packet 内容语义不变；`cargo test -p talen-native --lib instance::virtual_nic`（4 passed, 2 ignored）通过，`cargo fmt --check` 通过。

---

## 3. P2：结构性/按部署形态评估

### P2-1 加密后端切换 ring（✅ 已实施 2026-12-20）

- **位置**：`talen/Cargo.toml`（产品 feature 列表）、`talen/kernel/core/src/tunnel/encrypt/{mod.rs,ring.rs,aes_gcm.rs}`
- **现状（2026-12-20 复核订正）**：
  - 产品 `talen` 原显式启用 `aes-gcm`（RustCrypto `aes-gcm 0.10.3`），未启用 `ring-crypto`；`talen-native` 的 `default`/`wireguard` 构建本来就带 `ring-crypto`（`wireguard → ring-crypto`）。
  - **订正**：RustCrypto 后端在 x86_64/aarch64 主流平台并非“纯软件”——`aes 0.8.4` 用 `cpufeatures` 运行时检测 AES-NI，`polyval 0.6.2` 检测 `pclmulqdq`/ARM NEON；但实测整包 seal/open 仍显著慢于 ring。
- **基准（Windows x86_64 开发机，`cargo bench -p talen-core --bench e2e_datagram`，criterion point estimate）**：

  | 项 | RustCrypto 基线 | ring（`--features ring-crypto`） | 加速 |
  |---|---|---|---|
  | seal aes128 1280B / 1500B | 900 / 1042 ns | 301 / 363 ns | 2.99x / 2.87x |
  | seal aes256 1280B / 1500B | 964 / 1105 ns | 326 / 389 ns | 2.96x / 2.84x |
  | open aes128 1280B / 1500B | 910 / 1052 ns | 249 / 282 ns | 3.65x / 3.73x |
  | open aes256 1280B / 1500B | 954 / 1099 ns | 269 / 316 ns | 3.54x / 3.48x |

  两轮同名 bench 复跑，criterion 给出的变化区间为 −65%～−73%（p < 0.05）。
- **实施（2026-12-20）**：`talen/Cargo.toml` 中 `talen-native` 的产品 feature 列表 `aes-gcm` → `ring-crypto`；ring 已由 `endpoint-discovery` 编入，无新增依赖、`Cargo.lock` 不变。线格式不变（12B nonce + 16B tag），ring 覆盖产品用到的全部 AEAD 算法（AES-128/256-GCM、ChaCha20-Poly1305）。同步更新 `docs/talen-design.md`、`docs/cargo-dependency-plan.md` 中的产品 feature 集合。
- **未做**：`RingCipherKind::clone` 重建 key 确认不在热路径——全仓 `Encryptor` 均以 `Arc<dyn Encryptor>` 持有，clone 只克隆 Arc；仅显式克隆 `RingCipher` 值才触发（单测/未来直用），不做改动；`openssl-crypto` 不评估（外部依赖且 ring 已满足）。
- **风险与验证**：`cargo test -p talen-core --lib --features ring-crypto tunnel::encrypt`（17 passed，含 `ring_and_rustcrypto_aes_are_interoperable`）；`cargo check -p talen --all-targets --locked`、`cargo test -p talen --locked`（128 passed）、`cargo clippy -p talen --all-targets --features ui --locked -- -D clippy::correctness -D clippy::suspicious` 通过。端到端场景下 AEAD 之外的 CPU 占比（内核收发、日志、定时器）仍需 Linux 机 `perf` 确认。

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

### P2-5 RingSocket 每包跨 runtime 唤醒（Linux 负载实测证据）

- **位置**：`talen/kernel/core/src/socket/ring.rs`（`RingSocketSender::force_send` / `try_send`，底层 `async_ringbuf::AsyncHeapRb`）、`talen/kernel/core/src/tunnel/ring.rs`（`RingSink`）、`talen/kernel/native/src/instance/shared_virtual_nic/dispatcher.rs`（`SharedVirtualNicDispatcherTask::run`、`send_to_member`）、`talen/kernel/native/src/instance/virtual_nic.rs`（`NicCtx::do_forward_peers_to_nic`）。
- **实测证据（2026-12-20 Linux，200Mbit/s 1280B UDP，perf `-F 1999 -g`）**：
  - A（发送侧）用户态按 task 聚合：`SharedVirtualNicDispatcherTask::run` 30.7%、`do_forward_nic_to_peers_task` 11.4%、`MpscTunnel` 43.2%；顶层叶子符号 `_raw_spin_unlock_irq` 19.8%（栈为 `RingSink::start_send → async_ringbuf 唤醒 → tokio current_thread Handle::schedule → eventfd_write`）+ `_raw_spin_unlock_irqrestore` 19.3%（`sock_def_readable/tcp_data_queue` 收包路径）。
  - B（接收侧）：`_raw_spin_unlock_irqrestore` 26.0%，其中 `try_to_wake_up/futex_wake` 14.7%，主要来自 `do_forward_peers_to_nic → RingSink::start_send → wake_by_val`（10.3%）；`sock_def_readable/__udp_enqueue_schedule_skb` 10.9%。
  - 含义：共享虚拟网卡 dispatcher 与成员实例分属不同 runtime/线程，数据面每包经 RingSocket 投递一次即触发一次跨线程唤醒（A 侧 current_thread runtime 为 `eventfd_write` 系统调用，B 侧为 futex 唤醒），加上 `SharedVirtualNicDispatcherTask` 与 `NicCtx` 两侧各自轮询/转发的固定开销，是本拓扑下最大的一块可优化 CPU（粗估两侧合计约 20%~30%）。
- **优化方向（按侵入性排序）**：
  1. **批量投递 + 单次唤醒**：将 dispatcher 从 TUN 读到的连续包（或 `do_forward_peers_to_nic` 批量取的包）合并为 `ZCPacket::batch` 或扩展 RingSocket 提供 `push_many`（底层 write_index 一次推进、唤醒一次）；需同步让 RingStream 消费侧展开 batch（目前仅 `MpscTunnelReceiver::dequeue` 与 RPC `bidirect` 展开）。
  2. **合并唤醒（coalescing）**：`async_ringbuf` 每次 `Producer::set_write_index` 都 `AtomicWaker::wake()`；可评估用自有 SPSC 队列 + 仅在消费侧已 park 时唤醒（一次唤醒后到消费侧重新注册前不再唤醒），或确认 tokio waker 本身已在 NOTIFIED 状态短路后实际收益（需用唤醒计数验证）。
  3. **共享 runtime / 同线程调度**：若 dispatcher 与成员实例运行在同一 runtime/线程（P2-3 `--shared-runtime` 方向），大部分 Ring 唤醒可退化为同线程任务调度（无 eventfd/futex 系统调用）；需评估隔离性与阻塞风险。
- **预期收益**：高 PPS 负载下降低跨线程唤醒与内核自旋开销（当前负载下每实例 CPU 60%+，此项占比最大）。
- **风险与验证**：涉及 RingSocket 并发语义、批量包展开与背压/保序；需 RingSocket/RingTunnel/MpscTunnel/shared_virtual_nic 单测 + 200M UDP 对比 CPU%/pps/丢包/延迟与 vctx 次数。

### P2-6 其他候选

- `RpcTransport::send` / `peer_advertisement`（`peer_manager.rs`）：每包/每次同步都查 `get_route_peer_info` 并可选加密、走 `send_msg_directly` 回环，评估缓存与合并。
- FEC（`peers/conn/fec/`）：RX 延迟分配 decoder 的行为确认；`FEC_MAX_OVERHEAD` 对 MTU 的影响已有处理。
- OSPF `build_route_info` 遍历 peer 时 clone 每个 info，评估直接借用或 `Arc` 共享。
- `socket/udp/layer.rs` 中频繁 `Arc::clone`（`socket`/`sessions`/`classified_sessions` 等）在每包/每 accept 路径上的成本，可减少临时 clone。

---

## 4. 建议实施顺序与验证方式

1. **先做 P0-1 / P0-2 / P0-3 / P0-4**：改动局部、易测试，直接减少每包锁/分配与固定唤醒。
2. **再做 P1-6（周期任务收敛）**：对功耗收益最大，但需逐项核对超时语义（E2E 第一批已实施并经 Linux 实测；剩余 1s 级任务按 profile 证据逐项评估，高 PPS 负载则优先看 P2-5）。
3. **P1-1 日志（已实施，冻结不扩展）、P1-3 UDP/代理、P1-4 smoltcp、P1-5 路由**：各自独立，可按 profile 结果选择；P1-2（压缩）复审后暂缓/不做（见 P1-2 节）。
4. **P2 视部署形态推进**：多实例/高吞吐/低功耗目标不同，优先级不同（P2-1 已按基准结论实施：产品切换 `ring-crypto`）。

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
| 2026-12-20 | P1-2 压缩就地写 + zstd 解压优化 | 暂缓/不做 | 复审后无充分收益理由：就地写不可行、解压重试收益默认部署不可观测、共享上下文池负优化；文档改写并记录 >64KiB 且 >32x 解压上限已知问题与触发条件，无代码改动 |
| 2026-12-20 | 已实施项复审 | 完成 | 复审 P0-1..4 / P1-1：P0-1/P0-4 合适；P0-2 保留（实现正确、性价比一般）；P0-3 补 `data_active` 复位与 shutdown 清理一致性；P1-1 补退出 flush 覆盖 |
| 2026-12-20 | P0-3 复审修正 | 完成 | `peer.rs`：`ensure_default_conn_clear_task` 启动前清零 `data_active`；shutdown 分支改调 `stop_default_conn_clear_task`；新增单测 `starting_clear_task_discards_stale_activity_and_shutdown_clears_fast_ping` |
| 2026-12-20 | P1-1 退出 flush 覆盖补齐 | 完成 | `common/log/mod.rs` 新增公共 `FlushLogOnDrop`；`talen/src/run.rs` 复用；`service/windows/runtime.rs::service_main`、`kernel/native/src/core.rs::main` 持有守卫；`win_service_event_loop` 在 `process::exit` 前显式 `log::flush()` |
| 2026-12-20 | 复审修正验证 | 通过 | `cargo fmt --check`、`cargo test -p talen-core --lib peers::conn::peer::tests`（11 passed）、`cargo test -p talen-native --lib common::log`（14 passed）、`cargo check -p talen --all-targets` |
| 2026-12-20 | P1-1 复审修正 | 完成 | 双 sink 非彩色单次渲染共用行字节（`log/mod.rs::emit_with_scratch`）；panic 路径改有界 `log::try_flush()`（`FileAppenderWrapper::try_flush` 最多等锁 100ms，`panic.rs` 两处）；`flush_locked` 失败恢复 `dirty` 并 `register_dirty` 唤醒重试；线程局部缓冲 >16KB `shrink_to` 回收；文档修订 P1-1 现状/收益/边界措辞 |
| 2026-12-20 | P1-1 复审修正验证 | 通过 | `cargo fmt --check`、`cargo test -p talen-native --lib common::log`（15 passed，含新增 `oversized_thread_local_buffers_are_shrunk_after_use`）、`tracing_rolling_appender`（10 passed，含新增 `try_flush_gives_up_when_appender_lock_is_held`）、`cargo clippy -p talen-native --lib --tests`（改动文件无新告警） |
| 2026-12-20 | P1-1 剩余两点处理 | 完成 | panic hook 的 `log::error!` 改为有界 `log::panic_error`（`try_write_line`/`try_flush` 共用 100ms 等锁超时、不触碰 registry 锁）；`tracing` feature 的 `EventLayer` 不对称经复核为与 `ConsoleLayer` 共存的必然结果：保持只做 per-event `emit_event` 过滤并加代码注释说明，不做全局 Interest/级别过滤（会屏蔽 tokio-console instrumentation），不引入 per-layer `Filtered`（事件仍需为 ConsoleLayer 派发，收益相抵） |
| 2026-12-20 | P1-1 剩余两点处理验证 | 通过 | `cargo fmt --check`、`cargo test -p talen-native --lib common::log`（16 passed，含 `panic_error_is_written_through_bounded_path`）、`tracing_rolling_appender`（12 passed，含 `try_write_line_*` 2 项）、`cargo clippy -p talen-native --lib --tests`（改动文件无新告警）、`cargo check -p talen --all-targets` |
| 2026-12-20 | P0-2 复审修正 | 完成 | `encrypt/mod.rs`：`next_nonce` CAS 循环改单条 `fetch_add`（打包字自然进位换前缀）；并发唯一性单测加强为 8×64 精确集合比对；新增 `network_nonce_exhaustion_panics_instead_of_reusing_nonces`；文档补充前缀语义差异与跨实例碰撞概率说明 |
| 2026-12-20 | P0-2 复审修正验证 | 通过 | `cargo fmt --check`、`cargo test -p talen-core --lib network_nonce`（4 passed）、`cargo test -p talen-core --lib`（1043 passed, 1 ignored）、`cargo clippy -p talen-core --lib --tests`（改动文件无新告警，仅既有 `assert_interoperable` 未使用告警） |
| 2026-12-20 | P0-3 复审修正二 | 完成 | `peer.rs`：`ensure_*`/`stop_*` 在任务锁内判定并迁移任务槽（消除 add 与 close 监听的 TOCTOU：2 连接误停任务 / 单连接误启任务）；stop 改为 `abort` 后 `await` 再清 `data_active`/`fast_ping`（消除 tick 与 stop 并发把 `fast_ping` 残留为 true）；shutdown 使用无条件 `shutdown_default_conn_clear_task`；close 监听循环将可能 await 的迁移移出 `select!` 分支；新增单测 `clear_task_transitions_are_guarded_by_connection_count` |
| 2026-12-20 | P0-3 复审修正二验证 | 通过 | `cargo fmt --check`、`cargo test -p talen-core --lib peers::conn::peer::tests`（12 passed）、`cargo clippy -p talen-core --lib --tests`（改动文件无新增告警） |
| 2026-12-20 | P2-1 加密后端基准与实施 | 完成 | `e2e_datagram` 实测 ring 较 RustCrypto 快 2.84x～3.73x（seal 900/1042→301/363ns 等 8 项见 P2-1 节）；`talen/Cargo.toml` 产品 feature `aes-gcm` → `ring-crypto`；同步 `docs/talen-design.md`、`docs/cargo-dependency-plan.md`；`RingCipherKind::clone` 复核不在热路径不改 |
| 2026-12-20 | P2-1 验证 | 通过 | `cargo test -p talen-core --lib --features ring-crypto tunnel::encrypt`（17 passed，含双后端互通）、`cargo check -p talen --all-targets --locked`、`cargo test -p talen --locked`（128 passed）、`cargo clippy -p talen --all-targets --features ui --locked -- -D clippy::correctness -D clippy::suspicious` |
| 2026-12-20 | P1-7 `TunStream` 复核修正 | 完成 | `virtual_nic.rs`：抽 `poll_next_tun_packet`；头部前缀 `resize(payload_offset, 0)` 替代未初始化 `set_len`；容量判断改按剩余容量 `capacity() - len()` 并校验 `spare.len() >= READ_LEN`（修 2500≤capacity<2500+offset 时越界）；尾部 spare 语义不变；新增 `tun_stream_exposes_zeroed_header_before_payload_arrives`、`tun_stream_reads_full_mtu_when_spare_capacity_is_tight` |
| 2026-12-20 | P1-7 验证 | 通过 | `cargo fmt --check`、`cargo test -p talen-native --lib instance::virtual_nic`（4 passed, 2 ignored） |
| 2026-12-20 | 文档订正 + 复审记录提交 | 完成 | P1-6 删除已过时的 traffic metrics GC 10ms 项（现为事件驱动）；P2-1 订正“纯软件后端”前提（aes 0.8.4/polyval 0.6.2 运行时 AES-NI/CLMUL/NEON）；P0/P1-1 复审修正拆为 3 个提交（`e7706fc` core、`e7773b3` 日志、`27e03a4` 文档） |
| 2026-12-20 | P1-6 E2E 热路径与周期任务收敛（第一批） | 完成 | `config/e2e.rs` 新增 `Copy` 的 `E2eHotConfig`（含 `rekey_deadline_after_install`）；`peers/context.rs`/`e2e/manager.rs` 新增 `e2e_hot_config()` 并改造 `requires_protection`/`outbound_mode`/pending/rekey 等热路径；`e2e/manager.rs` 新增 `has_pending`/`needs_periodic_sync`，`update_peer_remote_flags` 无变化跳过写，3 处 `notify_waiters`→`notify_one`；`peer_manager.rs` 500ms ticker 冷态跳过 spawn `sync_all`、pending flush 空闲阻塞等待；新增 3 个单测；提交 `8db1e87` |
| 2026-12-20 | P1-6 第一批 Linux 实测验证 | 通过 | Linux 测试机（Debian 13 / Ryzen 7 8745HS 4vCPU）：空闲 CPU 0.12%→0.08%→0.05%，vctx/s 24.5→14.6~14.8，RSS 13.2MB；空闲 profile 500ms ticker 7.3%→3.16%、250ms pending 轮询 6.9%→跌出前 25；200M UDP 负载 A/B 62.67%/67.20%、0/273440 丢包（无回归）。负载 profile 发现新热点见 P2-5 |
| 2026-12-20 | 验证（本地） | 通过 | `cargo fmt --check`、`cargo test -p talen-core --lib`（1047 passed, 1 ignored） |
