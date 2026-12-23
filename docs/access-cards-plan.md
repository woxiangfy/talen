# 节点本地发卡准入方案（per-node access cards）

> 状态：**已实施**（2026-12-19，`e353509` 主体 + `ebfcc89` 复审修订）。实施时上游 secure_mode / Noise 栈已删除（`c5d5a30`），文中 Noise/credential 相关步骤不再适用；卡认证只挂在基础握手路径。线格式与准入顺序以 [protocol.md](protocol.md) §5.2–§5.3 为准，卡库管理由内核 `easytier-cli access-card` 提供。
> 核心需求：每个节点各自管理自己的"卡"，其他节点直连本节点时除既有认证外必须出示本节点签发的有效卡；卡支持多张、独立有效期、动态新增/撤销，过期或撤销后立即断开对应连接；认证按直连逐跳进行，不更换 `network_secret`。

## 1. 目标与非目标

### 1.1 目标

1. 每个节点可独立签发多张卡，卡与设备/使用者对应。
2. 每张卡可设置可选有效期，可动态撤销、删除，无需改 `network_secret`，无需重启进程。
3. 节点可配置是否要求对端在建立直连时出示有效卡；卡不存在、证明错误、已过期、已撤销时拒绝接入：
   - `require_card`：本节点作为连接接受方（握手服务端）时要求对端验卡；
   - `verify_card_on_outbound`：本节点作为主动拨号方（握手客户端）时也要求对端验卡，防主动拨号绕过撤销。
4. 卡过期或被撤销后，使用该卡建立的已有直连立即断开，不影响其他卡的连接。
5. 认证只在相邻直连节点之间进行：A 持 B 卡连上 B、B 持 C 卡连上 C，A 的流量可经 B 访问 C，C 不要求 A 持有 C 的卡。
6. 与 `secure_mode`、既有 credential 机制解耦，可独立启用，也可叠加使用。
7. 卡准入是现有准入的**附加条件**：`network_secret` 校验、Noise 握手、既有 credential 公钥校验仍按原逻辑执行，全部通过后再做卡认证。

### 1.2 非目标

1. 不解决节点间流量保密、防同网节点抓包、前向保密，不替代 `secure_mode`；卡认证不传输 secret，但 legacy 明文链路上 challenge/response 可被在线中间人转发，防 MITM 依赖 `secure_mode`。
2. 不修改虚拟 IP、路由协议、`network_name` / `network_secret`。
3. 不做全网统一发卡中心，不同步卡列表，不通过 OSPF 传播卡状态。
4. 不做端到端准入：不限制经已认证中继访问远端节点。
5. v1 不覆盖 foreign network、公共共享节点（SharedNode）、attached ring 等场景，这些保持现有行为（见 4.4）。
6. 非对称卡、设备绑定、卡权限位（如 `allow_relay`）、卡级 ACL 不在 v1 范围。

## 2. 术语与信任模型

| 术语 | 含义 |
|---|---|
| 发卡节点 / issuer | 生成并保存卡记录、对本节点签发的卡进行验证的节点；卡认证中是 challenge 发送方与 proof 验证方 |
| 持卡节点 / holder | 拿到卡并在连接发卡节点时出示的节点；卡认证中是 challenge 响应方与 proof 计算方 |
| 卡 / access card | `issuer_id`、`card_id`、secret、有效期、状态等一组凭证数据 |
| 逐跳认证 | 每条直连只在相邻两节点之间验卡；中继不要求持卡，不对转发流量做端到端验卡 |
| 已验证卡绑定 | 直连通过卡认证后，验卡方记录的 `verified_card_id` 与该连接的绑定关系，用于撤销/过期时精确断线 |

信任模型：

- 节点本身可信，需求是控制"哪台设备当前可以连入哪台节点"；直连邻居通过卡校验后即可按现有路由/转发规则转发其他节点流量。
- 发卡节点的本地卡库是唯一权威来源；持卡方按 `issuer_id` 在本地 `outbound_cards` 匹配卡，发卡方按本地 `issued_cards` 校验 `card_id`，双方不需要全网同步卡状态。
- 卡是持有证明（possession proof），不是设备绑定证明：对称卡密可被复制，同一张卡在多台设备使用时撤销会一起断开（见 3.2）。

## 3. 卡模型

### 3.1 字段

发卡节点保存的卡记录：

| 字段 | 说明 |
|---|---|
| `card_id` | 卡唯一标识（UUID v4，16 字节），同一发卡节点内唯一 |
| `issuer_id` | 发卡节点稳定标识（16 字节 UUID），首次初始化卡库时持久化生成，不能使用运行时随机 `peer_id` |
| `label` | 备注，例如设备名、用途 |
| `secret` | 对称卡密：32 字节随机数，内部按原始字节使用，导出为 Base64URL 编码 |
| `expires_at` | 可选，UTC Unix 秒；为空表示不过期 |
| `state` | 持久化状态：`active` / `revoked` / `expired`（`expired` 为观察到期后的终态，见 3.4） |
| `created_at` / `revoked_at` / `expired_at` | 创建 / 撤销 / 首次观察到过期的时间（UTC Unix 秒） |
| `last_used_at` | 最近成功认证时间（仅内存实时更新 + 低频持久化） |

持卡节点保存的出站卡记录（主键为 `(issuer_id, card_id)` 复合键，避免不同 issuer 卡 ID 冲突）：

| 字段 | 说明 |
|---|---|
| `issuer_id` / `card_id` | 匹配 challenge 中的 issuer 与卡 |
| `secret` | 卡密 |
| `label` | 本地备注（可选） |
| `issuer_expires_at` | 仅用于展示与本地选卡排序提示，不作为权威判断；有效期由发卡节点校验 |
| `imported_at` | 导入时间，用于多卡选择排序的稳定兜底 |

`issuer_id` 由节点首次初始化卡库时生成并持久化到卡库文件根节点（见 6.1），不能从运行时随机 `peer_id` 推导；更换或重置 `issuer_id` 会导致旧卡全部无法匹配，需要重新发卡；多网络实例各自持久化独立的 `issuer_id` 和卡库。

### 3.2 卡形式

v1 使用对称卡密 + 挑战应答：

- 发卡节点生成 32 字节高熵随机 `secret`（CSPRNG）自己保存一份，并把含 `issuer_id + card_id + secret` 的卡 token 交给持卡节点；持卡节点永远不直接发送 `secret`，只用它计算 HMAC proof。
- 后续如需防复制/设备绑定，可扩展为每卡一对非对称密钥（私钥在持卡节点，发卡节点保存公钥），挑战应答改为签名；协议字段和握手状态机保持一致。
- **一设备一卡**：同一张卡可被多台设备共用，但撤销/过期会一起断开且无法单独踢掉一台；需要单独吊销时请每台设备单独发卡。

### 3.3 卡 token 格式

```text
talen-card-v1.<issuer_id>.<card_id>.<base64url(secret)>                        # 永不过期
talen-card-v1.<issuer_id>.<card_id>.<expires_at>.<base64url(secret)>          # 带有效期提示
```

- 固定前缀 + 3 段（不带有效期）或 4 段（`expires_at` 为十进制 UTC Unix 秒）；`issuer_id` / `card_id` 为小写带连字符 UUID 文本（`issuer_id` 解码后必须为 16 字节）；`secret` 为无填充 Base64URL，解码后必须恰好 32 字节。
- 解析器严格校验段数、长度、字符集和尾部多余内容；任何不合法输入整体拒绝，不做宽松截断。
- token 中的 `expires_at` 是**提示信息**，随签发时的 `expires_at` 一并写入，供持卡节点选卡排序与展示；有效期仍由发卡节点在验卡时权威校验，签发后修改有效期不会同步到已发出的 token。
- token 只用于导入/发放；校验仍以发卡节点本地卡库为准（`card_id` 是否属于本节点签发、状态和有效期）。
- token 中的 `secret` 属于敏感信息：不出现在日志、列表接口和配置导出中；issue 响应只在签发时返回一次 token，丢失只能重新签发新卡并撤销旧卡。

### 3.4 状态与生命周期

```text
active ──撤销──> revoked            （终态）
active ──到期──> expired            （终态，首次被观察到到期时固化）
```

- 终态不可恢复为 active，需要继续使用应重新签发。
- **派生状态与终态固化**：存储中 `state=active` 但 `now >= expires_at` 的卡，在列表/校验/巡检中一律按 `expired` 处理；首次被任一位置观察到过期时（启动加载、巡检、验卡路径）固化 `state=expired` 并写入 `expired_at`（写入失败时内存仍保持终态并拒绝，后续重试持久化）。固化后即使系统时钟回拨也不会恢复可用。
- `active` 在到期前可修改 `expires_at` 或 `label`；把 `expires_at` 改到当前时间或之前视为**显式立即到期**（进入终态并断开绑定连接），不是普通编辑。
- 签发时若提供了不晚于当前时间的 `expires_at`，直接拒绝。
- 过期判断边界为 `now_secs >= expires_at`；`expires_at` 为空表示永不过期。

## 4. 准入策略与连接方向

| 配置 | 默认 | 含义 |
|---|---|---|
| `require_card` | `false` | 本节点作为连接接受方（握手服务端，`is_client=false`）时，要求对端出示有效卡；本端发起 challenge |
| `verify_card_on_outbound` | `false` | 本节点作为主动拨号方（握手客户端，`is_client=true`）时，也要求对端出示有效卡；防主动拨号绕过撤销 |
| `card_store_file` | 无默认，启用任一策略或使用出站卡前必须配置 | 本实例独立卡库文件路径；见 6.1 |

策略语义要点：

- 两个开关只决定**本节点是否发起验卡（作为 issuer/challenger）**；为 `false` 时本节点仍必须能作为 holder 响应**对端**发来的 challenge（只要对端声明 `card_auth_required=true`）。新版本节点始终声明 `access-card-v1` 能力，只有按角色命中开关时才主动发 challenge。
- 不使用 `enabled` 总开关，避免出现 `enabled=false` 但某方向开关为 true 的歧义状态；卡认证是否启用等价于"本端要验卡，或对端声明要验卡"。
- 连接角色以基础握手角色为准；UDP 打洞/额外连接/重连等每条 `PeerConn` 按自己的握手角色独立判定。
- 策略按每次握手读取当下配置；修改策略只影响之后的新握手，不自动重验或断开已建立连接（需要追溯生效时重连/重启实例）。

### 4.1 A—B—C 拓扑配置示例

```text
A: 持有 B 发的卡
B: require_card = true              # 接受 A 时要求 A 出示 B 卡
   verify_card_on_outbound = false  # 主动连 C 时不要求 C 持有 B 卡
   持有 C 发的卡
C: require_card = true              # 接受 B 时要求 B 出示 C 卡
```

- A 连 B：B 校验 A 的 B 卡；B 连 C：C 校验 B 的 C 卡；C 不需要持 B 卡，A 不需要持 C 卡。
- 若由 C 主动拨号连 B（B 的 `require_card=true`），C 必须持有 B 的卡才能建连；请让 B 主动连 C，或给 C 发放 B 的卡，或按需调整策略。

### 4.2 主动拨号与撤销的一致性

- 只开 `require_card` 时，发卡节点 C 主动拨出到 B 的连接未经过 C 的卡校验，不会被 C 撤销 B 的 C 卡切断。
- 需要"无论谁拨号都出示 C 的卡"时，在 C 上开启 `verify_card_on_outbound = true`；撤销/过期同样会断开该连接。开启后需确保原本允许拨号的合法对端都持有你签发的卡，否则出站连接被拒绝。

### 4.3 逐跳边界

- 卡准入只控制直连邻居的建立，不控制邻居转发谁的流量；A 经 B 访问 C 时 C 只校验 B。
- 撤销某张卡会关闭使用该卡的直连，进而影响经过该直连的中继路径，但不会也无法单独阻断经其他仍被信任邻居到达的远端设备；需要网络级精细 ACL 时使用现有 ACL 或后续在卡上扩展 `allow_relay` 等字段，v1 不包含。

### 4.4 v1 适用范围与豁免边界（安全上必须明确）

卡认证仅作用于**同网络普通对等直连**（`peer_network_name == 本节点 network_name`，且不是 attached ring / foreign network 通道）：

| 场景 | v1 是否执行卡认证 | 说明 |
|---|---|---|
| 同网络普通直连（TCP/UDP/WS/KCP/QUIC、打洞、重连等各传输层） | 是（按策略） | 每条直连独立执行 |
| 同网络 credential 节点直连（secure_mode Noise） | 是（叠加） | 先通过既有 Noise/credential 认证，再做卡认证 |
| attached ring / foreign network / 公共共享节点 SharedNode | 否 | 保持现有机制 |
| 中继转发流量 | 否 | 逐跳只约束直连，不验端到端 |

- `require_card = true` 时，上述豁免路径只要通过原有认证仍可建连，**不受卡约束**；日志记录限速的豁免提示，文档和运维说明不得宣称卡策略覆盖这些路径。
- 未来如需"开启卡策略即拒绝豁免路径"，应作为显式配置（如 `reject_exempt_peers`）另行设计，不隐式改变 foreign/shared/attached 行为。

## 5. 握手与卡认证协议

### 5.1 集成位置与执行顺序

卡认证是 peer 连接准入的一部分，严格按以下顺序执行：

1. 完成基础握手（legacy `HandShake`；strict Noise 握手；非 strict 的 legacy→Noise 升级或回退 legacy 均在此列）；
2. 通过 `peer_manager.rs::add_new_peer_conn` 中既有的 network identity / `secure_mode` 一致性校验（`local_identity`、`secret_digest`、legacy fallback 等）；
3. 若本端或对端需要验卡，完成卡认证（challenge/response/result 双向状态机）；
4. 在 `peer_map.add_new_peer_conn` 注册前完成卡绑定登记与并发撤销复检；通过后才允许连接进入 `PeerMap` / OSPF 路由 / 数据面。

实现约束：

- 调用点放在 `add_new_peer_conn`（或由它调用的 `PeerConn` 方法）中、`peer_map.add_new_peer_conn` 之前，而不是放在 `do_handshake_as_client` / `do_handshake_as_server_ext` 内部早于第 2 步的位置；这样统一覆盖客户端 `add_client_tunnel_with_peer_id_hint` 与服务端 `add_tunnel_as_server_with_origin` 两条生产路径，也避免未通过身份校验的对端先拿到 challenge。
- `PeerConn` 提供注册前收发卡认证报文的能力（复用现有 `sink` / `recv` 循环，仅接收新增 `PacketType`，不消费/不转发普通数据包）。
- 禁止注册后补验卡；所有传输类型、所有直连（包括 UDP 打洞/额外新建连接/重复连接）都单独通过卡认证，未通过不得启动 recv/路由注册。
- `PeerConn.info` 保存对端信息，`build_handshake_rsp` 目前以 `noise.remote_features` 填充 `features`；改造时必须同时保留本地与远端的能力/需求标记，不能只保留远端 features（见 5.2）。Noise 升级路径以升级后的 Noise 握手为准，回退 legacy 才以 legacy 为准。

### 5.2 能力声明与需求标记

- **能力标识**：`local_features()` 始终追加 `access-card-v1`。`features` 已存在于 legacy `HandshakeRequest` 与 Noise `PeerConnNoiseMsg1Pb` / `PeerConnNoiseMsg2Pb`，旧节点忽略未知字符串，无需新字段。
- **需求标记**：新增可选布尔 `card_auth_required`（不放进 `features`，它是按连接角色变化的动态策略，不是固定能力）：
  - legacy `HandshakeRequest`（客户端请求与服务端响应复用同一消息）：双方分别携带自己的值，服务端在响应中写本地值；
  - `PeerConnNoiseMsg1Pb`（客户端 → 服务端）：客户端值；`PeerConnNoiseMsg2Pb`（服务端 → 客户端）：服务端值；`PeerConnNoiseMsg3Pb` 不需要该字段（双方已各自获得对端值）。
  - 语义：发送方在基础握手完成后将向对端发起 `CardAuthChallenge`。
- **权威来源**：纯 legacy 连接以 legacy 握手标记和 features 为准；strict Noise 连接以 Noise msg1/msg2 为准；非 strict 升级连接升级成功以 Noise 为准（legacy 阶段的值仅用于升级前判断，不用于放行），回退 legacy 才用 legacy 结果。
- **要求方的能力检查**：任一方向需要验卡时，要求方必须先检查对端声明了 `access-card-v1`；未声明时立刻中止握手并关闭连接，日志记录明确原因（如 `peer does not support access-card-v1`），不能进入等待 challenge 循环。
- **不向旧节点发送卡认证报文**：只有对端声明 `access-card-v1` 才发送 `CardAuthChallenge` / `CardAuthResponse` / `CardAuthResult`。
- 卡认证报文使用 peer manager header 的新 `PacketType`（`talen/kernel/core/src/packet/mod.rs`，取值必须 < 64，如 22/23/24），payload 为 protobuf：
  - `CardAuthChallenge { bytes issuer_id = 1; bytes challenge = 2; }`（`issuer_id` 16 字节，`challenge` 32 字节）
  - `CardAuthResponse { bytes card_id = 1; bytes proof = 2; bytes challenge_echo = 3; }`（16 / 32 字节；`card_id` 为空表示本端无匹配出站卡；`challenge_echo` 回显所应答的 challenge，验卡方据此丢弃迟到/陈旧响应而不消耗尝试次数，空回显按旧版本行为严格处理）
  - `CardAuthResult { bool ok = 1; string reason = 2; bool retryable = 3; }`
- 输入限制：`issuer_id` / `card_id` / `proof` / `challenge` 长度严格校验，超限或畸形立即关闭连接；卡认证阶段只处理上述三种 `PacketType`。

### 5.3 流程与状态机

角色：**challenger（验卡方）** = 本地策略要求验卡的一侧，即 issuer；**holder（持卡方）** = 被 challenge 的一侧，用 `outbound_cards` 中匹配 `challenge.issuer_id` 的卡计算 proof。

- 服务端（接受方）：`local_challenges = require_card`
- 客户端（拨号方）：`local_challenges = verify_card_on_outbound`
- 对端是否发起 challenge 由对端握手 `card_auth_required`（`remote_challenges`）决定；卡认证阶段在 `local_challenges || remote_challenges` 时执行，否则完全跳过。

状态机规则（双方实现必须一致）：

1. 若 `local_challenges`：生成 CSPRNG 32 字节 challenge，发送 `CardAuthChallenge { issuer_id = 本端 issuer_id, challenge }`，记录为 outstanding challenge（每方向同一时刻最多一个）。
2. 若 `remote_challenges`：收到对端 challenge 后，在 `outbound_cards` 中按 `issuer_id` 选卡（规则见第 8 条）计算 proof，回送 `CardAuthResponse { card_id, proof }`；无匹配卡时回空 `card_id` 响应作为明确失败。
3. 验卡方校验（见 5.4）后发送 `CardAuthResult { ok, reason, retryable }`。校验项：`card_id` 存在且由本节点签发、`state == active`、`now < expires_at`（若有）、challenge 属于本连接且未使用未超 TTL、proof 恒定时间比较通过。
   - 失败且 `retryable=true`（如 `card_revoked` / `card_expired` / `card_unknown` / `invalid_proof`，且本方向未达尝试上限）：发送 Result 后生成全新 challenge 下发，旧 challenge 立即作废。
   - 失败且 `retryable=false` 或达上限（建议 3 次）：发送最终 Result 并关闭连接。
4. 持卡方收到 `retryable=true` 的失败后不结束流程，等待新 challenge；失败原因为 `timeout`（响应丢失/迟到，卡本身未被拒绝）时**继续使用同一张卡**应答，其他原因（`invalid_proof` / `card_revoked` / `card_expired` / `card_unknown` 等）对同一 `issuer_id` 记录已尝试的 `card_id`，选下一张未尝试的卡；无卡可试时回空响应，验卡方最终失败。
5. 双方可同时发起 challenge（`local_challenges && remote_challenges`）：发送与接收必须采用全双工状态机（单循环 `select` / 超时包装，按 `PacketType` 分发），不能写成"先等对方响应、再处理对方 challenge"的串行逻辑，避免双方同时等待导致超时死锁。
6. 成功条件：本端发起的每个 challenge 均收到 `ok=true`，且（若 `remote_challenges` 为 true）本端响应的对端 challenge 已发出 Response 并收到 `ok=true`；任一步失败/超时立即关闭连接、不注册 `PeerMap`。
7. 超时与上限：单次 challenge TTL 5 秒；卡认证阶段整体超时 10 秒（含重试）；每方向最多 3 次。超时以本地常量为准，不信任报文携带的超时值（因此 `CardAuthChallenge` 不设 `timeout_ms` 字段）。
8. 选卡顺序（稳定且可预期）：先排除本地 `issuer_expires_at` 已过期的卡（仅提示性优先，本地时钟不可信，若全部过期仍可选一张尝试），再按 `issuer_expires_at` 较晚者优先（无过期视为最晚），同分按 `imported_at` 较晚者优先，最后按 `card_id` 字典序；同一连接同一 issuer 不重复尝试同一 `card_id`。
9. 失败原因码（字符串常量，便于日志与测试断言）：`no_card`、`card_unknown`、`card_revoked`、`card_expired`、`invalid_proof`、`issuer_mismatch`、`challenge_invalid`、`timeout`、`unsupported_peer`、`malformed`、`too_many_attempts`。

典型流程（B 拨号 C，C `require_card=true`，B 持 C 卡）：基础握手后 C 发 challenge → B 选卡回 `CardAuthResponse` → C 校验通过回 `ok=true` 并绑定 `card_id`，之后才注册进 `PeerMap`；B 收到 `ok=true` 才继续 `add_new_peer_conn`。失败按重试规则处理，最终拒绝时双方关闭连接。双方都要求验卡时两个方向并行独立执行。

`CardAuthResult.reason` 回传给未认证对端会泄露卡是否存在/已撤销等信息；本方案"自有信任网络"前提下可接受，便于排障；如需收紧可把线上 reason 收敛为通用 `rejected`，详细原因只记录在验卡方本地日志。

### 5.4 Proof 计算与校验

角色定义（避免实现时把 holder/issuer 写反）：

- 验卡方（challenger）即 issuer：拥有 `issuer_id` 与卡密，发送 challenge，其 peer_id 为 `issuer_peer_id`。
- 持卡方（holder）即 presenter：拥有 outbound 卡，计算 proof，其 peer_id 为 `holder_peer_id`。
- 双方均使用基础握手完成后确定的 peer_id；同一连接可能两个方向各认证一次，角色相反，各自按所在方向填字段。

编码与计算：

```text
LP(x) = u32_be(byte_len(x)) || x        // 长度前缀防拼接歧义

context = LP("talen-card-auth-v1")
        || LP(network_name)
        || LP(issuer_id)                       // 16 字节原始值
        || LP(holder_peer_id.to_be_bytes())    // 4 字节大端
        || LP(issuer_peer_id.to_be_bytes())    // 4 字节大端
        || LP(card_id)                         // 16 字节原始值
        || challenge                           // 固定 32 字节，不加长度前缀

proof = HMAC-SHA256(card_secret, context)
```

要点：

- 绑定 `network_name`、方向相关的双方 peer_id、`issuer_id`、`card_id` 与一次性 challenge，防跨网络、跨连接、跨方向、跨卡重放。
- challenge 使用 CSPRNG，必须属于当前连接、当前方向、当前尝试且未使用；按 `(conn_id, 方向/issuer_id)` 在锁内检查记录，使用（无论成功失败）、新 challenge 下发、超时均立即作废。
- 恒定时间比较（HMAC verify）；不打印 `secret` / `proof` 原文；内存 `secret` 尽量用 zeroize 类型，日志只记录 `card_id`、`issuer_id`、reason 与脱敏信息。
- 持卡方拒绝 `challenge.issuer_id` 不匹配任何本地出站卡的 challenge（回空响应即可），不得用其他 issuer 的卡计算 proof。
- 明文/加密边界：legacy 链路上卡认证报文不额外加密，但只传 challenge/proof/result，不传 secret，重放被一次性 challenge 阻止；Noise/secure_mode 路径下基础握手完成后会话过滤器已建立，卡认证报文走同一隧道的加密会话。在线 MITM 防护不在本方案范围（见 1.2）。

### 5.5 兼容性

- 新节点始终声明 `access-card-v1`；双方都不需要验卡时不发送任何卡认证报文，对现有行为无影响。
- 新节点仅开 `require_card` 且作为拨号方：不要求对端验卡，可正常连接旧服务端。
- 新节点开 `verify_card_on_outbound = true`：必须要求对端支持并出示卡；对端未声明 `access-card-v1` 时直接拒绝建连，不能静默跳过（防出站验卡被绕过）。
- 旧节点拨开启 `require_card` 的新节点：基础握手后立即中止并关闭连接，日志记录明确原因；旧客户端升级前无法连入要求卡的节点，这是预期行为。
- 本节点两开关均为 `false` 但对端 `card_auth_required=true`：仍进入响应方流程；无匹配卡时回空响应，连接失败。
- 与 `secure_mode` / credential 独立叠加：无论 legacy 还是 Noise，基础握手通过后执行同一套卡认证，两者都开启时都必须通过；不修改 credential 公钥校验、可信公钥列表或 OSPF 传播逻辑；卡列表不通过 OSPF 传播；卡不是 `network_secret` 的替代品。

## 6. 动态管理与立即断线

### 6.1 本地卡库与持久化

每个节点本地维护一份卡库，含 `issued_cards`（本节点签发，含 secret、有效期、状态、时间戳）与 `outbound_cards`（本节点持有的他节点卡）两个逻辑区。

- 独立本地文件，默认 JSON、带版本号：
  ```json
  { "version": 1, "issuer_id": "<uuid>", "issued_cards": [], "outbound_cards": [] }
  ```
  路径由 `access_control.card_store_file` 指定；相对路径按实例配置文件所在目录解析（复用 `native/src/common/entry.rs` 对 `credential_file` 的锚定方式），不得按进程 CWD 解析；每个网络实例必须独立文件，禁止共享。
- **首次初始化**：文件不存在时创建并生成随机 16 字节 `issuer_id`；文件存在但解析失败/权限不足/结构损坏时 **fail-closed**：不得静默重建或覆盖（否则 `issuer_id` 变化使所有旧卡失效），记录错误；启用任一验卡策略时实例启动失败并给出明确错误，未启用策略时卡功能保持不可用而不是允许任意连接。
- **写入原子性与失败语义**：单写者互斥；每次变更先写临时文件、`fsync`、原子替换（Windows 使用替换已有文件的原子 rename 语义），存储成功后才提交内存状态；存储失败返回明确错误且内存状态不变（与现有 `CredentialManager` 语义一致）。避免持锁期间跨 `await` 做 I/O 或关闭连接。
- 权限：卡库含明文对称 secret（v1 不做静态加密）。Unix 上要求 0600；目标系统为 Windows 10/11，0600 无等价效果，应放用户数据目录/实例目录并依赖账户 ACL 隔离，文档如实说明而非声称 0600 已生效。
- `last_used_at` 仅内存更新，低频（随巡检/变更时）批量落盘，避免每次建连写盘。
- 主 TOML 只保存策略和卡库文件路径，卡密与 token 不进入主配置、配置快照/导出。

### 6.2 管理操作

通过实例管理 RPC 与 CLI 提供（落点见第 8 节），沿用现有本地管理认证，远程管理必须先过现有管理鉴权，拒绝匿名调用：

- `issue_card(label, expires_at?)`：生成并持久化卡；返回 `issuer_id`、`card_id` 与一次性 `token`（仅本次响应返回）；`expires_at <= now` 拒绝。
- `list_issued_cards()`：返回列表、状态、有效期、当前绑定连接数、最近使用时间；不返回 secret/proof。
- `revoke_card(card_id)`：active 卡标记 `revoked` 并触发 6.3 断线流程；对不存在/非 active 卡返回明确结果（幂等）。
- `update_card(card_id, label?, expires_at?)`：仅 active 且未到期时允许修改；`expires_at` 改到 `<= now` 视为立即到期（进入 `expired` 终态并断线）。
- `list_outbound_cards()`：返回 `issuer_id`、`card_id`、`label`、`issuer_expires_at` 提示、`imported_at`；不返回 secret。
- `import_outbound_card(token, label?)`：严格解析并校验/持久化（token 中的有效期提示写入 `issuer_expires_at`）；同一 `(issuer_id, card_id)` 重复导入且 secret 相同视为幂等，secret 不同拒绝，不静默覆盖；拒绝导入本节点自己签发的 issuer_id（可提示这是本机发出的卡）。
- `remove_outbound_card(issuer_id, card_id)`：仅影响未来握手选卡；已建立连接不因本地删除出站卡而断开（由发卡方撤销/过期或对端关闭决定）。
- 所有变更运行时立即生效并持久化，无需重启，无需改 `network_secret`。

### 6.3 连接绑定与撤销/过期断线

- **绑定记录**：只有本节点作为验卡方（issuer）成功验证的卡才记录为连接的 `verified_card_id`；双向验卡时两方向各自记录自己验过的那张；本端出示给对端的卡由对端负责绑定与断开。
- **索引**：`PeerManager` / 卡管理器维护 `card_id -> 活跃连接集合 (peer_id, conn_id, close 句柄/PeerMap 引用)`；连接关闭时清理。多传输层/多路径/重连、同卡多设备的连接分别登记，撤销/过期时全部关闭。
- **并发撤销竞态（关键）**：验卡通过到连接注册之间存在并发撤销/到期窗口，必须保证不残留"已撤销卡仍在用"的连接：
  1. 准入注册前在卡管理器锁内**复检**该卡仍 active 且未到期，并登记绑定；复检失败直接拒绝注册并关闭连接，不进入 `PeerMap`。
  2. 若实现为"先 `peer_map.add_new_peer_conn`、再锁内复检并提交绑定"，提交失败时必须立即 `PeerMap::close_peer_conn(peer_id, conn_id)` 关闭并返回错误；撤销方在锁内标记终态并快照绑定集合，二者由同一把锁串行化，保证任一时序下连接都被关闭。
  3. 关闭连接不持卡管理器锁等待网络/异步关闭：锁内取快照并移除/标记，锁外逐条关闭。
  4. 连接关闭等待者（参考现有 `PeerMap::maintain_alive_client_urls` 的 `PeerConnCloseNotify` 做法）在连接关闭后回调卡管理器清理绑定索引，防泄漏和陈旧计数。
- **撤销/到期执行顺序**：
  1. 锁内状态改为 `revoked` / `expired`（写 `revoked_at` / `expired_at`），持久化（失败时内存仍按终态生效、拒绝新验卡并返回错误，后续重试落盘）；
  2. 新握手 challenge 校验立即失败（区分 `card_revoked` / `card_expired`）；
  3. 作废该卡相关未完成 challenge；
  4. 关闭该 `card_id` 索引下所有直连（`PeerMap::close_peer_conn`，覆盖所有 peer、多路径、多传输层）；
  5. 其他卡、其他节点连接不受影响。
- 连接断开立即生效；OSPF 路由撤销按现有协议收敛流程进行，不承诺毫秒级全网路由消失。
- `verify_card_on_outbound` 场景：主动拨号连接同样由本节点验卡并绑定，撤销/过期通过上述索引关闭主动拨出的连接。

### 6.4 到期调度与时钟

- 到期判断用 UTC Unix 秒；发卡节点本地时钟是唯一权威，持卡节点 `issuer_expires_at` 仅作展示/选卡提示，不依赖节点间时钟同步。
- 到期定时器（取最近 `expires_at`）+ 1 秒周期巡检兜底（参考 `peer_manager.rs` 的 `spawn_credential_gc_routine` 1 秒循环模式），防时间跳变/休眠漏触发；巡检发现到期按 3.4 固化终态并断线。
- 握手/验卡路径实时检查 `now >= expires_at`，不依赖定时器及时性；进程启动加载卡库时把已到期 active 卡固化为 `expired`（写入失败则内存按终态处理并拒绝）。建议节点启用 NTP。
- 时钟回拨的结果是"已到期卡保持终态"而非重新生效；时钟前拨使卡提前过期，这是单一时钟权威模型的预期行为，文档需说明。

## 7. 配置示意

```toml
[access_control]
require_card = true               # 接受入站连接时要求出示本节点签发的卡
verify_card_on_outbound = false   # 可选：主动拨号时也要求对端出示本节点签发的卡
card_store_file = "access-cards.json"  # 相对路径按实例配置文件目录解析
```

- 不在主 TOML 中放置出站卡 token；出站卡通过管理 API / CLI 导入并存入 `card_store_file`，或由运维预置卡库文件。
- 日志只记录 `card_id`、`issuer_id`、拒绝原因与掩码信息，不记录 `secret` / `proof` / 完整 token；配置导出与快照不包含卡库内容。
- 可观测性：本节点每次发出或本地判定卡认证拒绝时递增 Prometheus 计数器 `peer_card_auth_reject{network_name, reject_reason}`（`MetricName::PeerCardAuthReject`），reason 与回传对端的失败原因码一致（`invalid_proof` / `card_revoked` / `card_expired` / `no_card` / `timeout` / `unsupported_peer` / `malformed` 等），经既有 `GetPrometheusStats` RPC 拉取；按 reason 分组可区分爆破尝试、过期/撤销后旧设备重连与漏发卡等运维场景。

## 8. 实现落点与实施拆分

| 模块 | 落点/职责（当前工程具体文件） |
|---|---|
| 协议（peer 侧） | `talen/kernel/proto/proto/peer_rpc.proto`：`HandshakeRequest` / `PeerConnNoiseMsg1Pb` / `PeerConnNoiseMsg2Pb` 增加可选 `card_auth_required`；新增 `CardAuthChallenge` / `CardAuthResponse` / `CardAuthResult`（非 RPC，用 peer manager packet 封装）；能力常量 `access-card-v1` |
| 协议（管理侧） | `talen/kernel/proto/proto/api_instance.proto`：仿 `CredentialManageRpc` 增加 `AccessCardManageRpc`（Issue/List/Revoke/Update/Import/Remove/ListOutbound），消息携带 `InstanceIdentifier` 按实例寻址 |
| 包类型 | `talen/kernel/core/src/packet/mod.rs`：`PacketType` 新增卡认证类型（< 64，如 22/23/24）；确认 peer header 编解码与旧节点兼容 |
| 握手与能力协商 | `talen/kernel/core/src/peers/conn/peer_conn.rs`：`local_features()` 加入 `access-card-v1`；`send_handshake`、`do_handshake_as_server_ext`、`do_handshake_as_client`、`do_noise_handshake_as_client/server`、`NoiseHandshakeResult`、`build_handshake_rsp` 保留本地/远端 features 与 `card_auth_required`，处理三种握手路径的权威来源；提供注册前卡认证收发方法（复用 `sink`/`recv`） |
| 准入与绑定 | `talen/kernel/core/src/peers/peer_manager.rs`：`add_new_peer_conn` 中身份/secure_mode 校验之后、`peer_map.add_new_peer_conn` 之前执行卡认证；`PeerConnectionAdmission` 客户端/服务端两条路径统一覆盖；绑定登记、并发撤销复检、`PeerMap::close_peer_conn` 断线；`peers/conn/peer_map.rs` 提供按 `(peer_id, conn_id)` 关闭与关闭清理回调 |
| 卡管理器 | 新增 `talen/kernel/core/src/peers/access_card_manager.rs`（或 `access_card/` 模块）：数据模型、卡库存储（版本化 JSON、atomic store、fail-closed）、`issuer_id`、token 编解码、HMAC proof、challenge 状态与重试上限、派生/终态固化、到期判定与巡检、绑定索引/撤销事件、单元测试 |
| 上下文 | `talen/kernel/core/src/peers/context.rs`：保存策略快照与卡管理器句柄（类似 `credentials` 字段与 `CorePeerContextAdapters`），提供给 PeerConn / admission / 断线流程；foreign/attached 上下文按 4.4 豁免 |
| 配置 | `talen/kernel/core/src/config/toml.rs`、`config/api_input.rs`（配置键白名单与字段映射）、`native/src/common/entry.rs`（`card_store_file` 相对路径锚定实例目录）、`native/src/instance/config.rs` / `composition.rs`（按实例装配卡库 storage 与卡管理器） |
| 管理接口 / CLI | `talen/kernel/core/src/instance/management.rs`（发卡/列表/撤销/更新/导入等业务方法及鉴权）、management/instance_rpc 与 web 管理适配层、`talen/kernel/native/src/easytier-cli.rs`（CLI 子命令，仿 `Credential` 参数结构）；卡库每实例独立路径 |
| 生命周期衔接 | `talen/kernel/core/src/peers/peer_manager.rs`：`spawn_access_card_gc_routine`（或扩展现有 GC 循环）做到期巡检、终态固化与断线，参考 `spawn_credential_gc_routine` 1 秒周期；`last_used_at` 延迟落盘 |

实施顺序：

1. 卡管理器与卡库：数据模型、`issuer_id`、token 解析、HMAC/proof、状态与终态固化、原子持久化、单元测试；
2. 协议消息与 `PacketType`、握手能力与 `card_auth_required` 字段（含 `NoiseHandshakeResult` 本地/远端字段保留与三种握手路径权威来源）；
3. `PeerConn` + `add_new_peer_conn` 卡认证全双工状态机（先 legacy，再 strict Noise 与升级/回退路径，再双向 challenge、重试与超时）；
4. 准入绑定、并发撤销复检、`PeerMap::close_peer_conn` 断线、关闭清理与到期巡检；
5. 配置校验与路径锚定、管理 RPC/CLI、持久化与重启恢复；
6. 端到端测试与兼容性验证。

验证项至少包括：

- 正确卡成功；错误卡、无卡（空响应）、未知 `issuer_id` / `card_id`、过期卡、撤销卡被拒绝；
- 多卡选择与重试：同一 issuer 多张卡（含已撤销旧卡 + 有效新卡）在上限内切换到有效卡成功；达上限或空响应最终失败并断开；
- challenge 重放、跨连接/跨方向/跨卡复用、重试后旧 challenge 复用、超时失败均被拒绝；
- 双方同时验卡（`require_card` 与 `verify_card_on_outbound` 组合）成功与单侧失败场景，无死锁；
- 同一卡多连接/多路径/多传输层/多设备撤销后全部断开，同节点其他卡连接不受影响；
- 撤销与准入并发竞态：验卡通过到注册窗口内撤销，连接最终被关闭/拒绝，无残留活跃连接、无死锁、无陈旧绑定计数；
- 到期自动断开、新连接立即拒绝；过期卡重启后仍被拒绝；时钟回拨不复活已固化 expired 卡；时钟前拨按本地权威提前过期；
- 卡库损坏/不可写时 fail-closed；`issuer_id` 不被静默重建；相对路径按实例目录解析；多实例卡库互不影响；
- A—B—C 逐跳：A 无 C 卡可经 B 访问 C；撤销 B 的 C 卡后 A—C 不可达但 A—B 保持；
- 主动拨号旁路：`verify_card_on_outbound=true` 时撤销切断主动拨出连接；仅 `require_card=true` 时主动拨出不受本端卡约束（预期行为记录在案）；
- 旧节点兼容：未启用验卡时旧客户端可连新节点；新节点仅开 `require_card` 主动连旧服务端可连；旧客户端连要求卡的新节点被拒绝且日志原因明确；`verify_card_on_outbound=true` 连旧服务端被拒绝；旧节点不收到任何新增 `PacketType`；
- secure_mode strict / Noise 升级 / legacy 回退 / credential 叠加：卡认证在基础认证后执行，均须通过；legacy 明文路径验证功能与重放拒绝；
- 管理面：issue 返回一次性 token；列表/日志/配置导出不含 secret/proof/token；同键同 secret 幂等、冲突拒绝；删除出站卡不影响既有连接；未授权管理调用被拒绝；
- 动态发卡后无需重启即可连接，全程不修改 `network_secret`。
