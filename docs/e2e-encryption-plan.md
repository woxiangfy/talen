# 自定义端到端加密（require_e2e）方案

> 状态：方案稿 v6（2026-12-19 已确认实施方向：整体删除 secure_mode，以本方案替代，与 legacy 兼容共存；v3 实现契约见 §13，v4 优化项与已核实事实见 §14，v5 代码级复审发现与优化方案见 §15，v6 性能/算法/策略优化见 §16，与上文冲突处以 §13/§14/§15/§16 为准）
> 范围：同网 peer 数据面端到端加密；上游 secure_mode 生态（Noise 平行握手、PeerSession、relay Noise、credential、共享节点/pinning、身份分级等）在 P0 整体删除，由本方案替代，不另案保留
> 前置：在完成 secure_mode 整体删除（P0，含核心）后的 legacy 基础上实施；复用已有的 access card、HandShake、peer RPC、`ENCRYPTED`/AeadTail、`secure_datagram` 原语

---

## 1. 背景与目标

### 1.1 需求语义（去中心化单方声明）

节点 A 配置 `require_e2e = true`（“声明”）后：

1. **声明只代表自己**：A 只是要求“任何与 A 收发数据的节点，都必须使用端到端加密”。不代表全网开启；不影响其他未与 A 交互的节点。
2. **约束成对、双向**：A、B 中任一方声明，A↔B 之间的数据交互两个方向都必须端到端加密。B 无需声明、无需配置，与 A 交互时自动遵守。
3. **未涉及声明节点的交互不关心**：B、C 都未声明则保持 legacy/network-key 行为，零额外要求。
4. **Fail-closed**：无法建立或验证端到端加密，就不允许数据交互（不发、不收、丢弃），任何情况下不回退到 network-key。最终判定权在声明节点本地。
5. **只约束“以声明节点为端点”的数据交互**：A 作为中继转发 B→C 的数据不属于 A 与 B/C 的交互，不触发声明（A 可另行关闭中继功能）。

### 1.2 设计目标

- **协议侵入最小**：不替换 legacy `HandShake`、不新增 `PacketType`、不建立第二套身份/凭据体系；
- **可增量协商**：新节点默认与 legacy 节点行为一致（仅多一个可忽略的 feature 字符串）；声明节点与不支持 E2E 的节点之间不允许数据交互；
- **兼容旧节点**：协议改动全部为 protobuf 可选字段/新 peer RPC 服务/新 feature 字符串，旧节点忽略未知字段；
- **可演进**：为后续密钥轮换、发卡绑定、可选更强制身份认证留出空间；
- **可验证**：有明确的行为矩阵、失败路径、安全边界与测试清单。

### 1.3 明确不复用/不保留的旧机制

- 不保留上游 `secure_mode` 的 Noise XX 平行握手、`PeerSessionTunnelFilter`、relay Noise 握手、`strict` 与 S0.5–S5 回退扩展；
- 不保留 credential 临时凭据、共享节点 pinning、`Admin/Credential/SharedNode` 身份分级、credential→ACL group、managed credentials 等；
- 本方案的数据面加密/会话管理是新模块，但复用通用的 `secure_datagram` 会话原语（它同时被配置服务器安全通道使用）。

---

## 2. 术语与范围定义

### 2.1 受保护的数据面（必须 E2E）

| PacketType | 含义 | 是否受保护 |
|---|---|---|
| `Data(1)` | 虚拟网卡 IP 数据包 | 是 |
| `KcpSrc(11)` / `KcpDst(12)` | KCP 代理流 | 是 |
| `QuicSrc(16)` / `QuicDst(17)` | QUIC 代理流 | 是 |
| `DataWithKcpSrcModified(18)` / `DataWithQuicSrcModified(19)` | 内部地址改写后的数据包 | 是（按对应数据类处理） |

> 端口转发/代理业务载荷最终都以 Data/Kcp/Quic 承载，因此纳入上述范围。

### 2.2 控制面（豁免，不要求 E2E）

| 类型 | 原因 |
|---|---|
| `HandShake(2)` | 连接建立、能力/声明交换（本方案只加可选字段+feature 字符串） |
| `Ping(4)` / `Pong(5)` | 存活/延迟探测，非用户数据 |
| `RpcReq(8)` / `RpcResp(9)` | 现有 peer RPC 全部是网络控制面：OSPF 路由同步（`OspfRouteRpc`）、打洞（`DirectConnectorRpc`/`UdpHolePunchRpc`/`TcpHolePunchRpc`）、IPv6 地址租约（`PublicIpv6AddrRpc`）、`PeerCenterRpc`，以及本方案新增的 E2E 会话协商 RPC。它们必须在会话建立前可用，否则死锁 |
| `CardAuthChallenge(22)` / `CardAuthResponse(23)` / `CardAuthResult(24)` | 准入认证，独立于加密，且发生在 PeerMap 注册前 |
| `ForeignNetworkPacket(10)` | 跨网租户，不共享本网 `network_secret`，不在本方案范围 |
| 已删除的 `NoiseHandshakeMsg1-3(13-15)`、`RelayHandshake/Ack(20-21)` | 随上游 secure_mode 清理，不复用编号 |

> 产品管理通道（management/launcher 通道）不是 PeerManager 数据包，不在本策略覆盖范围；若未来要求管理面也 E2E，另案设计。

### 2.3 其他边界

- **attached ring / VPN portal**：本机内部信任通道，豁免；不纳入协商。
- **foreign network / 共享节点**：不共享 `network_secret`，无统一认证锚点；声明节点对跨网节点的数据交互按 fail-closed 阻断（不投递），未声明节点之间跨网行为保持不变。
- **广播/多播**：按目的端 fan-out 逐副本判定，不引入群组密钥（见 §4.5）。
- **中转流量**：中间节点只按头转发，不做端到端策略判定；声明节点只对自己为源或目的的数据负责。

---

## 3. 节点行为矩阵

| A（声明 require_e2e） | B | 结果 |
|---|---|---|
| 声明 | 新节点、支持 E2E、直连 | 握手交换能力/声明，注册后经 E2E 会话协商建立会话；A↔B 双向 Data 类走 E2E |
| 声明 | 新节点、支持 E2E、经中继 | 路由携带 A 的声明；B（或 C）经 peer RPC 与 A 协商端点会话；中继只见头部与密文 |
| 声明 | 旧节点、直连 | 旧节点握手不带 `talen-e2e-v1` 能力串 → A 拒绝握手（不注册 PeerMap） |
| 声明 | 旧节点、经中继 | 旧节点按 legacy 发 Data → A 接收侧 fail-closed 丢弃；A 不向它发送 Data；其他节点间通信不受影响 |
| 声明 | 新节点、支持 E2E，但 A 主动先发数据 | A 必须等会话 Active 才发送；未就绪时丢弃/不发送，绝不回退 legacy |
| 未声明 | 未声明 | 与现状完全一致：legacy 握手 + 可用 network-key 加密；新节点仅在握手 feature 列表中多一个可忽略的能力串 |
| 未声明（新节点） | 声明（新节点） | 新节点从握手/路由得知对端声明后自动配合协商并全程使用 E2E；无需本地配置 |
| 任一方声明 | 会话协商失败/超时 | 不做数据交互：发送侧丢弃、接收侧丢弃；带限速日志与计数，不降级 |

---

## 4. 总体设计

### 4.1 能力、声明与传播

**能力串（capability，不是要求）**

- 新节点在 `HandShakeRequest.features` 中**无条件**附加 `talen-e2e-v1`（类似现有 `access-card-v1`）。
- 原因：legacy 握手是双方同时发送 `HandShakeRequest`；非声明的新节点在发出自己的请求前不可能知道对端是否声明，只有无条件声明能力，声明节点才能在第一轮就判断对端是否支持。旧节点忽略未知 feature 字符串，行为不变。
- 不通过 feature 字符串表达“要求”，要求用可选字段承载（语义动态、可随配置热更新）。

**声明字段**

- `peer_rpc.proto` 的 `HandshakeRequest` 新增可选字段：`optional bool e2e_required = 8;`（语义类似已有的 `card_auth_required = 7`：per-connection 动态策略，不是能力）。
- 本地节点声明开启时，在握手请求中填 `true`；旧节点忽略未知字段。
- 直连准入检查：若本地声明而收到对端握手不含 `talen-e2e-v1` 能力串，或本地声明但协商必败（对端旧版本）→ 拒绝连接（在基础握手/卡认证阶段失败，不注册 PeerMap）。

**路由传播**

- `common.proto` 的 `PeerFeatureFlag` 新增字段（清理后不复用 8/12，使用新编号，例如 `bool require_e2e = 13;`；旧节点忽略未知字段）。
- 本节点在 OSPF `RoutePeerInfo.feature_flag` 中带上自己的 `require_e2e`；配置热切换时触发一次立即路由同步。
- 作用：远端发送方在发送前即可知道对端声明并主动协商端点会话，避免首包被丢与抖动。
- 路由 flag 不是强制力来源：最终是否属于 E2E 由声明节点接收侧强制检查；路由 flag 被剥离至多造成丢包（DoS），不会造成明文投递。

**配置**

```toml
[e2e]
require = true   # 默认 false
```

- 单开关，语义就是“声明”；对双向数据交互生效，不需要入站/出站两个开关。
- 运行时热更新：读配置后更新 context 中的声明状态并触发一次立即路由同步（`sync_now`）与对已有 peer 的协商；已有连接**不重新握手**（握手拒绝只作用于新连接），对已有会话无破坏（见 §4.6）。

---

### 4.2 端点会话建立（统一走现有 peer RPC）

**设计要点：不在 HandShake 内做密钥交换，统一用新增的 additive peer RPC 服务协商。**

原因（详见 §10 审查记录）：
- legacy 握手双方同时发请求，响应方在不知道对端声明前无法决定是否带 ECDH 字段；
- 直连与经中继的远端需要一致机制；
- peer RPC 已具备跨跳/中继路由、请求应答与独立超时，且属于控制面豁免，天然可承载协商。

**新增 proto 服务（additive）**

在 `peer_rpc.proto` 增加：

```proto
service E2eSessionRpc {
  rpc Negotiate(E2eNegotiateRequest) returns (E2eNegotiateResponse);
}

message E2eNegotiateRequest {
  bytes initiator_ephemeral_pub = 1; // 32B X25519 临时公钥
  bytes initiator_nonce = 2;         // 16B 随机数
  bool e2e_required = 3;             // 发起方是否声明
  bytes initiator_proof = 4;         // HMAC-SHA256(auth_key, "req" || transcript_prefix)
  bytes session_id = 5;              // 16B，防应答错配/重放
}

message E2eNegotiateResponse {
  bytes responder_ephemeral_pub = 1; // 32B X25519 临时公钥
  bytes responder_nonce = 2;         // 16B 随机数
  bool e2e_required = 3;             // 应答方是否声明
  bytes session_id = 4;              // 回显
  bytes responder_proof = 5;         // HMAC-SHA256(auth_key, "resp" || full_transcript)
}
```

**认证（不做新身份体系）**

- `auth_key = HMAC-SHA256(network_secret, "talen-e2e-auth-v1")`，与 legacy 加解密密钥、secret_digest 用途做域分离，避免密钥复用。
- `transcript_prefix` / `full_transcript` 采用固定顺序、长度前缀编码，包含：
  - 协议域分隔符 `"talen-e2e-v1"`、`network_name`
  - `initiator_peer_id`、`responder_peer_id`（或角色标识）
  - 双方临时公钥、双方 nonce、`session_id`、双方 `e2e_required`
- 请求证明：`initiator_proof` 覆盖前缀；应答证明覆盖完整 transcript（含双方公钥/nonce/声明）。发起方验证应答证明后派生密钥；应答方验证请求证明并发送应答后也可派生。
- 防反射：transcript 包含角色与双方 peer_id；请求/应答标签不同；方向密钥分离。
- 有发卡关系时可在后续阶段把卡密作为额外证明/替换 `auth_key`（见 §7/§11），首版不强制。

**密钥派生（v3 修订，见 §13.2）**

```text
shared = X25519(local_ephemeral_priv, peer_ephemeral_pub)   # 必须拒绝全零共享值（低阶点）
transcript_hash = SHA-256(full_transcript)                  # transcript 含协商算法 id
prk = HKDF-Extract(salt = transcript_hash, ikm = shared)
root_key = HKDF-Expand(prk, info = "talen-e2e-session-v1", len = 32)
```

- 会话方向密钥由 `SecureDatagramSession` 内部按 `et-traffic || epoch || dir` 派生：把 32B `root_key` 作为其 `root_key`，`initial_epoch = 0`，固定算法 `aes-256-gcm`。方向必须固定映射：initiator 发送用 `AToB`、接收用 `BToA`；responder 发送用 `BToA`、接收用 `AToB`。
- 每次会话使用新的临时 X25519 密钥对；派生后及时清零临时私钥内存（尽力而为 `zeroize`）。
- 会话对象字段：`peer_id`、`role`、`session_id`、`generation: u32`、`SecureDatagramSession`、创建时间、状态（Negotiating/Active/Previous/Expired）。
- 重放保护/epoch：复用 [secure_datagram.rs](../talen/kernel/core/src/tunnel/secure_datagram.rs) 的 `SecureDatagramSession` 的 epoch+seq+256 窗口与 per-epoch HKDF；但必须改造：E2E 会话禁用其“持续解密失败自动 `invalidate()`”行为（否则外部垃圾包可打掉会话造成 DoS），并移除其 `is_control_packet` 对被删 `NoiseHandshake*/RelayHandshake*` 枚举的引用。
- **头部绑定不使用 AAD**（现有 Encryptor 后端全部以空 AAD 加密，改 trait 侵入大）：在密文内部放一个受 AEAD 保护的内层前缀，回显 `from_peer_id`/`to_peer_id`/`packet_type`/`immutable_flags`/`session_generation`；`immutable_flags` 必须屏蔽中继会改写的 `LATENCY_FIRST` 位（中继只改 `forward_counter` 与 `latency_first`），`forward_counter` 不入前缀。发送侧必须在所有可变 header 字段定稿后再封装，接收侧解密后逐字段比对，不一致即丢。
- 会话表按 `PeerId` 索引（同网内 peer_id 唯一）；peer 掉线/PeerId 变化/路由移除时清理；配置最大会话时长与字节/包数阈值，超限触发重协商（rekey：新 `session_id` 且 generation+1，旧会话保留为 Previous 宽限期后拒绝）。双侧重协商/同时发起按 §13.3 的确定性规则收敛。

**触发与生命周期**

- 前提：对端完成基础握手 + 卡认证（如需）并注册 PeerMap 后，peer RPC 可用（OSPF 同步也依赖该通道）。
- **双方都未声明时不触发协商、不建立 E2E 会话**，数据面完全走 legacy。仅当本地声明或（从握手/路由）得知对端声明时才触发。
- 触发：
  1. 直连握手得知对端声明，或本地声明；或
  2. 路由表看到某 peer 的 `require_e2e=true` 且本地有到它的路由；或
  3. 首次有待发送 Data 且 `must_e2e` 为真但无 Active 会话。
- 发起方/应答方并发发起时的确定性收敛规则见 §13.3：peer_id 较小者发起的协商胜出，较大者放弃自身在途请求并接受对方请求；同一 peer 同时只允许少量 in-flight 协商请求（防 DoS）。
- 数据面在会话 Active 之前不得发送也不得交付受保护数据；协商超时按指数退避重试。首版允许直接丢弃并计数（可选：每个 peer 有限窗口的小队列，见 §11）。
- 会话建立走控制面 peer RPC：注意 `RpcTransport::send` 对 public server 目标或 `enable_encryption=false` 时不会做 network-key 加密（即协商报文可能明文），安全依赖 transcript 的 HMAC proof；明文下 proof 会暴露对 `network_secret` 的离线猜测面（与现有 digest 同级，见 §7.2）。RPC 失败/未知服务（旧节点）视为协商失败 → fail-closed。
- 校验（实现必须按此顺序与来源）：应答方先验 `initiator_proof` 再生成临时 X25519 密钥（防 X25519 DoS）；双方只接受来自期望 `peer_id` 且在路由/邻接中的对端；`session_id` 必须匹配未完成请求；proof 必须覆盖完整 transcript；不接受为其他 peer_id 建立的会话。RPC server 当前把 `RpcPacket.from_peer` 当作调用方 id，需在 RPC 层透出并校验 `PeerManagerHeader.from_peer_id == RpcPacket.from_peer`（见 §13.3）。
- 对端声明来源除握手/路由 flag 外，还必须吸收协商报文里由 HMAC 覆盖的 `e2e_required`（记为 per-peer 已认证声明并参与 `must_e2e`，见 §13.4），避免路由 flag 被剥离时永久丢包。

---

### 4.3 数据面封装与加密

**复用现有传输标志与加密管线**

- 端点用会话密钥加密 payload，并设置 `PeerManagerHeader` 的 `ENCRYPTED` 标志：
  - 现有所有 encryptor 的 `encrypt()` 对已置 `ENCRYPTED` 的包直接跳过（例如 [aes_gcm.rs](../talen/kernel/core/src/tunnel/encrypt/aes_gcm.rs)），因此源节点后续发送路径不会二次套 network-key 加密；
  - 中继/转发节点对 `from != self && to != self` 的包只按头转发，不尝试解密；
  - 端点接收时依据策略与会话表选择 E2E 解密，不走 network-key 解密。
- **特别注意压缩/加密阶段必须单点化**：现有 [try_compress_and_encrypt](../talen/kernel/core/src/peers/peer_manager.rs#L2625-L2640) 会**无条件先压缩再加密**；E2E 包如果已在发送前完成“压缩 + E2E 加密”并置 `ENCRYPTED`，进入该函数前必须直接跳过（既不二次压缩密文，也不二次加密），否则会破坏密文/压缩标志。实现时在函数入口对已 E2E 封装的包早退，或把压缩+封装统一收口到同一个发送出口。
- 封装格式（v3 修订）：线上 payload = `[4B magic "TE2E"][1B version=1] || SecureDatagramSession 输出（密文 || StandardAeadTail）`；密文内部首部是 §13.2 定义的内层回显前缀。`SecureDatagramSession` 本身不提供线上 `session_id`/generation/算法字段，`session_id` 仅用于 RPC 应答匹配，`generation` 放在内层前缀中校验；`PeerManagerHeader` 结构不变。payload 开销为 5+14+28=47B（相对 legacy 的 28B 多 19B），需同步核算 MTU 与 `TAIL_RESERVED_SIZE`/virtual_nic 余量（见 §13.5）。
- 压缩顺序：压缩必须在加密前。对单播：先压缩明文再 E2E 加密；对“已压缩并克隆后按目的端加密”的 fan-out 路径见 §4.5，绝不对密文做压缩。
- 接收顺序（v3 修订）：先看 payload 是否有 `TE2E` magic+version 判定格式：
  - `must_e2e=true`：必须是 E2E envelope，按 Active → Previous（宽限期）会话顺序尝试解密（校验内层回显/头部一致/generation/epoch+seq 重放窗口/AEAD），无会话或任何校验失败直接丢弃，绝不走 legacy 解密；
  - `must_e2e=false`：有 magic 且存在 Active/Previous 会话时走 E2E 解密（失败直接丢弃，不因试解密触发会话失效）；无 magic 走原 legacy 解密路径。
  - 解密成功后：解压（若标记压缩）→ ACL/管线/投递；任何一步失败直接丢弃。
- 现有 network-key legacy 路径完全不动：`must_e2e=false` 且非 E2E 包时仍按原流程压缩 + network-key 加密/解密（覆盖声明关闭/路由 flag 未同步的不对称窗口，见 §13.4）。

**`must_e2e` 计算**

```text
must_e2e(peer) = local.require_e2e || advertised_require_e2e(peer)
```

- `advertised_require_e2e(peer)` 来源：直连握手 `e2e_required`，或路由 `RoutePeerInfo.feature_flag.require_e2e`。路由未收敛时可能暂时未知，此时若本地声明仍为 true（本地声明节点 outgoing 全部要求）或对端真实声明但发送方未及时感知 → 接收侧兜底丢弃。
- 兼容策略：未知/旧节点缺省为 false；但本地声明节点 outgoing 一律 true。

---

### 4.4 发送侧、接收侧、中继的强制点

| 位置 | 行为 |
|---|---|
| **发送侧（源为本地节点）** | 对每个目的端 `peer` 计算 `must_e2e`：<br>• `must_e2e=true`：必须有 Active 会话 → 用 `tx_key` 加密为 E2E envelope 并置 `ENCRYPTED`；无会话则丢弃该目的端副本 + 计数/限速日志，**不回退**；<br>• `must_e2e=false`：走原 legacy 压缩/network-key 路径。 |
| **接收侧（目的为本地节点）** | 在 `handle_local_packet` 解密阶段，对 `from_peer_id` 计算 `must_e2e`：<br>• `must_e2e=true`：只允许 E2E envelope（`TE2E` magic）+ Active/Previous 会话解密；无会话、格式不符、回显/头部/重放/AEAD 失败 → 丢弃；**禁止进入 network-key 解密分支**；<br>• `must_e2e=false`：payload 带 `TE2E` magic 且有会话 → 走 E2E 解密（失败直接丢弃，不触发会话自动失效）；否则走原 legacy 解密路径（覆盖对端声明关闭未同步的不对称窗口）。 |
| **中继/中间转发** | `to != my_peer_id` 的包保持不解密、原样转发；不按端点策略检查（声明节点只约束自己作为端点的交互）。 |
| **直连接入** | 本地声明且对端握手无 `talen-e2e-v1` → 拒绝握手；对端声明且本地无该能力（旧节点）时本地旧节点忽略，由声明节点侧拒绝；远端旧节点仅在声明节点接收侧丢弃数据。 |
| **广播/多播** | 见 §4.5 按目的端副本处理。 |
| **Attached / portal / 本机管理** | 不经过 peer 策略（本地信任通道）；若未来要求覆盖，另案。 |

**接收侧是最终防线**：即使旧节点不解析声明、路由 flag 被剥离、发送方实现有 bug，声明节点也不会交付非 E2E 数据给上层。

---

### 4.5 广播/多播与 fan-out

现状：[peer_manager.rs](../talen/kernel/core/src/peers/peer_manager.rs) 的 `send_msg_by_ip` 在 peer 循环之前**一次性** `try_compress_and_encrypt`，然后对 `dst_peers` 逐个克隆发送。这无法对混合策略的对端分别加密。

改造要求：

1. 单播与广播统一走“按目的端决定封装”的发送路径：
   - 先对明文做一次压缩（如启用），得到压缩后的明文包；
   - 对每个 `dst_peer`：
     - `must_e2e=true` 且有 Active 会话 → 克隆后 E2E 加密并置 `ENCRYPTED`；
     - `must_e2e=true` 无会话 → 跳过该目的端（丢弃该副本 + 计数）；
     - `must_e2e=false` → 克隆后 legacy network-key 加密（或按现有加密开关）。
   - 这些已封装的副本送入 [peer_manager.rs](../talen/kernel/core/src/peers/peer_manager.rs#L3388-L3408) 的转发/source 路径时，不得再被 `try_compress_and_encrypt` 压缩或加密（见 §4.3 早退要求）。
2. 接收侧对每个入站 Data 包按 `from_peer_id` 判定/解密，天然支持声明节点只收 E2E 副本、其他接收端收各自副本。
3. 声明节点发送广播时，所有目的端副本都必须 E2E；不支持/无会话的目的端收不到该广播（符合“与声明节点交互必须 E2E”）。
4. 不需要群组密钥；如未来要优化多播加密开销，可另案设计（非本方案必需）。
5. 任何路径都必须保证加密只做一次、解密只做一次、压缩在加密之前；广播混合策略下对“压缩一次 + 逐副本加密”的字节结果与单播路径一致。

---

### 4.6 运行时切换与失败处理

- **开启声明**：本地立即更新声明状态；调用一次立即路由同步（`sync_now`）；对路由表中所有可达 peer 主动发起会话协商（不等首包/不等路由 flag）；协商完成前 outgoing Data 丢弃（可选小队列），incoming 非 E2E Data 丢弃；控制面（RPC/路由/Ping/卡认证）不受影响。不会也不需要让已有连接重新握手。
- **关闭声明**：新数据包按 `must_e2e` 重新计算（若对端未声明则允许 legacy）；已有 Active 会话仍可继续用会话密钥加密（无安全损失），也可按超时自然过期清理；不影响在途协商。接收侧必须兼顾对端尚未同步到关闭状态而继续发 E2E 的不对称窗口（见 §4.3/§13.4）。
- **协商失败/超时**：保持未建会话状态；对受保护 Data 一律丢弃并计数；指数退避重试并限制频率；不降级、不视为 legacy 允许。
- **会话失效**（peer_id 变更/路由消失/epoch 过期/rekey）：立即从会话表移除；后续受保护 Data 丢弃直到重新协商。
- **配置错误**（如同时开启不兼容的旧开关——清理后不存在；无效 TOML）：启动/配置校验阶段报错。

---

## 5. 协议、配置与可观测性改动清单

### 5.1 Proto（全部 additive）

| 文件 | 改动 |
|---|---|
| `talen/kernel/proto/proto/peer_rpc.proto` | `HandshakeRequest` 增加 `optional bool e2e_required = 8;`；新增 `E2eSessionRpc` 服务与 `E2eNegotiateRequest/Response` 消息；不复用已删除的 secure_mode 字段编号 |
| `talen/kernel/proto/proto/common.proto` | `PeerFeatureFlag` 增加 `bool require_e2e = 13;`；`secure_mode = 12` 与已无对应功能的 `is_credential_peer = 8` 一并置 reserved |
| `talen/kernel/proto/proto/api_*.proto` | 可暴露只读状态（如需）；不多加写入口，配置走 TOML |

明确**不新增**：`PacketType` 枚举值、HandShake 替代协议、key exchange proto 到 `HandshakeRequest` 内（ECDH 只在 `E2eSessionRpc` 消息中）、任何 credential/pinning/身份分级字段。

### 5.2 配置与 CLI

- `[e2e] require = true|false`（默认 false）加入 `config`（[config/mod.rs](../talen/kernel/core/src/config/mod.rs)、TOML 解析与 config patch/API 字段按需）。
- 旧配置兼容：无 `[e2e]` 段即默认关闭；配置热更新触发声明变更回调。
- 日志：声明生效/关闭、协商成功/失败（含原因）、会话过期/rekey，限速输出；不打印密钥/临时私钥。

### 5.3 指标（MetricName 新增）

- `e2e_session_negotiation_total{result=ok|auth_fail|timeout|unsupported}`（按现有 stats 架构加标签）；
- `e2e_data_dropped_total{reason=no_session|auth_fail|replay|format}`；
- `e2e_data_encrypted_bytes_total` / `e2e_data_decrypted_bytes_total`；
- 可与现有 `StatsManager` 集成，便于验收和排障。

---

## 6. 模块与代码落点

### 6.1 新增模块

`talen/kernel/core/src/peers/e2e/`（或 `peers/e2e_session.rs`）：

- 配置声明状态接口（`require_e2e()`/热更新）；
- `E2eSessionManager`：按 `PeerId` 会话表、协商状态机、in-flight 去重、超时/退避、过期/清理；
- X25519 临时密钥生成、transcript 编码、HMAC proof、HKDF 派生、`SecureDatagramSession` 封装/解封；
- `E2eSessionRpc` 服务实现（注册到现有 `PeerRpcManager`），复用 [peer_rpc.rs](../talen/kernel/core/src/peers/peer_rpc.rs) 通道；
- 单元测试（KAT/向量、proof 失败、重放、方向密钥、角色反射、encoder 稳定性）。

### 6.2 修改点（按阶段）

| 阶段 | 文件/位置 | 内容 |
|---|---|---|
| P0 清理 | 上一轮清单 | 删除上游 secure_mode/Noise/PeerSession/relay Noise/credential/共享节点/pinning/managed credentials/085adbc 扩展等，恢复干净 legacy 基线 |
| P1 声明与传播 | `peers/conn/peer_conn.rs`、`peer_rpc.rs`（proto）、`peers/context.rs`、`peers/route/peer_ospf_route.rs`、`config/` | 能力feature 串、`e2e_required` 握手字段、直连拒绝条件、`PeerFeatureFlag.require_e2e` 路由传播与热更新、配置解析 |
| P2 会话协商 | 新 `peers/e2e/`、`peers/peer_rpc.rs`、instance peer rpc 注册处 | `E2eSessionRpc` 服务注册、协商请求/应答、会话表、key 派生、SecureDatagram 封装、去重/超时、会话生命周期与清理钩子 |
| P3 数据面强制 | `peers/peer_manager.rs`（发送路径 `send_msg_by_ip`、RPC 无关的 Data 路径、`send_msg_directly`、KCP/QUIC/代理发送路径、`handle_local_packet`、广播 fan-out）、`peers/peer_map.rs`/`route` 查询对端声明 | `must_e2e` 判定、单播/广播按目的端封装、接收侧 fail-closed 解密分支、中继透明转发核对、指标 |
| P4 完善 | 全链路 | 密钥轮换/epoch、有限等待队列（可选）、可选卡密绑定、文档与回归 |

### 6.3 现有发送路径审计清单（实现前必须逐条确认）

实现 P3 时需覆盖所有可能发出 Data 类包的路径，避免旁路（v3 按代码核对后补全）：
- `send_msg_by_ip`（本地 TUN 入站 → 路由 → 单播/广播 fan-out；fan-out 在 [peer_manager.rs](../talen/kernel/core/src/peers/peer_manager.rs) 的 `PeerOutboundPacketRouter::send_msg_by_ip` 循环内，约 L3078-L3124；注意 L3029-L3041 的 `cur_to_peer_id != 0` 早退分支直接 `send_msg_internal`，必须确认/纳入策略，不能旁路）；
- `send_msg_for_proxy`（**v2 漏列**）：UDP proxy、ICMP proxy、wrapped KCP/QUIC（KcpSrc/KcpDst/QuicSrc/QuicDst）全部走这里，自己调用 `try_compress_and_encrypt`；
- `PeerPacketRouter::handle_packet` 的 `from_peer_id == self.my_peer_id` 本机源转发分支（当前只对 `Data/KcpSrc/KcpDst` 调 `try_compress_and_encrypt`，未覆盖 `QuicSrc/QuicDst` 与 `DataWithKcp/QuicSrcModified`，需补齐；中继 `from != self && to != self` 不得触发端点加密）；
- `try_compress_and_encrypt`：对已 E2E 封装（`TE2E` magic / 已 `ENCRYPTED`）的包必须早退跳过压缩与 network-key 加密（现有 encryptor 对已加密包虽跳过但会逐包 `warn`，必须早退）；
- 封包时序：`to_peer_id`、`COMPRESSED`、`exit_node`、`no_proxy`、`not_send_to_tun` 必须在加密前定稿（当前其中若干在加密后才设置）；中继会改 `forward_counter` 与 `latency_first`，头部回显必须屏蔽/排除这两个字段；
- 批处理：转发用 `for_each_packet_mut`、本地投递用 `into_batch()`，E2E 封/解必须逐包处理；
- 接收：`handle_local_packet` 的解密、解压、ACL、pipeline 顺序；E2E 解密分支必须在 legacy network-key 解密分支之前/替代它，失败即丢；不得因试解密触发 `SecureDatagramSession` 自动失效；
- `foreign_network` 入口：`try_handle_foreign_network_packet` 在 `handle_packet` 之前执行，需按 §13.5 明确定义声明节点的跨网丢弃判定点（外层/内层、多网络实例归属）；
- `PeerRpcManager` 的 RPC 控制面豁免；但需加白名单约束（仅允许控制面服务注册 peer RPC，避免未来业务服务自动绕过 E2E）。

---

## 7. 安全分析

### 7.1 威胁模型与防护

| 威胁 | 防护 | 说明 |
|---|---|---|
| 链路被动窃听（无 `network_secret`） | X25519 临时密钥 + AEAD；控制面 RPC 及握手不泄露会话密钥；E2E 载荷不依赖 network-key | 仅看到 PeerManagerHeader 与密文 |
| 链路主动 MITM（无 `network_secret`） | 协商 transcript 的 HMAC 认证（需持有 `network_secret` 派生的 auth key）；篡改临时公钥/声明会导致 proof 失败；接收侧 fail-closed | 无法替换会话密钥 |
| 诚实但好奇的中继（中继持有 `network_secret`） | 中继不知道两端临时 ECDH 私钥，无法计算会话密钥；它只能看到路由头/密文/大小/时序 | 中继无法解密端到端载荷 |
| 旧节点/不解析声明的节点向声明节点发 legacy 数据 | 声明节点接收侧强制只收 E2E，直接丢弃；发送侧不回退 | 无法把明文数据交给声明节点 |
| 重放/乱序注入 | 会话 epoch/seq 窗口 + session_id/generation 校验（复用 SecureDatagramSession） | 旧 generation/重复包丢弃 |
| 协商反射/错配/跨 peer 注入 | 角色与双方 peer_id 入 transcript、tx/rx 密钥分离、session_id 回显与单次使用、应答来源 peer 校验 | 防止重定向/反射 |
| 恶意持有 `network_secret` 的成员主动 MITM 协商 | **首版不在防护范围**（见 7.2） | 与 legacy 信任边界一致；可由后续卡密/节点身份增强 |

### 7.2 明确局限（必须与运维/产品对齐）

1. **网络成员信任边界**：本网任何持有 `network_secret` 的节点都能伪造 `auth_key`。因此首版能防被动窃听者与诚实中继，但无法防“持有 network_secret 的恶意成员”主动拦截并同时冒充两端做协商 MITM。若需要防恶意成员，需要让每个端点拥有中继不可获得、且可被对方验证的长期身份密钥：
   - 扩展方向一：发卡时把持卡节点长期 E2E 公钥纳入卡/签发证明，协商时用卡密/签名做双向认证（与现有 access card 体系结合，推荐后续演进）；
   - 扩展方向二：节点长期身份密钥 + 可验证分发（会接近凭据/共享节点体系，暂不采用）。
2. **控制面不加密**：路由信息、Ping、打洞、卡认证、E2E 协商本身以及 peer RPC 控制面仍是 network-key 加密（或明文控制字段），持有 network_secret 的成员可见；这属于为确保引导与路由可用而明确豁免的范围。
3. **元数据泄露**：中继可见 PeerManagerHeader（from/to、包类型、大小、大概频率），E2E 只保护 payload 机密性与完整性。
4. **跨网/attached/本地信任域**：foreign network、attached ring、VPN portal 本地通道不覆盖；`require_e2e` 声明节点对跨网数据交互按 fail-closed 阻断。
5. **旧节点互通代价**：声明节点无法与不支持 `talen-e2e-v1` 的旧节点进行数据交互；旧节点彼此及与非声明新节点之间正常。
6. **network_secret 泄露**：同时可解 legacy 流量并对新会话做主动 MITM；属于既有网络信任模型问题，不是本方案额外引入。
7. **前向保密范围**：临时 X25519 保证会话结束后即使 network_secret 长期泄露也不能解历史 E2E 载荷（前提临时私钥已清理）；但已协商中的会话若被攻破当时网络节点内存则不保证。首版 rekey 在 P4 才完善，长期会话依赖 epoch 轮换但不更换 root_key，需在验收时明确可接受或有界会话时长。
8. **协商报文可能明文**：`RpcTransport::send` 对 public server 目标或关闭 network-key 加密时不加密，协商报文中的 HMAC proof 会暴露 `network_secret` 离线字典猜测面（与现有 secret_digest 同级）；`require_e2e=true` 必须要求 `network_secret` 非空，否则 `auth_key` 可预测、直接拒绝声明/启动。
9. **可用性不保证**：持有 `network_secret` 的成员可篡改路由 flag、RPC 来源字段、丢弃协商报文或注入垃圾包；E2E 首版关闭会话自动失效，避免垃圾包触发重协商 DoS，但丢包/降级为拒绝服务仍无法避免；fail-closed 只保证不把明文交付给声明节点。
10. **会话密钥与内存**：`SecureDatagramSession` 当前 `Debug` 会打印 `root_key`，E2E 复用前需移除/脱敏；会话销毁时 `zeroize` root_key；测试/日志不得打印密钥与临时私钥。

---

## 8. 关键时序

### 8.1 直连（A 声明，B 新节点支持）

```text
A                                       B
|-- HandShakeRequest(features含e2e-v1,   |-- HandShakeRequest(features含e2e-v1,
|   e2e_required=true, secret_digest) -> |   e2e_required=false, secret_digest) ->
|<- HandShakeRequest(...) ---------------|
|-- 校验 capability；缺则中止；否则继续基手/卡认证（如需） --|
|-- PeerMap 注册（两侧） ------------------|
|-- E2eSessionRpc.Negotiate(req) -------->|   （经 peer RPC，network-key 加密）
|<- E2eNegotiateResponse(resp) -----------|
|-- 校验proof，派生会话键；Active ---------|
|==== Data 类：E2E envelope（ENCRYPTED） ===>|
|==== 控制面 RPC/Ping/Route：原路径 =====>|
```

### 8.2 经中继（A 声明，C 新节点，经中继 R）

```text
A --(OSPF RoutePeerInfo: require_e2e=true)--> 所有节点（含 C）
C 需要发 Data 给 A 或本地看到 A 声明：
  C -- E2eSessionRpc.Negotiate (经 RPC 路由，经 R 转发) --> A
  A -- E2eNegotiateResponse (原路返回，经 R 转发) --------> C
  双方派生端点会话（R 无临时私钥，无法推导）
  C -- Data(E2E envelope, ENCRYPTED) --R(只按头转发密文)--> A
  A 按 from=C 策略用会话密钥解密 → 校验 → 投递
```

若 C 是旧节点：C 发 legacy Data → R 转发 → A 的 `handle_local_packet` 判定 `must_e2e=true` 且非 E2E → 丢弃。

### 8.3 声明热切换

- 开：更新 context 声明标记 + 路由同步 + 触发协商；协商期间 Data 丢/等；控制面正常。
- 关：更新标记 + 路由同步；新 Data 按对端声明计算策略；旧会话可继续或过期清理。

---

## 9. 测试与验收

### 9.1 单元测试
- transcript 编码确定性（字段顺序/长度前缀/域分隔/角色）；
- X25519 + HKDF 测试向量/固定向量；
- proof 错误、篡改任一方公钥/nonce/声明/peer_id/session_id 必失败；
- 反射/角色互换/方向密钥不一致检测；
- epoch/seq 重放窗口、过期 generation 拒绝、旧会话清理；
- 会话表并发（多 peer、去重、超时、限流）；
- SecureDatagramSession 封装/解封与边界长度。

### 9.2 集成/端到端
1. **A 声明 + B 新节点直连**：双向 Data 均 E2E（抓包断言 payload 非明文、无法用 network-key 解密）；控制面 RPC/路由/卡认证正常；会话 Active 前 Data 不投递。
2. **A 声明 + C 新节点经 2 跳中继**：中继捕获的 Data payload 为密文且中继无法解出；A↔C 正常通信；中继路由/转发正常。
3. **A 声明 + B 旧节点直连**：握手被拒绝/无 PeerMap 注册。
4. **A 声明 + C 旧节点经中继**：C 发 legacy Data 被 A 丢弃；A 不向 C 发；同网其他新节点之间 legacy 正常。
5. **未声明节点之间**：全部现有回归测试通过；新节点仅多 feature 字符串，无行为变化；legacy network-key 加密/不加密路径均正常。
6. **广播/多播**：A 声明时广播只投递给有 E2E 会话的目的端，旧/无会话目的端被跳过；旧节点广播不会投递给 A，但其他接收端正常收到；同一明文包加密前压缩顺序正确、不二次加密。
7. **热切换**：开启/关闭 `require_e2e` 后路由传播、Data 阻断/恢复、已有会话行为符合预期。
8. **卡认证 + E2E 同时开启**：卡认证、撤销断连、过期、有损链路重试等既有用例全过；与 E2E 互不破坏。
9. **攻击用例**：重放/篡改/伪造 session_id/来源 peer 不符/旧 generation/降级发送 legacy 包；声明节点均丢弃且不崩溃；路由 flag 被清除时接收仍失败关闭。
10. **性能**：记录 E2E 加解密与会话协商开销，确认无明显回归（阈值可在验收时定）；核算 E2E 额外 19B（相对 legacy）payload 开销对 MTU/TAIL_RESERVED_SIZE/QUIC proxy margin/UDP FEC MTU 的影响。
11. **过渡窗口**：声明开启/关闭过程中路由 flag 未同步、对端仍持 Active 会话继续发 E2E 时，接收侧按 §4.3/§13.4 正常解密而非丢弃；对端瞬间回 legacy 时也能在 `must_e2e=false` 下接受。
12. **并发协商与 rekey**：双方同时发起、rekey 同时触发时按 §13.3 收敛为唯一 Active 会话；旧 generation 宽限期内可解、超期拒绝。
13. **攻击面/边界用例**：协商报文公开中继/关闭 encryption 场景；空白 `network_secret` 时 `require_e2e` 被拒绝；X25519 低阶点/全零共享值拒绝；伪造垃圾 E2E 包不会使会话失效（不会触发重协商 DoS）；`forward_counter`/`latency_first` 被中继修改后头部回显校验仍通过；批量包与 `from=self` 转发分支覆盖；构建缺少 AES-256-GCM 时协商明确失败。

### 9.3 验收门禁
- `cargo test -p talen-core`（含新增 e2e 模块与既有 legacy/access-card/route/relay/foreign/attached/portal 用例）；
- `cargo test -p talen`、`cargo test -p talen-native --features cli/full`（如涉及）；
- `cargo clippy` 无新增告警；
- release 构建通过；
- 手工两节点/三节点（含中继）冒烟：声明节点、旧节点、未声明节点混合矩阵；
- 代码审查确认：无新增 PacketType、无替换 HandShake、无遗留旧 secure_mode 依赖、无回退 network-key 路径。

---

## 10. 自审记录（v1 → v2 修正点）

以下为方案初稿完成后重新审查发现并已在本版修正的问题：

1. **原初稿拟在 HandShake 内嵌 X25519 公钥/nonce** → 审查发现 legacy 握手双方**同时**发送 `HandShakeRequest`，非声明节点在发出请求前不知道对端是否声明，无法决定是否带 key 字段；若强制所有新节点总是携带则增大每次握手侵入并要处理 transcript 合并。修正：握手只放**能力串（无条件）+ 可选 `e2e_required` 布尔值**；ECDH 统一放到新增的 `E2eSessionRpc`（经现有 peer RPC），直连/中继一致，且不影响旧节点。
2. **原初稿将“业务/管理 RPC”列入保护范围** → 审查代码后发现 `RpcReq/RpcResp` 在 core 中承载的是 OSPF 路由同步、打洞、PeerCenter、IPv6 租约等**全部为网络控制面**，且是 E2E 会话协商与路由传播的必经通道；加密它们会导致死锁/碎片化包无法分类。修正：peer RPC 整体豁免，受保护范围收敛为 Data 类（Data/Kcp/Quic/改写 Data）；产品 management 通道本就不走该路径，另案处理。
3. **原初稿写“关闭时不改变线上字节”** → 审查发现由于握手同时交换，新节点必须**无条件**在 features 里带 `talen-e2e-v1` 才能让声明节点首轮得知其能力；因此精确表述应为“关闭时不改变任何行为语义，仅多一个旧节点忽略的 feature 字符串”，而不是字节级完全一致。已修正 §1.2/§3/§4.1。
4. **未明确防重放实现** → 审查发现现有 `AeadTail` 只有 12B 随机 nonce、没有序号窗口，不能直接用来防重放。修正：E2E 会话载荷复用 `SecureDatagramSession` 的 epoch/seq + 重放窗口，并纳入 generation/session_id 校验。
5. **遗漏“声明已发出但路由未收敛/对方旧节点”的发送前处理** → 明确接收侧为最终防线，发送侧在 `must_e2e` 为真且无 Active 会话时丢弃不回退；路由 flag 仅用于优化触发，不作为安全依据；旧节点直连握手拒绝 + 远端数据丢弃双保险。
6. **遗漏广播/多播的 fan-out 现状** → 查 [peer_manager.rs] 发现现在是在循环前一次性加密再克隆给所有 dst_peers，无法混合策略。修正方案明确改为循环内按目的端分别加密/跳过，且压缩需在加密前。
7. **未写清安全边界（恶意成员 MITM）** → 审查发现 `network_secret` 是全网共享认证密钥，持有它的中继/成员可解密并篡改 `E2eSessionRpc` 协商进而做中间人。修正：显式写入 §7.2 局限，并给出后续用发卡体系绑定长期身份密钥的演进方向；首版防护定位为“防窃听者/无密钥攻击者/诚实好奇中继 + fail-closed”。
8. **密钥用途未分离** → 补充 `auth_key` 由 `network_secret` 独立域派生，与 legacy 加密密钥、secret_digest 分离；临时私钥派生后清理；transcript 固定编码防歧义/反射。
9. **会话清理与会话建立时序不完整** → 补充 peer_id 变更/路由消失/rekey/过期清理、in-flight 去重、session_id 匹配与来源 peer 校验、peer 注册后协商与数据门控时序。
10. **范围边界未列全** → 补充 attached ring/VPN portal 豁免、foreign network 按 fail-closed 阻断、中转流量不触发声明、旧 PacketType 编号不复用、peer RPC 豁免理由。
11. **二次审查发现压缩/加密管线冲突** → 现有 `try_compress_and_encrypt` 会无条件先压缩再加密；若 E2E 封装在更早的发送路径完成，进入该函数会把已加密载荷再压缩（破坏格式）。已补充：已封装包必须早退跳过压缩与加密，或统一收口发送出口；并把该函数与 foreign network 入口加入 §6.3 审计清单。
12. **二次审查发现 AAD 未绑定头部字段** → E2E payload 的 AEAD AAD 需要包含 `from_peer_id`/`to_peer_id`/`packet_type`/压缩标志/`session_generation`/`epoch`/`seq`，避免密文被改头换面（虽然会话密钥按 peer 对隔离，但同对内 type/flag 篡改需排除）。
13. **二次审查补充明确条件**：双方均未声明时绝不触发协商/不建会话，保持纯 legacy；foreign network 数据路径需显式 fail-closed 检查避免绕过常规 Data 分支；修正文档内相对路径。

### 10.1 仍待实现阶段细化的点（非阻塞决策）

- 首包协商期间的策略：直接丢弃（首版）还是每 peer 有限窗口小队列（可后续优化）；
- rekey 周期阈值（时长/字节数）与旧 generation 宽限时长；
- 是否在 P4 把 access card secret 叠加为协商认证（增强防恶意成员/通道绑定，不改变语义）；
- 是否需要在管理 API/CLI/产品 UI 暴露 `require_e2e` 与状态查询（当前先内核配置+日志/指标，产品层后续按需）；
- 可观测性指标命名需对齐现有 `MetricName` 风格（实现时统一）。

---

## 11. 实施顺序与交付物

1. **P0 清理**：按此前清单删除上游 `secure_mode` 及其派生功能，保留 legacy + access card + 通用原语，全量回归绿；proto 编号保留不复用。
2. **P1 声明**：配置 `[e2e] require`、HandShake feature/可选字段、路由 `require_e2e` flag、直连拒绝、热更新；单测覆盖能力检测与路由同步。
3. **P2 会话**（P2 前新增 `hkdf` 依赖，见 §14.2-1）：`E2eSessionRpc` proto 与处理、`E2eSessionManager`、X25519/HKDF/transcript/SecureDatagram、会话清理与重试。含单元向量与协商集成测试（直连+经中继）。
4. **P3 数据面**：先落地唯一封装入口 `seal_protected_for_peer` 及其单测（压缩顺序/终态 header 定稿/内层回显前缀），再按 §6.3 清单逐路径迁移，最后收口广播 fan-out 重构（顺序见 §14.2-3）；fail-closed 强制、指标、日志；完成 §9 集成用例。
5. **P4 完善**：rekey/epoch、可选队列、可选卡密绑定、文档与发布说明；最终门禁与手工混合矩阵冒烟。

---

## 12. 决策记录（已确定，无需再确认）

- 声明为节点单方开关、对涉及该节点的双向数据交互生效；未声明节点之间不受影响；
- 覆盖直连与经中继的远端节点；
- 受保护范围仅 Data 类业务载荷；控制面（含 peer RPC、HandShake、卡认证、Ping、路由）豁免；
- 无法满足 E2E 时坚持 fail-closed，不回退 network-key；
- 旧节点：直连拒绝，远端数据丢弃；其余节点间保持 legacy；
- 协议只做 additive：不新增 PacketType、不替换 HandShake、不建新身份/凭据体系；会话协商用新增 peer RPC 服务；
- 防重放使用会话 epoch/seq 窗口；前向保密使用每会话临时 X25519；
- 首版安全边界为诚实但好奇的中继/无密钥攻击者；防持有 network_secret 的恶意成员主动 MITM 作为后续增强（发卡绑定身份）。

---

## 13. 二次代码核对后的实现契约（v3，强制约束）

> 本节针对当前工作树逐条核对代码后补充，用于消除阻塞项。与上文表述冲突时以本节为准。**结论：按本节契约实现可用；按 v2 原文直接实现会在加密格式、竞态、接收过渡、发送旁路等问题上返工。**

### 13.1 P0 清理范围与前置义务（实施本方案的前提）

- 删除 `secure_mode` 全部：Noise XX 握手与 `PeerConnNoiseMsg1/2/3`、`RelayNoiseMsg1/2`、`PeerSession`/relay Noise、credential/pubkey pinning/身份分级/managed credentials、`085adbc` 私有迁移扩展；保留 legacy 握手/压缩/network-key 加解密、access card（与 secure_mode 解耦）、`secure_datagram` 通用原语。
- 清理必须同步处理的代码耦合点（否则编译或语义会断）：
  - `try_compress_and_encrypt` 去掉 `secure_mode_enabled` 分支，恢复“压缩 + network-key 加密”单一路径；
  - `handle_local_packet` 删除 secure 分支与 legacy fallback 判定；
  - `RpcTransport::send` 删除 secure fallback 判定；`PeerPacketRouter::handle_packet` 删除 credential 节点禁转 handshake 等分支；
  - `SecureDatagramSession::is_control_packet` 移除对被删 `NoiseHandshake*/RelayHandshake*` 枚举的引用；
  - proto 中 secure_mode/credential/Noise 字段编号保留（reserved），不复用；`PeerFeatureFlag` 新值用 13；
  - `PeerFeatureFlag.is_credential_peer = 8` 已无对应功能，一并置 reserved（14.2-2）；
  - snow 依赖保留：`tunnel/web_security.rs`（配置服务器安全通道）仍使用 Noise，仅删除 secure_mode 调用方（peer_conn/relay_peer_map 等）；
- `require_e2e=true` 启动/配置校验必须要求 `network_secret` 非空且本构建可用 AES-256-GCM，否则直接报配置错误（避免空 secret 下 `auth_key` 可预测）。
- 清理后全量回归（含 access card、route、relay、foreign、attached、portal）必须绿，再进入 E2E 功能开发。

### 13.2 密码套件与线上封装契约

- **默认算法**：`aes-256-gcm`（不随 legacy `encryption_algorithm` 配置变化；构建不支持即协商失败并 fail-closed）。transcript 必须包含算法标识，避免两端配置/构建不一致时“协商成功但数据全失败”。**v6 修订**：允许按 §16.1 在 `aes-256-gcm`/`aes-128-gcm` 间协商选择，默认仍优先 `aes-256-gcm`。
- **线上格式**：`payload = [4B "TE2E"][1B version=1] || ciphertext || StandardAeadTail(16B tag + 12B nonce)`。magic 用于接收侧区分 E2E 与 legacy；没有 `SecureDatagramSession` 提供的线上 version/alg/session_id/generation，不要假设存在。`session_id` 仅用于 RPC 请求/应答匹配；`generation` 放进密文内层前缀校验。
- **密文内层前缀（受 AEAD 保护，代替 AAD）**：`from_peer_id u32 BE | to_peer_id u32 BE | packet_type u8 | immutable_flags u8 | session_generation u32 BE | real_payload`。`immutable_flags = outer_flags & !LATENCY_FIRST`；`forward_counter` 不入前缀（中继会改 `latency_first`/`forward_counter`，且可信中继只允许改这两个字段）。现有 Encryptor 后端 AAD 全为空，v3 明确不为 E2E 改全部后端；接收解密后逐字段比对，不一致即丢。若未来必须改 AAD，需单列任务并覆盖全部后端。
- **密钥**：`shared = X25519(priv, peer_pub)`（拒绝全零共享值）；`transcript_hash = SHA-256(full_transcript)`；`root_key = HKDF-Expand(HKDF-Extract(transcript_hash, shared), "talen-e2e-session-v1", 32B)`；喂给 `SecureDatagramSession::new(root_key, generation, 0, "aes-256-gcm", "aes-256-gcm")`。
- **方向映射**：initiator 发送 `AToB`、接收 `BToA`；responder 发送 `BToA`、接收 `AToB`。必须做固定向量测试。
- **必须改造 `SecureDatagramSession`**：
  1. E2E 实例关闭“持续解密失败自动 `invalidate()`”（当前 `DECRYPT_FAIL_THRESHOLD`/窗口逻辑会被垃圾包触发生效 → 重协商 DoS）；
  2. `Debug` 不再输出 `root_key`；销毁/替换会话时 `zeroize` 底层 root_key；
  3. `commit_replay` 仅在 AEAD 成功后调用（现有实现已保证，测试固化）；
  4. 移除对已删 PacketType 的引用；算法固定为 `aes-256-gcm`。
- **rekey/多代会话**：会话表按 `PeerId` 保存 `Active` + `Previous`（宽限期，如 30s）。rekey 产生 `generation+1` 新会话；解密按 Active→Previous 尝试（失败不记失效、不推进 replay），宽限期后丢弃 Previous。首版 P4 前可不自动 rekey，但须有最大会话时长/字节上限触发重协商。

### 13.3 协商状态机与竞态契约

- **transcript 固定编码**（长度前缀、域分隔）：`"talen-e2e-v1"`、`network_name`、`initiator_peer_id`、`responder_peer_id`、双方临时 X25519 公钥、双方 nonce、`session_id`、双方 `e2e_required`、`algorithm="aes-256-gcm"`。请求 proof 覆盖前缀；应答 proof 覆盖完整 transcript。
- **身份/来源**：`auth_key = HMAC-SHA256(network_secret, "talen-e2e-auth-v1")`。发起方与应答方的 `peer_id` 必须来自校验过的 RPC 来源（`PeerManagerHeader.from_peer_id == RpcPacket.from_peer`），且该 peer 在路由/邻接中；需要给 `RpcServer`/peer RPC 注册路径透出并校验 header 来源，不能只用 `RpcPacket.from_peer`。应答方**先验 proof 再生成临时 X25519**；对每个 peer 限制 in-flight 数量与全局速率；缓存最近已接受 `session_id` TTL 去重防重放。
- **并发发起/tie-break**：双方都可能主动发起。若同时收到对方请求且本地也有在途请求：`peer_id` 较小者发起的会话胜出；较大者放弃自身在途请求、接受对方请求并回到等应答；较小者拒绝较大者的并发请求。重 key 同规则，且旧会话在新会话 Active 前保持可用。协商超时按指数退避重试；peer 掉线/PeerId 变更/路由移除时清空状态。
- **对端声明学习**：`e2e_required` 值来自协商报文（HMAC 覆盖，可信）必须记为 per-peer 已认证声明，参与 `must_e2e`，直到 peer 被移除或收到新的可信声明；不能只依赖路由 flag/握手。

### 13.4 声明、触发与 `must_e2e`

- `must_e2e(peer) = local.require_e2e || peer_declared_e2e(peer)`，其中 `peer_declared_e2e` 来源按可信度合并：直连握手 `e2e_required`、路由 `require_e2e` flag、协商报文 `e2e_required`。未知/旧节点缺省 false，但本地声明节点对所有 peer 为 true。
- **触发**：本地声明开启/启动时对路由表中所有可达 peer 主动发起协商（不依赖路由 flag、不等首包）；得知对端声明时同样主动发起（若本地已有路由）；首次有受保护 Data 而 `must_e2e=true` 无 Active 会话时也尝试发起并以丢弃兜底。双方都未声明时不协商。
- **直连准入**：已声明节点收到对端 `HandshakeRequest` 后若 `features` 无 `talen-e2e-v1`，在卡认证/PeerMap 注册前拒绝连接；新节点 `local_features()` 无条件带 `talen-e2e-v1`（旧节点忽略）。
- **热切换**：只更新 context 声明 + 更新自身路由信息并 `sync_now` 立即同步 + 对已有 peer 发起协商；不强制已有连接重握手。路由 raw 转发会保留未知字段但仍不可作为唯一权威（§13.3 已通过协商学习兜底）。
- **接收过渡规则**（与 §4.3 一致）：`must_e2e=true` 仅接受 `TE2E` magic 的 E2E 包；`must_e2e=false` 时带 magic 且有会话走 E2E，否则走 legacy；对端关闭声明未同步期间继续到来的 E2E 包必须能被正确接收。`TE2E` magic 但解密/校验失败一律丢弃，不回退 legacy。

### 13.5 数据面统一封装出口与开销

- 抽出唯一封装入口（如 `seal_protected_for_peer(pkt, dst_peer)`），所有本机源 Data 类路径必须走它：
  - `send_msg_by_ip`（含广播 fan-out、以及 `cur_to_peer_id != 0` 早退分支的核对）；
  - `send_msg_for_proxy`（UDP/ICMP proxy、wrapped KCP/QUIC —— v2 漏列）；
  - `PeerPacketRouter::handle_packet` 的 `from == self` 本机源转发分支（补 QuicSrc/QuicDst/18/19）；
  - 中继 `from != self && to != self` 不加密、不判定端点策略。
- **顺序**：先对明文压缩一次（若启用）→ 设置每个目的端的 `to_peer_id` 及 `COMPRESSED/exit_node/no_proxy/not_send_to_tun` 等全部终态 header → 计算内层回显前缀 → E2E 加密并置 `ENCRYPTED`（或 legacy 路径加密）。已带 `TE2E`/`ENCRYPTED` 的包在 `try_compress_and_encrypt` 入口直接早退，绝不压缩密文、不二次加密。
- **批次**：所有新逻辑按 `for_each_packet_mut`/`into_batch()` 逐包处理，不假设单包。
- **开销**：E2E 相对 legacy 额外增加 5B(magic)+14B(内层回显)=19B（总 47B）。需同步调整/确认 `TAIL_RESERVED_SIZE`（当前只含 28B tail）、virtual_nic 读取余量、QUIC proxy margin、UDP FEC MTU 校验及文档 MTU 说明；测试需覆盖最大 MTU 包。
- **foreign network 判定点**（必须明确实现）：`try_handle_foreign_network_packet` 早于 `handle_packet` 执行。规则：声明属于“目标本地网络实例”；若某网络实例 `require_e2e=true`，任何从 foreign network 进入并投递给该实例本地端点的受保护 Data 类包一律丢弃（不投递），该实例也不向跨网 peer 发送受保护 Data；声明节点仅转发（未投递给本实例端点）的 foreign 流量保持透明，不触发声明。跨网 peer 不做 E2E 协商。多网络实例节点按数据最终落入的实例策略判定。
- **peer RPC 白名单**：只允许控制面服务注册 peer RPC；后续新增业务服务不得注册到 peer RPC 绕过 E2E。

### 13.6 验收补充（在 §9 基础上）

- P0 清理后全量回归绿（access card 与 legacy 路径不回归）；
- 密码路径 KAT：`root_key` 派生、方向映射、magic+内层回显、generation/epoch/seq 重放、旧 generation 宽限；
- 过渡/竞态：声明开/关时路由 flag 滞后与 `must_e2e=false` 下接收 E2E 包、双方同时发起协商与 rekey、陈旧路由 flag；
- 发送覆盖：`send_msg_for_proxy` 的 Kcp/Quic/UDP/ICMP、广播混合目的端、`from=self` 转发、批处理、最大 MTU；
- 攻击：垃圾 E2E 包不触发会话失效、低阶点、空 secret 拒绝、proof/来源/篡改 header/回显不一致、路由 flag 剥离后经协商学习仍可建立会话（双向可用）；
- 协商经 2 跳中继且中继/public server 无法解出业务载荷；public server/关闭 encryption 下协商证明不破坏防伪造。

### 13.7 与 secure_mode 删除的取舍

`secure_mode`（Noise XX 握手/PeerSession/relay Noise/credential 残留等）在 P0 整体删除，先于 E2E 功能实现，不保留任何功能；access card 不依赖 secure_mode，不受影响。**删除 secure_mode 与 E2E 功能实现仍视为两条变更**：P0 清理独立成笔并全量回归后再进入 P1–P3，避免把“清理回归”与“新协议实现”混在同一笔改动里难以定位问题。

---

## 14. v4 优化项与已核实事实（2026-12-19 确认实施方向后补充）

> 本节记录方向确认后逐项核对当前工作树代码的结果与实施优化。§13 契约全部维持，本节与其无冲突。

### 14.1 已核实成立的关键假设

- **proto 编号**：`HandshakeRequest` 现最大字段为 7（`card_auth_required`），`e2e_required = 8` 可用；`PeerFeatureFlag` 现用到 12，`require_e2e = 13` 可用；
- **兼容机制已被现网验证**：feature 字符串模式（旧节点忽略未知 feature、行为不变）已由 `access-card-v1` 特性串在 `local_features()` 中实际验证；
- **密码原语依赖现状**：`x25519-dalek`（static_secrets）、`hmac`、`sha2` 已在 talen-core Cargo.toml，`aes-gcm` 为 default feature；唯一缺失 `hkdf`；
- **复用目标存在**：`SecureDatagramSession` 存在，且 §13.2 列出的改造点全部属实——`DECRYPT_FAIL_THRESHOLD` 持续解密失败自动 `invalidate()`、`Debug` 输出 `root_key`、`is_control_packet` 引用将删除的 PacketType；
- **§6.3 审计清单路径全部实际存在**：`send_msg_by_ip`（peer_manager.rs L1916/L2996）、`send_msg_for_proxy`（L1890/L2843）、`try_compress_and_encrypt`（L2625）、`handle_local_packet`（L3458）；
- **协商通道成立**：`PeerRpcManager`/`BidirectRpcManager` 现成；RPC 控制面豁免 E2E 的理由（协商依赖 RPC、RPC 属引导面）在代码结构上成立。

### 14.2 实施优化项（v4 新增，均非阻塞）

1. **依赖**：workspace 新增 `hkdf`（RustCrypto 官方 crate；也可用现成 hmac+sha2 手写 extract/expand，推荐直接加 crate）；
2. **P0 范围补全**：`PeerFeatureFlag.is_credential_peer = 8`（已无对应功能）与 `secure_mode = 12` 一并置 reserved；snow 依赖保留（`web_security.rs` 仍使用），仅删除 secure_mode 调用方；Cargo 注释中 aes-gcm 与 snow 0.10 的版本对齐约束随之放宽，但不在本方案内强行调整；
3. **P3 实施顺序**：先落地唯一封装入口 `seal_protected_for_peer` 及其单测（压缩在加密前、终态 header 定稿、内层回显前缀、批处理逐包），再按 §6.3 清单逐路径迁移，最后收口广播 fan-out 重构——降低发送旁路与二次加密风险；
4. **验收补充**：RustCrypto crate 自带 KAT 之外，仍按 §9.1 对自研 transcript 编码/proof/方向映射做固定向量测试。

### 14.3 已确认边界（维持 §12 决策记录）

- 声明节点与旧版本节点之间无数据交互（fail-closed），这是“必须加密”语义的必然结果；旧节点彼此、旧节点与其他新节点完全不受影响——即“新模式与 legacy 兼容共存”的确切含义；
- 信任边界与 secure_mode 一致：持有 `network_secret` 的恶意成员仍可对协商做 MITM，由后续发卡绑定身份增强（§7.2 演进方向）；
- snow/secure_datagram 为保留项：前者服务配置服务器安全通道，后者同时服务 E2E 会话与配置服务器安全通道。

---

## 15. v5 代码级复审：缺陷修正与优化方案（2026-12-19）

> 本轮基于当前工作树逐点核对发送/接收/连接层/加密原语后补充。§15.1 为必须按此实现的修正项（与 §4/§6/§13 冲突处以本节为准），§15.2 为优化项（不改变语义，但显著降低实现风险/开销）。

### 15.1 必须修正的设计缺陷

**A. 发送侧统一收口点上移到 `send_msg_internal`（同时修复已漏路径）**

- 现状：[peer_manager.rs] 的本地源发送路径全部汇聚到 `send_msg_internal(peers, ..., msg, dst_peer_id, p2p_only)`（调用点：`send_msg_for_proxy` L2873、`send_msg_by_ip` 的两个分支 L3032/L3111、`handle_packet` 的 `from_peer_id == self.my_peer_id` 分支 L3438）。
- 因此 E2E 密封/压缩不应只按 §6.3 在 4 处调用点各自打补丁，而应收口到 `send_msg_internal` 入口：
  - 触发条件：`hdr.from_peer_id == my_peer_id && is_protected_type(packet_type) && dst_peer_id != my_peer_id`（`header.is_encrypted()`/已封 E2E 则早退）；
  - 中继转发（`from != my_peer_id`）天然跳过；`self` 回环（dst == my_peer_id）天然跳过；RPC/Ping/HandShake/CardAuth 等非受保护类型天然跳过。
- 该收口顺带覆盖 §6.3 现有清单遗漏的两个真实旁路：
  1. `send_msg_by_ip` 的 `cur_to_peer_id != 0` 早退分支（L3029-3041）当前**完全跳过**压缩与加密，直接 `send_msg_internal`；
  2. `handle_packet` 的 `from == self` 分支（L3397-3400）当前只对 `Data/KcpSrc/KcpDst` 调用 `try_compress_and_encrypt`，漏了 `QuicSrc/QuicDst/DataWithKcpSrcModified/DataWithQuicSrcModified`。
- 注意：`send_msg_internal` 当前是自由函数，需要传入 E2E 会话管理器/上下文（或改为 outbound router 方法）；`foreign_network` 有独立 peer_map/实例，其路径按 §15.1-J 单独约束。
- 压缩顺序保持：广播在 `send_msg_by_ip` fan-out 前对明文**只压缩一次**；单播/代理/`from==self` 由收口处按需压缩（`COMPRESSED` 已置则跳过，压缩幂等）。压缩后再按目的端密封，绝不压缩密文。

**B. attached ring / 本机回环的豁免缺少实现通道（否则声明节点会误丢本地数据）**

- 现状：`handle_packet` 持有 `ingress`，但本地投递分支（L3451-3455）调用 `handle_local_packet(packet)` 时**未传入 `ingress`**；`handle_local_packet` 内部无法区分 attached ring 与普通 peer 数据。
- 修正：把 `PeerPacketIngress`（或 `is_attached` 标记）传入 `handle_local_packet`；E2E 判定对以下两类豁免并直接走原 legacy/本地路径：
  1. `ingress.is_attached()`（attached ring 本地信任通道）；
  2. `from_peer_id == my_peer_id`（本机回环，如 `local_exit_node_fallback` 会把 dst 设为 self，或 RpcTransport/自投递路径）。
- 发送侧对应：`dst_peer_id == my_peer_id` 不密封、不因 `must_e2e` 丢包；`from == my_peer_id && to == my_peer_id` 接收侧不按 E2E 强制。
- 同时在 `handle_local_packet` 内及收口处只对**受保护 Data 类**（§2.1）执行 E2E 强制/封装；控制面类型无条件走原路径。

**C. 头部回显与 liveness/relay 可变字段冲突**

- 现状：`PeerConnLiveness` 的 `TunnelFilter` 在 writer 发送前对**任意包（含 Data）**调用 `clear_liveness_marker()` 后按需设置 `LIVENESS_PROBE`/`LIVENESS_ECHO` 并把 token 写入 `reserved` 字节；接收侧 `after_received` 读取后再 `clear_liveness_marker()`（清两位标志并 `reserved = 0`）。
- 影响：
  1. `immutable_flags = outer_flags & !LATENCY_FIRST` 不够——必须同时屏蔽 `LIVENESS_PROBE | LIVENESS_ECHO`（以及 `ENCRYPTED`：发送侧在加密前置 0、接收侧解密后被加密器清零，按 0 比对前先固化快照）；即在加密前取 `outer_flags`，接收侧解密后取当前 `flags`，两者都做 `& !(LATENCY_FIRST | LIVENESS_PROBE | LIVENESS_ECHO | ENCRYPTED)` 再比较。
  2. 不能用 `PeerManagerHeader.reserved` 字节作为 E2E 标记（会被 `clear_liveness_marker` 清零），格式区分仍必须靠 payload 内的显式 magic/版本（见 D）。
  3. `latency_first`（relay 可改）、`forward_counter`（relay 必改）不入内层回显，维持 §13.2。

**D. 线上格式的实现可行性与优化：magic 放尾部 + 内层元数据作为 AEAD 保护尾部**

- 现状 `Encryptor::encrypt_with_nonce` 对整个 `payload` 原地加密并 `extend_from_slice(tail)`（`aes_gcm.rs` L93-132），`decrypt` 从 `payload` 末尾读取 `StandardAeadTail`。这意味着：
  - 若把 magic/version 放在密文**前面**，加密器会把 magic 一并加密（不可见），或在加密完成后需要向 payload **头部插入** 5B（`BytesMut` 无法零拷贝 prepend，必须整体搬移/重分配，每包一次拷贝）；
  - 若把内层回显前缀放在密文前，同样有头部插入问题。
- 推荐实现（零额外拷贝，语义等价）：
  - 发送：`payload(已压缩明文) || inner_meta(14B)` → 交 `SecureDatagramSession::encrypt_payload` 加密（得到 `ciphertext || AEAD tail`）→ 末尾追加 `suffix_magic`（如 8B，含版本/算法 id，形如 `b"TE2Ev1\0\0"`）；
  - 接收：仅当受保护类型且 payload 末尾匹配 `suffix_magic` 判定为 E2E；去掉 magic 后调用会话解密；解密后校验并截去尾部 14B `inner_meta`，再按外层 `COMPRESSED` 标志解压（`Compressor` 依赖 `hdr.len == 解压后长度`，`hdr.len` 保持原值、meta 在压缩后附加并在解压前剥离，不受影响）。
  - magic 不参与 AEAD 保护：篡改只会使格式判定失败（`must_e2e=true` 直接丢弃；`must_e2e=false` 走 legacy 解密失败丢弃），不会造成明文投递。
- magic 长度：计划 §13.2 的 4B+1B=5B 在 1M pps 下约每 12 天可能出现一次 legacy 随机密文撞前缀（2^-40）；建议至少 8B 固定魔数/版本（碰撞 2^-64，可忽略）。相对 legacy 额外开销变为 14B(meta)+8B(magic)=22B（总 50B）；MTU/`TAIL_RESERVED_SIZE`/QUIC margin/UDP FEC 预算需按 22B 核算，而不是 19B/47B。
- 若坚持“前缀 magic”格式，则实现必须增加 payload 前插封装（拷贝或新分配），不得直接把 magic 交给现有 encryptor。

**E. 协商防重放状态不足：必须引入协商 generation/epoch 并约束应答方安装**

- 现状计划仅用 `session_id` + “缓存最近已接受 `session_id` TTL 去重”。捕获的合法协商请求在 TTL 过期后可被重放（明文协商链路或持有 `network_secret` 的成员）；应答方会生成新临时密钥并再次安装/覆盖当前 Active 会话，造成会话抖动/DoS，且与 rekey 的 generation 语义脱节。
- 修正：
  1. `E2eNegotiateRequest/Response` 增加 `uint32 generation`（发起方拟建的会话代数，首建为 1、rekey 为 active+1），并纳入 transcript 与 proof；
  2. 应答方规则：仅当请求 `generation == active.generation + 1`（或本地尚无会话且 generation==1）且 `session_id` 未被接受过时，才生成临时密钥并安装/响应；否则拒绝（重放旧请求 generation 不递增 → 拒绝，与 TTL 无关）；
  3. 发起方仅接受匹配 `(peer_id, session_id, generation)` 且 proof 通过的响应，安装为 Active，并保留旧会话为 Previous 宽限期；
  4. 确定性 tie-break 补充重试职责：若双方同时发起，`peer_id` 小者胜出；落败方放弃在途请求并**保留退避重试状态**（不能永久等待对方），确保小者请求丢失/超时后仍能收敛。
- 应答方仍须先验证 `initiator_proof` 再生成 X25519 密钥；每个 peer 限制 in-flight 数量与全局速率；已接受 `session_id` 去重缓存改为可长期/有界 LRU（不再依赖短 TTL 作为唯一防线）。

**F. E2E 与 `SecureDatagramSession` 的隔离方式与 DoS 防护**

- 不能全局关闭 `SecureDatagramSession` 的“持续解密失败自动 invalidate()` 或改变其失败统计（`web_security.rs` 配置服务器安全通道仍依赖该行为）。应增加构造开关（如 `auto_invalidate_on_failure: bool` / `track_decrypt_failures: bool`），E2E 实例显式关闭；`Debug` 脱敏 `root_key` 和销毁 `zeroize` 可作为全局修复。
- **未认证 epoch 引发 CPU DoS**：`decrypt_payload` 从明文 tail 读取 `epoch` 后调用 `get_or_create_encryptor`；当 `rx_slots` 尚未建立时 `precheck_replay` 对任意 epoch 返回 true（L635-637），攻击者无需密钥即可用随机 epoch 的垃圾包触发每包 HKDF + 双 encryptor 构造并不断冲刷 `key_cache`（每次解密失败不 `commit_replay`）。
  - 修正：E2E 实例在接受 epoch 前做无状态上界约束（如仅允许当前 active epoch 与前置 epoch，或 `epoch <= max_seen + 1` 并记录 max_seen），对超界值直接拒绝、不派生密钥；`get_or_create_encryptor` 只在 epoch 通过约束后调用；失败路径不写入失败统计/不加锁。
- 解密尝试顺序（Active → Previous）必须不推进 replay 窗口、不触发会话失效；`commit_replay` 仅在 AEAD 成功后调用（现有语义，用测试固化）。
- 密钥清零：临时 X25519 私钥与 `shared` 派生后 `zeroize`；`SecureDatagramSession` 的 `root_key` 清零；`key_cache` 中 `Arc<dyn Encryptor>` 内部密钥字节默认不受 root_key 清零覆盖，至少在文档中明确或给 Encryptor 增加 Drop 清零。

**G. 协商来源校验与明文暴露面收口**

- 现状：`PeerManagerHeader.from_peer_id` 不参与 legacy network-key 的 AEAD（`aes_gcm` 只加密 payload），`RpcPacket.from_peer` 在加密 payload 内；若只信其中之一，外部/链路攻击者可改 header 来源字段。计划 §13.3 要求的 header 交叉校验建议集中到 **`PeerRpcPacketProcessor`（解密、解压后入 RPC 通道前）**：解码 `RpcPacket.from_peer` 与 `header.from_peer_id` 比对，不一致直接丢弃；这样所有 peer RPC 服务（含 `E2eSessionRpc`）都受益，handler 直接信任 `controller.src_peer_id`（`dispatch.rs` L47）。
- 明文协商：`RpcTransport::send` 对 public server 或取不到 `route_info` 时不做 network-key 加密（L163-182）。建议：对 `E2eSessionRpc` 报文强制要求 network-key 加密（同网声明节点正常都有 route_info 或直连 peer），取不到可加密目标时拒绝协商并 fail-closed，避免 HMAC proof 明文暴露导致 `network_secret` 离线字典攻击面；至少需在 §7.2 写清并接受该风险。
- peer RPC 服务白名单在注册入口强制（仅控制面服务可注册），防止未来业务服务绕过 E2E。

**H. 接收判定边界与过渡规则的补充**

- `must_e2e=false` 且 payload 带 E2E magic 但**无 Active/Previous 会话**：直接丢弃并计数，不要落入 legacy decrypt 再失败（明确行为，避免日志噪声与误判）。
- `must_e2e=true` 且非 E2E 包：丢弃；E2E 包解密/回显校验失败：丢弃；均不更新会话状态。
- 热切换关闭声明时，不得立即销毁 Active 会话：保留至宽限超时（建议 30–60s，或直至对端会话过期/重新协商为 `e2e_required=false`），覆盖对端尚未同步关闭状态仍发 E2E 的不对称窗口（§4.3/§13.4 的接收侧规则要求）。
- 对端声明学习值（per-peer authenticated `e2e_required`）的清除规则明确化：仅在 peer 移除、对端已认证的新协商明确 `e2e_required=false`、或路由信息明确收回时清除；避免只能靠 TTL 或永久粘连导致无法回到 legacy。

**I. foreign network / 多网络实例的声明继承**

- 现状：foreign 上下文由 `foreign_network/mod.rs` L96-117 从 `parent_context.feature_flags()` 拷贝构造，`PortablePeerManagerConfig` 注释亦表明 foreign context 不继承全部父策略。必须显式决定并实现：foreign 上下文**不携带** `require_e2e`（不参与 E2E 协商）；声明所属本地实例在 `try_handle_foreign_network_packet` 的两个方向（发给本实例端点的 foreign 入口、本实例向跨网 peer 发送受保护 Data）按 §13.5 fail-closed 丢弃/拒绝，而仅转发（不投递给本实例端点）的 foreign 流量保持透明。多网络实例节点按数据最终落入的实例策略判定；需补多实例集成测试。

**J. 配置落点与热更新**

- `[e2e] require` 属于单实例配置，落地为 `PeerRuntimeConfig`/snapshot 的持久字段（并同步映射到 `PeerFeatureFlag.require_e2e` 供 OSPF 路由携带），不要只改 protobuf 结构体；通过 runtime 变更订阅 + `sync_now`（`peer_ospf_route.rs` L4161/L4457 已有）触发路由立即同步，并对已注册可达 peer 主动发起协商；已有连接不重握手。
- 直连准入拒绝在客户端与服务端两条握手路径都检查（`features` 含 `talen-e2e-v1`），attached 连接豁免；检查点位于卡认证/PeerMap 注册之前（`add_new_peer_conn` L395 起）。

### 15.2 优化项（非阻塞，建议纳入 P2/P3）

1. **per-packet 热路径开销**：`SecureDatagramSession` 每包会锁 `key_cache` Mutex、克隆 `Arc<dyn Encryptor>`、锁 rx/replay Mutex 两次，并做原子操作；E2E 侧可缓存当前 send/recv encryptor 到会话内（epoch 轮换时才重派生），或提供合并的 `encrypt_fast/decrypt_fast`，把每包锁降到 0/1 次；失败统计路径在 E2E 关闭后不再加锁。
2. **E2E 会话对象轻量化**：复用 `SecureDatagramSession` 时无需同步 epoch/root_key sync grace 等配置服务器路径逻辑，可加一个 `E2eSession` 包装层仅暴露加密/解密/重放窗口，降低字段竞争。
3. **rekey 最小时限前移**：把“最大会话时长/字节上限触发重协商”从 P4 提到 P2/P3（例如 30–60min 到期即用 generation+1 重协商，旧会话 Previous 宽限 30s），避免 P4 前会话无限期不换 root_key 的 PFS 缺口；无需完整 P4 的复杂策略即可落地。
4. **协商与路由耦合优化**：路由 `require_e2e` flag 仅用于“提前触发协商/减少首包丢弃”，E2E 协商本身不依赖路由 flag 存在；直连新 peer 注册后即可触发，经中继 peer 以 OSPF 路由可达后触发。
5. **日志与指标**：丢弃/失败日志用现有 `SendCongestionLog` 式聚合限速；指标命名对齐 `MetricName`（`PeerCardAuthReject` 的带标签模式可复用）；区分 `no_session / format / auth_fail / replay / not_ready`。
6. **依赖与构建**：`hkdf` 也可直接用现有 `hmac + sha2` 手写 HKDF-Extract/Expand（避免新增依赖）；若加 crate 则保持与 workspace 版本一致。
7. **P0 实施前置**：当前工作树仍保留 secure_mode 代码且含未提交的 access-card 优化改动；P0 清理应先独立提交/隔离基线，再按 §13.1 回归，避免与新协议实现混在同一变更。

### 15.3 测试增补（对应本节修正）

- 发送收口：`send_msg_by_ip` 的 `cur_to_peer_id != 0` 早退路径、`handle_packet` `from==self` 的 Kcp/Quic/18/19 类型、代理路径、广播混合目的端全部被 E2E 密封且只加密/压缩一次；
- 接收豁免：attached ring 数据、`dst=self`/`from=self` 本机回环在声明节点上不被丢弃/误加密；
- liveness + E2E：启用 liveness filter（before_send 设置标志/reserved、after_received 清除）后 E2E 包的 flags 回显校验仍通过，中继改写 `latency_first`/`forward_counter` 仍通过；`exit_node/no_proxy/not_send_to_tun/compressed` 篡改被拒；
- 格式边界：最大 MTU 包（含压缩/非压缩、batch）在 22B 额外开销下通过；legacy 随机密文命中/不命中 magic 行为；`must_e2e=false` + magic + 无会话直接丢弃；
- 协商安全：重放已捕获请求（TTL 过期后、generation 不递增）被应答方拒绝；双方并发发起/tie-break 落败方重试收敛；proof 篡改任一方公钥/nonce/generation/声明/peer_id/session_id 失败；RPC header 与 `RpcPacket.from_peer` 不一致被入口丢弃；
- DoS：随机 epoch 垃圾 E2E 包不触发密钥派生风暴/不使会话失效/不推进 replay；低阶点全零共享值拒绝；空 `network_secret` 时 `require_e2e` 配置被拒；
- 热切换：关闭声明后对端继续发 E2E 在宽限内正常解密，宽限后停止；重新开启后协商恢复；对端学习声明清除规则；
- foreign/multi-instance：声明实例拒绝跨网入口投递与跨网发送，foreign 上下文不协商；仅转发流量透明；
- 密钥材料清零/`Debug` 不输出 `root_key` 的回归测试。

---

## 16. v6 性能、算法与策略优化（按评审建议采纳，2026-12-19）

> 本节是对 §15 之后“加密算法与策略优化空间”评估结论的落地约束。原则：**不牺牲 fail-closed 语义与 AEAD 强度，只优化算法选择、热路径软件开销与协商/缓存策略**。与 §4/§13/§15 冲突处以本节为准。

### 16.1 算法选择（默认仍 AES-256-GCM，可协商 AES-128-GCM）

- **支持集合（v1）**：`aes-256-gcm`（默认、优先）与 `aes-128-gcm`。两者线格式相同（16B tag + 12B nonce、inner_meta 14B、suffix_magic 8B 不变），仅密钥长度与轮数不同；两者均来自同一 32B `root_key` 的 HKDF 流量密钥（128 位算法取前 16B），算法标识进入 transcript 与密钥派生域。
- **明确不改的密码学参数**：Tag 保持 16B（不截断）；magic 保持 8B（不缩短）；inner_meta 保持 14B（不改为 AAD 专用路径，避免绕开通用 `Encryptor` 抽象；AAD 化仅作为未来单列实验，非本期）。
- **配置**：`[e2e] algorithms = ["aes-256-gcm", "aes-128-gcm"]`，数组顺序表示本端偏好（默认如上，`aes-256-gcm` 优先；只写一项即强制该算法）。`[e2e] algorithms` 与 legacy `encryption_algorithm` 完全独立。启动/配置校验：列表非空、名字合法、对应后端在本次构建可用，否则配置报错；协商所选算法在运行时不可用（如被裁剪构建）则协商失败并 fail-closed。
- **协商流程（additive，与 §15.1-E 的 generation 合并）**：
  - `E2eNegotiateRequest` 增加 `repeated string supported_algorithms`（按发起方偏好排序）；
  - `E2eNegotiateResponse` 增加 `string selected_algorithm`；
  - transcript（请求 proof 前缀 + 应答 proof 完整 transcript）必须覆盖：发起方算法列表（长度前缀编码）、所选算法（应答阶段）、generation、双方 e2e_required、公钥/nonce/session_id；
  - 应答方从发起方列表中按顺序选择**第一个本端配置允许且构建可用**的算法；无交集直接拒绝协商（不降级到 legacy/不选列表外算法）；
  - 发起方校验所选算法在自己列表内且本地可用，否则丢弃应答；最终 `SecureDatagramSession` 构造时传入所选算法，方向映射与 §13.2 一致；算法字符串映射：`"aes-256-gcm"` → `create_encryptor("aes-256-gcm", ...)`，`"aes-128-gcm"` → `create_encryptor("aes-gcm", ...)`（legacy 枚举里 128 位名称为 `aes-gcm`，实现必须显式映射并加单测，避免名字不一致导致 “negotiated ok but data fails”）。
  - 每次 rekey（新 generation）可重新按当前配置/列表选择算法，并以新 transcript 绑定；同一会话内算法固定。
- **收益与定位**：AES-NI 下 `aes-128-gcm` 的密码核约快 15%~30%，端到端吞吐/CPU 约省 2%~5%；对高吞吐场景可由运维将 `aes-128-gcm` 放首位。默认保持 `aes-256-gcm` 不改变既有安全基线。
- **暂不采纳**：
  - ChaCha20-Poly1305 作为默认/自动回退：目标平台 x86_64 Windows 10/11 基本具备 AES-NI，通常不更快；仅当未来支持无 AES-NI 的 ARM/裁剪虚机时再单列“按 CPU 能力自动选择”；
  - 更换 ring/openssl 后端：先做基准对比再决定构建级开关，不改协议；`aes-gcm` crate 在 x86_64 已自动使用 AES-NI/PCLMUL，实现时通过单测/基准确认未强制软实现；
  - XOR/无 tag 流加密/非 AEAD 算法：不进入 E2E 支持集合。

### 16.2 热路径与策略优化（实现约束）

1. **每 peer 无锁缓存（强制）**：`E2eSessionManager` 为每个 peer 维护可无锁读取的状态快照（如 `Arc<PeerE2eState>` + `ArcSwap`/原子字段），包含：`must_e2e` 位、已认证声明 `e2e_required`、当前 Active 会话 `Arc`、Previous 会话 `Arc`、待协商状态。`send_msg_internal` 收口处与 `handle_local_packet` 的每包判断只做一次原子/ArcSwap 读取，**禁止每包查路由表、配置 snapshot 或 DashMap 加锁**；会话表仅在协商/清理/声明变更时写入并刷新 peer 状态快照。配置热切换/对端声明学习/peer 移除均需同步更新缓存的 `must_e2e` 与声明位。
2. **加密器缓存与锁预算（强制）**：
   - 会话对象缓存当前 epoch 的 send/recv `Arc<dyn Encryptor>`（在 epoch 轮换时才重派生并原子替换；热路径不拿 `key_cache` Mutex、不克隆 Arc）；
   - `SecureDatagramSession` 为 E2E 提供 fast path：`commit_replay` 内不再二次锁 `key_cache` 做 prune；`precheck_replay`/`commit_replay` 尽量合并为单次 `rx` 锁（或明确性能预算：**单包解密路径互斥锁获取 ≤2 次、发送路径稳态 0 次（仅原子操作）**）；E2E 关闭失败统计后解密失败路径不触碰 `decrypt_fail_state` 锁；
   - 失败不更新 replay/key 状态；epoch 约束（§15.1-F）先于密钥派生。
3. **批处理摊薄锁（强制）**：E2E 封装/解封 API 提供 batch 形态（输入 `for_each_packet_mut`/`into_batch` 的同 peer 多包，单次获取会话快照/锁，逐包生成唯一 seq/nonce、逐包 AEAD、逐包 commit replay），禁止让 batch 内每包重复做会话查表+锁获取+epoch 检查；batch 内单包失败独立丢弃，不影响同批其他包（每个包独立 replay 提交）。
4. **零额外扩容与快路径**：
   - 发送封装前一次性 `reserve` 22B（inner_meta 14B + suffix_magic 8B）与压缩余量，避免 `BytesMut` 多次 realloc/拷贝；全程原地加密，不引入整包中间 `Vec`；
   - 接收判定先读 payload 末尾 8B 做 magic 比较（固定长度比较），未命中直接走 legacy/丢弃路径，不分配、不查会话；
   - `hdr.len`、压缩器逻辑与 §15.1-D 保持一致（meta/magic 在压缩后附加，接收在解压前剥离）。
5. **协商预触发 + 有界等待队列**：
   - 触发时机：直连握手得知声明/本地声明、路由发现 `require_e2e`、首次受保护 Data 无 Active 会话；
   - 为消除“协商未完成首包丢弃 → TCP SYN 重传（200ms~1s）”，为 `must_e2e=true` 且协商进行中的 peer 提供**有界等待队列**：仅缓存受保护 Data 类，默认 `pending_queue_max_packets = 16`、`pending_queue_max_bytes = 65536`、TTL 2s（均可配，`0` 禁用回到直接丢弃）；协商 Active 后按序补发，协商失败/超时/peer 移除/溢出立即丢弃并计数；**队列内容绝不回退 legacy**；控制面不进队列直接走原路径。
6. **压缩策略**：
   - 压缩必须在加密前；广播在 `send_msg_by_ip` fan-out 前只压缩一次，单播/代理/收口路径按需压缩；
   - 新增 `compress_min_payload_bytes`（默认 256，`0` 表示不设阈值）：明文 payload 小于阈值时跳过压缩（保留压缩器“压缩后不变小则不压缩”原逻辑），降低小包 zstd/LZO CPU 开销；阈值只影响压缩，不影响 E2E 强制与加密。
7. **rekey 与会话生命周期（最小实现前移到 P2/P3）**：
   - 最大会话时长默认 1h（`session_max_lifetime_sec`，可配）与字节/包数上限任一触发即 rekey；到期前（如剩余 10% 或 5min，取小者）主动预协商新 generation（§15.1-E），旧会话转 Previous 保留 `rekey_grace_sec = 30` 宽限；新会话 Active 前旧会话继续收发，避免中断；
   - rekey 成本仅一次 RPC + X25519，频率低；不得为省 CPU 取消 rekey（保留前向保密）。
8. **广播 fan-out**：保持逐目的端加密（不同会话密钥）；v1 不引入群组密钥（会破坏“中继/持有 network_secret 不可解”的边界，且成员管理复杂）。若实测广播占比高，仅先通过“压缩一次 + batch/锁摊薄”优化；群组密钥单列后续设计评估。
9. **可观测性补充**：新增 `e2e_pending_queue_depth`、`e2e_pending_queue_dropped_total{reason}`、`e2e_session_negotiation_total{result,alg}`（或等价标签，按现有 `MetricName` 风格实现）；日志限速聚合，不打印密钥/明文。

### 16.3 明确不采纳的“部分加密”与安全红线

- **禁止**按包类型/包大小/方向跳过受保护 Data（TCP ACK、小包、单向流同样承载状态与完整性）；受保护范围仍严格按 §2.1，控制面/attached/本机回环/foreign 的豁免仍按 §2.2/§2.3/§13.5，不新增默认豁免。
- **禁止**只加密 L4 负载而明文保留内层 IP/TCP/UDP 头（暴露内网地址/端口/标志且破坏完整性边界）；必须整包 payload AEAD。
- **禁止**按明文内容/协议类型做选择性加密（需先解析明文，既泄露又破坏 AEAD 覆盖）。
- **禁止**默认豁免广播/多播（ARP/mDNS 等也是声明节点的 Data 交互）；若产品未来确需豁免，必须显式配置开关、写清风险文档并单列评审，不能默认放宽。
- **禁止**任何绕过统一封装出口的路径（`send_msg_by_ip` 早退分支、`handle_msg_for_proxy`、`from==self`、foreign/attached 豁免路径均按 §15.1-A/B 收口并测试）。
- **算法协商安全**：所选算法必须同时出现在发起方列表与应答方允许列表中，且被 HMAC proof/transcript 覆盖；发起方只接受自己列表内算法；无交集/不支持的构建/被篡改的算法字段一律协商失败并 fail-closed，绝不回退 legacy 或降级到未协商算法。

### 16.4 配置示例（补充 §5.2）

```toml
[e2e]
require = false
# 按顺序表示偏好；两端取交集，发起方列表顺序优先；无交集 fail-closed
algorithms = ["aes-256-gcm", "aes-128-gcm"]
# 会话最大时长，到期前预协商 generation+1
session_max_lifetime_sec = 3600
# 旧会话宽限期
rekey_grace_sec = 30
# 小于该字节数的明文跳过压缩（只影响压缩，不影响加密）；0=不设阈值
compress_min_payload_bytes = 256
# 协商期间首包有界等待队列；0=禁用（直接丢弃）
pending_queue_max_packets = 16
pending_queue_max_bytes = 65536
pending_queue_ttl_ms = 2000
```

### 16.5 验收与性能测试增补

- **算法矩阵**：双方都支持 256/128 时按发起方顺序选择；仅一方支持 128 时选 128；无交集拒绝且 fail-closed；篡改响应 `selected_algorithm`、请求算法列表、transcript 任一字段均 proof 失败；配置含不支持/非法算法名启动报错；`aes-128-gcm` 映射 `create_encryptor("aes-gcm", ...)` 的固定向量与加解密回归；
- **热路径预算**：单包发送稳态无互斥锁（仅原子/ArcSwap），单包解密互斥锁 ≤2 次；batch 加解密只做一次会话查表/锁获取、每包唯一 nonce/seq、单包失败隔离；预 reserve 后大 MTU 包封装无额外扩容；
- **队列**：有界性（包数/字节/TTL）与溢出计数；协商成功按序补发；失败/超时/peer 移除丢弃且不回退 legacy；未声明对不应入队；
- **压缩阈值**：小包不压缩、大包压缩、压缩后未变小不置 `COMPRESSED`，E2E 解封后解压正确；广播明文只压缩一次、逐目的端加密；
- **rekey**：到期前预协商、Active 切换无丢包、Previous 宽限内旧包可解、宽限后拒绝；rekey 可重选当前配置允许算法且 transcript 更新；
- **性能基准（压测机）**：对比 legacy / E2E(aes-256-gcm) / E2E(aes-128-gcm) 的大包吞吐、小包 pps CPU、p99 延迟、广播 fan-out、内存增量；验收建议目标：大包吞吐损失 ≤5%（aes-256）/ ≤3%~5%（aes-128），控制面吞吐不回归，p99 延迟增量 <0.1ms，内存增量可忽略；结果记录到验收报告。
- **回归**：§9/§13.6/§15.3 全部用例保持通过。

### 16.6 实施顺序调整（在 §11/§15 基础上）

1. P2 阶段同步落地：§16.1 算法协商（含 generation 与 §15.1-E 合并）、无锁 peer 状态缓存接口、加密器缓存与单锁 fast path、batch 封装/解封 API、预 reserve、suffix magic 快路径；
2. P3 阶段同步落地：收口到 `send_msg_internal`（§15.1-A）、attached/回环豁免（§15.1-B）、有界等待队列与预触发、压缩阈值策略、rekey 最小生命周期与 Previous 宽限、指标；
3. P4 保留：后端基准对比（ring/openssl）、广播群组密钥可行性评估、更多算法（如无 AES-NI 平台的 ChaCha 回退）单列设计；
4. 安全红线（§16.3）作为代码审查清单项，任何偏离需单独评审。
