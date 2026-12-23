# 自定义端到端加密（require_e2e）方案

> 状态：方案稿 v10（2026-12-19 定案：整体删除 secure_mode，以本方案替代，与 legacy 兼容共存；v3 实现契约见 §13，v4 优化项与已核实事实见 §14，v5 代码级复审发现与优化方案见 §15，v6 性能/算法/策略优化见 §16，v11 最终方案（身份与密钥解耦：网络级根锚 + 每启动临时身份密钥）见 §21；v7 卡绑定认证（§17）、v8（§18）、v9 不持久化（§19）、v10 per-peer pin（§20）均已废弃，仅供历史参考；与上文冲突处一律以 §21 为准，其余按 §13/§14/§15/§16）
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

- **v9 修订**：不依赖 access card；不生成/不保存长期身份密钥，不建信任库；使用每次会话临时 X25519 + transcript HMAC proof（`auth_key` 可由 `network_secret` 域分离派生，仅用于防未授权注入/篡改/误协商，**不是**抗 `network_secret` 主动 MITM 的端点身份认证）；详见 §19。
- `transcript_prefix` / `full_transcript` 采用固定顺序、长度前缀编码，包含：
  - 协议域分隔符 `"talen-e2e-v1"`、`network_name`
  - `initiator_peer_id`、`responder_peer_id`（或角色标识）
  - 双方临时公钥、双方 nonce、`session_id`、双方 `e2e_required`
- 请求证明：`initiator_proof` 覆盖前缀；应答证明覆盖完整 transcript（含双方公钥/nonce/声明）。发起方验证应答证明后派生密钥；应答方验证请求证明并发送应答后也可派生。
- 防反射：transcript 包含角色与双方 peer_id；请求/应答标签不同；方向密钥分离。
- v9 起 E2E 不生成/不保存长期身份密钥、不建信任库；每会话临时 X25519 + transcript proof（§19.1）；与 access card 完全无关（不读卡库/不用卡密/卡 ID）；默认防护边界为被动窃听/诚实中继/无密钥攻击者，主动 `network_secret` MITM 默认不防，可显式启用 §19.2 每会话 SAS 带外核对（仍需不持久化）。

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
- 重放保护/epoch：复用 [secure_datagram.rs](../../talen/kernel/core/src/tunnel/secure_datagram.rs) 的 `SecureDatagramSession` 的 epoch+seq+256 窗口与 per-epoch HKDF；但必须改造：E2E 会话禁用其“持续解密失败自动 `invalidate()`”行为（否则外部垃圾包可打掉会话造成 DoS），并移除其 `is_control_packet` 对被删 `NoiseHandshake*/RelayHandshake*` 枚举的引用。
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
  - 现有所有 encryptor 的 `encrypt()` 对已置 `ENCRYPTED` 的包直接跳过（例如 [aes_gcm.rs](../../talen/kernel/core/src/tunnel/encrypt/aes_gcm.rs)），因此源节点后续发送路径不会二次套 network-key 加密；
  - 中继/转发节点对 `from != self && to != self` 的包只按头转发，不尝试解密；
  - 端点接收时依据策略与会话表选择 E2E 解密，不走 network-key 解密。
- **特别注意压缩/加密阶段必须单点化**：现有 [try_compress_and_encrypt](../../talen/kernel/core/src/peers/peer_manager.rs#L2625-L2640) 会**无条件先压缩再加密**；E2E 包如果已在发送前完成“压缩 + E2E 加密”并置 `ENCRYPTED`，进入该函数前必须直接跳过（既不二次压缩密文，也不二次加密），否则会破坏密文/压缩标志。实现时在函数入口对已 E2E 封装的包早退，或把压缩+封装统一收口到同一个发送出口。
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

现状：[peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs) 的 `send_msg_by_ip` 在 peer 循环之前**一次性** `try_compress_and_encrypt`，然后对 `dst_peers` 逐个克隆发送。这无法对混合策略的对端分别加密。

改造要求：

1. 单播与广播统一走“按目的端决定封装”的发送路径：
   - 先对明文做一次压缩（如启用），得到压缩后的明文包；
   - 对每个 `dst_peer`：
     - `must_e2e=true` 且有 Active 会话 → 克隆后 E2E 加密并置 `ENCRYPTED`；
     - `must_e2e=true` 无会话 → 跳过该目的端（丢弃该副本 + 计数）；
     - `must_e2e=false` → 克隆后 legacy network-key 加密（或按现有加密开关）。
   - 这些已封装的副本送入 [peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs#L3388-L3408) 的转发/source 路径时，不得再被 `try_compress_and_encrypt` 压缩或加密（见 §4.3 早退要求）。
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

- `[e2e] require = true|false`（默认 false）加入 `config`（[config/mod.rs](../../talen/kernel/core/src/config/mod.rs)、TOML 解析与 config patch/API 字段按需）。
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
- `E2eSessionRpc` 服务实现（注册到现有 `PeerRpcManager`），复用 [peer_rpc.rs](../../talen/kernel/core/src/peers/peer_rpc.rs) 通道；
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
- `send_msg_by_ip`（本地 TUN 入站 → 路由 → 单播/广播 fan-out；fan-out 在 [peer_manager.rs](../../talen/kernel/core/src/peers/peer_manager.rs) 的 `PeerOutboundPacketRouter::send_msg_by_ip` 循环内，约 L3078-L3124；注意 L3029-L3041 的 `cur_to_peer_id != 0` 早退分支直接 `send_msg_internal`，必须确认/纳入策略，不能旁路）；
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
| 链路主动 MITM（含持 `network_secret` 的攻击者） | **默认模式不防**（不持久化身份，无法自动验证对端连续性，§19.1）；启用 `require_sas` 后通过每会话 SAS 带外核对发现并拒绝（§19.2）；无 `network_secret` 攻击者仍被 HMAC proof 挡住 | 默认边界=被动窥探/诚实中继；SAS 模式可防主动 MITM 但需人工确认 |
| 持有 `network_secret` 的被动观察者/普通成员 | 每次协商临时 X25519 ECDH 派生会话密钥，旁观者无临时私钥；载荷 AEAD 加密 | 仅见路由头/密文/大小/时序 |
| 诚实但好奇的中继（中继持有 `network_secret`） | 中继不知道两端临时 ECDH 私钥，无法计算会话密钥；它只能看到路由头/密文/大小/时序 | 中继无法解密端到端载荷 |
| 旧节点/不解析声明的节点向声明节点发 legacy 数据 | 声明节点接收侧强制只收 E2E，直接丢弃；发送侧不回退 | 无法把明文数据交给声明节点 |
| 重放/乱序注入 | 会话 epoch/seq 窗口 + session_id/generation 校验（复用 SecureDatagramSession） | 旧 generation/重复包丢弃 |
| 协商反射/错配/跨 peer 注入 | 角色与双方 peer_id 入 transcript、tx/rx 密钥分离、session_id 回显与单次使用、应答来源 peer 校验 | 防止重定向/反射 |
| 断言/篡改 E2E 协商报文 | 临时公钥/声明/算法进入 transcript，proof 覆盖前缀/完整 transcript；接收侧 fail-closed | 可检测篡改/反射/错配（但主动持 `network_secret` 攻击者可重新生成合法 proof，见上一行边界） |

### 7.2 明确局限（必须与运维/产品对齐）

1. **网络成员信任边界（v9 已修订，见 §19）**：E2E 不生成/不保存长期身份密钥、不建信任库、不依赖 access card；会话密钥由每次临时 X25519 派生，因此持有 `network_secret` 的**被动观察者/普通成员与诚实中继**无法解密 E2E 载荷。但默认模式**无法防**持有 `network_secret` 的攻击者主动拦截并替换协商做 MITM（不持久化身份导致无法自动验证对端连续性）。若需防主动 MITM，只能显式启用 §19.2 每会话 SAS 带外核对（不落盘但需人工确认），或接受持久身份密钥（已明确不做）。
2. **控制面不加密**：路由信息、Ping、打洞、卡认证、E2E 协商本身以及 peer RPC 控制面仍是 network-key 加密（或明文控制字段），持有 network_secret 的成员可见；这属于为确保引导与路由可用而明确豁免的范围。
3. **元数据泄露**：中继可见 PeerManagerHeader（from/to、包类型、大小、大概频率），E2E 只保护 payload 机密性与完整性。
4. **跨网/attached/本地信任域**：foreign network、attached ring、VPN portal 本地通道不覆盖；`require_e2e` 声明节点对跨网数据交互按 fail-closed 阻断。
5. **旧节点互通代价**：声明节点无法与不支持 `talen-e2e-v1` 的旧节点进行数据交互；旧节点彼此及与非声明新节点之间正常。
6. **network_secret 泄露（v9 修订）**：攻击者可解 legacy/控制面流量、可伪造 RPC 与路由/flag；对 E2E：**被动观察无法解密载荷**（临时 X25519 会话密钥），但**默认模式下可主动 MITM 协商**（可伪造 proof 替换两端临时公钥）；启 `require_sas` 并完成带外核对可拒绝主动 MITM；对未声明流量仍属于既有网络信任模型问题。
7. **前向保密范围**：临时 X25519 保证会话结束后即使 network_secret 长期泄露也不能解历史 E2E 载荷（前提临时私钥已清理）；但已协商中的会话若被攻破当时网络节点内存则不保证。首版 rekey 在 P4 才完善，长期会话依赖 epoch 轮换但不更换 root_key，需在验收时明确可接受或有界会话时长。
8. **协商报文可能明文（v9 修订）**：`RpcTransport::send` 对 public server 目标或关闭 network-key 加密时不加密；v9 默认 proof 使用 `network_secret` 域分离派生 `auth_key`，明文协商会暴露对 `network_secret` 的离线字典猜测面（与 legacy digest 同级），建议对 `E2eSessionRpc` 强制 network-key 加密；同时 `require_e2e=true` 要求 `network_secret` 非空（§13.5）。明文协商暴露 peer_id/算法/时序元数据；不涉及任何持久身份密钥/卡信息。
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
- `require_e2e=true` 启动/配置校验（v9）：本构建至少有一种可用 E2E 算法（默认 `aes-256-gcm`）；要求 `network_secret` 非空（`auth_key` 域分离派生来源，防空 secret 下 proof 可预测，§19）；不涉及身份密钥/信任库/access card 校验；配置非法直接报错。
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

- **transcript 固定编码**（长度前缀、域分隔，v9）：`"talen-e2e-v1"`、`network_name`、`initiator_peer_id`、`responder_peer_id`、双方临时 X25519 公钥、双方 nonce、`session_id`、`generation`、双方 `e2e_required`、算法偏好与所选 `algorithm`。请求 proof 覆盖前缀；应答 proof 覆盖完整 transcript。**不含身份密钥/签名/卡密/卡 ID/access card 任何字段**。
- **身份/来源（v9 修订）**：不使用长期身份密钥或 trust store；proof 使用 `auth_key`（`HMAC-SHA256(network_secret, "talen-e2e-auth-v1")` 域分离）对角色/标签/transcript 做 HMAC；发起方与应答方的 `peer_id` 仍必须来自校验过的 RPC 来源（`PeerManagerHeader.from_peer_id == RpcPacket.from_peer`），且与本地路由/邻接一致；需要给 `RpcServer`/peer RPC 注册路径透出并校验 header 来源，不能只用 `RpcPacket.from_peer`。应答方先做廉价校验、**先验 proof 再生成临时 X25519/派生密钥**；对每个 peer 限制 in-flight 数量与全局速率；`generation` 单调约束（§15.1-E）与近期 `session_id` 去重防重放。`require_sas=true` 时另走 §19.2 的 Pending/SAS 确认流程。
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

---

## 17. v7 认证锚修正：必须防持有 `network_secret` 的攻击者（2026-12-19）

> **⚠ 已废弃（v8）**：本节把 E2E 认证锚绑定到 access card，造成 E2E 对发卡/准入功能的依赖，违背“E2E 与 access card 正交”的设计原则。**不得按本节实现**；认证锚改由 §18 的独立 E2E 节点身份密钥承担，access card 完全不参与 E2E。本节仅保留作历史记录。

> **背景与结论**：v6 及之前方案用 `auth_key = HMAC(network_secret, ...)` 做 E2E 协商认证，与“本方案正是要防拥有 `network_secret` 的攻击者/恶意成员/中继”的目标自相矛盾——攻击者可算出同一 `auth_key`，截获并替换协商报文同时冒充两端做 MITM，数据仍会落到攻击者手里。**该认证模型作废。** v7 将 `network_secret` 严格降级为“基础网络准入门槛 + legacy/控制面兼容用途”，E2E 的端点认证锚改为**仅两端共享的 access card 卡密（pairwise secret）**；本节覆盖 §7/§13/§14/§16 中所有与 `auth_key` 来源、威胁边界相冲突的表述。

### 17.1 威胁模型（v7 生效）

- **必须防住**：持有 `network_secret` 的攻击者/同网成员/中继——它能加入网络、解密 legacy 与 network-key 控制面/RPC、伪造/篡改 RPC 来源与路由 flag、充当恶意中继、转发/重放/篡改协商报文。要求：
  1. 无法解密 E2E payload；
  2. 无法伪造或替换 E2E 协商（不能冒充任一合法端点完成协商、不能做 MITM 中转解密）；
  3. 无法通过重放旧协商建立/覆盖 Active 会话；
  4. 无法把 E2E 降级为 legacy 或换用未协商算法/凭据。
- **不保证/仍剥离**：
  - 可用性：持 `network_secret` 者可丢包、洪泛、篡改路由 flag、耗尽连接数等（DoS 不在防护内）；
  - 元数据：中继仍可见 PeerManagerHeader、密文包大小/频率/时序，以及协商中必要的 peer_id/credential ref/算法（除非另行加密）；
  - legacy 与未声明节点间流量仍可被 `network_secret` 持有者解密（预期行为，不属于本方案）；
  - 凭据本身泄露（他人拿到卡密/token）等同于该对关系的凭据泄露，需撤销并重发（§17.4）；
  - 端点自身被攻破/内存被读不在密码协议防护范围。
- **无中心原则保持**：卡密是发卡节点与被授权节点之间自行建立的两两凭据，不引入中心 CA/credential 管理面/全局公钥目录；节点只信任自己发出的卡（发卡方）或自己导入的卡（持卡方）。

### 17.2 认证锚：access card pairwise secret

- 现有 access card 结构天然满足“仅两端共享”：
  - 发卡方 `issue_card` 生成 32B 随机 `secret`，存于本机 `issued_cards`；holder 通过 token 导入 `outbound_cards`，存有同一 `(issuer_id, card_id, secret)`；`verify_proof` 用本地 `secret` 做常量时间 HMAC 验证（见 `access_card_manager.rs`）。
  - `network_secret` 持有者不掌握该 32B secret；只要卡 token 不在其可见信道上传输（§17.4），就无法计算 proof。
- **E2E 认证密钥派生**（与卡认证 proof、legacy 密钥、会话流量密钥做域分离）：
  ```text
  e2e_auth_key = HKDF-SHA256(
      ikm  = card_secret,                    // 32B，来自所选 access card，绝不随协商报文传输
      salt = "talen-e2e-auth-salt-v1",
      info = "talen-e2e-auth-v1",
      len  = 32B
  )
  ```
  可用现有 `hmac + sha2` 实现（或新增 `hkdf` crate）；`e2e_auth_key` **只用于协商 transcript 的 HMAC proof**，不用于 AEAD 流量密钥。会话 `root_key` 仍按 §13.2 由临时 X25519 `shared` + `transcript_hash` HKDF 派生，保持前向保密。
- **proof 定义（v7）**：
  ```text
  request_prefix  = "talen-e2e-req-v2"    || transcript_prefix
  response_full   = "talen-e2e-resp-v2"   || full_transcript
  confirm_full    = "talen-e2e-confirm-v2"|| full_transcript
  proof           = HMAC-SHA256(e2e_auth_key, domain_label || transcript)
  ```
  `transcript` 至少包含：`"talen-e2e-v1"`、`network_name`、双方 peer_id、双方临时 X25519 公钥、双方 nonce、`session_id`、`generation`、双方 `e2e_required`、所选算法、**所选凭据引用 `(issuer_id, card_id)`**。禁止把 `network_secret`、其哈希或 `auth_key(network_secret)` 放入 proof/密钥派生/算法协商。
- **无有效共同卡 = fail-closed**：`require_e2e=true` 或对端已声明时，若双方没有共同且处于 Active/未过期的卡，协商直接失败；不建立会话、不回落 `network_secret` 认证、不发送明文 Data、不尝试 legacy。

### 17.3 协商流程与凭据选择（v7，additive 字段）

访问卡是 bearer 凭据：发卡方 `IssuedCard` 没有绑定 holder peer_id，持卡方知道 `issuer_id=对端` 及其 `card_id`。协议按两种角色发起，统一目标是“先选定共同卡 → 双向 HMAC proof → 才安装 Active 会话”：

1. **持卡方发起（1 RTT，常见）**：
   - 请求增加 `credential_ref(issuer_id=responder_peer_id, card_id)` + `initiator_proof`（用该卡 `e2e_auth_key` 覆盖 `request_prefix`）；其他字段按 §13.1/§16.1（ephemeral pub、nonce、`e2e_required`、`session_id`、`generation`、算法偏好）。
   - 应答方只接受自己 issued 库中存在且 `Active`/未过期、算法有交集的请求；验证 proof 通过后才生成临时 X25519、计算会话密钥，并在应答中回显 `selected_credential`、`responder_proof`（覆盖 `response_full`）。
   - 发起方验证应答 proof 后安装/切换 Active 会话；应答方在发送应答并确认请求 proof 已验证后可安装（或等首包验证，实现任选但不得提前用未认证状态）。任一方失败即丢弃并计数。
2. **发卡方发起 / 发起方没有可作为 offered 的 outbound card（2 RTT）**：
   - 请求不带 proof（或仅带 `credential_hint`），携带临时公钥/nonce/`session_id`/`generation`/算法偏好，作为 challenge；**应答方不得因此安装会话或改变 Active/Previous**。
   - 应答方从自己的 `outbound_cards` 中选 `issuer_id == initiator_peer_id` 的有效卡（复用 `pick_outbound_card` 排序：优先未过期、过期时间晚者，随后 `imported_at`/`card_id` 稳定排序），返回 `selected_credential` + 临时公钥 + nonce + `responder_proof`（`e2e_auth_key` 覆盖 `response_full`）。
   - 发起方用本地 issued card 验证应答 proof；通过后发送 `E2eConfirm(session_id, confirm_proof)`（覆盖 `confirm_full`）；应答方验证 confirm 成功后才安装 Active 会话（发起方在发送 confirm 后安装）。失败/超时清理临时状态。
3. **双方都有卡关系时**：应答方优先采用请求中的 `credential_ref`（若在自己 issued 库有效），否则回退到本地 outbound card 选择；应答必须明确回显 `selected_credential`，transcript 绑定该引用；发起方若无法用对应卡验证 proof 则丢弃。每次协商只选一张卡，不混用。
4. **与既有卡认证的关系**：
   - 连接级 `run_card_auth` 仍只管“逐跳准入”（邻居是否持我卡），**不能替代**端到端 E2E 卡证明；中继 R 持自己的卡不代表它能冒充 B，E2E 协商必须独立验证 B 所持卡。
   - 凭据选择状态与连接级 `tried_cards` 分离；每个 peer 的协商尝试限次/限速（如连续失败指数退避），防止用无效卡引用探测或放大 CPU。
   - 卡状态校验：expired/revoked/不存在/非本端 issued 一律拒绝；`version`/`algorithm` 不匹配置换失败并按 §16.1 fail-closed。

### 17.4 生命周期、撤销与 token 交付

- **会话绑定卡引用**：E2E 会话（Active/Previous）必须记录所选 `(issuer_id, card_id)` 与卡有效期/状态：
  - 发卡方 `revoke`/卡片过期 → 立即使所有绑定该卡的 E2E 会话失效并清除/关闭（类似现有卡撤销关闭绑定连接）；后续重新协商必须用其他有效卡，否则 fail-closed；
  - 持卡方 `remove_outbound_card` 或导入卡过期 → 本地立即停止使用并失效绑定会话；已协商会话若另一端尚未同步，靠下一次 rekey/失败包触发重协商，期间不得降级 legacy；
  - 会话最大有效期取 `min(session_max_lifetime_sec, 所选卡剩余有效期)`，到期前按 §16.2 rekey 并重新校验卡状态。
- **卡 token 交付安全（重要）**：token 内含明文 32B secret（`talen-card-v1...` 格式），**绝不可仅在由 `network_secret` 保护的网络 RPC 中传输或被日志打印**——否则持 `network_secret` 的攻击者可嗅探 token 获得卡密，整套防护失效。要求：
  - 发卡/导入走本地管理面或带外人工交付（复制 token 导入）；
  - 若管理 RPC 可远程访问，必须只允许本地/受额外凭据保护的管理通道，且响应中 token 只返回一次、不落日志/指标；
  - 文档与 CLI 提示明确“卡 token 等同凭据，避免经不可信网络传递”。
- **密钥清理**：`e2e_auth_key`、临时 X25519 私钥、`root_key` 使用后 `zeroize`；`Debug`/日志不得输出卡密、`e2e_auth_key`、`root_key`、proof 完整内容。

### 17.5 与其它章节的关系

- `network_secret`：仅基础准入/legacy/控制面；不再派生 E2E `auth_key`；`require_e2e=true` 仍遵循网络基础准入配置规则，但不再因 `auth_key` 可预测性多一条空 secret 校验理由。
- §16.1 算法协商、§16.2 热路径缓存/batch/队列、§15.1 各项修正继续有效；transcript 增加 credential ref 后需同步缓存键与测试向量。
- `access card` 功能与 `require_e2e` 仍可独立启用，但启用 `require_e2e` 的节点必须依赖卡关系做端点认证：未发卡/未导入卡的对端无法建立 E2E 数据会话（这是 v7 预期语义）。
- 不恢复 secure_mode/Noise/credential 体系；仍然只有加法 RPC 字段与新 `E2eSessionRpc`。

### 17.6 验收与测试增补（v7）

- **持有 `network_secret` 的攻击者模拟**：测试进程/工具用正确 `network_secret` 解密控制面 RPC、伪造 header/from、注入/篡改 `E2eNegotiateRequest/Response/Confirm`（换临时公钥、改 `e2e_required`/算法/凭据引用）→ 全部 proof 校验失败、不建立会话、不改变 Active、不回落 legacy；
- **MITM 拒绝**：中继注入伪造响应（使用自己的合法卡、借用 B 的 card_id、重放旧响应）→ 发起方验证失败/丢弃；两端真实协商在透明转发下成功且中继无法解密任何 E2E 载荷；
- **凭据选择**：holder 发起 1 RTT、issuer 发起 2 RTT 均成功；双向都有卡时优先 offered、回退 outbound；无共同卡/卡过期/撤销/未知 card_id → fail-closed；多卡排序稳定；连续无效尝试限速；
- **重放/竞态**：旧 `session_id`/`generation` 重放被拒；`generation` 必须 active+1/首建；并发 tie-break 行为保持；
- **撤销联动**：issuer revoke 或 card 过期后，绑定该卡的 Active/Previous E2E 会话立即失效/不再收发；持卡方删除 outbound 卡后不再成功协商；重新发卡后恢复；
- **token 保密**：发卡/导入流程测试确认 token 不在日志/指标出现；代码审查确认 token 不经过仅 network-key 保护的远程 RPC 自动分发；
- **回归**：§9/§13.6/§15.3/§16.5 全部用例适配 v7 后通过；transcript 固定测试向量更新并覆盖 credential ref、generation、算法。
- **实施顺序**：v7 认证锚改动必须先于 E2E 功能开发落地（P2）：扩展卡库选择/校验接口、`E2eNegotiate*` proto 与 transcript、协商状态机、卡撤销→E2E 会话绑定索引、上述攻击者测试；之后再落 §15/§16 的收口、热路径与性能项。

---

## 18. v8 解耦：E2E 独立节点身份认证（access card 不参与，2026-12-19）

> **⚠ 已废弃（v9）**：本节依赖“节点长期身份密钥持久化 + pin/TOFU”，被明确否决（不持久化身份私钥）。不持久化方案见 §19，不得按本节实现。

> **原则修正**：v7 把 E2E 协商认证绑到 access card 上，导致 E2E 依赖准入体系、职责混淆，已废弃。v8 明确两者**完全正交、互不依赖**：
> - `access card` 解决**准入**：谁可以和我建立连接（本地发卡/验卡/撤销/有效期）；
> - `require_e2e` 解决**数据面端到端安全**：数据交互对中继及同网成员（即使持有 `network_secret`）保持机密性、完整性、来源可认证与前向保密；
> - 两者可独立开启/关闭；E2E 不读取卡库、不需要持卡、不使用卡密/卡 ID/card store 做任何认证或密钥派生；access card 的撤销/过期/发卡策略也不会直接改变 E2E 信任（连接因准入关闭时，随 peer 移除清理 E2E 会话）。E2E 信任通过独立身份密钥与本地 pin/TOFU 管理。

### 18.1 E2E 的目的与解决什么问题

- **要解决的问题**：legacy 数据面使用全网共享的 `network_secret` 派生加密密钥，任何持有 `network_secret` 的成员都能解密/篡改流量；共享密钥无法证明“某节点真的是某节点”。在无中心网络中，又要允许节点单方面要求“与我交互的数据不得被网络内其他成员或中继读取/篡改”。
- **E2E 的职责**：
  1. **机密性**：payload 只有通信两端能解密；中继和其他成员（包括持有 `network_secret` 者）只能看到路由头与密文。
  2. **完整性与来源认证**：payload 与关键上下文不可被篡改，发送方为所声称的对端（独立节点身份密钥验证），防注入/反射/跨 peer 重定向；防重放。
  3. **前向保密**：会话密钥由临时 X25519 ECDH 派生，长期身份密钥或以后泄露的网络密钥都不能解历史会话。
  4. **本地自决 / 无中心**：任一节点可单方声明 `require_e2e`，声明只约束以自己为端点的数据交互；本地收口、本地 fail-closed；不需要全网配置、不需要中心协调、不需要依赖其他功能开关。
- **E2E 不负责**（由其他机制或明确不覆盖）：
  - **准入/授权**（谁可以连我）：access card 或 `network_secret` 基线负责，与 E2E 独立；
  - **元数据隐私**：PeerManagerHeader、包大小/时序仍对中继可见；
  - **可用性/抗 DoS**：攻击者可丢包、洪泛、改路由；
  - **legacy/未声明节点流量**：仍按 legacy 规则，可能被 `network_secret` 持有者解密；
  - **公钥真实性的带外证明**：E2E 只提供本地 pin/TOFU 机制，不提供中心化 PKI 或自动信任权威。

### 18.2 独立 E2E 节点身份（与 access card 零耦合）

- 每个节点本地生成并持久化一对 **E2E 长期身份密钥**（建议 Ed25519；文件独立，如 `<data_dir>/e2e_identity.key`，严格文件权限）：
  - 该密钥对**仅用于 E2E 协商 transcript 签名**，不用于接入握手/卡认证/legacy 加密，也不从 `network_secret` 派生；不读写 access card store；
  - 可通过管理面/CLI 导出**公开密钥/指纹**（公钥可公开，私钥永不输出、不落日志、不随协商传输）；
  - 无中心 CA、无签发机构；每节点自己生成、自己负责保管；丢失/轮换即成为新身份，需对端重新更新 pin（或 TOFU 重新确认）。
- **本地信任库**（独立于卡库，如 `e2e_trusted_peers` 配置文件/本地状态）：
  - 记录 `peer_id -> E2E identity_pubkey`（以及可选备注/首次确认时间/来源）；
  - 信任策略 `[e2e] trust_policy`：
    - `strict`（**默认推荐**）：只接受已 pin 且公钥完全匹配的对端；未 pin、指纹不匹配、身份公钥缺失 → fail-closed；要求通过带外/配置/CLI 预先交换并核对公钥指纹（与 WireGuard/SSH known_hosts 同类理念，但完全本地自决）；
    - `tofu`（显式 opt-in）：首次协商记录并钉住对端公钥（标记为 TOFU/未人工核验，产生告警日志/指标），后续不匹配 → fail-closed；**首次接触仍可能被持有 `network_secret` 的主动攻击者 MITM**，启用即接受该风险，必须提供指纹核对/更新 pin 的路径。
  - 允许路由/协商中携带身份公钥作为发现线索，但**绝不能把网络传播的公钥直接当信任根**（`network_secret` 持有者可篡改公告）；只有本地 pin/TOFU 记录 + 验签通过才信任。
- **依赖选择说明**：优先采用 Ed25519 签名（需要新增 `ed25519-dalek` 依赖，签名/验签逻辑简单清晰）；若不希望新增依赖，可使用现有 `x25519-dalek` 静态身份密钥做 Noise-KK 等价的四重 DH + 确认握手（行为约束相同：静态公钥本地 pin、双向认证、transcript 绑定、PFS），实现前单独评审。不得回退到 `network_secret` 或 access card 凭据。

### 18.3 协商认证与密钥派生（2 消息 / 1 RTT）

- `E2eNegotiateRequest` 增加/调整为：
  - `initiator_ephemeral_pub`（32B X25519，临时）；
  - `initiator_identity_pub`（32B Ed25519 公钥，用于本地 trust store 校验）；
  - `initiator_nonce`、`e2e_required`、`session_id`、`generation`、`algorithm_prefs`；
  - `initiator_sig = Ed25519.Sign(initiator_identity_priv, "talen-e2e-req-v2" || transcript_prefix)`。
- `E2eNegotiateResponse`：
  - `responder_ephemeral_pub`、`responder_identity_pub`、`responder_nonce`、`e2e_required`、`selected_algorithm`、`session_id` 回显；
  - `responder_sig = Ed25519.Sign(responder_identity_priv, "talen-e2e-resp-v2" || full_transcript)`。
- **transcript 固定编码**（长度前缀+域分隔）：`"talen-e2e-v1"`、`network_name`、`initiator_peer_id`、`responder_peer_id`、双方 identity pubkey、双方临时 X25519 公钥、双方 nonce、`session_id`、`generation`、双方 `e2e_required`、算法偏好列表、所选 `algorithm`。请求签名覆盖 `transcript_prefix`（含除 responder 字段外的全部字段）；应答签名覆盖 `full_transcript`；角色标签与字段顺序固定防反射/歧义。
- **认证流程**：
  1. 应答方收到请求：先按本地 trust store（strict/TOFU）核对 `initiator_identity_pub` 与 peer 的绑定；验 `initiator_sig`；二者任一失败立即丢弃（**不生成临时密钥/不派生/不改会话状态**）；校验 generation/session_id/replay 与声明策略；选择算法（§16.1 交集）、生成 responder 临时 X25519/nonce，签响应。
  2. 发起方收到应答：核对 `responder_identity_pub` 与本地 trust store；验 `responder_sig` 覆盖完整 transcript（含所选算法、双方公钥/nonce）；校验回显字段；全部通过后才派生密钥并安装 Active。
  3. 任何签名/信任/transcript/算法校验失败 → fail-closed（不建会话、不更改 Active/Previous、不回退 legacy/不回落 network_secret）。
- **密钥派生不变**：
  ```text
  shared = X25519(local_ephemeral_priv, peer_ephemeral_pub)  # 拒绝全零/低阶点
  transcript_hash = SHA-256(full_transcript)
  root_key = HKDF-Expand(HKDF-Extract(salt=transcript_hash, ikm=shared), "talen-e2e-session-v1", 32)
  ```
  身份签名只做认证，不参与 `root_key` 计算；Ed25519 身份私钥泄露也不会直接解出历史会话（依赖临时 X25519 私钥已清理，保持 PFS）。
- **防重放/竞态**：沿用 §15.1-E 的 `generation == active+1`（或首建）与 `session_id` 未使用缓存、nonce 新鲜性、in-flight/速率限制；重放旧签名请求不会覆盖 Active（旧 generation/session_id 被拒）；无效请求在验签阶段被拒，不能触发 X25519/密钥派生 DoS；并发 tie-break 规则保持（§13.3）。
- **明确禁止**：在 transcript/proof/密钥派生中引入 `network_secret`、`secret_digest`、access card `card_secret/card_id` 或 `auth_key = HMAC(network_secret)`；禁止 E2E 读取卡库或要求 `require_card=true` 才能工作。

### 18.4 信任生命周期与安全边界

- **身份轮换/撤销**：
  - 身份私钥轮换后公钥变化；对端 pin 不匹配即 fail-closed，必须由对端显式更新/重新确认本地 pin（TOFU 模式下拒绝自动替换已 pin key，需人工清除/更新并告警）；
  - 本地删除某 peer 的信任条目 = 本节点单方面不再接受其 E2E 会话（拒绝协商/丢弃其 E2E 数据，需重新 pin）；完全本地操作，无中心撤销列表；
  - 与 access card 无关：发卡/撤卡不会自动增删 E2E 信任；若因卡撤销导致连接断开，则随 peer 移除清理 E2E 会话。
- **针对持有 `network_secret` 攻击者的保证**：
  - 被动：无法解 E2E payload/无法取得临时 X25519 私钥；
  - 主动：无对端身份私钥无法伪造 request/response 签名，改任何 transcript 字段导致验签失败；无法 MITM 替换端点公钥（strict 下 pin 不匹配；TOFU 下仅在首次未 pin 时可被利用，§18.2）；
  - 重放：generation/session_id/nonce 约束拒绝；
  - 仍可做：DoS/丢包/篡改路由与头（被内层 meta/AEAD 校验丢弃或导致丢包）、观察元数据；不能保证可用性。
- **与其它功能边界**：
  - E2E 与 access card 独立开关、独立配置、独立存储、独立失败处理；不共享密钥材料；
  - 身份密钥文件/私钥权限保护，临时私钥与 `root_key` 用后 `zeroize`；`Debug`/日志不输出私钥、`root_key`、签名内存细节；
  - E2E 不替代 `network_secret` 基础准入，也不改变 legacy 行为；`require_e2e` 声明节点与旧节点/未信任节点间仍按 fail-closed 阻断。

### 18.5 配置示例（替代 §17 相关项）

```toml
[e2e]
require = false
algorithms = ["aes-256-gcm", "aes-128-gcm"]
# E2E 专用长期身份密钥（独立于 access card；首次启动自动生成，权限保护）
identity_key_file = "e2e/e2e_identity.key"
# strict=仅接受已 pin 公钥（推荐，防 network_secret 主动 MITM）；tofu=首次记录并钉住（首次接触风险，显式 opt-in）
trust_policy = "strict"
# 本地信任库（独立于卡库）；可由 CLI/本地管理面维护
trusted_peers_file = "e2e/trusted_peers.json"
```

CLI 能力建议：`e2e identity show`（输出公钥指纹）、`e2e trust add <peer_id> <pubkey_or_fingerprint>`、`e2e trust remove <peer_id>`、`e2e trust list`；导入/核对指纹走本地或带外通道，不依赖 access card 命令。

### 18.6 验收与测试增补（v8）

- **持 `network_secret` 攻击者模拟**：正确 `network_secret` 下解密控制面、伪造 RPC/header/路由、注入/篡改/重放协商报文（替换临时公钥、身份公钥、算法、声明、generation）→ 验签/信任校验失败、不改变 Active、不回落 legacy；
- **MITM**：无对端身份私钥的恶意中继无法冒充任一端完成协商；透明转发真实协商成功且中继无法解载荷；TOFU 首次接触 MITM 风险测试（按文档行为告警/可被显式关闭）；
- **信任策略**：strict 未 pin 拒、pin 不匹配拒、身份轮换需重新 pin；TOFU 首次记录、后续不匹配拒且不自动覆盖；删除信任后立即拒绝新协商/丢弃 E2E 数据；
- **解耦验证**：完全禁用/删除 access card 相关配置后 E2E 正常工作（无卡库读取、无 require_card 依赖）；仅开 access card 时 E2E 行为不变；发卡/撤销不影响 E2E 信任库；E2E 身份密钥不写入卡库；
- **协议/密钥**：transcript 固定向量覆盖身份公钥/nonce/generation/算法/声明；请求/应答域分离防反射；`generation` 单调与 `session_id` 去重防重放；低阶点/全零共享拒绝；签名失败不触发 X25519 派生（CPU DoS 测试）；
- **PFS/密钥清理**：身份私钥泄露不导致历史会话可解；`Debug`/日志无身份私钥/临时私钥/root_key；
- **回归**：§9/§13.6/§15.3/§16.5 适配 v8 后通过（§17 卡绑定用例全部删除/替换为上述用例）。
- **实施顺序**：v8 身份/信任/签名协商改动先于 E2E 数据面落地（P2）：新增依赖评估（Ed25519 或 x25519 等价方案）、身份密钥存储与 CLI、trust store、`E2eNegotiate*` proto/transcript/签名校验、协商状态机、攻击者与解耦测试；§15/§16 的收口/热路径/性能项随后并行。

---

## 19. v9 不持久化方案（2026-12-19）：临时会话密钥 + 可选 SAS，不落盘身份

> **⚠ 已废弃（v10）**：本节"身份零持久化"与"防持 `network_secret` 的主动 MITM + 双向归属认证"在密码学上互斥（论证见 §20.0），v9 默认模式不防主动 MITM、SAS 模式又违背全自动要求，均不满足需求。最终方案见 §20：持久节点身份 + 自动信任锚。**不得按本节实现**，本节仅保留作历史记录。

> **硬约束**：节点不生成/不保存长期身份密钥，不建本地信任库；每次启动或每次会话重新生成临时密钥。`require_e2e` 与 access card 继续完全解耦。本节与 §7/§13/§17/§18 冲突处均以本节为准。
>
> **明确边界**：不持久化身份意味着**无法自动防持有 `network_secret` 的攻击者主动拦截/改写协商做 MITM**（对端无法判断新公钥/临时会话是否真的属于 A）。本方案默认保证：防被动窃听（含持有 `network_secret` 的旁观成员）、防无密钥攻击者、防诚实但好奇的中继、防重放/乱序/反射/降级；若还要防主动 MITM，只能启用 §19.2 的每会话带外 SAS 校验（无需持久化，但需要人工操作）。两者不可兼得：不持久化 + 自动互通 + 主动 MITM 防护无法同时成立。

### 19.1 默认模式（无持久化、全自动）

- **密钥**：每个节点在需要时生成临时 X25519 密钥对（启动/协商时新生成，仅驻留内存，用后 `zeroize`）；不生成 Ed25519 身份密钥，不写任何身份/信任文件；重启后重新生成、重新协商，旧会话自动废弃。
- **协商认证**：
  - 保留临时 ECDH + transcript 的 HMAC proof 作为**基础防篡改/防未授权注入与防误协商**（`auth_key` 可用 `network_secret` 派生并域分离；明确其**不是**抗 `network_secret` 主动 MITM 的端点身份认证）；
  - `E2eNegotiateRequest/Response` 仅含临时 X25519 公钥、双方 nonce、`session_id`、`generation`、`e2e_required`、算法偏好/所选算法、HMAC proof；**移除 identity_pub/signature/credential/card_ref 等字段及 trust store 依赖**；
  - transcript 固定编码包含上述全部字段 + 双方 peer_id + `network_name`，请求/应答域标签不同；保留 §15.1-E 的 `generation` 单调约束、`session_id` 去重与 fresh nonce 防重放；`SecureDatagramSession` 的 root_key 仍由 `shared = X25519(临时私钥, 对端临时公钥)` + `SHA256(full_transcript)` 经 HKDF 派生，保持会话级 PFS；
  - 无临时密钥/协商失败/格式错 → fail-closed，不回落 legacy。
- **威胁保证（默认模式）**：
  - 持有 `network_secret` 的**被动观察者/普通成员**：无法由协商报文与密文算出临时 ECDH 共享密钥，无法解密 E2E 载荷；
  - **诚实但好奇的中继**：只见路由头/密文/大小/时序，无法解密；
  - **无 `network_secret` 的攻击者**：无法伪造协商 proof/替换会话；
  - **持有 `network_secret` 的主动 MITM/恶意中继**：可以拦截并替换两端协商、建立 A↔攻击者↔B 两段会话并解密/篡改数据；本模式**不防**，需要 §19.2 或持久化身份；
  - 元数据/DoS/legacy 未声明流量：不在防护范围（沿用 §7.2/§18.4）。
- **性能**：比 v8 更轻，无需签名/身份存储/信任库；每会话仅一次 X25519 + HKDF；数据面仍为单层 AEAD；高 pps 优化按 §16.2。

### 19.2 可选：每会话 SAS 带外校验（不持久化也能防主动 MITM）

若仍需防持有 `network_secret` 的主动 MITM 且坚持不落盘身份，给端点增加每会话短认证串：

- 双方完成 §19.1 的 request/response 后，各自计算
  `sas = human_readable(SHA-256("talen-e2e-sas-v1" || full_transcript) 的前若干字节)`（例如 6 位十进制或 4 个词）；
- 双方管理面/CLI/UI 显示同一 SAS（包含对端 peer_id/节点名，防误比）；操作者通过**独立于当前网络路径的可信渠道**（当面、电话/视频、二维码、带外管理通道）核对一致并确认；
- 确认前会话保持 `Pending`，不发送/接收受保护 Data；确认匹配后激活；不匹配/超时/拒绝 → 清空临时状态并 fail-closed；每次重启/重协商都会生成新 SAS，需要重新确认；
- 不保存任何验证结果到磁盘（符合不持久化约束）；可配置 `[e2e] require_sas = true|false`（默认 `false`，即默认不防主动 MITM；`true` 时未确认不放行）；
- 安全性质：主动 MITM 会导致两端看到的 transcript 不同 → SAS 不同，带外核对即可发现并拒绝；SAS 不泄露会话密钥；代价是每次新会话需要人工确认，失去全自动化。

### 19.3 配置（v9）

```toml
[e2e]
require = false
algorithms = ["aes-256-gcm", "aes-128-gcm"]
# true: 每会话必须通过 SAS 带外核对后才收发受保护 Data（不落盘，重启重新确认）
require_sas = false
# 不再有 identity_key_file / identity_pub / trust_policy / trusted_peers / card 任何配置
```

### 19.4 验收与测试（v9）

- **不落盘验证**：启用/运行/重启 `require_e2e` 后不产生身份密钥文件、信任库文件或任何长期密钥状态；临时私钥仅内存并 `zeroize`；
- **被动攻击者**：持 `network_secret` 的旁观/普通成员记录协商与数据流 → 无法解密/无法伪造会话密钥（ECDH 临时私钥不可得）；诚实中继同样不可解；
- **主动 MITM（默认模式）**：文档与测试明确其可成功（用于确认威胁边界，不作为防护通过项）；
- **SAS 模式**：两端 SAS 一致且确认后通信成功；中间人替换协商导致两端 SAS 不同，任一端核对拒绝 → 不激活、fail-closed；重启/重协商生成新 SAS 需重确认；确认状态不写盘；
- **原有项**：重放/generation/乱序/反射/算法降级/低阶点/无共享密钥值、batch/锁预算/队列/压缩阈值（§15/§16）全部回归；
- **解耦**：完全禁用/删除 access card 仍正常工作；E2E 不读取卡库、不使用卡密/卡 ID。

### 19.5 实施顺序

- P2：按 §19.1 移除 v7/v8 的卡绑定与持久身份代码/字段/依赖，恢复临时 ECDH + transcript HMAC proof 协商；`generation`/`session_id` 防重放、算法协商（§16.1）；如需 `require_sas` 同步实现 Pending/SAS 流程与 CLI 显示；
- P2/P3：§15/§16 的收口、attached/豁免、热路径缓存/batch/队列/压缩/rekey；
- 明确不做：长期身份密钥持久化、trust store、access card 绑定认证。

---

## 20. v10 方案：持久节点身份 + 自动信任锚（2026-12-19，已被 §21 取代）

> **⚠ 已废弃（v11）**：本节 per-peer pin 模型把"身份 = 固定密钥值"，导致换钥即断连、需重新分发指纹，与"新增/重启/重装/换钥全程无感、零人工"的全局诉求冲突。修正方案见 §21（身份与密钥解耦）。**不得按本节实现**。§20.0 的不可能性论证继续有效，§21 据此把持久根锚收敛到部署侧一处。

> **定案原则：保目标、改手段。** 需求 1（持 `network_secret` 的主动 MITM 防护、来源真实性）与需求 2（双向归属认证）是本方案的**目标**，必须 100% 满足；需求 5（身份零持久化）是**手段约束**，与目标在密码学上互斥（§20.0），只能调整。v10 满足需求 1/2/3/4/6/7/8 全部条目；需求 5 保留"自动生成、零运维、无明文密钥文件、可自动轮换"全部实质诉求，仅放弃与目标互斥的"每次重启密钥必然重新生成、全局无任何持久状态"（逐条映射见 §20.1）。§18 方向被本节采纳并以本节细节为准；§19 废弃。**与 §7.1/§7.2/§13.1/§13.3/§17/§18/§19 冲突处一律以本节为准。**

### 20.0 为什么必须改需求 5（不可能性论证）

认证的本质 = 把握手中的对端声明与**本地已持有的预期值**比对。若身份每次重启重新生成（需求 5）、本地无任何持久状态（需求 5）、无带外核对（需求 6）、无中心求证（需求 3），则 B 侧不存在任何攻击者无法伪造的预期值：

```text
M（持 network_secret，位于 A→B 路径或劫持路由/伪造控制面）：
  1) 拦截 A→B 协商，以自己的临时身份自称 B，与 A 建立会话 S1
  2) 以自己另一临时身份自称 A，与 B 建立会话 S2
  3) 双向转发并解密/篡改全部数据
B 的判定依据 = ∅ 本地状态 + M 生成的 transcript
           ⇒ 与真 A 情形信息论不可区分（区分优势 = 0）
```

即使把每次启动的公钥洪泛到全网，`network_secret` 持有者可伪造同样的洪泛；且重启后公钥变化、对端无旧值可比，连"密钥被替换"都无法识别。**结论：需求 1/2 成立 ⟺ 存在持久信任锚（A 侧持久身份密钥、或对端侧持久记录、或每次人工/中心核对）。** 需求 5+6 排除了后两者，只剩"持久身份密钥"；故需求 5 的"不持久"必须让步，其余全部保留。

### 20.1 需求 5 逐条保留映射

| 需求 5 表述 | v10 实现 | 满足 |
|---|---|---|
| 启动时自动生成身份密钥 | **首次**启动生成（镜像/克隆部署无内置密钥、无克隆冲突），之后自动加载 | ✅ |
| 无身份密钥文件 | Windows DPAPI 托管（`CryptProtectData`，CurrentUser），磁盘无明文密钥文件；DPAPI 不可用时退化 ACL 文件并告警 | ✅（尽力项） |
| 无信任库/持久状态（管理面） | 信任锚**零人工托管**：对端指纹随部署配置自动注入（与 `network_secret` 同渠道）或 `tofu` 自动钉住；无任何人工维护 | ✅ 管理面零人工；但锚本身必须持久存在（"验证"的定义要求，无法消除） |
| 下次重启重新生成 | **唯一互斥点** → 改为**自动身份轮换**（`identity_rotation_days`，到期自动生成新身份并凭旧身份移交证明自动更新对端 pin，§20.2），保留"密钥会更新"实质 | ❌ 与需求 1/2 互斥（§20.0） |

### 20.2 身份密钥与信任锚

- 每节点一对 **X25519 静态 E2E 身份密钥**（仅用于 E2E）：
  - 首次启动生成并 DPAPI 托管持久保存（`identity_key_file` 路径仅是密文容器）；不从 `network_secret` 派生，不读写 access card，不用于接入握手/legacy；私钥永不输出/不落日志，内存 `zeroize`；
  - 选型理由：X25519 静态身份 + 静态-静态 DH 派生 `auth_key`（Noise-KK 等价认证语义），零新增身份依赖（`x25519-dalek`/`hmac`/`sha2` 已在树内，`hkdf` 本方案新增）；Ed25519 签名留作后续扩展。
- **身份指纹**：`fingerprint = SHA-256(identity_pub)`（hex）；CLI `e2e identity show`。
- **信任库**：`trusted_peers: peer_id -> fingerprint`（独立于卡库）：
  - `strict`（默认）：仅接受 pin 匹配的对端；未 pin/不匹配/身份缺失 → fail-closed；
  - `tofu`（显式 opt-in）：首触记录并钉住 + 告警日志/指标；之后不匹配 fail-closed；禁止自动替换已 pin key。
- **信任锚建立（一次性、全自动，运行期零人工）**：
  1. 部署配置自动注入指纹（推荐）：与 `network_secret` 同一配置下发渠道，零人工、零带外操作、无首触窗口；
  2. `e2e trust add <peer_id> <fingerprint>`：本地 CLI 一次添加（运维初始化用）；
  3. `tofu` 自动钉住：接受首触 MITM 窗口，仅显式 opt-in。
- **自动身份轮换（替代"重启重生成"的实质诉求）**：`identity_rotation_days`（默认 0=不轮换）到期自动生成新身份密钥，并出具**移交证明** `rotate_proof = HMAC-SHA256(auth_key_old, "talen-e2e-rotate-v1" || fingerprint(new_pub) || rotation_counter)`；对端用已 pin 的旧身份验证后原子更新 pin（`rotation_counter` 严格递增，拒绝回滚重放旧移交证明），旧身份进入 `identity_grace_sec` 宽限后销毁。全程无人工、无中心、不中断会话（新旧密钥宽限并存，会话 rekey 时切换）。

### 20.3 协商协议（2 消息 / 1 RTT）

- **认证密钥**（**替代** §13.3 的 `network_secret` 派生 `auth_key`——那个来源防不住目标威胁，作废）：
  ```text
  auth_shared = X25519(local_identity_priv, peer_identity_pub)   # 拒绝全零共享值
  auth_key    = HKDF-SHA256(ikm = auth_shared,
                            salt = "talen-e2e-auth-salt-v1",
                            info = "talen-e2e-auth-v1", len = 32B)
  ```
- `E2eNegotiateRequest`：`initiator_identity_pub`(32B)、`initiator_ephemeral_pub`(32B)、`initiator_nonce`、`session_id`、`generation`、`e2e_required`、`algorithm_prefs`、`initiator_proof = HMAC-SHA256(auth_key, "talen-e2e-req-v2" || transcript_prefix)`。
- `E2eNegotiateResponse`：`responder_identity_pub`、`responder_ephemeral_pub`、`responder_nonce`、`selected_algorithm`、`session_id` 回显、`responder_proof = HMAC-SHA256(auth_key, "talen-e2e-resp-v2" || full_transcript)`。
- **transcript 固定编码**（长度前缀、域分隔）：`"talen-e2e-v1"`、`network_name`、双方 `peer_id`、**双方身份公钥**、双方临时公钥、双方 nonce、`session_id`、`generation`、双方 `e2e_required`、算法偏好列表、所选 `algorithm`（§13.3"不含身份密钥字段"条款废止）。
- **校验顺序（fail-closed，防 CPU DoS）**：格式/长度 → RPC 来源校验（§13.3 不变：header `from_peer_id` 与 `RpcPacket.from_peer`、路由/邻接一致）→ **身份公钥与本地 pin 绑定校验** → proof 常量时间验证 → `generation`/`session_id`/nonce 重放校验（§15.1-E）→ 算法交集（§16.1）→ 才生成本端临时 X25519 并派生会话密钥。任一失败：丢弃 + 计数，不建会话、不改 Active/Previous、不回落 legacy。
- **会话密钥派生**（不变，§13.2）：`shared = X25519(ephemeral)` + `transcript_hash` → `root_key` → `SecureDatagramSession`。身份 DH 只派生 `auth_key`、不进会话密钥 → 身份私钥事后泄露不能解历史会话（PFS）。
- **降级防护**：双方 `e2e_required`、算法偏好与所选算法、`generation` 全部进 transcript 并被 proof 覆盖。
- 并发发起 tie-break、来源校验、对端声明学习、`must_e2e`、封装格式、内层前缀、方向映射均按 §13.2–§13.5、§16.1 不变。

### 20.4 威胁模型（v10 生效，覆盖 §7.1/§7.2 对应行）

- **strict（默认）**：持 `network_secret` 的攻击者**无法冒充**任一端——无身份私钥算不出 `auth_key`，替换身份公钥即 pin 不匹配，改 transcript 任一字段即 proof 失败；无法重放/降级/反射/换钥注入。
- **tofu**：首触窗口可被 MITM（等价 SSH/WireGuard 首次使用信任）；仅显式 opt-in，产生告警与指标，提供指纹核对/更新 pin 路径。
- **PFS 与身份泄露影响**：会话密钥只依赖临时 X25519；身份密钥事后泄露不解历史会话；唯一影响是**未来**会话可被冒充 → 发现后立即轮换身份（§20.2）并自动重新分发 pin。
- 仍豁免（沿用 §7.2）：元数据（PeerManagerHeader/大小/时序）、DoS/可用性、legacy 与未声明流量、控制面 network-key 加密、端点自身被攻破。
- **`network_secret` 职责**：仅基础准入/legacy/控制面；永不进入 E2E 认证与密钥派生（§13.1 中"auth_key 域分离派生来源"条款废止）。

### 20.5 配置（叠加 §16.4；替代 §18.5/§19.3）

```toml
[e2e]
require = false
algorithms = ["aes-256-gcm", "aes-128-gcm"]
# 首次启动生成，DPAPI 托管；路径仅为密文容器
identity_key_file = "e2e/e2e_identity.key"
# 自动身份轮换周期（天）；0=不轮换
identity_rotation_days = 0
identity_grace_sec = 86400
# strict=仅接受已 pin 对端（默认，防 network_secret 主动 MITM）；tofu=首触自动钉住（显式 opt-in）
trust_policy = "strict"
# peer_id -> 身份指纹（SHA-256 hex）；部署配置自动注入
trusted_peers = { }
```

CLI：`e2e identity show`、`e2e trust add|remove|list`、`e2e rotate`。不再有 `require_sas`、`credential_ref`、卡相关任何配置。

### 20.6 验收与测试（v10，替代 §19.4）

- **持 `network_secret` 攻击者模拟**：解密控制面后注入/篡改/替换身份公钥、临时公钥、算法、`e2e_required`，或重放旧协商 → pin 不匹配或 proof 失败；不建会话、不改 Active、不回落 legacy；
- **MITM 拒绝**：恶意中继以自身身份冒充对端 → pin 不匹配即拒；透明转发下真实协商成功且中继无法解出任何载荷；
- **pin/轮换**：strict 未 pin 拒、不匹配拒；身份轮换移交证明验证通过才更新 pin、`rotation_counter` 回滚重放被拒、宽限期后旧身份拒；tofu 首触钉住 + 告警、不自动换钥、后续不匹配拒；`trust remove` 立即失效该对端会话并拒绝新协商；
- **PFS/密钥清理**：记录全部协商与数据后窃取身份密钥容器 → 历史会话不可解；日志/`Debug` 无私钥、`auth_key`、`root_key`；DPAPI 容器无私钥明文；
- **解耦**：完全禁用/删除 access card 后 E2E 正常；发卡/撤销不影响 E2E；
- **回归**：§9/§13.6/§15.3/§16.5 全部适配 v10（transcript 增身份公钥，固定测试向量更新；§17 卡绑定与 §19 SAS 用例删除）。

### 20.7 实施顺序

- P2：身份生成/DPAPI 托管 + trust store + CLI → `E2eNegotiate*` proto（transcript 增身份公钥）与协商状态机（§20.3 校验顺序）→ 攻击者/MITM/pin/轮换/解耦测试；
- P2/P3：§15/§16 的收口、attached/豁免、热路径缓存/batch/队列/压缩/rekey；
- 明确不做：每会话 SAS、access card 绑定认证、`network_secret` 派生认证密钥、中心 CA/全局公钥目录。

---

## 21. v11 定案：身份与密钥解耦——网络级根锚 + 每启动临时身份密钥（2026-12-19）

> **全局诉求对齐**：需求的全局语义是"安全即组网"——节点**新增、重启、重装、换钥全程无感、零人工、零事后修复**，同时安全必须真实成立（持 `network_secret` 者无法冒充/MITM）。v10（§20）的 per-peer pin 模型把"身份 = 固定密钥值"，换钥即断连、需人工重发指纹，违背该语义，废弃。v11 **把"身份"与"密钥"解耦**：
> - **身份** = 网络级根锚签发的成员资格声明（绑定 `peer_id`，与任何密钥值无关）；
> - **密钥** = 每次启动自动生成的临时证明材料，随用随换、换钥零影响（需求 5 字面达成）。
>
> §20.0 不可能性论证继续有效：持久信任根无法消除；v11 将其**收敛为部署侧一处**（网络根 + 节点注册身份，随部署配置下发，与 `network_secret` 同渠道同生命周期），节点本地不留任何信任状态。**与 §20 冲突处以本节为准。**

### 21.1 三层身份结构

> **术语说明**："注册凭据/注册身份"是本方案的打包叫法，对应标准 PKI 的**设备证书 + 注册私钥（enrollment cert/key pair）**；机制即"离线 CA 签发设备证书"，与 SSH host certificate、TLS 双向证书、802.1X 设备证书同类，非新造机制。**与项目中已删除的 credential 准入体系（§17 背景）无关，不复用其任何代码/概念。** 信任锚选型三选一的取舍：两两 PSK（O(n²) 管理）、对端公钥 pin（SSH known_hosts 模式，换钥需重 pin，已废弃的 §20）、CA 签发证书（本节，换钥无感、新增零 touch）。

| 层 | 生成时机 | 保存位置 | 作用 |
|---|---|---|---|
| ① 网络根（根密钥对，离线 CA） | 网络部署时一次（部署工具生成） | 部署侧离线保管；**根公钥指纹**随配置下发全网 | 全网唯一信任锚，O(1) 管理 |
| ② 节点注册身份：`K_enroll` + `Cert(peer_id, K_enroll_pub, validity)` | 节点创建时一次（部署工具签发） | 节点配置（与 `network_secret` 同性质的秘密） | 成员资格声明：根签的"我是 peer_id" |
| ③ 每启动身份密钥 `K_boot`（X25519） | **每次启动自动生成** | 仅内存，重启即弃（需求 5） | 本次运行的身份证明材料 |

- 背书：`endorse = Sign(K_enroll, "talen-e2e-boot-v1" || boot_pub || not_after)`，把本次启动密钥挂到注册身份上；`not_after` 短时效（如 24h），到期/换钥自动重签，无人工。
- 证书用自定义紧凑编码即可（`version || peer_id || enroll_pub || validity || Sign_root(...)`），不必引入 X.509。
- 持久物只有 ①②（部署配置侧，与 `network_secret` 同级）；节点本地**无身份密钥文件、无信任库**（需求 5 实质达成）。

### 21.2 协商认证（§20.3 流程不变，仅替换身份校验步骤）

- 请求/应答携带：`cert`、`boot_pub`、`endorse`、临时 X25519 公钥、nonce 及 proof；
- 对端校验顺序（全本地、fail-closed、防 CPU DoS）：格式 → RPC 来源（§13.3）→ **①`Cert` 验根签名 + `Cert.peer_id` 与声明对端一致 + 有效期 ②`endorse` 验签（用 `K_enroll_pub`）+ 时效 ③`boot_pub` 对 transcript 的 proof** → 临时 DH/`generation`/`session_id`/nonce 防重放（§15.1-E）→ 算法交集（§16.1）→ 才派生会话密钥；
- 会话密钥派生不变（§13.2）：临时 X25519 + `transcript_hash` → `root_key`；`cert`/`boot_pub`/`endorse` 全部进 transcript 被 proof 覆盖，防换证/降级/反射；
- 防 MITM：攻击者持 `network_secret` 但无对端 `K_enroll`，无法出具链证明或对端 `boot_pub` 背书；替换/伪造任何证书、背书、公钥字段 → 验链/验签失败。

### 21.3 生命周期（全局语义：全程无感）

| 事件 | 行为 | 人工 |
|---|---|---|
| 新增节点 | 部署下发 [根指纹 + 注册身份] → 全网立即可信（对端只验链，无任何对端配置变更） | 0（部署流水线自动） |
| 启动/重启 | 自动生成新 `K_boot` → 自动背书 → 组网 → 自动协商 | 0 |
| 重装/换机 | 重新下发注册身份 → 无感 | 0 |
| 换钥/删除本地一切密钥状态 | 重新生成 `K_boot` → **零影响**（身份在证书里，不在钥匙里） | 0 |
| 注册身份轮换 | 部署侧重签 `Cert`（或有效期自然轮换） | 部署侧 |
| 克隆镜像共用同一注册身份 | ⚠️ 唯一注意：两台机同注册身份即可互相冒充（与克隆 `network_secret` 同性质），部署上避免 | — |

### 21.4 需求对照（8 条全落位）

| # | 需求 | v11 |
|---|---|---|
| 1 | 防持 `network_secret` 主动 MITM/冒充/重放/篡改 | ✅ 链式认证，攻击者无对端注册身份即无法冒充 |
| 2 | 双向归属认证 | ✅ 双向验证 `Cert.peer_id` 绑定 + 背书 + proof |
| 3 | 无中心、单方声明 fail-closed | ✅ 根仅部署/签发时使用（可离线）；运行期验证全本地，无运行期中心、无全网协调 |
| 4 | 与 access card 解耦 | ✅ 零参与 |
| 5 | 身份密钥启动生成、不保存、重启重新生成 | ✅ `K_boot` 每启动生成、不落盘、重启即弃；持久的只是部署配置里的注册凭据（与 `network_secret` 同级，非身份密钥文件/信任库） |
| 6 | 全自动、无 SAS/指纹核对 | ✅ 运行期零人工；新增/换钥/重启全程无感 |
| 7 | 加法兼容、fail-closed | ✅ 全部沿用 §13–§16 |
| 8 | 性能 | ✅ 链验证/背书仅在协商与换钥时；数据面单层 AEAD（§16.2） |

### 21.5 配置（替代 §20.5）

```toml
[e2e]
require = false
algorithms = ["aes-256-gcm", "aes-128-gcm"]
# 网络根公钥指纹（部署下发，全网唯一信任锚）
root_fingerprint = "..."
# 本节点注册身份（部署下发，与 network_secret 同渠道）
enroll_cert = "..."
enroll_key = "..."      # 或独立文件/DPAPI 托管
```

无 `trust_policy`/`trusted_peers`/`require_sas`/卡相关任何配置。

### 21.6 验收与测试（v11，替代 §20.6 对应项）

- **换钥无感**：连续多次重启/删除本地全部密钥状态/手工强制重新生成 `K_boot` → 与所有对端会话自动恢复，零人工、零配置变更、零断连窗口（协商期内首包按 §16.2 队列缓冲）；
- **新增节点零 touch**：新节点拿到注册身份后立即与全网建立 E2E，任何对端无配置变更；
- **持 `network_secret` 攻击者**：无注册身份 → 冒充、伪造/篡改 `Cert`/`endorse`/公钥/`e2e_required`/算法、重放旧 `boot_pub` 背书或旧协商 → 全拒，不建会话、不回落 legacy；
- **归属绑定**：用 M 的合法注册身份向 B 自称 A → `Cert.peer_id` 不匹配即拒；克隆注册身份双机并发使用产生告警（可选）；
- **PFS/密钥清理**：记录流量后窃取注册私钥 → 历史会话不可解（临时 DH 已清理）；日志无私钥/`root_key`；
- **解耦**：无 access card 正常；其余回归沿用 §9/§13.6/§15.3/§16.5（transcript 增 `cert`/`boot_pub`/`endorse`，固定向量更新）。

### 21.7 实施顺序

- P2：部署侧签发工具（根生成 + 节点注册身份签发，一次性）→ 证书/背书校验接入协商状态机（替换 §20.2 pin 步骤）→ 换钥无感/零 touch/攻击者测试；
- P2/P3：其余同 §20.7（§15/§16 收口、热路径、队列、压缩、rekey）；
- 明确不做：per-peer pin/信任库、每会话 SAS、access card 绑定认证、`network_secret` 派生认证密钥、**运行期**中心服务（根锚仅部署侧、可离线）。

