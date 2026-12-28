# TCP direct 实验室

## S1：同端口 listener + connect 并发 bind

脚本：`s1_same_port.py`（Python 3 标准库，无第三方依赖）。

```bash
# Windows / Linux 本机
python s1_same_port.py
# Linux 测试机（从仓库根目录）
ssh -i ~/.ssh/linux-cs root@10.10.13.8 'python3 -' < docs/lab/tcp-direct/s1_same_port.py
```

场景：

| 场景 | 内容 |
|---|---|
| A `self_connect` | 同端口 listener 占 P，同时从 P connect 本机 127.0.0.1:P，listener 能 accept |
| B `to_other_server` | listener 占 P，同时从 P connect 另一 server，再由第三方连 P 被 accept |
| C `simultaneous_open` | 两个 peer 各自监听 P 并同端口互拨（`127.0.0.2` / `127.0.0.3`），双向 connect 均成功且各自 listener 接受对方连接 |
| D `reuse_addr_off` | connect socket 不设 `SO_REUSEADDR` 时是否仍可绑定 P |
| E `sequential` | 释放后重新 bind |

实测结论（2026-12-28，Windows 本机 + Debian 13 `10.10.13.8`）：

- **Linux 与 Windows 均支持**同一本地端口同时保持 listener 与 `connect()`（`reuse_addr` + `reuse_port`），listener 仍能正常 `accept()`；同时打开场景双向均成功。
- Windows 上连接 socket 必须设置 `SO_REUSEADDR`（`reuse_addr = true`）；`reuse_port` 在 Windows 为 no-op（与 `native/src/tunnel/common.rs` 既有语义一致）。
- 同机同地址（`127.0.0.1`）两端互拨时 Linux 报 `EADDRNOTAVAIL`、Windows 报 `WSAEADDRINUSE (10048)`，属同机地址复用限制；使用不同本地地址（`127.0.0.2` / `127.0.0.3`）即成功，不影响跨主机同时打开。
- 结论：`docs/tcp-direct-design.md` §2.4 的“同时打开 + 监听兜底”主方案可行，无需分轮退化。

## 后续（Phase C，待做）

- 在 `docs/lab/inband-direct/` 增加 TCP 场景：cone NAT 只做入向 DNAT、sym NAT 按目的 IP 做 TCP SNAT；
- 三机真机复验步骤（参照 `docs/lab/inband-direct/README.md` 的 UDP 流程增补 TCP）。
