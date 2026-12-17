# talen-native

Talen 内核的原生组合根：进程级 OS 资源、隧道与套接字后端、协议引擎、配置持久化。

- 不是应用入口。本 crate 声明的 `easytier-core` / `easytier-cli` 二进制属于上游工具，产品不构建它们。
- 由 `talen` 以 `talen_native` 导入名使用（见 `[lib] name`）。
- 来源：派生自 EasyTier 2.7.1（LGPL-3.0），保留原作者与许可，不设上游 remote。
- 策略、归属与变更记录见 [`../README.md`](../README.md)。
- 线协议、握手与加密语义冻结，以保证与官方节点互通。
