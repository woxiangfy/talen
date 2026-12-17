# talen-native

Native composition root of the Talen kernel: process-level OS resources, tunnel
and socket backends, protocol engines, and configuration persistence.

- Not an application entry point. The `easytier-core` / `easytier-cli` binaries
  declared in this crate are upstream tooling and are not built by the product.
- Consumed by `talen` under the `talen_native` import name (`[lib] name`).
- Provenance: derived from EasyTier 2.7.1 (LGPL-3.0). Authors and licences are
  retained; there is no upstream remote.
- Policy, ownership, and change log: [`../README.md`](../README.md).
- Wire protocol, handshake, and encryption semantics are frozen so the product
  stays interoperable with official nodes.
