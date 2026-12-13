# Talen kernel

Kernel crates of the Talen repository, originally EasyTier 2.7.1. They are
being absorbed into the product crate incrementally: the directories stay
separate packages for now, but they are owned and maintained here.

- `proto/` — package `talen-proto`, imported as `easytier_proto`: generated
  protobuf/RPC types and feature slices.
- `core/` — package `talen-core`, imported as `easytier_core`: portable
  configuration, routing, peers, packet plane, instance lifecycle.
- `native/` — package `talen-native`, imported as `easytier`: native composition
  root: OS resources, protocol engines, configuration persistence.

Policy:

- No upstream remote and no rebase. Changes are made here and recorded below.
- Wire protocol, handshake, and encryption semantics are frozen; the product
  must stay interoperable with official nodes.
- `talen` consumes only the public native API of `easytier`; it does not become
  the second owner of peer, route, instance, or connectivity state.
- Migration direction: product code moves up into `talen/src`; kernel code is
  trimmed and eventually merged into the product crate. Nothing moves back out.

## Change log

- 2026-12-13 — `ifcfg/win` migrated off `winapi`: `IN_ADDR` / `IN6_ADDR` /
  `SOCKADDR_*` / `NET_LUID_LH` and the netioapi calls now come from
  `windows 0.62`, and errors are returned as raw `u32` status codes for
  `format_win_error`. `winapi` is no longer a direct dependency of any crate
  here; it survives only transitively (`network-interface`, `quanta`,
  `parking_lot_core 0.8`).
- 2026-12-13 — Dropped the `wasm32-unknown-unknown` export path: wasm-pack
  metadata, the browser-only dependencies (`getrandom` js backends,
  `wasm-bindgen`, `rustls-pki-types` web, `uuid` js), and their only consumer
  `core/src/config/browser.rs`. The `wasm32-wasip1` guest path
  (`wasm-host-tunnel`) is unchanged.
- 2026-12-13 — Removed the `thunk-rs` build dependency (VC-LTL5 + YY-Thunks
  Windows 7 shim). The product targets Windows 10/11 only, so builds no longer
  need `VC_LTL` / `YY_THUNKS` or the download step in `native/build/main.rs`.
- 2026-12-11 — `core` builds `rlib` only. The `cdylib` artifact exists upstream
  for FFI/wasm bindings, which this repository does not build, and requesting
  both crate types trips a rustc ICE in rmeta encoding on
  `x86_64-pc-windows-gnu` (rustc 1.98.1).
- 2026-12-11 — `native/` link placeholders materialised: `README.md` and
  `README_CN.md` now describe the crate, `LICENSE` holds the full LGPL text, and
  the unused `assets` placeholder was removed. The upstream symlinks did not
  resolve on Windows.
- 2026-12-11 — Removed the upstream `homepage` / `repository` URLs from all
  three manifests; `authors`, `description`, and licences are kept for
  attribution.
- 2026-12-11 — Packages renamed to `talen-native`, `talen-core`, `talen-proto`;
  each crate keeps its import name (`easytier`, `easytier_core`,
  `easytier_proto`) via `[lib] name`, and workspace dependencies alias them, so
  no source file changed.
- 2026-12-11 — Directories renamed to `native/`, `core/`, `proto/`.
- 2026-12-11 — Moved from the repository root into `talen/kernel/` (first via
  `vendor/easytier/`); workspace members and path dependencies updated. No
  source changes.
- 2026-12-11 — `easytier-proto/build/main.rs` reuses a protoc unpacked under
  `<target>/tools/pbc` before downloading one, so offline builds keep working.
- 2026-12-11 — Pinned the three floating git dependencies to revisions:
  `service-manager` `branch = "main"` → `rev = 5eb28f7`, `thunk-rs` and
  `tokio-websockets` gained explicit `rev` values. Resolution no longer tracks
  a branch, so `--offline` builds resolve the same commits.
