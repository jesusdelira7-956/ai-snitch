# Changelog

All notable changes to **AI-Snitch** (Jesse In The Lab) are documented here.

## [0.2.0] - 2027-01-01
### Added
- **Linux `NETLINK_SOCK_DIAG` Fast-Path (`crates/os-linux/src/sock_diag.rs`):** Queries kernel socket diagnostics directly before falling back to `/proc/net/*`, reducing PID lookup race conditions on short-lived TCP/UDP sockets (including UDP `:443` QUIC).
- **eBPF `kprobe/udp_sendmsg` Hook (`crates/os-linux-ebpf/src/main.rs`):** Added `udp_sendmsg` kprobe skeleton alongside `tcp_sendmsg` for synchronous UDP socket attribution.
- **Windows 11 Binary Integrity / SHA-256 Pinning (`crates/os-windows/src/hash_cache.rs`):** Added `(exe_path, mtime) -> SHA-256` caching in `windows_live.rs` so replaced or trojanized binaries at the same path trigger `BinaryHashMismatch` re-review instead of inheriting `Forever` rules.
- **Rules UI `SHA-256` Pin Badge (`apps/desktop/src/App.tsx`):** Displays a `SHA-256` badge on rules pinned to a binary hash.
- **Connection Guard & Local LLM Advisor Hardening (`57fd013`):**
  - Unknown processes automatically disable/uncheck wildcard `(*)` and default to `Session`.
  - Hardened `SYSTEM_PROMPT` with `ALLOW`, `ALLOW_ONCE`, `REVIEW`, and `DENY` verdict tokens, automatic UI scope/wildcard clamping, and color-coded Advisor card borders.

## [0.1.0] - 2026-12-31
### Added
- Initial clean-room release of AI-Snitch (Linux `nftables` NFQUEUE + `inotify` + `bubblewrap`/Landlock, Windows 11 `iphlpapi`/ETW/AppContainer, Tauri v2 3D Frosted Glass UI, Local LLM Advisor on `127.0.0.1`, and `9/9` security harness).
