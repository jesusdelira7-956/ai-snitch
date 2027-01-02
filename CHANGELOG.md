# Changelog

All notable changes to **AI-Snitch** (Jesse In The Lab) are documented here.

## [0.2.2] - 2027-01-01
### Fixed
- **Settings Local LLM Form Reset & Lemonade `:13305` Preset (`apps/desktop/src/App.tsx`):** Prevented background `refreshAll()` polling from overwriting unsaved `127.0.0.1 Port` and `Model ID` edits, updated the `Lemonade` preset button to `:13305` (auto-selecting `Qwen3-8B-GGUF` to share GAIA's loaded model without VRAM swaps), highlighted the active port preset, and added a `Saved:` confirmation message.

## [0.2.1] - 2027-01-01
### Fixed
- **Canonical / Ubuntu & Distro Mirror IP Enrichment (`crates/advisor/src/windows_catalog.rs`):** Added Canonical (`91.189.88.0/21`, `185.125.188.0/22`, AS41231), Fastly (`199.232.0.0/16`), and Debian official mirror IP blocks, plus `EssentialAllow` recognition for verified APT/PackageKit binaries (`/usr/lib/apt/methods/*`, `/usr/libexec/packagekitd`).
- **Local LLM Prompt Leakage (`crates/advisor/src/local_llm.rs`):** Updated `SYSTEM_PROMPT` to forbid echoing `Sentence 1:` / `Final Word:` labels and added `clean_advisor_summary()` to strip leaked formatting labels and trailing verdict tokens before rendering in Connection Guard.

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
