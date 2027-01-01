![Jesse In The Lab](apps/desktop/public/jesse-in-the-lab-banner.jpg)

# AI-Snitch — Local-First AI Application Firewall & Egress Shield

[![License: MIT](https://img.shields.io/badge/License-MIT-38bdf8.svg)](LICENSE)

Clean-room, local-first, cross-platform (**Linux + Windows 11**) AI application firewall and egress shield by **Jesse In The Lab**. Zero OpenSnitch/Little Snitch code, zero GPLv3 dependencies, and 0% cloud telemetry.

## Features
- **Cross-Platform Enforcement:**
  - **Linux:** `nftables` (`NFQUEUE` fail-open `bypass` default + optional Air-Gap fail-closed) + pure-Rust `AF_NETLINK` + `/proc` + `inotify` + `bubblewrap --clearenv` / Landlock (`ai-snitch-run`).
  - **Windows 11:** Tier 1 user-mode WFP + ETW (`Kernel-Process`, `Kernel-File`, `Kernel-Network`, `DNS-Client`) + `AppContainer` / `Job Object` + Named Pipe IPC (`\\.\pipe\ai-snitch-daemon`).
- **Parent-Process ("Via") Attribution:** Collapses shell intermediaries (`cursor via curl`, `node.exe via powershell.exe`).
- **File-to-Network Taint & Upload-Spike Correlation:** Auto-blocks & alerts when a lineage reads `~/.ssh`, `~/.gnupg`, `.env`, or Windows Credential Manager before opening an external socket, or spikes `> 50 MB / 30s`.
- **Covert Channel & Supply-Chain Defenses:** High-entropy DNS tunneling detector, local domain/CIDR blocklists, and **Config & MCP Shield** (`mcp_config.json`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`) with SHA-256 pinning + prompt-injection/hidden-Unicode scanning.
- **Local-First Advisor (`127.0.0.1`):** `< 5 ms` deterministic risk classifier (`SAFE` / `REVIEW` / `CAUTION`) with OS Process & Cloud IP Catalog, autonomous `Mode: Autopilot`, `"Are you sure?"` challenge gate, and optional on-demand local LLM (`Ollama :11434`, `Lemonade :8000`, `llama.cpp :8080`).
- **3D Frosted Glass UI:** Tauri v2 + React 19 + Tailwind CSS v4 dashboard with **Dark / Light Mode** toggle, native **Browse File / Browse Folder** `+ Pin SHA-256`, Connection Guard popup, Kill Switch (`Pause Firewall`), 1-click OS rule presets, System Tray, and login autostart.

## Build & Run

```bash
# 1. Build frontend & Rust workspace
pnpm --dir apps/desktop install && pnpm --dir apps/desktop build
cargo test --workspace
cargo build --release --workspace

# 2. Run automated 9-check security test harness
python3 tests/security-harness/run_security_suite.py

# 3. Run daemon in unprivileged simulation mode
cargo run -p ai-snitchd -- --simulate --socket .tmp/ai-snitch.sock --db .tmp/ai-snitch.db
```

## Installers & Platform Guides
- **Linux / Zorin OS (`systemd` + desktop):** `sudo bash packaging/linux/install-linux.sh` — see [ZORIN_LINUX_SETUP.md](ZORIN_LINUX_SETUP.md)
- **Windows 11 (Service + autostart + Ollama):** `powershell -ExecutionPolicy Bypass -File packaging/windows/install-windows.ps1` — see [WINDOWS11_SETUP.md](WINDOWS11_SETUP.md)
