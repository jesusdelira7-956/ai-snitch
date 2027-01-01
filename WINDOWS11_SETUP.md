# AI-Snitch — Windows 11 Setup Guide

## 1. Prerequisites on Windows 11
- **Git** (`winget install Git.Git`)
- **Rust (MSVC toolchain)** (`winget install Rustlang.Rustup`) + **Visual Studio C++ Build Tools** (Desktop development with C++)
- **Node.js 22 + pnpm** (`winget install OpenJS.NodeJS.LTS` then `corepack enable`)
- **WebView2 Runtime** (pre-installed on Windows 11)

## 2. Clone, Build & Test (PowerShell)
```powershell
git clone https://github.com/jesusdelira7-956/ai-snitch.git
cd ai-snitch

pnpm --dir apps/desktop install
pnpm --dir apps/desktop build
cargo test --workspace
cargo build --release --workspace
```

## 3. Live Monitoring, Local LLM Autostart & Install
- **Live Windows 11 TCP Monitor:** `ai-snitchd.exe` captures outbound TCP flows via `iphlpapi` (`GetExtendedTcpTable` + `SetTcpEntry`) with parent-process (`Via`) attribution, Windows 11 Process & Cloud IP Catalog, and autonomous `Mode: Autopilot`.
- **Dark / Light Mode & File/Folder Pickers:** Toggle Dark/Light Mode from the header or popup, and use **Browse File** / **Browse Folder** in **Config & MCP Shield** for 1-click `+ Pin SHA-256`.
- **1-Click Rule Presets:** Use **+ Windows 11 Core Whitelist** and **+ Block Windows Bloat/Feeds** in the **Rules** tab.

```powershell
# Terminal 1: Start daemon in simulation mode (no Admin required)
.\target\release\ai-snitchd.exe --simulate

# Terminal 2: Launch 3D Frosted Glass UI
.\target\release\ai-snitch-desktop.exe
```

To install as a Windows Service (`AISnitchDaemon`) + login autostart + headless Ollama (`127.0.0.1:11434`, `C:\AI_Models\ollama`) (run in **Administrator PowerShell**):
```powershell
powershell -ExecutionPolicy Bypass -File packaging\windows\install-windows.ps1
```
