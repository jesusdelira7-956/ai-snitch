# AI-Snitch — Zorin OS / Linux Setup Guide

## 1. What's Included in This Cross-Platform Update
- **High-Contrast Dark / Light Mode Toggle:** `Sun` / `Moon` button in the Dashboard header, Settings, and Connection Guard popup, synced live across windows.
- **Config & MCP Shield Native Pickers:** `Browse File` and `Browse Folder` (`zenity` on Zorin/GNOME) with automatic **`+ Pin SHA-256`** for `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `mcp_config.json`, `mcp.json`, and `settings.json`.
- **Autonomous `Mode: Autopilot` + OS Process & Cloud IP Catalog:**
  - Recognizes Google LLC, Microsoft Azure, GitHub, Cloudflare, and Fastly IPs.
  - Path-verifies core Linux binaries (`systemd-resolved`, `NetworkManager`, `systemd-timesyncd`, `chronyd`, `antigravity`, verified browsers) as `Safe` for Autopilot while flagging optional telemetry (`whoopsie`, `apport`, `ubuntu-report`) and masquerading binaries in `/tmp/`, `/var/tmp/`, or `/dev/shm/`.
  - Grounded `qwen2.5:3b` Local LLM Advisor (`HTTP/1.0`, `30s` cold-load timeout) and `60s` prompt timeout with expired-prompt rule fallback.

---

## 2. Pull, Build, Test & Upgrade on Zorin OS (Terminal)

```bash
# 1. Clone the repository (or pull latest if already cloned)
git clone https://github.com/jesusdelira7-956/ai-snitch.git
cd ai-snitch

git pull origin main

# 2. Ensure zenity, nftables, and bubblewrap are installed
sudo apt-get update && sudo apt-get install -y zenity nftables bubblewrap

# 3. Build frontend + Rust release workspace & run tests
pnpm --dir apps/desktop install
pnpm --dir apps/desktop build
cargo test --workspace
cargo build --release --workspace
python3 tests/security-harness/run_security_suite.py

# 4. Install / upgrade systemd daemon + desktop launcher
sudo bash packaging/linux/install-linux.sh
sudo systemctl restart ai-snitchd.service
systemctl status ai-snitchd.service --no-pager
```

---

## 3. Auto-Start Headless Ollama (`127.0.0.1:11434`) (Optional Custom Model Directory)

```bash
sudo mkdir -p /etc/systemd/system/ollama.service.d
sudo tee /etc/systemd/system/ollama.service.d/override.conf >/dev/null <<'EOF'
[Service]
Environment="OLLAMA_HOST=127.0.0.1:11434"
# Optional: point to a custom model directory
Environment="OLLAMA_MODELS=/path/to/ollama-models"
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now ollama
curl -s http://127.0.0.1:11434/api/tags | head -c 300
```

Launch the UI (`ai-snitch-desktop &`) and enable **Launch AI-Snitch at login (Autostart)** in **Settings** (writes `~/.config/autostart/ai-snitch.desktop`).
