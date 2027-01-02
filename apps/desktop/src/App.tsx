import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  Activity,
  AlertTriangle,
  FileText,
  FolderOpen,
  HelpCircle,
  Moon,
  Play,
  Settings,
  Shield,
  Sun,
  Trash2,
  X,
} from "lucide-react";
import { useTheme } from "./useTheme";
import type {
  AlertEvent,
  ConfigPinRecord,
  ConnectionEvent,
  DaemonStatus,
  DecisionAction,
  LocalLlmAdvice,
  NetworkProfile,
  OperationMode,
  RuleRecord,
  RuleScope,
} from "./types";

type Tab = "connections" | "rules" | "alerts" | "tamper" | "settings";

export default function App() {
  const { theme, toggleTheme } = useTheme();
  const isLight = theme === "light";
  const [tab, setTab] = useState<Tab>("connections");
  const [status, setStatus] = useState<DaemonStatus | null>(null);
  const [connections, setConnections] = useState<ConnectionEvent[]>([]);
  const [rules, setRules] = useState<RuleRecord[]>([]);
  const [alerts, setAlerts] = useState<AlertEvent[]>([]);
  const [pins, setPins] = useState<ConfigPinRecord[]>([]);
  const [pinPath, setPinPath] = useState("AGENTS.md");
  const [pinMessage, setPinMessage] = useState<string | null>(null);
  const [autostart, setAutostart] = useState(false);
  const [newVia, setNewVia] = useState("*");
  const [newHost, setNewHost] = useState("*");
  const [newPort, setNewPort] = useState("");
  const [newAction, setNewAction] = useState<DecisionAction>("allow");
  const [newScope, setNewScope] = useState<RuleScope>("forever");
  const [helpOpen, setHelpOpen] = useState(false);
  const [llmPort, setLlmPort] = useState(11434);
  const [llmModel, setLlmModel] = useState("qwen2.5:3b");
  const llmDirtyRef = useRef(false);
  const [llmSavedMsg, setLlmSavedMsg] = useState<string | null>(null);
  const [llmTestResult, setLlmTestResult] = useState<LocalLlmAdvice | null>(null);
  const [llmTesting, setLlmTesting] = useState(false);
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; conn: ConnectionEvent } | null>(
    null
  );

  async function refreshAll() {
    try {
      const [s, c, r, a, p] = await Promise.all([
        invoke<DaemonStatus>("get_status"),
        invoke<ConnectionEvent[]>("list_connections", { limit: 100 }),
        invoke<RuleRecord[]>("list_rules", { profile: null }),
        invoke<AlertEvent[]>("list_alerts", { limit: 50 }),
        invoke<ConfigPinRecord[]>("list_config_pins"),
      ]);
      setStatus(s);
      if (!llmDirtyRef.current) {
        if (s.local_llm_port) setLlmPort(s.local_llm_port);
        if (s.local_llm_model) setLlmModel(s.local_llm_model);
      }
      setConnections(c);
      setRules(r);
      setAlerts(a);
      setPins(p);
    } catch {
      // Daemon may not be running yet
      setStatus(null);
    }
  }

  useEffect(() => {
    refreshAll();
    invoke<boolean>("get_autostart").then(setAutostart).catch(() => {});
    const timer = setInterval(refreshAll, 3000);
    const unlisten = listen<{ type: string; payload: unknown }>("ai-snitch://event", () => {
      refreshAll();
    });
    return () => {
      clearInterval(timer);
      unlisten.then((fn) => fn());
    };
  }, []);

  async function handleContextDecision(
    conn: ConnectionEvent,
    action: DecisionAction,
    scope: RuleScope
  ) {
    setCtxMenu(null);
    await invoke("submit_decision", {
      eventId: conn.id,
      action,
      scope,
      challengeConfirmed: true,
    }).catch(() => {});
    refreshAll();
  }

  return (
    <div
      className={`lab-bg flex h-screen flex-col ${isLight ? "text-slate-900" : "text-slate-100"}`}
      onClick={() => {
        setCtxMenu(null);
        setHelpOpen(false);
      }}
    >
      {/* Header */}
      <header className="glass-panel z-30 flex items-center justify-between border-x-0 border-t-0 px-5 py-3">
        <div className="flex items-center gap-3">
          <img
            src="/jesse-logo.png"
            alt="Jesse In The Lab"
            className="h-10 w-10 rounded-full object-cover ring-1 ring-sky-400/45 shadow-[0_0_20px_rgba(56,189,248,0.28)]"
          />
          <div>
            <div className="flex items-center gap-2">
              <h1
                className={
                  isLight
                    ? "text-sm font-bold tracking-wide text-slate-900"
                    : "bg-gradient-to-r from-white via-sky-100 to-sky-300 bg-clip-text text-sm font-bold tracking-wide text-transparent"
                }
              >
                AI-SNITCH
              </h1>
              <span
                className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                  isLight
                    ? "border-sky-600/40 bg-sky-500/15 text-sky-800"
                    : "border-sky-400/40 bg-sky-400/15 text-sky-300"
                }`}
              >
                Jesse In The Lab
              </span>
              <span
                className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                  isLight
                    ? "border-slate-400/50 bg-slate-200/70 text-slate-700"
                    : "border-slate-600/60 bg-slate-800/70 text-slate-300"
                }`}
              >
                v{status?.version ?? "0.1.0"}
              </span>
            </div>
            <p className={`text-[11px] ${isLight ? "text-slate-600" : "text-slate-400"}`}>
              {status
                ? `${status.total_connections} flows · ${status.blocked_connections} blocked · ${status.active_rules} rules`
                : "Daemon disconnected (start ai-snitchd)"}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <select
            value={status?.mode ?? "interactive"}
            onChange={(e) =>
              invoke("set_mode", { mode: e.target.value as OperationMode }).then(refreshAll)
            }
            className={`glass-input rounded-lg px-2.5 py-1.5 text-xs ${
              isLight ? "text-slate-900" : "text-slate-200"
            }`}
          >
            <option value="interactive">Mode: Interactive</option>
            <option value="autopilot">Mode: Autopilot</option>
            <option value="silent_allow">Mode: Silent-Allow</option>
            <option value="silent_deny">Mode: Silent-Deny</option>
          </select>

          <select
            value={status?.profile ?? "home_dev"}
            onChange={(e) =>
              invoke("set_profile", { profile: e.target.value as NetworkProfile }).then(refreshAll)
            }
            className={`glass-input rounded-lg px-2.5 py-1.5 text-xs ${
              isLight ? "text-slate-900" : "text-slate-200"
            }`}
          >
            <option value="home_dev">Profile: Home Dev</option>
            <option value="public_wifi">Profile: Public Wi-Fi</option>
            <option value="air_gapped_local_ai">Profile: Air-Gapped Local AI</option>
          </select>

          <button
            onClick={() =>
              invoke("set_firewall_paused", { paused: !(status?.firewall_paused ?? false) }).then(
                refreshAll
              )
            }
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold text-white ${
              status?.firewall_paused ? "glass-btn-amber" : "glass-btn-danger"
            }`}
          >
            {status?.firewall_paused ? "Firewall Paused — Resume" : "Pause Firewall"}
          </button>

          <button
            onClick={toggleTheme}
            title={isLight ? "Switch to Dark Mode" : "Switch to Light Mode"}
            aria-label={isLight ? "Switch to Dark Mode" : "Switch to Light Mode"}
            className={`glass-btn flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium ${
              isLight ? "text-slate-800" : "text-slate-200"
            }`}
          >
            {isLight ? (
              <>
                <Moon className="h-3.5 w-3.5 text-sky-700" />
                Dark
              </>
            ) : (
              <>
                <Sun className="h-3.5 w-3.5 text-amber-300" />
                Light
              </>
            )}
          </button>

          <div className="relative" onClick={(e) => e.stopPropagation()}>
            <button
              onClick={() => setHelpOpen((v) => !v)}
              className={`glass-btn flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
                isLight ? "text-slate-800" : "text-slate-200"
              }`}
            >
              <HelpCircle className={`h-3.5 w-3.5 ${isLight ? "text-sky-700" : "text-sky-400"}`} />
              Help
            </button>

            {helpOpen && (
              <div className="glass-panel absolute right-0 z-50 mt-2 max-h-[78vh] w-[440px] overflow-y-auto rounded-xl p-4 text-xs">
                <div className="relative mb-3 overflow-hidden rounded-lg border border-sky-400/25 shadow-lg">
                  <img
                    src="/jesse-in-the-lab-banner.jpg"
                    alt="Jesse In The Lab"
                    className="h-24 w-full object-cover"
                  />
                  <div
                    className={`pointer-events-none absolute inset-0 bg-gradient-to-t ${
                      isLight ? "from-white/80" : "from-[#0e1620]"
                    } via-transparent to-transparent`}
                  />
                </div>
                <div
                  className={`flex items-center justify-between border-b pb-2 ${
                    isLight ? "border-slate-300" : "border-sky-400/15"
                  }`}
                >
                  <span className={`font-semibold ${isLight ? "text-slate-900" : "text-white"}`}>
                    AI-Snitch v{status?.version ?? "0.1.0"} — How to Use
                  </span>
                  <button
                    onClick={() => setHelpOpen(false)}
                    className={isLight ? "text-slate-600 hover:text-slate-950" : "text-slate-400 hover:text-white"}
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>

                <div className={`mt-3 space-y-2.5 ${isLight ? "text-slate-800" : "text-slate-300"}`}>
                  <div>
                    <div className={`font-semibold ${isLight ? "text-sky-800" : "text-sky-300"}`}>
                      1. Live Connections
                    </div>
                    <p className={`mt-0.5 text-[11px] ${isLight ? "text-slate-700" : "text-slate-400"}`}>
                      Monitors real-time outbound sockets with <code>Parent via Child</code> chains
                      (e.g. <code>cursor via curl</code>). Right-click any row to <b>Allow/Deny
                      Forever</b> or <b>Session</b>. Use <b>Pause Firewall</b> in the header for an
                      instant 1-click kill switch.
                    </p>
                  </div>

                  <div>
                    <div className={`font-semibold ${isLight ? "text-sky-800" : "text-sky-300"}`}>
                      2. Rules
                    </div>
                    <p className={`mt-0.5 text-[11px] ${isLight ? "text-slate-700" : "text-slate-400"}`}>
                      Create proactive rules by <b>Process / Via</b> (or <code>*</code>),{" "}
                      <b>Host/IP</b> (or <code>*</code>), and optional <b>Port</b>. Click{" "}
                      <b>Allow System DNS (systemd-resolved:53)</b> to pre-allow OS DNS. Rules are
                      scoped to the active <b>Profile</b> and SHA-256 verified.
                    </p>
                  </div>

                  <div>
                    <div className={`font-semibold ${isLight ? "text-sky-800" : "text-sky-300"}`}>
                      3. Security Alerts
                    </div>
                    <p className={`mt-0.5 text-[11px] ${isLight ? "text-slate-700" : "text-slate-400"}`}>
                      Logs auto-blocked threats: <code>~/.ssh</code> / <code>~/.gnupg</code> file
                      taint, <code>&gt;50 MB/30s</code> upload spikes, high-entropy DNS tunneling,
                      local blocklist hits, and binary SHA-256 mismatches.
                    </p>
                  </div>

                  <div>
                    <div className={`font-semibold ${isLight ? "text-sky-800" : "text-sky-300"}`}>
                      4. Config &amp; MCP Shield
                    </div>
                    <p className={`mt-0.5 text-[11px] ${isLight ? "text-slate-700" : "text-slate-400"}`}>
                      Click <b>Auto-Discover &amp; Pin</b> (or enter a path + <b>Pin SHA-256</b>) to
                      protect <code>mcp_config.json</code>, <code>AGENTS.md</code>,{" "}
                      <code>CLAUDE.md</code>, and <code>.cursor/mcp.json</code>. Click{" "}
                      <b>Scan All</b> to detect unauthorized edits, prompt injections, or hidden
                      Unicode.
                    </p>
                  </div>

                  <div>
                    <div className={`font-semibold ${isLight ? "text-sky-800" : "text-sky-300"}`}>
                      5. Settings
                    </div>
                    <p className={`mt-0.5 text-[11px] ${isLight ? "text-slate-700" : "text-slate-400"}`}>
                      Toggle login <b>Autostart</b> and <b>Air-Gap Fail-Closed</b> (omits{" "}
                      <code>nftables</code> bypass). Configure <b>Local LLM Advisor</b>{" "}
                      (<code>127.0.0.1</code> Ollama <code>:11434</code>, Lemonade <code>:8000</code>
                      , or llama.cpp <code>:8080</code>), click <b>Save</b>, and verify with{" "}
                      <b>Test Connection</b>.
                    </p>
                  </div>

                  <div className={`border-t pt-2.5 ${isLight ? "border-slate-300" : "border-sky-400/15"}`}>
                    <div className={`mb-1.5 font-semibold ${isLight ? "text-amber-800" : "text-amber-300"}`}>
                      Security Drills (Safe Synthetic Tests)
                    </div>
                    <div className="grid grid-cols-2 gap-1.5">
                      {(
                        [
                          ["cursor_curl_tainted", "Tainted curl (~/.ssh)"],
                          ["upload_spike", "Upload Spike (62 MB)"],
                          ["dns_tunneling", "DNS Tunneling"],
                          ["blocklist_hit", "Blocklist Hit"],
                        ] as const
                      ).map(([kind, label]) => (
                        <button
                          key={kind}
                          onClick={() => {
                            invoke("trigger_demo_event", { kind }).then(refreshAll);
                            setHelpOpen(false);
                          }}
                          className="theme-control flex items-center gap-1.5 rounded border px-2.5 py-1.5 text-[11px] font-medium hover:border-emerald-600"
                        >
                          <Play className={`h-3 w-3 ${isLight ? "text-emerald-700" : "text-emerald-400"}`} />
                          {label}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </header>

      {/* Tabs */}
      <nav className="theme-nav flex gap-1 border-b px-5 pt-2 backdrop-blur-md">
        {(
          [
            ["connections", "Live Connections", Activity],
            ["rules", "Rules", Shield],
            ["alerts", "Security Alerts", AlertTriangle],
            ["tamper", "Config & MCP Shield", Shield],
            ["settings", "Settings", Settings],
          ] as const
        ).map(([id, label, Icon]) => (
          <button
            key={id}
            onClick={() => setTab(id)}
            className={`flex items-center gap-1.5 border-b-2 px-3.5 py-2 text-xs font-medium transition ${
              tab === id
                ? isLight
                  ? "rounded-t-md border-sky-700 bg-sky-100/80 font-semibold text-sky-950"
                  : "border-sky-400 text-sky-300"
                : isLight
                ? "border-transparent text-slate-700 hover:bg-slate-200/60 hover:text-slate-950"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <Icon className="h-3.5 w-3.5" />
            {label}
          </button>
        ))}
      </nav>

      {/* Content */}
      <main className="flex-1 overflow-auto p-5">
        {tab === "connections" && (
          <div className="glass-panel overflow-hidden rounded-xl">
            <table className="w-full text-left text-xs">
              <thead className="theme-thead border-b uppercase">
                <tr>
                  <th className="px-3 py-2.5">Process Chain (Via)</th>
                  <th className="px-3 py-2.5">Destination</th>
                  <th className="px-3 py-2.5">Risk</th>
                  <th className="px-3 py-2.5">Verdict</th>
                </tr>
              </thead>
              <tbody className={`divide-y ${isLight ? "divide-slate-200" : "divide-[#1e2736]"}`}>
                {connections.map((c) => (
                  <tr
                    key={c.id}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      setCtxMenu({ x: e.clientX, y: e.clientY, conn: c });
                    }}
                    className={isLight ? "hover:bg-sky-500/10" : "hover:bg-slate-800/40"}
                  >
                    <td className={`px-3 py-2 font-mono ${isLight ? "text-slate-900" : "text-slate-200"}`}>
                      {c.chain.via_label}
                    </td>
                    <td className={`px-3 py-2 font-mono ${isLight ? "text-slate-700" : "text-slate-300"}`}>
                      {(c.dst_domain ?? c.dst_ip) + ":" + c.dst_port}
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          c.risk.level === "caution"
                            ? isLight
                              ? "border border-red-500/35 bg-red-500/15 text-red-800"
                              : "bg-red-500/20 text-red-300"
                            : c.risk.level === "review"
                            ? isLight
                              ? "border border-amber-500/40 bg-amber-500/18 text-amber-900"
                              : "bg-amber-500/20 text-amber-300"
                            : isLight
                            ? "border border-emerald-500/35 bg-emerald-500/15 text-emerald-800"
                            : "bg-emerald-500/20 text-emerald-300"
                        }`}
                      >
                        {c.risk.level}
                      </span>
                    </td>
                    <td
                      className={`px-3 py-2 font-mono uppercase ${
                        isLight ? "text-slate-800" : "text-slate-300"
                      }`}
                    >
                      {c.verdict ?? "pending"}
                    </td>
                  </tr>
                ))}
                {connections.length === 0 && (
                  <tr>
                    <td colSpan={4} className="px-3 py-8 text-center text-slate-500">
                      No outbound connections recorded yet. Click "Simulate" to test.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}

        {tab === "rules" && (
          <div className="space-y-3">
            <div className="theme-subsurface flex flex-wrap items-center gap-2 rounded-lg border p-3 text-xs">
              <input
                value={newVia}
                onChange={(e) => setNewVia(e.target.value)}
                placeholder="Process / Via (e.g. antigravity or *)"
                className="theme-control w-44 rounded border px-2.5 py-1.5"
              />
              <input
                value={newHost}
                onChange={(e) => setNewHost(e.target.value)}
                placeholder="Host or IP (e.g. * or api.github.com)"
                className="theme-control w-48 rounded border px-2.5 py-1.5"
              />
              <input
                value={newPort}
                onChange={(e) => setNewPort(e.target.value)}
                placeholder="Port (optional)"
                className="theme-control w-28 rounded border px-2.5 py-1.5"
              />
              <select
                value={newAction}
                onChange={(e) => setNewAction(e.target.value as DecisionAction)}
                className="theme-control rounded border px-2.5 py-1.5"
              >
                <option value="allow">Allow</option>
                <option value="deny">Deny</option>
              </select>
              <select
                value={newScope}
                onChange={(e) => setNewScope(e.target.value as RuleScope)}
                className="theme-control rounded border px-2.5 py-1.5"
              >
                <option value="forever">Forever</option>
                <option value="session">Session</option>
              </select>
              <button
                onClick={() =>
                  invoke("add_rule", {
                    profile: status?.profile ?? "home_dev",
                    viaLabel: newVia.trim() || "*",
                    dstHost: newHost.trim() || "*",
                    dstPort: newPort.trim() ? Number(newPort.trim()) : null,
                    protocol: null,
                    action: newAction,
                    scope: newScope,
                    notes: "Added manually from UI",
                  }).then(refreshAll)
                }
                className="rounded bg-emerald-600/90 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500"
              >
                Add Rule
              </button>
              <button
                onClick={() =>
                  invoke("add_rule", {
                    profile: status?.profile ?? "home_dev",
                    viaLabel: "systemd-resolved",
                    dstHost: "*",
                    dstPort: 53,
                    protocol: null,
                    action: "allow",
                    scope: "forever",
                    notes: "System DNS preset",
                  }).then(refreshAll)
                }
                className="theme-control rounded border px-2.5 py-1.5 font-medium hover:border-sky-500"
              >
                Allow System DNS (systemd-resolved:53)
              </button>
              <button
                onClick={async () => {
                  const prof = status?.profile ?? "home_dev";
                  const presets: Array<[string, number]> = [
                    ["services.exe via MpDefenderCoreService.exe", 443],
                    ["services.exe via svchost.exe", 443],
                    ["Antigravity.exe via language_server.exe", 443],
                    ["Antigravity.exe", 443],
                    ["ai-snitch-desktop.exe via msedgewebview2.exe", 443],
                    ["msedgewebview2.exe", 443],
                    ["svchost.exe", 53],
                  ];
                  for (const [via, port] of presets) {
                    const exists = rules.some(
                      (r) => r.via_label === via && r.dst_host === "*" && r.dst_port === port
                    );
                    if (!exists) {
                      await invoke("add_rule", {
                        profile: prof,
                        viaLabel: via,
                        dstHost: "*",
                        dstPort: port,
                        protocol: null,
                        action: "allow",
                        scope: "forever",
                        notes: "Windows 11 Core Whitelist preset",
                      });
                    }
                  }
                  refreshAll();
                }}
                className={`rounded border px-2.5 py-1.5 ${
                  isLight
                    ? "border-emerald-600/55 bg-emerald-100 font-semibold text-emerald-950 hover:bg-emerald-200"
                    : "border-emerald-500/40 bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25"
                }`}
              >
                + Windows 11 Core Whitelist
              </button>
              <button
                onClick={async () => {
                  const prof = status?.profile ?? "home_dev";
                  const bloat = [
                    "svchost.exe via backgroundTaskHost.exe",
                    "CompatTelRunner.exe",
                    "svchost.exe via Widgets.exe",
                  ];
                  for (const via of bloat) {
                    const exists = rules.some(
                      (r) => r.via_label === via && r.dst_host === "*" && r.action === "deny"
                    );
                    if (!exists) {
                      await invoke("add_rule", {
                        profile: prof,
                        viaLabel: via,
                        dstHost: "*",
                        dstPort: null,
                        protocol: null,
                        action: "deny",
                        scope: "forever",
                        notes: "Block Windows Bloat/Feeds preset",
                      });
                    }
                  }
                  refreshAll();
                }}
                className={`rounded border px-2.5 py-1.5 ${
                  isLight
                    ? "border-amber-600/55 bg-amber-100 font-semibold text-amber-950 hover:bg-amber-200"
                    : "border-amber-500/40 bg-amber-500/15 text-amber-300 hover:bg-amber-500/25"
                }`}
              >
                + Block Windows Bloat/Feeds
              </button>
            </div>
            <div className="glass-panel overflow-hidden rounded-xl">
            <table className="w-full text-left text-xs">
              <thead className="theme-thead border-b uppercase">
                <tr>
                  <th className="px-3 py-2.5">Via</th>
                  <th className="px-3 py-2.5">Host</th>
                  <th className="px-3 py-2.5">Action</th>
                  <th className="px-3 py-2.5">Scope</th>
                  <th className="px-3 py-2.5">Hits</th>
                  <th className="px-3 py-2.5"></th>
                </tr>
              </thead>
              <tbody className={`divide-y ${isLight ? "divide-slate-200" : "divide-[#1e2736]"}`}>
                {rules.map((r) => (
                  <tr
                    key={r.id}
                    className={isLight ? "hover:bg-sky-500/10" : "hover:bg-slate-800/40"}
                  >
                    <td className={`px-3 py-2 font-mono ${isLight ? "text-slate-900" : ""}`}>
                      <span>{r.via_label}</span>
                      {r.exe_sha256 && (
                        <span
                          title={`Pinned binary SHA-256: ${r.exe_sha256}`}
                          className={`ml-2 rounded border px-1 py-0.5 text-[10px] font-semibold ${
                            isLight
                              ? "border-sky-500/40 bg-sky-500/12 text-sky-900"
                              : "border-sky-500/35 bg-sky-500/15 text-sky-300"
                          }`}
                        >
                          SHA-256
                        </span>
                      )}
                    </td>
                    <td className={`px-3 py-2 font-mono ${isLight ? "text-slate-700" : ""}`}>
                      {r.dst_host}
                      {r.dst_port ? `:${r.dst_port}` : ""}
                    </td>
                    <td className={`px-3 py-2 uppercase ${isLight ? "text-slate-900" : ""}`}>
                      {r.action}
                    </td>
                    <td className={`px-3 py-2 uppercase ${isLight ? "text-slate-600" : "text-slate-400"}`}>
                      {r.scope}
                    </td>
                    <td className={`px-3 py-2 font-mono ${isLight ? "text-slate-800" : ""}`}>
                      {r.hit_count}
                    </td>
                    <td className="px-3 py-2 text-right">
                      <button
                        onClick={() => invoke("delete_rule", { ruleId: r.id }).then(refreshAll)}
                        className={isLight ? "text-slate-500 hover:text-red-600" : "text-slate-400 hover:text-red-400"}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
          </div>
        )}

        {tab === "alerts" && (
          <div className="space-y-2.5">
            {alerts.map((a) => (
              <div
                key={a.id}
                className={`rounded-lg border p-3 text-xs ${
                  isLight
                    ? "border-red-400 bg-red-50 text-slate-900"
                    : "border-red-500/30 bg-[#11161f]"
                }`}
              >
                <div
                  className={`flex items-center justify-between font-semibold ${
                    isLight ? "text-red-800" : "text-red-300"
                  }`}
                >
                  <span>{a.title}</span>
                  <span className={`font-mono text-[11px] ${isLight ? "text-slate-600" : "text-slate-400"}`}>
                    {a.dst_target}
                  </span>
                </div>
                <p className={`mt-1 ${isLight ? "text-slate-800" : "text-slate-300"}`}>{a.detail}</p>
              </div>
            ))}
            {alerts.length === 0 && (
              <div
                className={`theme-subsurface rounded-lg border p-6 text-center text-xs ${
                  isLight ? "text-slate-600" : "text-slate-500"
                }`}
              >
                No security alerts raised.
              </div>
            )}
          </div>
        )}

        {tab === "tamper" && (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-2">
              <input
                value={pinPath}
                onChange={(e) => setPinPath(e.target.value)}
                placeholder="Path to pin (e.g. AGENTS.md or mcp_config.json)"
                className="theme-control min-w-[240px] flex-1 rounded border px-3 py-1.5 text-xs"
              />
              <button
                onClick={async () => {
                  try {
                    const selected = await invoke<string | null>("pick_config_file");
                    if (selected) {
                      setPinPath(selected);
                      await invoke("pin_config_file", { path: selected });
                      setPinMessage(`Pinned SHA-256: ${selected}`);
                      refreshAll();
                    }
                  } catch (e) {
                    setPinMessage(String(e));
                  }
                }}
                className={`glass-btn flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
                  isLight ? "text-slate-900" : "text-slate-200"
                }`}
              >
                <FileText className="h-3.5 w-3.5" />
                Browse File
              </button>
              <button
                onClick={async () => {
                  try {
                    const res = await invoke<[string, string[]] | null>("pick_config_folder");
                    if (res) {
                      const [folder, files] = res;
                      setPinPath(folder);
                      for (const f of files) {
                        await invoke("pin_config_file", { path: f });
                      }
                      refreshAll();
                      setPinMessage(
                        files.length > 0
                          ? `Pinned ${files.length} file(s) from ${folder}`
                          : `No standard AI config files (AGENTS.md, CLAUDE.md, GEMINI.md, mcp_config.json) found in ${folder}`
                      );
                    }
                  } catch (e) {
                    setPinMessage(String(e));
                  }
                }}
                className={`glass-btn flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
                  isLight ? "text-slate-900" : "text-slate-200"
                }`}
              >
                <FolderOpen className="h-3.5 w-3.5" />
                Browse Folder
              </button>
              <button
                onClick={async () => {
                  try {
                    await invoke("pin_config_file", { path: pinPath });
                    setPinMessage(`Pinned SHA-256: ${pinPath}`);
                    refreshAll();
                  } catch (e) {
                    setPinMessage(String(e));
                  }
                }}
                className="rounded bg-emerald-600/90 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
              >
                + Pin SHA-256
              </button>
              <button
                onClick={() => invoke("scan_config_files").then(refreshAll)}
                className={`glass-btn rounded-lg px-3 py-1.5 text-xs font-medium ${
                  isLight ? "text-slate-900" : "text-slate-200"
                }`}
              >
                Scan All
              </button>
              <button
                onClick={() => invoke("auto_discover_config_pins").then(refreshAll)}
                className={`glass-btn rounded-lg px-3 py-1.5 text-xs font-medium ${
                  isLight ? "text-sky-800" : "text-sky-300"
                }`}
              >
                Auto-Discover &amp; Pin
              </button>
            </div>
            {pinMessage && (
              <div
                className={`rounded border px-3 py-2 text-xs ${
                  pinMessage.startsWith("Pinned")
                    ? isLight
                      ? "border-emerald-600/45 bg-emerald-50 font-medium text-emerald-950"
                      : "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                    : isLight
                    ? "border-amber-600/45 bg-amber-50 font-medium text-amber-950"
                    : "border-amber-500/40 bg-amber-500/10 text-amber-300"
                }`}
              >
                {pinMessage}
              </div>
            )}
            <div className="space-y-2">
              {pins.map((p) => (
                <div
                  key={p.path}
                  className="theme-subsurface rounded-lg border p-3 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className={`font-mono ${isLight ? "font-semibold text-slate-900" : "text-slate-200"}`}>
                      {p.path}
                    </span>
                    <span
                      className={`rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        p.status === "valid"
                          ? isLight
                            ? "border border-emerald-600/40 bg-emerald-100 text-emerald-900"
                            : "bg-emerald-500/20 text-emerald-300"
                          : isLight
                          ? "border border-red-600/40 bg-red-100 text-red-900"
                          : "bg-red-500/20 text-red-300"
                      }`}
                    >
                      {p.status}
                    </span>
                  </div>
                  {p.findings.map((f, i) => (
                    <div key={i} className={`mt-1 text-[11px] ${isLight ? "text-red-800" : "text-red-300"}`}>
                      {f.rule}: {f.snippet}
                    </div>
                  ))}
                </div>
              ))}
              {pins.length === 0 && (
                <div
                  className={`theme-subsurface rounded-lg border p-6 text-center text-xs ${
                    isLight ? "text-slate-600" : "text-slate-500"
                  }`}
                >
                  No AI config/MCP files pinned yet.
                </div>
              )}
            </div>
          </div>
        )}

        {tab === "settings" && (
          <div className="max-w-xl space-y-4 text-xs">
            <div className="glass-card space-y-4 rounded-xl p-4">
              <div className="flex items-center justify-between">
                <span>Appearance Theme</span>
                <button
                  onClick={toggleTheme}
                  className={`glass-btn flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium ${
                    isLight ? "text-slate-800" : "text-slate-200"
                  }`}
                >
                  {isLight ? (
                    <>
                      <Moon className="h-3.5 w-3.5 text-sky-700" />
                      Switch to Dark Mode
                    </>
                  ) : (
                    <>
                      <Sun className="h-3.5 w-3.5 text-amber-300" />
                      Switch to Light Mode
                    </>
                  )}
                </button>
              </div>
              <label className="flex items-center justify-between">
                <span>Launch AI-Snitch at login (Autostart)</span>
                <input
                  type="checkbox"
                  checked={autostart}
                  onChange={(e) =>
                    invoke("set_autostart", { enabled: e.target.checked }).then(refreshAll)
                  }
                />
              </label>
              <label className="flex items-center justify-between">
                <span>Strict Fail-Closed in Air-Gapped Local AI Profile (omit nftables bypass)</span>
                <input
                  type="checkbox"
                  checked={status?.airgap_fail_closed ?? false}
                  onChange={(e) =>
                    invoke("set_airgap_fail_closed", { enabled: e.target.checked }).then(refreshAll)
                  }
                />
              </label>
            </div>

            <div className="glass-card space-y-3 rounded-xl p-4">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className={`font-semibold ${isLight ? "text-slate-900" : "text-white"}`}>
                    Local LLM Advisor (127.0.0.1 — 0% Cloud)
                  </h2>
                  <p className={`text-[11px] ${isLight ? "text-slate-700" : "text-slate-400"}`}>
                    Fast, lightweight CPU-friendly models for on-demand Connection Guard second opinions.
                  </p>
                </div>
                <div className="flex gap-1">
                  {[
                    ["Ollama", 11434],
                    ["Lemonade", 13305],
                    ["llama.cpp", 8080],
                  ].map(([label, p]) => {
                    const active = llmPort === Number(p);
                    return (
                      <button
                        key={String(label)}
                        onClick={() => {
                          llmDirtyRef.current = true;
                          setLlmSavedMsg(null);
                          setLlmPort(Number(p));
                          if (Number(p) === 13305 && llmModel.includes(":")) {
                            setLlmModel("Qwen3-8B-GGUF");
                          } else if (Number(p) === 11434 && llmModel === "Qwen3-8B-GGUF") {
                            setLlmModel("qwen2.5:3b");
                          }
                        }}
                        className={`theme-control rounded border px-2 py-1 text-[10px] font-medium hover:border-sky-500 ${
                          active ? "border-sky-500 ring-1 ring-sky-500/40" : ""
                        }`}
                      >
                        {label} :{p}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="grid grid-cols-3 gap-2">
                <div>
                  <label className={`mb-1 block text-[11px] ${isLight ? "font-medium text-slate-700" : "text-slate-400"}`}>
                    Preset Model
                  </label>
                  <select
                    value={llmModel}
                    onChange={(e) => {
                      llmDirtyRef.current = true;
                      setLlmSavedMsg(null);
                      setLlmModel(e.target.value);
                    }}
                    className="theme-control w-full rounded border px-2.5 py-1.5"
                  >
                    <option value="qwen2.5:3b">qwen2.5:3b (Recommended)</option>
                    <option value="qwen2.5:1.5b">qwen2.5:1.5b (Ultra-Fast)</option>
                    <option value="phi4-mini">phi4-mini (3.8B Reasoning)</option>
                    <option value="llama3.2:3b">llama3.2:3b (Balanced)</option>
                    <option value="gemma3:4b">gemma3:4b (4B)</option>
                    <option value="Qwen3-8B-GGUF">Qwen3-8B-GGUF (Lemonade)</option>
                    {![
                      "qwen2.5:3b",
                      "qwen2.5:1.5b",
                      "phi4-mini",
                      "llama3.2:3b",
                      "gemma3:4b",
                      "Qwen3-8B-GGUF",
                    ].includes(llmModel) && (
                      <option value={llmModel}>Custom: {llmModel}</option>
                    )}
                  </select>
                </div>
                <div>
                  <label className={`mb-1 block text-[11px] ${isLight ? "font-medium text-slate-700" : "text-slate-400"}`}>
                    Model ID
                  </label>
                  <input
                    value={llmModel}
                    onChange={(e) => {
                      llmDirtyRef.current = true;
                      setLlmSavedMsg(null);
                      setLlmModel(e.target.value);
                    }}
                    className="theme-control w-full rounded border px-2.5 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className={`mb-1 block text-[11px] ${isLight ? "font-medium text-slate-700" : "text-slate-400"}`}>
                    127.0.0.1 Port
                  </label>
                  <input
                    type="number"
                    value={llmPort}
                    onChange={(e) => {
                      llmDirtyRef.current = true;
                      setLlmSavedMsg(null);
                      setLlmPort(Number(e.target.value) || 11434);
                    }}
                    className="theme-control w-full rounded border px-2.5 py-1.5 font-mono"
                  />
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button
                  onClick={async () => {
                    const trimmed = llmModel.trim() || "qwen2.5:3b";
                    await invoke("set_local_llm_config", { port: llmPort, model: trimmed });
                    llmDirtyRef.current = false;
                    setLlmSavedMsg(`Saved: 127.0.0.1:${llmPort} (${trimmed})`);
                    refreshAll();
                  }}
                  className="rounded bg-emerald-600/90 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500"
                >
                  Save
                </button>
                <button
                  disabled={llmTesting}
                  onClick={async () => {
                    setLlmTesting(true);
                    try {
                      const res = await invoke<LocalLlmAdvice>("test_local_advisor", {
                        port: llmPort,
                        model: llmModel,
                      });
                      setLlmTestResult(res);
                    } finally {
                      setLlmTesting(false);
                    }
                  }}
                  className={`glass-btn rounded px-3 py-1.5 font-medium disabled:opacity-50 ${
                    isLight ? "text-slate-900" : "text-slate-200"
                  }`}
                >
                  {llmTesting ? "Testing..." : "Test Connection"}
                </button>
                {llmSavedMsg && (
                  <span className={`text-[11px] ${isLight ? "text-emerald-800" : "text-emerald-300"}`}>
                    {llmSavedMsg}
                  </span>
                )}
              </div>

              {llmTestResult && (
                <div
                  className={`rounded border p-2.5 text-[11px] ${
                    llmTestResult.available
                      ? isLight
                        ? "border-emerald-600/45 bg-emerald-50 font-medium text-emerald-950"
                        : "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                      : isLight
                      ? "border-amber-600/45 bg-amber-50 font-medium text-amber-950"
                      : "border-amber-500/40 bg-amber-500/10 text-amber-300"
                  }`}
                >
                  {llmTestResult.summary}
                </div>
              )}
            </div>
          </div>
        )}
      </main>

      {ctxMenu && (
        <div
          style={{ top: ctxMenu.y, left: ctxMenu.x }}
          className="theme-subsurface fixed z-50 w-44 rounded-lg border py-1 text-xs shadow-xl"
        >
          <button
            onClick={() => handleContextDecision(ctxMenu.conn, "allow", "forever")}
            className={`block w-full px-3 py-1.5 text-left ${
              isLight ? "text-slate-900 hover:bg-slate-100" : "text-slate-100 hover:bg-slate-800"
            }`}
          >
            Allow Forever
          </button>
          <button
            onClick={() => handleContextDecision(ctxMenu.conn, "deny", "forever")}
            className={`block w-full px-3 py-1.5 text-left ${
              isLight ? "font-medium text-red-700 hover:bg-red-50" : "text-red-300 hover:bg-slate-800"
            }`}
          >
            Deny Forever
          </button>
          <button
            onClick={() => handleContextDecision(ctxMenu.conn, "allow", "session")}
            className={`block w-full px-3 py-1.5 text-left ${
              isLight ? "text-slate-900 hover:bg-slate-100" : "text-slate-100 hover:bg-slate-800"
            }`}
          >
            Allow Session
          </button>
          <button
            onClick={() => handleContextDecision(ctxMenu.conn, "deny", "session")}
            className={`block w-full px-3 py-1.5 text-left ${
              isLight ? "font-medium text-red-700 hover:bg-red-50" : "text-red-300 hover:bg-slate-800"
            }`}
          >
            Deny Session
          </button>
        </div>
      )}
    </div>
  );
}
