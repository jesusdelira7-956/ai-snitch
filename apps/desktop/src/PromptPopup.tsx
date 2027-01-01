import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  AlertTriangle,
  CheckCircle2,
  Moon,
  ShieldAlert,
  ShieldCheck,
  Sun,
  XCircle,
} from "lucide-react";
import type {
  ConnectionEvent,
  DecisionAction,
  LlmVerdictToken,
  LocalLlmAdvice,
  RuleScope,
} from "./types";
import { useTheme } from "./useTheme";

function formatProtocol(p: unknown): string {
  if (typeof p === "string") return p.toUpperCase();
  if (p && typeof p === "object" && "other" in p) {
    const num = (p as { other: number }).other;
    return num === 2 ? "IGMP" : `PROTO-${num}`;
  }
  return "NET";
}

function isUnknownProcess(ev: ConnectionEvent | null): boolean {
  if (!ev) return false;
  const via = ev.chain.via_label.trim().toLowerCase();
  const exe = ev.chain.leaf.exe_path.trim().toLowerCase();
  return !via || via === "unknown" || !exe || exe === "unknown";
}

function parseClientVerdictToken(advice: LocalLlmAdvice | null): LlmVerdictToken | null {
  if (!advice) return null;
  if (advice.verdict_token) return advice.verdict_token;
  const match = advice.summary
    .trim()
    .toUpperCase()
    .match(/\b(ALLOW_ONCE|ALLOW|REVIEW|DENY)\b[^A-Z0-9_]*$/);
  return (match?.[1] as LlmVerdictToken | undefined) ?? null;
}

export default function PromptPopup() {
  const { theme, toggleTheme } = useTheme();
  const isLight = theme === "light";
  const [event, setEvent] = useState<ConnectionEvent | null>(null);
  const [scope, setScope] = useState<RuleScope>("forever");
  const [challengeOpen, setChallengeOpen] = useState(false);
  const [wildcardHost, setWildcardHost] = useState(true);
  const [advice, setAdvice] = useState<LocalLlmAdvice | null>(null);
  const [askingLlm, setAskingLlm] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function applyPromptDefaults(ev: ConnectionEvent) {
    if (isUnknownProcess(ev)) {
      setWildcardHost(false);
      setScope("session");
    } else if (ev.risk.level === "caution") {
      setWildcardHost(false);
      setScope("once");
    } else {
      setWildcardHost(true);
      setScope("forever");
    }
  }

  useEffect(() => {
    invoke<ConnectionEvent | null>("get_latest_prompt")
      .then((latest) => {
        if (latest) {
          setEvent(latest);
          applyPromptDefaults(latest);
        }
      })
      .catch(() => {});

    const unlisten = listen<{ type: string; payload: ConnectionEvent }>(
      "ai-snitch://event",
      (ev) => {
        if (ev.payload.type === "pending_prompt") {
          setEvent((prev) => {
            if (prev) return prev;
            applyPromptDefaults(ev.payload.payload);
            setChallengeOpen(false);
            setAdvice(null);
            setError(null);
            return ev.payload.payload;
          });
        }
      }
    );
    return () => {
      unlisten.then((fn) => fn());
    };
  }, []);

  async function commit(action: DecisionAction, challengeConfirmed: boolean) {
    if (!event) return;
    if (action === "allow" && event.risk.requires_challenge && !challengeConfirmed) {
      setChallengeOpen(true);
      return;
    }
    try {
      const effectiveWildcard = isUnknownProcess(event) ? false : wildcardHost;
      await invoke("submit_decision", {
        eventId: event.id,
        action,
        scope,
        challengeConfirmed,
        wildcardHost: effectiveWildcard,
      });
      setEvent(null);
      setAdvice(null);
      setChallengeOpen(false);
      await invoke("dismiss_prompt_window");
    } catch (e) {
      const msg = String(e);
      if (msg.includes("pending event not found")) {
        setEvent(null);
        setAdvice(null);
        setChallengeOpen(false);
        setError(null);
        await invoke("dismiss_prompt_window").catch(() => {});
        return;
      }
      setError(msg);
    }
  }

  if (!event) {
    return (
      <div
        className={`lab-bg flex h-screen items-center justify-center p-6 ${
          isLight ? "text-slate-600" : "text-slate-400"
        }`}
      >
        Waiting for connection prompt...
      </div>
    );
  }

  const unknownProc = isUnknownProcess(event);
  const verdictToken = parseClientVerdictToken(advice);
  const advisorBorderClass =
    verdictToken === "ALLOW"
      ? "border-emerald-500/60"
      : verdictToken === "ALLOW_ONCE"
      ? "border-sky-500/60"
      : verdictToken === "REVIEW"
      ? "border-amber-500/65"
      : verdictToken === "DENY"
      ? "border-red-500/65"
      : "";
  const verdictBadgeClass =
    verdictToken === "ALLOW"
      ? "border-emerald-500/45 bg-emerald-500/15 text-emerald-400"
      : verdictToken === "ALLOW_ONCE"
      ? "border-sky-500/45 bg-sky-500/15 text-sky-400"
      : verdictToken === "REVIEW"
      ? "border-amber-500/45 bg-amber-500/15 text-amber-400"
      : "border-red-500/45 bg-red-500/15 text-red-400";

  const target = event.dst_domain ?? event.dst_ip;
  const riskBadge =
    event.risk.level === "caution"
      ? isLight
        ? "border-red-500/45 bg-red-500/15 text-red-800"
        : "border-red-500/40 bg-red-500/15 text-red-300"
      : event.risk.level === "review"
      ? isLight
        ? "border-amber-500/45 bg-amber-500/18 text-amber-900"
        : "border-amber-500/40 bg-amber-500/15 text-amber-300"
      : isLight
      ? "border-emerald-500/45 bg-emerald-500/15 text-emerald-800"
      : "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";

  return (
    <div
      className={`lab-bg flex h-screen flex-col justify-between p-4 ${
        isLight ? "text-slate-900" : "text-slate-100"
      }`}
    >
      <div className="flex-1 space-y-2.5 overflow-y-auto pr-1">
        <div
          className={`flex items-center justify-between border-b pb-2 ${
            isLight ? "border-slate-300" : "border-sky-400/15"
          }`}
        >
          <div className="flex items-center gap-2">
            <img
              src="/jesse-logo.png"
              alt="Jesse In The Lab"
              className="h-6 w-6 rounded-full object-cover ring-1 ring-sky-400/45"
            />
            <span
              className={`text-xs font-semibold tracking-wider uppercase ${
                isLight ? "text-sky-900" : "text-sky-200"
              }`}
            >
              AI-Snitch Connection Guard
            </span>
          </div>
          <div className="flex items-center gap-1.5">
            <button
              onClick={toggleTheme}
              title={isLight ? "Switch to Dark Mode" : "Switch to Light Mode"}
              aria-label={isLight ? "Switch to Dark Mode" : "Switch to Light Mode"}
              className="glass-btn rounded p-1"
            >
              {isLight ? (
                <Moon className="h-3.5 w-3.5 text-sky-700" />
              ) : (
                <Sun className="h-3.5 w-3.5 text-amber-300" />
              )}
            </button>
            <span className={`rounded border px-2 py-0.5 text-xs font-semibold uppercase ${riskBadge}`}>
              {event.risk.level}
            </span>
          </div>
        </div>

        <div className="glass-card rounded-xl p-3">
          <div className="flex items-center justify-between">
            <span
              className={`rounded px-2 py-0.5 font-mono text-xs ${
                isLight
                  ? "border border-emerald-600/30 bg-emerald-500/15 text-emerald-900"
                  : "bg-slate-800 text-emerald-300"
              }`}
            >
              {event.chain.via_label}
            </span>
            <span className={`font-mono text-xs ${isLight ? "text-slate-600" : "text-slate-400"}`}>
              {formatProtocol(event.protocol)} :{event.dst_port}
            </span>
          </div>
          <div className={`mt-2 font-mono text-sm ${isLight ? "text-slate-900" : "text-slate-100"}`}>
            {target}:{event.dst_port}
          </div>
          <div className={`mt-1 truncate font-mono text-[11px] ${isLight ? "text-slate-600" : "text-slate-400"}`}>
            {event.chain.leaf.exe_path}
          </div>
          {event.taint_tags.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-1">
              {event.taint_tags.map((t, i) => (
                <span
                  key={i}
                  className="rounded border border-red-500/40 bg-red-500/15 px-1.5 py-0.5 text-[11px] text-red-300"
                >
                  TAINT: {t.category} ({t.path_pattern})
                </span>
              ))}
            </div>
          )}
        </div>

        {event.risk.reasons.length > 0 && (
          <div className="glass-card rounded-xl p-2.5 text-xs space-y-1">
            {event.risk.reasons.map((r, i) => {
              const cls = r.startsWith("RECOMMENDED: ALLOW")
                ? isLight
                  ? "text-emerald-800 font-semibold"
                  : "text-emerald-300 font-semibold"
                : r.startsWith("RECOMMENDED: DENY") || r.startsWith("CAUTION:")
                ? isLight
                  ? "text-amber-900 font-semibold"
                  : "text-amber-300 font-semibold"
                : isLight
                ? "text-slate-700"
                : "text-slate-300";
              return (
                <div key={i} className={cls}>
                  {r}
                </div>
              );
            })}
          </div>
        )}

        <div className={`glass-card rounded-xl p-2.5 text-xs ${isLight ? "text-slate-800" : "text-slate-300"}`}>
          <span className={`font-semibold ${isLight ? "text-slate-900" : "text-slate-200"}`}>
            If Denied:{" "}
          </span>
          {event.risk.if_denied}
        </div>

        {(event.dns_finding?.is_suspicious || event.blocklist_hit) && (
          <div className="flex flex-wrap gap-1.5 text-[11px]">
            {event.dns_finding?.is_suspicious && (
              <span
                className={`rounded border px-2 py-0.5 ${
                  isLight
                    ? "border-red-500/45 bg-red-100 font-medium text-red-900"
                    : "border-red-500/40 bg-red-500/15 text-red-300"
                }`}
              >
                DNS TUNNEL: H={event.dns_finding.entropy.toFixed(2)}
              </span>
            )}
            {event.blocklist_hit && (
              <span
                className={`rounded border px-2 py-0.5 ${
                  isLight
                    ? "border-red-500/45 bg-red-100 font-medium text-red-900"
                    : "border-red-500/40 bg-red-500/15 text-red-300"
                }`}
              >
                BLOCKLIST: {event.blocklist_hit}
              </span>
            )}
          </div>
        )}

        <div className={`glass-card rounded-xl p-2.5 text-xs border ${advisorBorderClass}`}>
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              <span className={isLight ? "text-slate-600" : "text-slate-400"}>
                Local LLM Advisor (127.0.0.1)
              </span>
              {verdictToken && (
                <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${verdictBadgeClass}`}>
                  {verdictToken}
                </span>
              )}
            </div>
            <button
              disabled={askingLlm}
              onClick={async () => {
                setAskingLlm(true);
                try {
                  const res = await invoke<LocalLlmAdvice>("ask_local_advisor", {
                    eventId: event.id,
                    port: null,
                    model: null,
                  });
                  setAdvice(res);
                  const tok = parseClientVerdictToken(res);
                  if (tok === "ALLOW_ONCE") {
                    setWildcardHost(false);
                    setScope((prev) => (prev === "forever" ? "once" : prev));
                  } else if (tok === "REVIEW" || tok === "DENY") {
                    setWildcardHost(false);
                    setScope((prev) => (prev === "forever" ? "session" : prev));
                  }
                } catch (e) {
                  setError(String(e));
                } finally {
                  setAskingLlm(false);
                }
              }}
              className="theme-control rounded border px-2 py-1 text-[11px] disabled:opacity-50"
            >
              {askingLlm ? "Querying..." : "Ask Local Advisor"}
            </button>
          </div>
          {advice && (
            <p className={`mt-1.5 text-[11px] ${isLight ? "text-slate-800" : "text-slate-300"}`}>
              {advice.summary}
            </p>
          )}
        </div>

        {error && <div className={`text-xs ${isLight ? "text-red-700" : "text-red-400"}`}>{error}</div>}
      </div>

      <div className={`space-y-2 border-t pt-3 ${isLight ? "border-slate-300" : "border-[#1e2736]"}`}>
        {challengeOpen && (
          <div
            className={`rounded-lg border p-2.5 text-xs ${
              isLight
                ? "border-red-400 bg-red-50 text-red-900"
                : "border-red-500/50 bg-red-950/40 text-red-200"
            }`}
          >
            <div className="flex items-center gap-1.5 font-semibold">
              <AlertTriangle className={`h-4 w-4 ${isLight ? "text-red-600" : "text-red-400"}`} />
              Are you sure?
            </div>
            <p className={`mt-1 ${isLight ? "text-red-800" : "text-red-300"}`}>
              {event.risk.challenge_reason}
            </p>
            <div className="mt-2 flex gap-2">
              <button
                onClick={() => commit("allow", true)}
                className="rounded bg-red-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-red-500"
              >
                Confirm Allow
              </button>
              <button
                onClick={() => setChallengeOpen(false)}
                className="theme-control rounded border px-2.5 py-1 text-xs"
              >
                Cancel
              </button>
            </div>
          </div>
        )}
        <label
          className={`flex items-center gap-2 text-[11px] ${
            unknownProc
              ? isLight
                ? "text-amber-800"
                : "text-amber-300"
              : isLight
              ? "text-slate-800"
              : "text-slate-300"
          }`}
        >
          <input
            type="checkbox"
            disabled={unknownProc}
            checked={unknownProc ? false : wildcardHost}
            onChange={(e) => setWildcardHost(e.target.checked)}
          />
          {unknownProc
            ? "Apply to all IPs/hosts (*) disabled for unknown process — single IP only"
            : "Apply to all IPs/hosts (*) for this process"}
        </label>
        <div className="flex items-center justify-between">
        <select
          value={scope}
          onChange={(e) => setScope(e.target.value as RuleScope)}
          className="theme-control rounded border px-2.5 py-1.5 text-xs"
        >
          <option value="once">Once</option>
          <option value="session">Session</option>
          <option value="forever">Forever</option>
        </select>

        <div className="flex gap-2">
          <button
            onClick={() => commit("deny", false)}
            className="glass-btn-danger flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold text-white"
          >
            <XCircle className="h-3.5 w-3.5" />
            Deny
          </button>
          <button
            onClick={() => commit("allow", false)}
            className="glass-btn-emerald flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold text-white"
          >
            {event.risk.level === "safe" ? (
              <ShieldCheck className="h-3.5 w-3.5" />
            ) : (
              <CheckCircle2 className="h-3.5 w-3.5" />
            )}
            Allow
          </button>
        </div>
        </div>
      </div>
    </div>
  );
}
