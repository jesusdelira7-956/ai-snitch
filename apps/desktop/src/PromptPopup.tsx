import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { AlertTriangle, CheckCircle2, ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import type { ConnectionEvent, DecisionAction, LocalLlmAdvice, RuleScope } from "./types";

function formatProtocol(p: unknown): string {
  if (typeof p === "string") return p.toUpperCase();
  if (p && typeof p === "object" && "other" in p) {
    const num = (p as { other: number }).other;
    return num === 2 ? "IGMP" : `PROTO-${num}`;
  }
  return "NET";
}

export default function PromptPopup() {
  const [event, setEvent] = useState<ConnectionEvent | null>(null);
  const [scope, setScope] = useState<RuleScope>("forever");
  const [challengeOpen, setChallengeOpen] = useState(false);
  const [wildcardHost, setWildcardHost] = useState(true);
  const [advice, setAdvice] = useState<LocalLlmAdvice | null>(null);
  const [askingLlm, setAskingLlm] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    invoke<ConnectionEvent | null>("get_latest_prompt")
      .then((latest) => {
        if (latest) {
          setEvent(latest);
          setWildcardHost(latest.risk.level !== "caution");
        }
      })
      .catch(() => {});

    const unlisten = listen<{ type: string; payload: ConnectionEvent }>(
      "ai-snitch://event",
      (ev) => {
        if (ev.payload.type === "pending_prompt") {
          setEvent((prev) => {
            if (prev) return prev;
            setWildcardHost(ev.payload.payload.risk.level !== "caution");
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
      await invoke("submit_decision", {
        eventId: event.id,
        action,
        scope,
        challengeConfirmed,
        wildcardHost,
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
      <div className="flex h-screen items-center justify-center bg-[#090c10] p-6 text-slate-400">
        Waiting for connection prompt...
      </div>
    );
  }

  const target = event.dst_domain ?? event.dst_ip;
  const riskBadge =
    event.risk.level === "caution"
      ? "border-red-500/40 bg-red-500/15 text-red-300"
      : event.risk.level === "review"
      ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
      : "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";

  return (
    <div className="lab-bg flex h-screen flex-col justify-between p-4 text-slate-100">
      <div className="flex-1 space-y-2.5 overflow-y-auto pr-1">
        <div className="flex items-center justify-between border-b border-sky-400/15 pb-2">
          <div className="flex items-center gap-2">
            <img
              src="/jesse-logo.png"
              alt="Jesse In The Lab"
              className="h-6 w-6 rounded-full object-cover ring-1 ring-sky-400/45"
            />
            <span className="text-xs font-semibold tracking-wider text-sky-200 uppercase">
              AI-Snitch Connection Guard
            </span>
          </div>
          <span className={`rounded border px-2 py-0.5 text-xs font-semibold uppercase ${riskBadge}`}>
            {event.risk.level}
          </span>
        </div>

        <div className="glass-card rounded-xl p-3">
          <div className="flex items-center justify-between">
            <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-emerald-300">
              {event.chain.via_label}
            </span>
            <span className="font-mono text-xs text-slate-400">
              {formatProtocol(event.protocol)} :{event.dst_port}
            </span>
          </div>
          <div className="mt-2 font-mono text-sm text-slate-100">
            {target}:{event.dst_port}
          </div>
          <div className="mt-1 truncate font-mono text-[11px] text-slate-400">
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

        <div className="glass-card rounded-xl p-2.5 text-xs text-slate-300">
          <span className="font-semibold text-slate-200">If Denied: </span>
          {event.risk.if_denied}
        </div>

        {(event.dns_finding?.is_suspicious || event.blocklist_hit) && (
          <div className="flex flex-wrap gap-1.5 text-[11px]">
            {event.dns_finding?.is_suspicious && (
              <span className="rounded border border-red-500/40 bg-red-500/15 px-2 py-0.5 text-red-300">
                DNS TUNNEL: H={event.dns_finding.entropy.toFixed(2)}
              </span>
            )}
            {event.blocklist_hit && (
              <span className="rounded border border-red-500/40 bg-red-500/15 px-2 py-0.5 text-red-300">
                BLOCKLIST: {event.blocklist_hit}
              </span>
            )}
          </div>
        )}

        <div className="glass-card rounded-xl p-2.5 text-xs">
          <div className="flex items-center justify-between">
            <span className="text-slate-400">Local LLM Advisor (127.0.0.1)</span>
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
                } catch (e) {
                  setError(String(e));
                } finally {
                  setAskingLlm(false);
                }
              }}
              className="rounded border border-slate-700 bg-slate-800 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-700 disabled:opacity-50"
            >
              {askingLlm ? "Querying..." : "Ask Local Advisor"}
            </button>
          </div>
          {advice && (
            <p className="mt-1.5 text-[11px] text-slate-300">
              {advice.summary}
            </p>
          )}
        </div>

        {error && <div className="text-xs text-red-400">{error}</div>}
      </div>

      <div className="space-y-2 border-t border-[#1e2736] pt-3">
        {challengeOpen && (
          <div className="rounded-lg border border-red-500/50 bg-red-950/40 p-2.5 text-xs text-red-200">
            <div className="flex items-center gap-1.5 font-semibold">
              <AlertTriangle className="h-4 w-4 text-red-400" />
              Are you sure?
            </div>
            <p className="mt-1 text-red-300">{event.risk.challenge_reason}</p>
            <div className="mt-2 flex gap-2">
              <button
                onClick={() => commit("allow", true)}
                className="rounded bg-red-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-red-500"
              >
                Confirm Allow
              </button>
              <button
                onClick={() => setChallengeOpen(false)}
                className="rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
            </div>
          </div>
        )}
        <label className="flex items-center gap-2 text-[11px] text-slate-300">
          <input
            type="checkbox"
            checked={wildcardHost}
            onChange={(e) => setWildcardHost(e.target.checked)}
          />
          Apply to all IPs/hosts (*) for this process
        </label>
        <div className="flex items-center justify-between">
        <select
          value={scope}
          onChange={(e) => setScope(e.target.value as RuleScope)}
          className="rounded border border-[#1e2736] bg-[#11161f] px-2.5 py-1.5 text-xs text-slate-200"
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
