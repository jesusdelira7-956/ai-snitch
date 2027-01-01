export type RiskLevel = "safe" | "review" | "caution";
export type DecisionAction = "allow" | "deny";
export type RuleScope = "once" | "session" | "forever";
export type OperationMode = "interactive" | "autopilot" | "silent_allow" | "silent_deny";
export type NetworkProfile = "home_dev" | "public_wifi" | "air_gapped_local_ai";

export interface ProcessNode {
  pid: number;
  ppid: number;
  start_time_ticks: number;
  exe_path: string;
  exe_sha256?: string | null;
  cmdline: string;
  uid: number;
}

export interface ProcessChain {
  leaf: ProcessNode;
  ancestors: ProcessNode[];
  via_label: string;
}

export interface TaintTag {
  path_pattern: string;
  category: string;
  observed_at: string;
}

export interface RiskAssessment {
  level: RiskLevel;
  score: number;
  reasons: string[];
  if_denied: string;
  requires_challenge: boolean;
  challenge_reason?: string | null;
}

export interface ConnectionEvent {
  id: string;
  timestamp: string;
  chain: ProcessChain;
  protocol: string;
  src_ip: string;
  src_port: number;
  dst_ip: string;
  dst_port: number;
  dst_domain?: string | null;
  bytes_sent_30s: number;
  taint_tags: TaintTag[];
  risk: RiskAssessment;
  dns_finding?: DnsTunnelingFinding | null;
  blocklist_hit?: string | null;
  verdict?: DecisionAction | null;
  rule_id?: string | null;
}

export interface DnsTunnelingFinding {
  fqdn: string;
  subdomain: string;
  entropy: number;
  subdomain_len: number;
  is_suspicious: boolean;
  reason: string;
}

export interface ConfigPinRecord {
  path: string;
  pinned_sha256?: string | null;
  current_sha256?: string | null;
  status: "valid" | "unpinned" | "tampered";
  last_checked: string;
  findings: { rule: string; severity: string; snippet: string }[];
}

export type LlmVerdictToken = "ALLOW" | "ALLOW_ONCE" | "REVIEW" | "DENY";

export interface LocalLlmAdvice {
  available: boolean;
  endpoint: string;
  model: string;
  summary: string;
  recommended_action?: DecisionAction | null;
  verdict_token?: LlmVerdictToken | null;
}

export interface RuleRecord {
  id: string;
  created_at: string;
  updated_at: string;
  profile: NetworkProfile;
  exe_path: string;
  exe_sha256?: string | null;
  via_label: string;
  dst_host: string;
  dst_port?: number | null;
  action: DecisionAction;
  scope: RuleScope;
  hit_count: number;
  notes: string;
}

export interface AlertEvent {
  id: string;
  timestamp: string;
  severity: "info" | "warning" | "critical";
  category: string;
  title: string;
  detail: string;
  via_label: string;
  dst_target: string;
}

export interface DaemonStatus {
  version: string;
  mode: OperationMode;
  profile: NetworkProfile;
  airgap_fail_closed: boolean;
  simulate_mode: boolean;
  active_rules: number;
  pending_prompts: number;
  total_connections: number;
  blocked_connections: number;
  firewall_paused?: boolean;
  local_llm_port?: number;
  local_llm_model?: string;
}
