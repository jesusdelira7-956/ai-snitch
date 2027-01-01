use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ProcessNode {
    pub pid: u32,
    pub ppid: u32,
    pub start_time_ticks: u64,
    pub exe_path: String,
    pub exe_sha256: Option<String>,
    pub cmdline: String,
    pub uid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessChain {
    pub leaf: ProcessNode,
    pub ancestors: Vec<ProcessNode>,
    pub via_label: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Protocol::Tcp => write!(f, "tcp"),
            Protocol::Udp => write!(f, "udp"),
            Protocol::Icmp => write!(f, "icmp"),
            Protocol::Other(p) => write!(f, "proto-{p}"),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Safe,
    Review,
    Caution,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RiskAssessment {
    pub level: RiskLevel,
    pub score: u8,
    pub reasons: Vec<String>,
    pub if_denied: String,
    pub requires_challenge: bool,
    pub challenge_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaintTag {
    pub path_pattern: String,
    pub category: String,
    pub observed_at: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DecisionAction {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuleScope {
    Once,
    Session,
    Forever,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OperationMode {
    Interactive,
    Autopilot,
    SilentAllow,
    SilentDeny,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum NetworkProfile {
    HomeDev,
    PublicWifi,
    AirGappedLocalAi,
}

impl std::fmt::Display for NetworkProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NetworkProfile::HomeDev => write!(f, "home_dev"),
            NetworkProfile::PublicWifi => write!(f, "public_wifi"),
            NetworkProfile::AirGappedLocalAi => write!(f, "air_gapped_local_ai"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConnectionEvent {
    pub id: String,
    pub timestamp: String,
    pub chain: ProcessChain,
    pub protocol: Protocol,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub dst_domain: Option<String>,
    pub bytes_sent_30s: u64,
    pub taint_tags: Vec<TaintTag>,
    pub risk: RiskAssessment,
    #[serde(default)]
    pub dns_finding: Option<DnsTunnelingFinding>,
    #[serde(default)]
    pub blocklist_hit: Option<String>,
    pub verdict: Option<DecisionAction>,
    pub rule_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DnsTunnelingFinding {
    pub fqdn: String,
    pub subdomain: String,
    pub entropy: f64,
    pub subdomain_len: usize,
    pub is_suspicious: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InjectionFinding {
    pub rule: String,
    pub severity: AlertSeverity,
    pub snippet: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PinStatus {
    Valid,
    Unpinned,
    Tampered,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfigPinRecord {
    pub path: String,
    pub pinned_sha256: Option<String>,
    pub current_sha256: Option<String>,
    pub status: PinStatus,
    pub last_checked: String,
    pub findings: Vec<InjectionFinding>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LlmVerdictToken {
    Allow,
    AllowOnce,
    Review,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalLlmAdvice {
    pub available: bool,
    pub endpoint: String,
    pub model: String,
    pub summary: String,
    pub recommended_action: Option<DecisionAction>,
    #[serde(default)]
    pub verdict_token: Option<LlmVerdictToken>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleRecord {
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
    pub profile: NetworkProfile,
    pub exe_path: String,
    pub exe_sha256: Option<String>,
    pub via_label: String,
    pub dst_host: String,
    pub dst_port: Option<u16>,
    pub protocol: Option<Protocol>,
    pub action: DecisionAction,
    pub scope: RuleScope,
    pub hit_count: u64,
    pub notes: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlertEvent {
    pub id: String,
    pub timestamp: String,
    pub severity: AlertSeverity,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub via_label: String,
    pub dst_target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonStatus {
    pub version: String,
    pub mode: OperationMode,
    pub profile: NetworkProfile,
    pub airgap_fail_closed: bool,
    pub simulate_mode: bool,
    pub active_rules: usize,
    pub pending_prompts: usize,
    pub total_connections: u64,
    pub blocked_connections: u64,
    #[serde(default)]
    pub firewall_paused: bool,
    #[serde(default = "default_llm_port")]
    pub local_llm_port: u16,
    #[serde(default = "default_llm_model")]
    pub local_llm_model: String,
}

fn default_llm_port() -> u16 {
    11434
}

fn default_llm_model() -> String {
    "qwen2.5:3b".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum IpcRequest {
    GetStatus,
    ListConnections { limit: usize },
    ListRules { profile: Option<NetworkProfile> },
    ListAlerts { limit: usize },
    SubmitDecision {
        event_id: String,
        action: DecisionAction,
        scope: RuleScope,
        challenge_confirmed: bool,
        #[serde(default)]
        wildcard_host: bool,
    },
    OverrideRule {
        rule_id: String,
        action: DecisionAction,
    },
    DeleteRule {
        rule_id: String,
    },
    SetMode {
        mode: OperationMode,
    },
    SetProfile {
        profile: NetworkProfile,
    },
    SetAirGapFailClosed {
        enabled: bool,
    },
    SetFirewallPaused {
        paused: bool,
    },
    AddRule {
        profile: NetworkProfile,
        via_label: String,
        dst_host: String,
        dst_port: Option<u16>,
        protocol: Option<Protocol>,
        action: DecisionAction,
        scope: RuleScope,
        notes: String,
    },
    TriggerDemoEvent {
        kind: Option<String>,
    },
    CheckDns {
        fqdn: String,
    },
    ListConfigPins,
    PinConfigFile {
        path: String,
    },
    ScanConfigFiles,
    AutoDiscoverConfigPins,
    AskLocalAdvisor {
        event_id: String,
        port: Option<u16>,
        model: Option<String>,
    },
    SetLocalLlmConfig {
        port: u16,
        model: String,
    },
    TestLocalAdvisor {
        port: u16,
        model: String,
    },
    BlocklistStats,
    SubscribeEvents,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum IpcResponse {
    Status(DaemonStatus),
    Connections(Vec<ConnectionEvent>),
    Rules(Vec<RuleRecord>),
    Alerts(Vec<AlertEvent>),
    DnsCheck(DnsTunnelingFinding),
    ConfigPins(Vec<ConfigPinRecord>),
    LocalAdvice(LocalLlmAdvice),
    BlocklistStats { domains: usize, cidrs: usize },
    Ack { ok: bool, message: String },
    Subscribed,
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum IpcEvent {
    ConnectionObserved(ConnectionEvent),
    PendingPrompt(ConnectionEvent),
    AlertRaised(AlertEvent),
    StatusChanged(DaemonStatus),
}
