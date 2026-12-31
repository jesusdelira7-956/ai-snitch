use ai_snitch_advisor::DeterministicAdvisor;
use ai_snitch_engine::{
    dns_entropy, BlocklistEngine, FileTaintTracker, ProcessTree, UploadSpikeTracker,
    DEFAULT_SPIKE_THRESHOLD_BYTES,
};
#[cfg(target_os = "linux")]
use ai_snitch_os_linux::nftables;
use ai_snitch_policy::{PolicyStore, RuleMatch};
use ai_snitch_protocol::{
    AlertEvent, AlertSeverity, ConnectionEvent, DaemonStatus, DecisionAction, IpcEvent,
    NetworkProfile, OperationMode, RiskLevel, RuleScope,
};
use ai_snitch_tamper::ConfigTamperShield;
use chrono::Utc;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, oneshot};
use uuid::Uuid;

enum EvalOutcome {
    Resolved(DecisionAction),
    NeedsPrompt {
        event_id: String,
        rx_opt: Option<oneshot::Receiver<DecisionAction>>,
        auto_block: bool,
    },
}
pub struct Coordinator {
    pub store: Mutex<PolicyStore>,
    pub mode: Mutex<OperationMode>,
    pub profile: Mutex<NetworkProfile>,
    pub airgap_fail_closed: Mutex<bool>,
    pub firewall_paused: Mutex<bool>,
    pub simulate_mode: bool,
    pub connections: Mutex<VecDeque<ConnectionEvent>>,
    pub pending: Mutex<HashMap<String, (ConnectionEvent, Option<oneshot::Sender<DecisionAction>>)>>,
    pub total_connections: Mutex<u64>,
    pub blocked_connections: Mutex<u64>,
    pub blocklist: Mutex<BlocklistEngine>,
    pub tamper_shield: Mutex<ConfigTamperShield>,
    pub process_tree: Mutex<ProcessTree>,
    pub taint_tracker: Mutex<FileTaintTracker>,
    pub upload_tracker: Mutex<UploadSpikeTracker>,
    pub local_llm_port: Mutex<u16>,
    pub local_llm_model: Mutex<String>,
    pub events_tx: broadcast::Sender<IpcEvent>,
}

impl Coordinator {
    pub fn new(store: PolicyStore, simulate_mode: bool) -> Arc<Self> {
        let (events_tx, _) = broadcast::channel(256);
        let saved_port = store
            .get_setting("local_llm_port")
            .ok()
            .flatten()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(11434);
        let saved_model = store
            .get_setting("local_llm_model")
            .ok()
            .flatten()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "qwen2.5:3b".to_string());
        Arc::new(Self {
            store: Mutex::new(store),
            mode: Mutex::new(OperationMode::Interactive),
            profile: Mutex::new(NetworkProfile::HomeDev),
            airgap_fail_closed: Mutex::new(false),
            firewall_paused: Mutex::new(false),
            simulate_mode,
            connections: Mutex::new(VecDeque::with_capacity(500)),
            pending: Mutex::new(HashMap::new()),
            total_connections: Mutex::new(0),
            blocked_connections: Mutex::new(0),
            blocklist: Mutex::new(BlocklistEngine::with_defaults()),
            tamper_shield: Mutex::new(ConfigTamperShield::new()),
            process_tree: Mutex::new(ProcessTree::new()),
            taint_tracker: Mutex::new(FileTaintTracker::default()),
            upload_tracker: Mutex::new(UploadSpikeTracker::default()),
            local_llm_port: Mutex::new(saved_port),
            local_llm_model: Mutex::new(saved_model),
            events_tx,
        })
    }

    pub fn status(&self) -> DaemonStatus {
        let mode = *self.mode.lock().unwrap();
        let profile = *self.profile.lock().unwrap();
        let airgap_fail_closed = *self.airgap_fail_closed.lock().unwrap();
        let firewall_paused = *self.firewall_paused.lock().unwrap();
        let active_rules = self
            .store
            .lock()
            .unwrap()
            .list_rules(None)
            .map(|r| r.len())
            .unwrap_or(0);
        let pending_prompts = self.pending.lock().unwrap().len();
        let total_connections = *self.total_connections.lock().unwrap();
        let blocked_connections = *self.blocked_connections.lock().unwrap();
        let local_llm_port = *self.local_llm_port.lock().unwrap();
        let local_llm_model = self.local_llm_model.lock().unwrap().clone();

        DaemonStatus {
            version: env!("CARGO_PKG_VERSION").to_string(),
            mode,
            profile,
            airgap_fail_closed,
            simulate_mode: self.simulate_mode,
            active_rules,
            pending_prompts,
            total_connections,
            blocked_connections,
            firewall_paused,
            local_llm_port,
            local_llm_model,
        }
    }

    pub fn set_local_llm_config(&self, port: u16, model: String) {
        *self.local_llm_port.lock().unwrap() = port;
        *self.local_llm_model.lock().unwrap() = model.clone();
        let store = self.store.lock().unwrap();
        let _ = store.set_setting("local_llm_port", &port.to_string());
        let _ = store.set_setting("local_llm_model", &model);
        drop(store);
        let _ = self.events_tx.send(IpcEvent::StatusChanged(self.status()));
    }

    pub fn set_firewall_paused(&self, paused: bool) {
        *self.firewall_paused.lock().unwrap() = paused;
        if !self.simulate_mode {
            #[cfg(target_os = "linux")]
            if paused {
                let _ = nftables::cleanup_table();
            } else {
                let profile = *self.profile.lock().unwrap();
                let fail_closed = *self.airgap_fail_closed.lock().unwrap();
                let _ = nftables::apply_ruleset(42, profile, fail_closed);
            }
        }
        let _ = self.events_tx.send(IpcEvent::StatusChanged(self.status()));
    }

    pub fn process_event(&self, event: ConnectionEvent) -> DecisionAction {
        match self.evaluate_event(event, false) {
            EvalOutcome::Resolved(action) => action,
            EvalOutcome::NeedsPrompt { auto_block, .. } => {
                if auto_block {
                    DecisionAction::Deny
                } else {
                    DecisionAction::Allow
                }
            }
        }
    }

    pub async fn process_event_async(
        &self,
        event: ConnectionEvent,
        prompt_timeout: std::time::Duration,
    ) -> DecisionAction {
        match self.evaluate_event(event, true) {
            EvalOutcome::Resolved(action) => action,
            EvalOutcome::NeedsPrompt {
                event_id,
                rx_opt,
                auto_block,
            } => {
                if auto_block {
                    return DecisionAction::Deny;
                }
                let Some(rx) = rx_opt else {
                    return DecisionAction::Allow;
                };
                match tokio::time::timeout(prompt_timeout, rx).await {
                    Ok(Ok(action)) => action,
                    _ => {
                        self.pending.lock().unwrap().remove(&event_id);
                        let profile = *self.profile.lock().unwrap();
                        let fallback = match profile {
                            NetworkProfile::PublicWifi | NetworkProfile::AirGappedLocalAi => {
                                DecisionAction::Deny
                            }
                            NetworkProfile::HomeDev => DecisionAction::Allow,
                        };
                        if fallback == DecisionAction::Deny {
                            *self.blocked_connections.lock().unwrap() += 1;
                        }
                        self.update_connection_verdict(&event_id, fallback, None);
                        let _ = self.events_tx.send(IpcEvent::StatusChanged(self.status()));
                        fallback
                    }
                }
            }
        }
    }

    fn evaluate_event(&self, mut event: ConnectionEvent, with_channel: bool) -> EvalOutcome {
        *self.total_connections.lock().unwrap() += 1;
        let profile = *self.profile.lock().unwrap();
        let mode = *self.mode.lock().unwrap();

        if let Some(domain) = &event.dst_domain {
            let finding = dns_entropy::analyze_fqdn(domain);
            if finding.is_suspicious {
                event.dns_finding = Some(finding);
            }
        }
        event.blocklist_hit = self
            .blocklist
            .lock()
            .unwrap()
            .check(event.dst_domain.as_deref(), &event.dst_ip);

        let (rule_match, prior_deny, allow_count, confidence) = {
            let store = self.store.lock().unwrap();
            let sig = PolicyStore::event_signature(&event);
            let rm = store.match_event(&event, profile).unwrap_or(RuleMatch::NoMatch);
            let pd = store.contradicts_prior_deny(&sig).unwrap_or(false);
            let ac = store.allow_count_for_signature(&sig).unwrap_or(0);
            let conf = store.confidence_for_signature(&sig).unwrap_or(0.0);
            (rm, pd, ac, conf)
        };

        let hash_mismatch = matches!(rule_match, RuleMatch::BinaryHashMismatch(_));
        event.risk = DeterministicAdvisor::assess(&event, profile, prior_deny, hash_mismatch);

        if let RuleMatch::Matched(rule) = rule_match {
            event.verdict = Some(rule.action);
            event.rule_id = Some(rule.id);
            if rule.action == DecisionAction::Deny {
                *self.blocked_connections.lock().unwrap() += 1;
            }
            self.record_connection(event.clone());
            let _ = self.events_tx.send(IpcEvent::ConnectionObserved(event));
            return EvalOutcome::Resolved(rule.action);
        }

        // Auto-block on high-severity security conditions
        let auto_block_reason = if !event.taint_tags.is_empty() {
            Some("Sensitive file taint correlated with outbound socket")
        } else if event.bytes_sent_30s > DEFAULT_SPIKE_THRESHOLD_BYTES {
            Some("Outbound upload spike (>50 MB / 30s) detected")
        } else if event.dns_finding.as_ref().is_some_and(|d| d.is_suspicious) {
            Some("High-entropy DNS tunneling suspected")
        } else if event.blocklist_hit.is_some() {
            Some("Destination matched local telemetry/exfil blocklist")
        } else if hash_mismatch {
            Some("Executable SHA-256 mismatch against existing rule")
        } else {
            None
        };

        if let Some(reason) = auto_block_reason {
            let alert = AlertEvent {
                id: Uuid::new_v4().to_string(),
                timestamp: Utc::now().to_rfc3339(),
                severity: AlertSeverity::Critical,
                category: "egress_shield".into(),
                title: format!("Auto-blocked {}", event.chain.via_label),
                detail: reason.into(),
                via_label: event.chain.via_label.clone(),
                dst_target: format!(
                    "{}:{}",
                    event.dst_domain.as_deref().unwrap_or(&event.dst_ip),
                    event.dst_port
                ),
            };
            let _ = self.store.lock().unwrap().insert_alert(&alert);
            let _ = self.events_tx.send(IpcEvent::AlertRaised(alert));
        }

        if profile == NetworkProfile::HomeDev
            && !auto_block_reason.is_some()
            && event.chain.via_label.starts_with("kernel (")
        {
            event.verdict = Some(DecisionAction::Allow);
            self.record_connection(event.clone());
            let _ = self.events_tx.send(IpcEvent::ConnectionObserved(event));
            return EvalOutcome::Resolved(DecisionAction::Allow);
        }

        match mode {
            OperationMode::SilentAllow if auto_block_reason.is_none() => {
                event.verdict = Some(DecisionAction::Allow);
                self.record_connection(event.clone());
                let _ = self.events_tx.send(IpcEvent::ConnectionObserved(event));
                EvalOutcome::Resolved(DecisionAction::Allow)
            }
            OperationMode::SilentDeny => {
                event.verdict = Some(DecisionAction::Deny);
                *self.blocked_connections.lock().unwrap() += 1;
                self.record_connection(event.clone());
                let _ = self.events_tx.send(IpcEvent::ConnectionObserved(event));
                EvalOutcome::Resolved(DecisionAction::Deny)
            }
            OperationMode::Autopilot
                if event.risk.level == RiskLevel::Safe
                    && auto_block_reason.is_none()
                    && !prior_deny
                    && (event.dst_ip == "127.0.0.1"
                        || event.dst_ip == "::1"
                        || (allow_count >= 3 && confidence >= 0.85)) =>
            {
                event.verdict = Some(DecisionAction::Allow);
                self.record_connection(event.clone());
                let _ = self.events_tx.send(IpcEvent::ConnectionObserved(event));
                EvalOutcome::Resolved(DecisionAction::Allow)
            }
            _ => {
                let auto_block = auto_block_reason.is_some();
                if with_channel && !auto_block && self.events_tx.receiver_count() == 0 {
                    let fallback = match profile {
                        NetworkProfile::PublicWifi | NetworkProfile::AirGappedLocalAi => {
                            DecisionAction::Deny
                        }
                        NetworkProfile::HomeDev => DecisionAction::Allow,
                    };
                    event.verdict = Some(fallback);
                    if fallback == DecisionAction::Deny {
                        *self.blocked_connections.lock().unwrap() += 1;
                    }
                    self.record_connection(event);
                    return EvalOutcome::Resolved(fallback);
                }
                let (tx_opt, rx_opt) = if with_channel {
                    let (tx, rx) = oneshot::channel();
                    (Some(tx), Some(rx))
                } else {
                    (None, None)
                };
                let event_id = event.id.clone();
                self.pending
                    .lock()
                    .unwrap()
                    .insert(event_id.clone(), (event.clone(), tx_opt));
                self.record_connection(event.clone());
                let _ = self.events_tx.send(IpcEvent::PendingPrompt(event));
                let _ = self.events_tx.send(IpcEvent::StatusChanged(self.status()));
                if auto_block {
                    *self.blocked_connections.lock().unwrap() += 1;
                }
                EvalOutcome::NeedsPrompt {
                    event_id,
                    rx_opt,
                    auto_block,
                }
            }
        }
    }

    pub fn submit_decision(
        &self,
        event_id: &str,
        action: DecisionAction,
        scope: RuleScope,
        challenge_confirmed: bool,
        wildcard_host: bool,
    ) -> Result<String, String> {
        let entry = self.pending.lock().unwrap().remove(event_id).or_else(|| {
            self.connections
                .lock()
                .unwrap()
                .iter()
                .find(|c| c.id == event_id)
                .cloned()
                .map(|ev| (ev, None))
        });
        let Some((mut event, tx_opt)) = entry else {
            return Err("pending event not found".into());
        };

        if action == DecisionAction::Allow && event.risk.requires_challenge && !challenge_confirmed {
            // Put it back and require explicit challenge confirmation
            self.pending
                .lock()
                .unwrap()
                .insert(event_id.to_string(), (event, tx_opt));
            return Err("challenge confirmation required for risky Allow".into());
        }

        if let Some(tx) = tx_opt {
            let _ = tx.send(action);
        }

        let profile = *self.profile.lock().unwrap();
        let store = self.store.lock().unwrap();
        let sig = PolicyStore::event_signature(&event);
        let _ = store.record_decision(&sig, action, event.risk.level, challenge_confirmed);

        if scope != RuleScope::Once {
            if let Ok(rule) = store.upsert_rule_from_event_opt(
                &event,
                profile,
                action,
                scope,
                &event.risk.if_denied,
                wildcard_host,
            ) {
                event.rule_id = Some(rule.id);
            }
        }
        drop(store);

        let via_match = event.chain.via_label.clone();
        let port_match = event.dst_port;
        event.verdict = Some(action);
        if action == DecisionAction::Deny {
            *self.blocked_connections.lock().unwrap() += 1;
        }
        self.update_connection_verdict(event_id, action, event.rule_id.clone());

        if wildcard_host && scope != RuleScope::Once {
            let mut pending = self.pending.lock().unwrap();
            let matching_ids: Vec<String> = pending
                .iter()
                .filter(|(_, (ev, _))| ev.chain.via_label == via_match && ev.dst_port == port_match)
                .map(|(id, _)| id.clone())
                .collect();
            for mid in matching_ids {
                if let Some((_mev, mtx)) = pending.remove(&mid) {
                    if let Some(tx) = mtx {
                        let _ = tx.send(action);
                    }
                    self.update_connection_verdict(&mid, action, event.rule_id.clone());
                }
            }
        }
        let _ = self.events_tx.send(IpcEvent::ConnectionObserved(event));
        let _ = self.events_tx.send(IpcEvent::StatusChanged(self.status()));
        Ok("decision applied".into())
    }

    pub fn set_mode(&self, mode: OperationMode) {
        *self.mode.lock().unwrap() = mode;
        let _ = self.events_tx.send(IpcEvent::StatusChanged(self.status()));
    }

    pub fn set_profile(&self, profile: NetworkProfile) {
        *self.profile.lock().unwrap() = profile;
        if !self.simulate_mode {
            #[cfg(target_os = "linux")]
            {
                let fail_closed = *self.airgap_fail_closed.lock().unwrap();
                let _ = nftables::apply_ruleset(42, profile, fail_closed);
            }
        }
        let _ = self.events_tx.send(IpcEvent::StatusChanged(self.status()));
    }

    pub fn set_airgap_fail_closed(&self, enabled: bool) {
        *self.airgap_fail_closed.lock().unwrap() = enabled;
        if !self.simulate_mode {
            #[cfg(target_os = "linux")]
            {
                let profile = *self.profile.lock().unwrap();
                let _ = nftables::apply_ruleset(42, profile, enabled);
            }
        }
        let _ = self.events_tx.send(IpcEvent::StatusChanged(self.status()));
    }

    fn record_connection(&self, event: ConnectionEvent) {
        let mut conns = self.connections.lock().unwrap();
        if conns.len() >= 500 {
            conns.pop_back();
        }
        conns.push_front(event);
    }

    fn update_connection_verdict(
        &self,
        event_id: &str,
        verdict: DecisionAction,
        rule_id: Option<String>,
    ) {
        let mut conns = self.connections.lock().unwrap();
        if let Some(c) = conns.iter_mut().find(|c| c.id == event_id) {
            c.verdict = Some(verdict);
            c.rule_id = rule_id;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_snitch_os_linux::simulator;
    use std::time::Duration;

    #[tokio::test]
    async fn process_event_async_resolves_on_submit_decision() {
        let coord = Coordinator::new(PolicyStore::open_in_memory().unwrap(), true);
        let _rx = coord.events_tx.subscribe(); // simulate connected UI
        let ev = simulator::make_demo_event(Some("cargo_safe"));
        let ev_id = ev.id.clone();

        let c2 = coord.clone();
        let handle = tokio::spawn(async move {
            c2.process_event_async(ev, Duration::from_secs(5)).await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        coord
            .submit_decision(&ev_id, DecisionAction::Deny, RuleScope::Once, false, false)
            .unwrap();

        let verdict = handle.await.unwrap();
        assert_eq!(verdict, DecisionAction::Deny);
    }

    #[tokio::test]
    async fn process_event_async_times_out_to_deny_in_airgap() {
        let coord = Coordinator::new(PolicyStore::open_in_memory().unwrap(), true);
        coord.set_profile(NetworkProfile::AirGappedLocalAi);
        let ev = simulator::make_demo_event(Some("cargo_safe"));

        let verdict = coord
            .process_event_async(ev, Duration::from_millis(30))
            .await;
        assert_eq!(verdict, DecisionAction::Deny);
    }
}
