use ai_snitch_protocol::{
    AlertEvent, AlertSeverity, ConnectionEvent, DecisionAction, NetworkProfile, Protocol,
    RiskLevel, RuleRecord, RuleScope,
};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleMatch {
    Matched(RuleRecord),
    BinaryHashMismatch(RuleRecord),
    NoMatch,
}

pub struct PolicyStore {
    conn: Connection,
}

impl PolicyStore {
    pub fn open(path: &Path) -> Result<Self, PolicyError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.init()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, PolicyError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init()?;
        Ok(store)
    }

    fn init(&self) -> Result<(), PolicyError> {
        self.conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS rules (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                profile TEXT NOT NULL,
                exe_path TEXT NOT NULL,
                exe_sha256 TEXT,
                via_label TEXT NOT NULL,
                dst_host TEXT NOT NULL,
                dst_port INTEGER,
                protocol TEXT,
                action TEXT NOT NULL,
                scope TEXT NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS decision_history (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                signature TEXT NOT NULL,
                action TEXT NOT NULL,
                risk_level TEXT NOT NULL,
                was_challenged INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT NOT NULL,
                via_label TEXT NOT NULL,
                dst_target TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            ",
        )?;
        Ok(())
    }

    pub fn event_signature(event: &ConnectionEvent) -> String {
        let host = event.dst_domain.as_deref().unwrap_or(&event.dst_ip);
        format!(
            "{}|{}|{}:{}",
            event.chain.via_label, event.protocol, host, event.dst_port
        )
    }

    pub fn match_event(
        &self,
        event: &ConnectionEvent,
        profile: NetworkProfile,
    ) -> Result<RuleMatch, PolicyError> {
        let profile_str = profile.to_string();
        let host = event.dst_domain.as_deref().unwrap_or(&event.dst_ip);
        let proto_str = event.protocol.to_string();

        let mut stmt = self.conn.prepare(
            "
            SELECT id, created_at, updated_at, profile, exe_path, exe_sha256, via_label,
                   dst_host, dst_port, protocol, action, scope, hit_count, notes
            FROM rules
            WHERE profile = ?1
              AND (via_label = ?2 OR via_label = '*')
              AND (dst_host = ?3 OR dst_host = ?4 OR dst_host = '*')
              AND (dst_port IS NULL OR dst_port = ?5)
              AND (protocol IS NULL OR protocol = ?6)
            ORDER BY
              CASE WHEN via_label != '*' THEN 0 ELSE 1 END,
              CASE WHEN dst_host != '*' THEN 0 ELSE 1 END,
              CASE WHEN dst_port IS NOT NULL THEN 0 ELSE 1 END,
              updated_at DESC
            LIMIT 1
            ",
        )?;

        let row = stmt
            .query_row(
                params![
                    profile_str,
                    event.chain.via_label,
                    host,
                    event.dst_ip,
                    event.dst_port as i64,
                    proto_str,
                ],
                |r| row_to_rule(r),
            )
            .optional()?;

        let Some(rule) = row else {
            return Ok(RuleMatch::NoMatch);
        };

        if let (Some(expected_sha), Some(actual_sha)) =
            (&rule.exe_sha256, &event.chain.leaf.exe_sha256)
        {
            if expected_sha != actual_sha {
                return Ok(RuleMatch::BinaryHashMismatch(rule));
            }
        }

        self.conn.execute(
            "UPDATE rules SET hit_count = hit_count + 1 WHERE id = ?1",
            params![rule.id],
        )?;

        Ok(RuleMatch::Matched(rule))
    }

    pub fn upsert_rule_from_event(
        &self,
        event: &ConnectionEvent,
        profile: NetworkProfile,
        action: DecisionAction,
        scope: RuleScope,
        notes: &str,
    ) -> Result<RuleRecord, PolicyError> {
        self.upsert_rule_from_event_opt(event, profile, action, scope, notes, false)
    }

    pub fn upsert_rule_from_event_opt(
        &self,
        event: &ConnectionEvent,
        profile: NetworkProfile,
        action: DecisionAction,
        scope: RuleScope,
        notes: &str,
        wildcard_host: bool,
    ) -> Result<RuleRecord, PolicyError> {
        let now = Utc::now().to_rfc3339();
        let id = Uuid::new_v4().to_string();
        let dst_host = if wildcard_host {
            "*".to_string()
        } else {
            event
                .dst_domain
                .clone()
                .unwrap_or_else(|| event.dst_ip.clone())
        };
        let proto_str = event.protocol.to_string();

        self.conn.execute(
            "
            INSERT INTO rules (
                id, created_at, updated_at, profile, exe_path, exe_sha256,
                via_label, dst_host, dst_port, protocol, action, scope, hit_count, notes
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 1, ?13)
            ",
            params![
                id,
                now,
                now,
                profile.to_string(),
                event.chain.leaf.exe_path,
                event.chain.leaf.exe_sha256,
                event.chain.via_label,
                dst_host,
                event.dst_port as i64,
                proto_str,
                action_to_str(action),
                scope_to_str(scope),
                notes,
            ],
        )?;

        Ok(RuleRecord {
            id,
            created_at: now.clone(),
            updated_at: now,
            profile,
            exe_path: event.chain.leaf.exe_path.clone(),
            exe_sha256: event.chain.leaf.exe_sha256.clone(),
            via_label: event.chain.via_label.clone(),
            dst_host,
            dst_port: Some(event.dst_port),
            protocol: Some(event.protocol),
            action,
            scope,
            hit_count: 1,
            notes: notes.to_string(),
        })
    }

    pub fn insert_manual_rule(
        &self,
        profile: NetworkProfile,
        via_label: &str,
        dst_host: &str,
        dst_port: Option<u16>,
        protocol: Option<Protocol>,
        action: DecisionAction,
        scope: RuleScope,
        notes: &str,
    ) -> Result<RuleRecord, PolicyError> {
        let now = Utc::now().to_rfc3339();
        let id = Uuid::new_v4().to_string();
        let proto_str = protocol.map(|p| p.to_string());

        self.conn.execute(
            "
            INSERT INTO rules (
                id, created_at, updated_at, profile, exe_path, exe_sha256,
                via_label, dst_host, dst_port, protocol, action, scope, hit_count, notes
            ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?9, ?10, ?11, 0, ?12)
            ",
            params![
                id,
                now,
                now,
                profile.to_string(),
                via_label,
                via_label,
                dst_host,
                dst_port.map(|p| p as i64),
                proto_str,
                action_to_str(action),
                scope_to_str(scope),
                notes,
            ],
        )?;

        Ok(RuleRecord {
            id,
            created_at: now.clone(),
            updated_at: now,
            profile,
            exe_path: via_label.to_string(),
            exe_sha256: None,
            via_label: via_label.to_string(),
            dst_host: dst_host.to_string(),
            dst_port,
            protocol,
            action,
            scope,
            hit_count: 0,
            notes: notes.to_string(),
        })
    }

    pub fn override_rule(
        &self,
        rule_id: &str,
        action: DecisionAction,
    ) -> Result<bool, PolicyError> {
        let now = Utc::now().to_rfc3339();
        let updated = self.conn.execute(
            "UPDATE rules SET action = ?1, updated_at = ?2 WHERE id = ?3",
            params![action_to_str(action), now, rule_id],
        )?;
        Ok(updated > 0)
    }

    pub fn delete_rule(&self, rule_id: &str) -> Result<bool, PolicyError> {
        let deleted = self
            .conn
            .execute("DELETE FROM rules WHERE id = ?1", params![rule_id])?;
        Ok(deleted > 0)
    }

    pub fn clear_session_rules(&self) -> Result<usize, PolicyError> {
        let deleted = self
            .conn
            .execute("DELETE FROM rules WHERE scope = 'session'", [])?;
        Ok(deleted)
    }

    pub fn list_rules(
        &self,
        profile: Option<NetworkProfile>,
    ) -> Result<Vec<RuleRecord>, PolicyError> {
        let mut out = Vec::new();
        if let Some(p) = profile {
            let mut stmt = self.conn.prepare(
                "SELECT id, created_at, updated_at, profile, exe_path, exe_sha256, via_label,
                        dst_host, dst_port, protocol, action, scope, hit_count, notes
                 FROM rules WHERE profile = ?1 ORDER BY updated_at DESC",
            )?;
            let rows = stmt.query_map(params![p.to_string()], row_to_rule)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, created_at, updated_at, profile, exe_path, exe_sha256, via_label,
                        dst_host, dst_port, protocol, action, scope, hit_count, notes
                 FROM rules ORDER BY updated_at DESC",
            )?;
            let rows = stmt.query_map([], row_to_rule)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn record_decision(
        &self,
        signature: &str,
        action: DecisionAction,
        risk_level: RiskLevel,
        was_challenged: bool,
    ) -> Result<(), PolicyError> {
        let id = Uuid::new_v4().to_string();
        let ts = Utc::now().to_rfc3339();
        let risk_str = match risk_level {
            RiskLevel::Safe => "safe",
            RiskLevel::Review => "review",
            RiskLevel::Caution => "caution",
        };
        self.conn.execute(
            "INSERT INTO decision_history (id, timestamp, signature, action, risk_level, was_challenged)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                id,
                ts,
                signature,
                action_to_str(action),
                risk_str,
                if was_challenged { 1 } else { 0 }
            ],
        )?;
        Ok(())
    }

    pub fn contradicts_prior_deny(&self, signature: &str) -> Result<bool, PolicyError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM decision_history WHERE signature = ?1 AND action = 'deny'",
            params![signature],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn confidence_for_signature(&self, signature: &str) -> Result<f32, PolicyError> {
        let total: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM decision_history WHERE signature = ?1",
            params![signature],
            |r| r.get(0),
        )?;
        if total == 0 {
            return Ok(0.0);
        }
        let allows: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM decision_history WHERE signature = ?1 AND action = 'allow'",
            params![signature],
            |r| r.get(0),
        )?;
        Ok(allows as f32 / total as f32)
    }

    pub fn allow_count_for_signature(&self, signature: &str) -> Result<u64, PolicyError> {
        let allows: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM decision_history WHERE signature = ?1 AND action = 'allow'",
            params![signature],
            |r| r.get(0),
        )?;
        Ok(allows as u64)
    }

    pub fn insert_alert(&self, alert: &AlertEvent) -> Result<(), PolicyError> {
        let sev = match alert.severity {
            AlertSeverity::Info => "info",
            AlertSeverity::Warning => "warning",
            AlertSeverity::Critical => "critical",
        };
        self.conn.execute(
            "INSERT INTO alerts (id, timestamp, severity, category, title, detail, via_label, dst_target)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                alert.id,
                alert.timestamp,
                sev,
                alert.category,
                alert.title,
                alert.detail,
                alert.via_label,
                alert.dst_target,
            ],
        )?;
        Ok(())
    }

    pub fn list_alerts(&self, limit: usize) -> Result<Vec<AlertEvent>, PolicyError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, severity, category, title, detail, via_label, dst_target
             FROM alerts ORDER BY timestamp DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |r| {
            let sev_str: String = r.get(2)?;
            let severity = match sev_str.as_str() {
                "critical" => AlertSeverity::Critical,
                "warning" => AlertSeverity::Warning,
                _ => AlertSeverity::Info,
            };
            Ok(AlertEvent {
                id: r.get(0)?,
                timestamp: r.get(1)?,
                severity,
                category: r.get(3)?,
                title: r.get(4)?,
                detail: r.get(5)?,
                via_label: r.get(6)?,
                dst_target: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, PolicyError> {
        let val = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), PolicyError> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }
}

fn action_to_str(action: DecisionAction) -> &'static str {
    match action {
        DecisionAction::Allow => "allow",
        DecisionAction::Deny => "deny",
    }
}

fn scope_to_str(scope: RuleScope) -> &'static str {
    match scope {
        RuleScope::Once => "once",
        RuleScope::Session => "session",
        RuleScope::Forever => "forever",
    }
}

fn row_to_rule(r: &rusqlite::Row<'_>) -> rusqlite::Result<RuleRecord> {
    let profile_str: String = r.get(3)?;
    let profile = match profile_str.as_str() {
        "public_wifi" => NetworkProfile::PublicWifi,
        "air_gapped_local_ai" => NetworkProfile::AirGappedLocalAi,
        _ => NetworkProfile::HomeDev,
    };
    let port_opt: Option<i64> = r.get(8)?;
    let proto_opt: Option<String> = r.get(9)?;
    let protocol = proto_opt.map(|p| match p.as_str() {
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        "icmp" => Protocol::Icmp,
        _ => Protocol::Other(0),
    });
    let action_str: String = r.get(10)?;
    let action = if action_str == "deny" {
        DecisionAction::Deny
    } else {
        DecisionAction::Allow
    };
    let scope_str: String = r.get(11)?;
    let scope = match scope_str.as_str() {
        "once" => RuleScope::Once,
        "session" => RuleScope::Session,
        _ => RuleScope::Forever,
    };
    Ok(RuleRecord {
        id: r.get(0)?,
        created_at: r.get(1)?,
        updated_at: r.get(2)?,
        profile,
        exe_path: r.get(4)?,
        exe_sha256: r.get(5)?,
        via_label: r.get(6)?,
        dst_host: r.get(7)?,
        dst_port: port_opt.map(|p| p as u16),
        protocol,
        action,
        scope,
        hit_count: r.get::<_, i64>(12)? as u64,
        notes: r.get(13)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_snitch_protocol::{ProcessChain, ProcessNode, RiskAssessment};

    fn sample_event(sha: &str) -> ConnectionEvent {
        ConnectionEvent {
            id: "ev-1".into(),
            timestamp: Utc::now().to_rfc3339(),
            chain: ProcessChain {
                leaf: ProcessNode {
                    pid: 200,
                    ppid: 100,
                    start_time_ticks: 1234,
                    exe_path: "/usr/bin/curl".into(),
                    exe_sha256: Some(sha.into()),
                    cmdline: "curl https://example.com".into(),
                    uid: 1000,
                },
                ancestors: vec![],
                via_label: "cursor via curl".into(),
            },
            protocol: Protocol::Tcp,
            src_ip: "10.0.0.5".into(),
            src_port: 51234,
            dst_ip: "93.184.216.34".into(),
            dst_port: 443,
            dst_domain: Some("example.com".into()),
            bytes_sent_30s: 0,
            taint_tags: vec![],
            risk: RiskAssessment {
                level: RiskLevel::Review,
                score: 50,
                reasons: vec![],
                if_denied: "curl blocked".into(),
                requires_challenge: false,
                challenge_reason: None,
            },
            verdict: None,
            dns_finding: None,
            blocklist_hit: None,
            rule_id: None,
        }
    }

    #[test]
    fn rule_matching_and_sha256_tamper_detection() {
        let store = PolicyStore::open_in_memory().unwrap();
        let ev = sample_event("abc123");
        store
            .upsert_rule_from_event(
                &ev,
                NetworkProfile::HomeDev,
                DecisionAction::Allow,
                RuleScope::Forever,
                "test rule",
            )
            .unwrap();

        match store.match_event(&ev, NetworkProfile::HomeDev).unwrap() {
            RuleMatch::Matched(r) => assert_eq!(r.action, DecisionAction::Allow),
            other => panic!("expected Matched, got {other:?}"),
        }

        // Different profile should not match
        assert_eq!(
            store.match_event(&ev, NetworkProfile::PublicWifi).unwrap(),
            RuleMatch::NoMatch
        );

        // Tampered binary SHA-256 must trigger BinaryHashMismatch
        let tampered = sample_event("evil999");
        match store.match_event(&tampered, NetworkProfile::HomeDev).unwrap() {
            RuleMatch::BinaryHashMismatch(_) => {}
            other => panic!("expected BinaryHashMismatch, got {other:?}"),
        }
    }

    #[test]
    fn prior_deny_contradiction_detected() {
        let store = PolicyStore::open_in_memory().unwrap();
        let ev = sample_event("abc123");
        let sig = PolicyStore::event_signature(&ev);
        assert!(!store.contradicts_prior_deny(&sig).unwrap());
        store
            .record_decision(&sig, DecisionAction::Deny, RiskLevel::Caution, false)
            .unwrap();
        assert!(store.contradicts_prior_deny(&sig).unwrap());
    }
}
