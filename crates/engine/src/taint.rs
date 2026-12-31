use crate::process_tree::ProcessKey;
use ai_snitch_protocol::{ProcessChain, TaintTag};
use chrono::Utc;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const SENSITIVE_PATTERNS: &[(&str, &str)] = &[
    ("/.ssh", "ssh_keys"),
    ("\\.ssh", "ssh_keys"),
    ("/.gnupg", "gpg_keys"),
    ("/.aws/credentials", "cloud_creds"),
    ("/.kube/config", "kube_creds"),
    ("/.env", "dotenv_secret"),
    (".env.", "dotenv_secret"),
    ("Credentials", "windows_creds"),
];

#[derive(Debug, Clone)]
struct TaintEntry {
    tag: TaintTag,
    expires_at: Instant,
}

#[derive(Debug)]
pub struct FileTaintTracker {
    ttl: Duration,
    canary_paths: Vec<String>,
    taints: HashMap<ProcessKey, Vec<TaintEntry>>,
}

impl Default for FileTaintTracker {
    fn default() -> Self {
        Self::new(Duration::from_secs(60))
    }
}

impl FileTaintTracker {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            canary_paths: Vec::new(),
            taints: HashMap::new(),
        }
    }

    pub fn add_canary_path(&mut self, path: impl Into<String>) {
        self.canary_paths.push(path.into());
    }

    pub fn classify_sensitive_path(&self, path: &str) -> Option<(String, String)> {
        for canary in &self.canary_paths {
            if path.contains(canary) {
                return Some((canary.clone(), "canary_file".to_string()));
            }
        }
        for (pat, cat) in SENSITIVE_PATTERNS {
            if path.contains(pat) {
                return Some(((*pat).to_string(), (*cat).to_string()));
            }
        }
        None
    }

    pub fn record_access(&mut self, key: ProcessKey, path: &str, now: Instant) -> bool {
        let Some((pattern, category)) = self.classify_sensitive_path(path) else {
            return false;
        };
        let entry = TaintEntry {
            tag: TaintTag {
                path_pattern: pattern,
                category,
                observed_at: Utc::now().to_rfc3339(),
            },
            expires_at: now + self.ttl,
        };
        self.taints.entry(key).or_default().push(entry);
        true
    }

    pub fn check_chain_taint(&mut self, chain: &ProcessChain, now: Instant) -> Vec<TaintTag> {
        let mut collected = Vec::new();
        let keys: Vec<ProcessKey> = std::iter::once((chain.leaf.pid, chain.leaf.start_time_ticks))
            .chain(chain.ancestors.iter().map(|a| (a.pid, a.start_time_ticks)))
            .collect();

        for key in keys {
            if let Some(entries) = self.taints.get_mut(&key) {
                entries.retain(|e| e.expires_at > now);
                for e in entries.iter() {
                    collected.push(e.tag.clone());
                }
            }
        }
        collected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_snitch_protocol::ProcessNode;

    #[test]
    fn parent_taint_propagates_to_child_and_expires() {
        let mut tracker = FileTaintTracker::new(Duration::from_secs(30));
        let t0 = Instant::now();
        assert!(tracker.record_access((100, 1000), "/home/user/.ssh/id_rsa", t0));

        let chain = ProcessChain {
            leaf: ProcessNode {
                pid: 102,
                ppid: 100,
                start_time_ticks: 2000,
                exe_path: "/usr/bin/curl".into(),
                exe_sha256: None,
                cmdline: "curl".into(),
                uid: 1000,
            },
            ancestors: vec![ProcessNode {
                pid: 100,
                ppid: 1,
                start_time_ticks: 1000,
                exe_path: "/opt/cursor/cursor".into(),
                exe_sha256: None,
                cmdline: "cursor".into(),
                uid: 1000,
            }],
            via_label: "cursor via curl".into(),
        };

        let tags = tracker.check_chain_taint(&chain, t0 + Duration::from_secs(5));
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].category, "ssh_keys");

        let expired = tracker.check_chain_taint(&chain, t0 + Duration::from_secs(31));
        assert!(expired.is_empty());
    }
}
