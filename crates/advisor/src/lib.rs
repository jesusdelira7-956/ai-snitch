pub mod local_llm;
pub mod windows_catalog;

use ai_snitch_engine::DEFAULT_SPIKE_THRESHOLD_BYTES;
use ai_snitch_protocol::{ConnectionEvent, NetworkProfile, RiskAssessment, RiskLevel};
use std::net::IpAddr;
use windows_catalog::WinPolicyTier;

const KNOWN_DEV_DOMAINS: &[&str] = &[
    "registry.npmjs.org",
    "crates.io",
    "static.crates.io",
    "pypi.org",
    "files.pythonhosted.org",
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
];

const RISKY_CHILD_BINARIES: &[&str] = &[
    "curl",
    "wget",
    "nc",
    "ncat",
    "socat",
    "python",
    "python3",
    "powershell.exe",
    "pwsh",
];

pub struct DeterministicAdvisor;

impl DeterministicAdvisor {
    pub fn assess(
        event: &ConnectionEvent,
        profile: NetworkProfile,
        prior_deny_contradiction: bool,
        binary_hash_mismatch: bool,
    ) -> RiskAssessment {
        let mut level = RiskLevel::Safe;
        let mut score: u8 = 10;
        let mut reasons = Vec::new();
        let mut requires_challenge = false;
        let mut challenge_reason = None;

        let is_loopback = is_loopback_ip(&event.dst_ip);
        let is_private = is_private_ip(&event.dst_ip);
        let target = event.dst_domain.as_deref().unwrap_or(&event.dst_ip);
        let ip_owner = windows_catalog::identify_ip_owner(&event.dst_ip);
        let win_intel = windows_catalog::classify_windows_process(
            &event.chain.via_label,
            &event.chain.leaf.exe_path,
            event.dst_port,
        );

        if let Some(intel) = win_intel {
            if intel.tier == WinPolicyTier::MasqueradeCaution {
                level = RiskLevel::Caution;
                score = 95;
                reasons.push(intel.recommendation.into());
                requires_challenge = true;
                challenge_reason = Some(
                    "System binary name executing outside C:\\Windows\\ (possible masquerading malware)."
                        .into(),
                );
            }
        }

        if binary_hash_mismatch {
            level = RiskLevel::Caution;
            score = 95;
            reasons.push("Executable SHA-256 changed since rule was created".into());
            requires_challenge = true;
            challenge_reason = Some(
                "Binary hash mismatch detected. Allow only if you intentionally updated this tool."
                    .into(),
            );
        }

        if !event.taint_tags.is_empty() && !is_loopback {
            level = RiskLevel::Caution;
            score = score.max(95);
            let cats: Vec<&str> = event
                .taint_tags
                .iter()
                .map(|t| t.category.as_str())
                .collect();
            reasons.push(format!(
                "Process lineage recently read sensitive files ({})",
                cats.join(", ")
            ));
            requires_challenge = true;
            challenge_reason.get_or_insert_with(|| {
                "Process chain touched sensitive credentials/keys before opening an external socket."
                    .into()
            });
        }

        if event.bytes_sent_30s > DEFAULT_SPIKE_THRESHOLD_BYTES {
            level = RiskLevel::Caution;
            score = score.max(90);
            let mb = event.bytes_sent_30s as f64 / (1024.0 * 1024.0);
            reasons.push(format!("Upload spike detected ({mb:.1} MB in 30s)"));
            requires_challenge = true;
            challenge_reason.get_or_insert_with(|| {
                format!("Outbound upload volume ({mb:.1} MB / 30s) exceeds 50 MB threshold.")
            });
        }

        if profile == NetworkProfile::AirGappedLocalAi && !is_loopback && !is_private {
            level = RiskLevel::Caution;
            score = score.max(92);
            reasons.push("Air-Gapped Local AI profile forbids external egress".into());
            requires_challenge = true;
            challenge_reason.get_or_insert_with(|| {
                "You are in Air-Gapped Local AI mode; allowing external traffic breaks isolation."
                    .into()
            });
        }

        if let Some(dns) = &event.dns_finding {
            if dns.is_suspicious {
                level = RiskLevel::Caution;
                score = score.max(92);
                reasons.push(format!("DNS tunneling suspected: {}", dns.reason));
                requires_challenge = true;
                challenge_reason.get_or_insert_with(|| {
                    "High-entropy DNS subdomain detected (possible data exfiltration).".into()
                });
            }
        }

        if let Some(hit) = &event.blocklist_hit {
            level = RiskLevel::Caution;
            score = score.max(95);
            reasons.push(format!("Matched local blocklist ({hit})"));
            requires_challenge = true;
            challenge_reason.get_or_insert_with(|| {
                format!("Destination matched local telemetry/exfil blocklist ({hit}).")
            });
        }

        let via_lower = event.chain.via_label.to_ascii_lowercase();
        let is_via_child = via_lower.contains(" via ");
        let is_risky_child = is_via_child
            && RISKY_CHILD_BINARIES
                .iter()
                .any(|b| via_lower.ends_with(b));

        if is_risky_child
            && event.dst_domain.is_none()
            && !is_loopback
            && !is_private
            && !matches!(event.dst_port, 80 | 443 | 53)
        {
            level = RiskLevel::Caution;
            score = score.max(85);
            reasons.push(format!(
                "AI-spawned child ({}) connecting to raw public IP on non-standard port {}",
                event.chain.via_label, event.dst_port
            ));
            requires_challenge = true;
            challenge_reason.get_or_insert_with(|| {
                "AI-spawned utility is reaching a raw IP on a non-standard port.".into()
            });
        }

        if level == RiskLevel::Safe {
            if is_loopback {
                score = 5;
                reasons.push("Localhost loopback traffic".into());
            } else if is_multicast_ip(&event.dst_ip) && profile == NetworkProfile::HomeDev {
                score = 8;
                reasons.push("Local multicast/mDNS traffic in Home Dev profile".into());
            } else if is_private && profile == NetworkProfile::HomeDev {
                score = 12;
                reasons.push("Private LAN traffic in Home Dev profile".into());
            } else if event
                .dst_domain
                .as_deref()
                .is_some_and(|d| KNOWN_DEV_DOMAINS.iter().any(|k| d.ends_with(k)))
            {
                score = 18;
                reasons.push(format!("Known developer registry/host ({target})"));
            } else if let Some(intel) = win_intel {
                match intel.tier {
                    WinPolicyTier::EssentialAllow => {
                        score = 15;
                        reasons.push(format!("{} — {}", intel.recommendation, intel.role));
                    }
                    WinPolicyTier::OptionalDenyPrivacy => {
                        level = RiskLevel::Review;
                        score = 45;
                        reasons.push(format!("{} — {}", intel.recommendation, intel.role));
                    }
                    WinPolicyTier::MasqueradeCaution => {}
                }
            } else if is_via_child {
                level = RiskLevel::Review;
                score = 55;
                reasons.push(format!(
                    "Indirect child process ({}) opening external connection",
                    event.chain.via_label
                ));
            } else if !matches!(event.dst_port, 80 | 443 | 53) {
                level = RiskLevel::Review;
                score = 50;
                reasons.push(format!("Non-standard outbound port {}", event.dst_port));
            } else {
                level = RiskLevel::Review;
                score = 35;
                reasons.push(format!("Unseen external destination ({target})"));
            }

            if let Some(owner) = ip_owner {
                reasons.push(format!("Destination IP owner: {owner}"));
            }
        }

        if prior_deny_contradiction {
            if level == RiskLevel::Safe {
                level = RiskLevel::Review;
            }
            score = score.max(70);
            reasons.push("Contradicts a previous Deny decision for this signature".into());
            requires_challenge = true;
            challenge_reason.get_or_insert_with(|| {
                "This connection was previously denied. Confirm you want to override.".into()
            });
        }

        let if_denied = match win_intel {
            Some(intel) if event.taint_tags.is_empty() => intel.if_denied.to_string(),
            _ => build_if_denied_note(event, is_loopback, target),
        };

        RiskAssessment {
            level,
            score,
            reasons,
            if_denied,
            requires_challenge,
            challenge_reason,
        }
    }
}

fn build_if_denied_note(event: &ConnectionEvent, is_loopback: bool, target: &str) -> String {
    if is_loopback {
        return format!(
            "{} will fail to reach local service on port {} (e.g. local LLM/dev server).",
            event.chain.via_label, event.dst_port
        );
    }
    if !event.taint_tags.is_empty() {
        return format!(
            "Blocks {} from sending data to {} after reading sensitive files; safe to deny.",
            event.chain.via_label, target
        );
    }
    if event.chain.via_label.contains(" via ") {
        return format!(
            "Child command {} will fail to reach {}:{}; parent AI harness stays running.",
            event.chain.via_label, target, event.dst_port
        );
    }
    format!(
        "{} will receive a connection refused/timeout for {}:{}.",
        event.chain.via_label, target, event.dst_port
    )
}

fn is_loopback_ip(ip: &str) -> bool {
    ip.parse::<IpAddr>().is_ok_and(|a| a.is_loopback())
}

fn is_multicast_ip(ip: &str) -> bool {
    ip.parse::<IpAddr>().is_ok_and(|a| a.is_multicast())
}

fn is_private_ip(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_private() || v4.is_link_local(),
        Ok(IpAddr::V6(v6)) => v6.is_unique_local() || v6.is_unicast_link_local(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_snitch_protocol::{ProcessChain, ProcessNode, Protocol, TaintTag};
    use std::time::Instant;

    fn base_event(via: &str, dst_ip: &str, domain: Option<&str>, port: u16) -> ConnectionEvent {
        ConnectionEvent {
            id: "1".into(),
            timestamp: "2026-12-30T00:00:00Z".into(),
            chain: ProcessChain {
                leaf: ProcessNode {
                    pid: 10,
                    ppid: 1,
                    start_time_ticks: 10,
                    exe_path: "/usr/bin/test".into(),
                    exe_sha256: None,
                    cmdline: "test".into(),
                    uid: 1000,
                },
                ancestors: vec![],
                via_label: via.into(),
            },
            protocol: Protocol::Tcp,
            src_ip: "10.0.0.2".into(),
            src_port: 40000,
            dst_ip: dst_ip.into(),
            dst_port: port,
            dst_domain: domain.map(str::to_string),
            bytes_sent_30s: 0,
            taint_tags: vec![],
            risk: RiskAssessment {
                level: RiskLevel::Safe,
                score: 0,
                reasons: vec![],
                if_denied: String::new(),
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
    fn classifies_under_5ms_and_triggers_challenge_on_taint() {
        let mut ev = base_event("cursor via curl", "198.51.100.10", None, 8443);
        ev.taint_tags.push(TaintTag {
            path_pattern: "/.ssh".into(),
            category: "ssh_keys".into(),
            observed_at: "2026-12-30T00:00:00Z".into(),
        });

        let t0 = Instant::now();
        let risk = DeterministicAdvisor::assess(&ev, NetworkProfile::HomeDev, false, false);
        assert!(t0.elapsed().as_millis() < 5);
        assert_eq!(risk.level, RiskLevel::Caution);
        assert!(risk.requires_challenge);
        assert!(risk.if_denied.contains("sensitive files"));
    }

    #[test]
    fn known_dev_registry_is_safe() {
        let ev = base_event("cargo", "54.230.1.1", Some("crates.io"), 443);
        let risk = DeterministicAdvisor::assess(&ev, NetworkProfile::HomeDev, false, false);
        assert_eq!(risk.level, RiskLevel::Safe);
        assert!(!risk.requires_challenge);
    }

    #[test]
    fn classifies_windows_essential_optional_and_masquerade() {
        let mut defender = base_event("services.exe via MpDefenderCoreService.exe", "20.190.157.15", None, 443);
        defender.chain.leaf.exe_path = r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MpDefenderCoreService.exe".into();
        let r_def = DeterministicAdvisor::assess(&defender, NetworkProfile::HomeDev, false, false);
        assert_eq!(r_def.level, RiskLevel::Safe);
        assert!(r_def.reasons.iter().any(|r| r.contains("RECOMMENDED: ALLOW")));

        let mut bg = base_event("svchost.exe via backgroundTaskHost.exe", "40.116.110.236", None, 443);
        bg.chain.leaf.exe_path = r"C:\Windows\System32\backgroundTaskHost.exe".into();
        let r_bg = DeterministicAdvisor::assess(&bg, NetworkProfile::HomeDev, false, false);
        assert_eq!(r_bg.level, RiskLevel::Review);
        assert!(r_bg.reasons.iter().any(|r| r.contains("RECOMMENDED: DENY")));

        let mut masq = base_event("svchost.exe", "40.116.110.236", None, 443);
        masq.chain.leaf.exe_path = r"C:\Temp\svchost.exe".into();
        let r_masq = DeterministicAdvisor::assess(&masq, NetworkProfile::HomeDev, false, false);
        assert_eq!(r_masq.level, RiskLevel::Caution);
        assert!(r_masq.requires_challenge);
    }

    #[test]
    fn classifies_linux_essential_optional_and_masquerade() {
        let mut dns = base_event("systemd-resolved", "8.8.8.8", None, 53);
        dns.chain.leaf.exe_path = "/usr/lib/systemd/systemd-resolved".into();
        let r_dns = DeterministicAdvisor::assess(&dns, NetworkProfile::HomeDev, false, false);
        assert_eq!(r_dns.level, RiskLevel::Safe);
        assert!(r_dns.reasons.iter().any(|r| r.contains("RECOMMENDED: ALLOW")));

        let mut tel = base_event("whoopsie", "91.189.91.48", None, 443);
        tel.chain.leaf.exe_path = "/usr/bin/whoopsie".into();
        let r_tel = DeterministicAdvisor::assess(&tel, NetworkProfile::HomeDev, false, false);
        assert_eq!(r_tel.level, RiskLevel::Review);
        assert!(r_tel.reasons.iter().any(|r| r.contains("RECOMMENDED: DENY")));

        let mut l_masq = base_event("systemd-resolved", "8.8.8.8", None, 53);
        l_masq.chain.leaf.exe_path = "/tmp/systemd-resolved".into();
        let r_lmasq = DeterministicAdvisor::assess(&l_masq, NetworkProfile::HomeDev, false, false);
        assert_eq!(r_lmasq.level, RiskLevel::Caution);
        assert!(r_lmasq.requires_challenge);

        assert_eq!(
            windows_catalog::identify_ip_owner("91.189.91.83"),
            Some("Canonical Group Limited (Ubuntu / Zorin OS APT Archive, AS41231)")
        );
        assert_eq!(
            windows_catalog::identify_ip_owner("2001:67c:1360:8001::24"),
            Some("Canonical Group Limited (Ubuntu / Zorin OS APT Archive, AS41231)")
        );
        assert_eq!(
            windows_catalog::identify_ip_owner("209.132.181.25"),
            Some("Fedora / Red Hat Infrastructure (AS22625)")
        );
        assert_eq!(
            windows_catalog::identify_ip_owner("95.217.163.246"),
            Some("Arch Linux (pkgbuild.com / Hetzner AS24940)")
        );
        assert_eq!(
            windows_catalog::identify_ip_owner("2a04:4e42::204"),
            Some("Fastly CDN (crates.io / PyPI / Debian / Flathub)")
        );
        let mut apt = base_event("packagekitd via http", "91.189.91.83", None, 80);
        apt.chain.leaf.exe_path = "/usr/lib/apt/methods/http".into();
        let r_apt = DeterministicAdvisor::assess(&apt, NetworkProfile::HomeDev, false, false);
        assert_eq!(r_apt.level, RiskLevel::Safe);
        assert!(r_apt.reasons.iter().any(|r| r.contains("RECOMMENDED: ALLOW")));
    }
}
