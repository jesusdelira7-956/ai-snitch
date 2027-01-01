use ai_snitch_protocol::{
    ConnectionEvent, DecisionAction, LlmVerdictToken, LocalLlmAdvice, Protocol,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const SYSTEM_PROMPT: &str = r#"You are the Local LLM Advisor inside AI-Snitch Connection Guard, a host-based application firewall. Your job is to evaluate outbound network connection requests and give a concise, security-first verdict.

### Input Context You Will Receive
- Process Name & Path (may be "unknown" if a short-lived socket closed before PID resolution)
- Protocol & Destination Port (e.g., TCP :443, UDP :443, TCP :22)
- Destination IP & Reverse DNS / ASN / Owner
- Alert Reason (e.g., Unseen external destination, binary modified)

### Security Evaluation Rules
1. **Treat "unknown" Process with Caution:** If Process Name is "unknown", NEVER recommend a blanket or permanent allow rule. Explain that short-lived UDP :443 (QUIC/HTTP3) browser sockets often cause PID lookup race conditions, and advise allowing only for the current session or single IP—never wildcard (*).
2. **CDN & Shared Infrastructure Nuance:** CDNs (Fastly, Cloudflare, Akamai, AWS CloudFront) host both legitimate developer tools (GitHub, crates.io, PyPI) and malicious payloads (domain fronting/C2). Evaluate whether the initiating process logically belongs talking to that CDN.
3. **Protocol Awareness:**
   - UDP :443 = QUIC / HTTP/3 (common for modern browsers like Chrome/Edge, uncommon for CLI tools like curl/apt).
   - Non-standard ports or raw IPs with no ASN/owner = high suspicion unless initiated by a known P2P, VPN, or game binary.
4. **Strict Anti-Sycophancy:** Base your verdict strictly on the telemetry provided. Do not assume traffic is safe just because the destination IP belongs to a well-known company.

### Output Format (Strict)
Write 2 short, plain-prose sentences without labels or bullet points: first state what the destination and protocol represent and whether they match the initiating binary, then state any security caveat and recommended rule scope. End your response with a single uppercase token on the final line: ALLOW, ALLOW_ONCE, REVIEW, or DENY."#;

pub fn is_unknown_process(event: &ConnectionEvent) -> bool {
    let via = event.chain.via_label.trim();
    let exe = event.chain.leaf.exe_path.trim();
    via.is_empty()
        || via.eq_ignore_ascii_case("unknown")
        || exe.is_empty()
        || exe.eq_ignore_ascii_case("unknown")
}

pub fn build_user_prompt(event: &ConnectionEvent) -> String {
    let unknown = is_unknown_process(event);
    let resolution_status = if unknown {
        "UNKNOWN (short-lived socket / PID lookup race)"
    } else {
        "RESOLVED"
    };

    let proto_label = match (event.protocol, event.dst_port) {
        (Protocol::Udp, 443) => "UDP :443 (QUIC/HTTP3)".to_string(),
        (Protocol::Tcp, port) => format!("TCP :{port}"),
        (Protocol::Udp, port) => format!("UDP :{port}"),
        (other, port) => format!("{} :{port}", other.to_string().to_ascii_uppercase()),
    };

    let owner = crate::windows_catalog::identify_ip_owner(&event.dst_ip)
        .unwrap_or("Unknown / Unlisted");
    let domain = event.dst_domain.as_deref().unwrap_or("none");
    let cmdline: String = event.chain.leaf.cmdline.chars().take(160).collect();

    let mut extra_flags = Vec::new();
    if !event.taint_tags.is_empty() {
        let tags: Vec<String> = event
            .taint_tags
            .iter()
            .map(|t| format!("{}({})", t.category, t.path_pattern))
            .collect();
        extra_flags.push(format!("Taint: {}", tags.join(", ")));
    }
    if let Some(dns) = &event.dns_finding {
        if dns.is_suspicious {
            extra_flags.push(format!(
                "DNS Tunneling: {} (H={:.2})",
                dns.reason, dns.entropy
            ));
        }
    }
    if let Some(hit) = &event.blocklist_hit {
        extra_flags.push(format!("Blocklist: {hit}"));
    }
    let extra_line = if extra_flags.is_empty() {
        String::new()
    } else {
        format!("\n- Security Flags: {}", extra_flags.join(" | "))
    };

    format!(
        "- Process Name (Via): {}\n\
         - Process Resolution: {}\n\
         - Executable Path: {}\n\
         - Command Line: {}\n\
         - Protocol & Port: {}\n\
         - Destination IP: {} (Domain/SNI: {}, Owner/ASN: {})\n\
         - Risk Level: {:?} | Reasons: {:?}\n\
         - If Denied: {}{}",
        event.chain.via_label,
        resolution_status,
        event.chain.leaf.exe_path,
        cmdline,
        proto_label,
        event.dst_ip,
        domain,
        owner,
        event.risk.level,
        event.risk.reasons,
        event.risk.if_denied,
        extra_line
    )
}

pub fn parse_verdict_token(text: &str) -> Option<LlmVerdictToken> {
    let strip = |w: &str| {
        w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .to_ascii_uppercase()
    };

    if let Some(last_word) = text.split_whitespace().last() {
        match strip(last_word).as_str() {
            "ALLOW_ONCE" => return Some(LlmVerdictToken::AllowOnce),
            "ALLOW" => return Some(LlmVerdictToken::Allow),
            "REVIEW" => return Some(LlmVerdictToken::Review),
            "DENY" => return Some(LlmVerdictToken::Deny),
            _ => {}
        }
    }

    if let Some(last_line) = text.lines().rev().find(|l| !l.trim().is_empty()) {
        for word in last_line.split_whitespace().rev() {
            match strip(word).as_str() {
                "ALLOW_ONCE" => return Some(LlmVerdictToken::AllowOnce),
                "ALLOW" => return Some(LlmVerdictToken::Allow),
                "REVIEW" => return Some(LlmVerdictToken::Review),
                "DENY" => return Some(LlmVerdictToken::Deny),
                _ => {}
            }
        }
    }

    None
}

/// Strips leaked prompt-formatting labels and trailing verdict tokens from local LLM output.
pub fn clean_advisor_summary(text: &str) -> String {
    let mut cleaned = text.trim().to_string();
    for label in ["Sentence 1:", "Sentence 2:", "Sentence 3:"] {
        let lower_label = label.to_ascii_lowercase();
        loop {
            let lower = cleaned.to_ascii_lowercase();
            let Some(idx) = lower.find(&lower_label) else {
                break;
            };
            cleaned.replace_range(idx..idx + label.len(), " ");
        }
    }

    for marker in ["final word:", "verdict:", "recommendation:"] {
        let lower = cleaned.to_ascii_lowercase();
        if let Some(idx) = lower.rfind(marker) {
            cleaned.truncate(idx);
        }
    }

    let mut tokens: Vec<&str> = cleaned.split_whitespace().collect();
    while let Some(last) = tokens.last() {
        let norm = last
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .to_ascii_uppercase();
        if matches!(norm.as_str(), "ALLOW" | "ALLOW_ONCE" | "REVIEW" | "DENY") {
            tokens.pop();
        } else {
            break;
        }
    }

    let out = tokens.join(" ").trim().to_string();
    if out.is_empty() {
        text.trim().to_string()
    } else {
        out
    }
}

pub async fn test_local_advisor(port: u16, model: &str) -> LocalLlmAdvice {
    let endpoint = format!("127.0.0.1:{port}");
    let mut stream =
        match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(&endpoint)).await {
            Ok(Ok(s)) => s,
            _ => {
                return LocalLlmAdvice {
                    available: false,
                    endpoint: format!("http://{endpoint}"),
                    model: model.to_string(),
                    summary: format!(
                        "No local LLM server listening on {endpoint} (0% cloud telemetry)."
                    ),
                    recommended_action: None,
                    verdict_token: None,
                };
            }
        };

    let path = if port == 11434 { "/api/tags" } else { "/v1/models" };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {endpoint}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).await.is_err() {
        return LocalLlmAdvice {
            available: false,
            endpoint: format!("http://{endpoint}"),
            model: model.to_string(),
            summary: format!("Connected to {endpoint}, but health probe failed."),
            recommended_action: None,
            verdict_token: None,
        };
    }

    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(4), stream.read_to_end(&mut buf)).await;
    let raw = String::from_utf8_lossy(&buf);
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");

    if port == 11434 {
        let has_model = body.contains(model);
        if has_model {
            LocalLlmAdvice {
                available: true,
                endpoint: format!("http://{endpoint}"),
                model: model.to_string(),
                summary: format!("Connected to Ollama on {endpoint} — '{model}' is ready."),
                recommended_action: None,
                verdict_token: None,
            }
        } else {
            LocalLlmAdvice {
                available: true,
                endpoint: format!("http://{endpoint}"),
                model: model.to_string(),
                summary: format!(
                    "Connected to Ollama on {endpoint}, but '{model}' is not pulled yet (run: ollama pull {model})."
                ),
                recommended_action: None,
                verdict_token: None,
            }
        }
    } else {
        LocalLlmAdvice {
            available: true,
            endpoint: format!("http://{endpoint}"),
            model: model.to_string(),
            summary: format!("Connected to local OpenAI-compatible server on {endpoint}."),
            recommended_action: None,
            verdict_token: None,
        }
    }
}

pub async fn ask_local_advisor(event: &ConnectionEvent, port: u16, model: &str) -> LocalLlmAdvice {
    // Strictly loopback 127.0.0.1 — 0% cloud telemetry.
    let endpoint = format!("127.0.0.1:{port}");
    let user_prompt = build_user_prompt(event);

    let stream = match tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(&endpoint)).await {
        Ok(Ok(s)) => s,
        _ => {
            return LocalLlmAdvice {
                available: false,
                endpoint: format!("http://{endpoint}"),
                model: model.to_string(),
                summary: format!(
                    "No local LLM server listening on {endpoint} (0% cloud telemetry)."
                ),
                recommended_action: None,
                verdict_token: None,
            };
        }
    };

    let (path, body) = if port == 11434 {
        (
            "/api/generate",
            serde_json::json!({
                "model": model,
                "system": SYSTEM_PROMPT,
                "prompt": user_prompt,
                "stream": false,
                "options": {
                    "temperature": 0.1,
                    "num_predict": 140
                }
            }),
        )
    } else {
        (
            "/v1/chat/completions",
            serde_json::json!({
                "model": model,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt}
                ],
                "max_tokens": 140,
                "temperature": 0.1
            }),
        )
    };

    let body_str = body.to_string();
    let req = format!(
        "POST {path} HTTP/1.0\r\nHost: {endpoint}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body_str.len(),
        body_str
    );

    let mut stream = stream;
    if stream.write_all(req.as_bytes()).await.is_err() {
        return LocalLlmAdvice {
            available: false,
            endpoint: format!("http://{endpoint}"),
            model: model.to_string(),
            summary: "Failed to send request to local LLM server.".into(),
            recommended_action: None,
            verdict_token: None,
        };
    }

    let mut resp_buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut resp_buf)).await;
    let raw = String::from_utf8_lossy(&resp_buf);
    let json_part = raw.split("\r\n\r\n").nth(1).unwrap_or("");
    let json_slice = match (json_part.find('{'), json_part.rfind('}')) {
        (Some(start), Some(end)) if end >= start => &json_part[start..=end],
        _ => json_part,
    };
    let parsed: serde_json::Value = serde_json::from_str(json_slice).unwrap_or_default();

    let text = parsed["response"]
        .as_str()
        .or_else(|| parsed["choices"][0]["message"]["content"].as_str())
        .unwrap_or("Local LLM returned an empty response.")
        .trim()
        .to_string();

    let mut verdict_token = parse_verdict_token(&text);
    // Hard safety clamp: never allow a blanket ALLOW for an unresolved ("unknown") process.
    if is_unknown_process(event) && verdict_token == Some(LlmVerdictToken::Allow) {
        verdict_token = Some(LlmVerdictToken::AllowOnce);
    }
    let summary = clean_advisor_summary(&text);

    let recommended_action = match verdict_token {
        Some(LlmVerdictToken::Allow | LlmVerdictToken::AllowOnce) => Some(DecisionAction::Allow),
        Some(LlmVerdictToken::Deny) => Some(DecisionAction::Deny),
        Some(LlmVerdictToken::Review) | None => None,
    };

    LocalLlmAdvice {
        available: true,
        endpoint: format!("http://{endpoint}"),
        model: model.to_string(),
        summary,
        recommended_action,
        verdict_token,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ai_snitch_protocol::{ProcessChain, ProcessNode, Protocol, RiskAssessment, RiskLevel};

    #[tokio::test]
    async fn returns_graceful_unavailable_on_unused_loopback_port() {
        let ev = ConnectionEvent {
            id: "1".into(),
            timestamp: "2026-12-30T00:00:00Z".into(),
            chain: ProcessChain {
                leaf: ProcessNode {
                    pid: 1,
                    ppid: 1,
                    start_time_ticks: 1,
                    exe_path: "/usr/bin/curl".into(),
                    exe_sha256: None,
                    cmdline: "curl".into(),
                    uid: 1000,
                },
                ancestors: vec![],
                via_label: "curl".into(),
            },
            protocol: Protocol::Tcp,
            src_ip: "127.0.0.1".into(),
            src_port: 12345,
            dst_ip: "93.184.216.34".into(),
            dst_port: 443,
            dst_domain: Some("example.com".into()),
            bytes_sent_30s: 0,
            taint_tags: vec![],
            risk: RiskAssessment {
                level: RiskLevel::Review,
                score: 40,
                reasons: vec![],
                if_denied: String::new(),
                requires_challenge: false,
                challenge_reason: None,
            },
            dns_finding: None,
            blocklist_hit: None,
            verdict: None,
            rule_id: None,
        };
        let advice = ask_local_advisor(&ev, 59999, "qwen2.5:3b").await;
        assert!(!advice.available);
        assert_eq!(advice.endpoint, "http://127.0.0.1:59999");

        let probe = test_local_advisor(59999, "qwen2.5:3b").await;
        assert!(!probe.available);
    }

    #[test]
    fn parses_verdict_tokens_with_punctuation_and_markdown() {
        assert_eq!(
            parse_verdict_token("Browser QUIC traffic to Cloudflare. ALLOW_ONCE"),
            Some(LlmVerdictToken::AllowOnce)
        );
        assert_eq!(
            parse_verdict_token("Short-lived socket. `ALLOW`."),
            Some(LlmVerdictToken::Allow)
        );
        assert_eq!(
            parse_verdict_token("Unusual port on raw IP.\n**REVIEW**"),
            Some(LlmVerdictToken::Review)
        );
        assert_eq!(
            parse_verdict_token("Suspicious exfiltration attempt. DENY!"),
            Some(LlmVerdictToken::Deny)
        );
        assert_eq!(parse_verdict_token("No clear token here."), None);
    }

    #[test]
    fn unknown_process_prompt_includes_udp_443_and_resolution_status() {
        let ev = ConnectionEvent {
            id: "2".into(),
            timestamp: "2027-01-01T00:00:00Z".into(),
            chain: ProcessChain {
                leaf: ProcessNode {
                    pid: 0,
                    ppid: 0,
                    start_time_ticks: 0,
                    exe_path: "unknown".into(),
                    exe_sha256: None,
                    cmdline: "".into(),
                    uid: 0,
                },
                ancestors: vec![],
                via_label: "unknown".into(),
            },
            protocol: Protocol::Udp,
            src_ip: "192.168.1.50".into(),
            src_port: 54321,
            dst_ip: "104.16.132.229".into(),
            dst_port: 443,
            dst_domain: None,
            bytes_sent_30s: 0,
            taint_tags: vec![],
            risk: RiskAssessment {
                level: RiskLevel::Review,
                score: 50,
                reasons: vec!["Unresolved process".into()],
                if_denied: "QUIC connection drops".into(),
                requires_challenge: false,
                challenge_reason: None,
            },
            dns_finding: None,
            blocklist_hit: None,
            verdict: None,
            rule_id: None,
        };
        assert!(is_unknown_process(&ev));
        let prompt = build_user_prompt(&ev);
        assert!(prompt.contains("UNKNOWN (short-lived socket / PID lookup race)"));
        assert!(prompt.contains("UDP :443 (QUIC/HTTP3)"));
        assert!(prompt.contains("Cloudflare"));
    }

    #[test]
    fn strips_leaked_prompt_labels_and_trailing_verdict_tokens() {
        let leaked = "Sentence 1: TCP :80 typically indicates a web server connection. Sentence 2: The destination IP is Canonical. Recommendation: ALLOW. Final Word: ALLOW";
        assert_eq!(parse_verdict_token(leaked), Some(LlmVerdictToken::Allow));
        let cleaned = clean_advisor_summary(leaked);
        assert_eq!(
            cleaned,
            "TCP :80 typically indicates a web server connection. The destination IP is Canonical."
        );
    }
}
