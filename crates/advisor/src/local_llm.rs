use ai_snitch_protocol::{ConnectionEvent, DecisionAction, LocalLlmAdvice};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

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
            }
        }
    } else {
        LocalLlmAdvice {
            available: true,
            endpoint: format!("http://{endpoint}"),
            model: model.to_string(),
            summary: format!("Connected to local OpenAI-compatible server on {endpoint}."),
            recommended_action: None,
        }
    }
}

pub async fn ask_local_advisor(event: &ConnectionEvent, port: u16, model: &str) -> LocalLlmAdvice {
    // Strictly loopback 127.0.0.1 — 0% cloud telemetry.
    let endpoint = format!("127.0.0.1:{port}");
    let target = event.dst_domain.as_deref().unwrap_or(&event.dst_ip);
    let owner_note = crate::windows_catalog::identify_ip_owner(&event.dst_ip)
        .map(|o| format!(", owner: {o}"))
        .unwrap_or_default();
    let prompt = format!(
        "You are a Windows/Linux firewall advisor. Process '{}' (exe: '{}') is connecting to {}:{} ({}{}). \
         Catalog assessment: {:?} — reasons: {:?}. Consequence if denied: {}. \
         In 2 short sentences explain what this process/destination is and whether it is needed, then end with ALLOW or DENY.",
        event.chain.via_label,
        event.chain.leaf.exe_path,
        target,
        event.dst_port,
        event.protocol,
        owner_note,
        event.risk.level,
        event.risk.reasons,
        event.risk.if_denied
    );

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
            };
        }
    };

    let (path, body) = if port == 11434 {
        (
            "/api/generate",
            serde_json::json!({
                "model": model,
                "prompt": prompt,
                "stream": false
            }),
        )
    } else {
        (
            "/v1/chat/completions",
            serde_json::json!({
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": 120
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

    let upper = text.to_ascii_uppercase();
    let recommended_action = if upper.contains("DENY") {
        Some(DecisionAction::Deny)
    } else if upper.contains("ALLOW") {
        Some(DecisionAction::Allow)
    } else {
        None
    };

    LocalLlmAdvice {
        available: true,
        endpoint: format!("http://{endpoint}"),
        model: model.to_string(),
        summary: text,
        recommended_action,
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
}
