use crate::coordinator::Coordinator;
use ai_snitch_advisor::local_llm::{ask_local_advisor, test_local_advisor};
use ai_snitch_engine::dns_entropy;
use ai_snitch_os_linux::simulator;
use ai_snitch_protocol::{IpcRequest, IpcResponse};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

pub async fn handle_client<S>(stream: S, coord: Arc<Coordinator>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut lines = BufReader::new(reader).lines();

    while let Ok(Some(line)) = lines.next_line().await {
        if line.trim().is_empty() {
            continue;
        }
        let req: IpcRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let err = IpcResponse::Error {
                    message: format!("invalid request: {e}"),
                };
                let _ = write_json_line(&mut writer, &err).await;
                continue;
            }
        };

        match req {
            IpcRequest::SubscribeEvents => {
                let ack = IpcResponse::Subscribed;
                if write_json_line(&mut writer, &ack).await.is_err() {
                    break;
                }
                let mut rx = coord.events_tx.subscribe();
                while let Ok(ev) = rx.recv().await {
                    if write_json_line(&mut writer, &ev).await.is_err() {
                        break;
                    }
                }
                break;
            }
            IpcRequest::AskLocalAdvisor {
                event_id,
                port,
                model,
            } => {
                let default_port = *coord.local_llm_port.lock().unwrap();
                let default_model = coord.local_llm_model.lock().unwrap().clone();
                let ev_opt = coord
                    .connections
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|c| c.id == event_id)
                    .cloned();
                let resp = match ev_opt {
                    Some(ev) => IpcResponse::LocalAdvice(
                        ask_local_advisor(
                            &ev,
                            port.unwrap_or(default_port),
                            model.as_deref().unwrap_or(&default_model),
                        )
                        .await,
                    ),
                    None => IpcResponse::Error {
                        message: "connection event not found".into(),
                    },
                };
                if write_json_line(&mut writer, &resp).await.is_err() {
                    break;
                }
            }
            IpcRequest::TestLocalAdvisor { port, model } => {
                let resp = IpcResponse::LocalAdvice(test_local_advisor(port, &model).await);
                if write_json_line(&mut writer, &resp).await.is_err() {
                    break;
                }
            }
            other => {
                let resp = dispatch_request(other, &coord);
                if write_json_line(&mut writer, &resp).await.is_err() {
                    break;
                }
            }
        }
    }
}

fn dispatch_request(req: IpcRequest, coord: &Coordinator) -> IpcResponse {
    match req {
        IpcRequest::GetStatus => IpcResponse::Status(coord.status()),
        IpcRequest::ListConnections { limit } => {
            let conns = coord.connections.lock().unwrap();
            IpcResponse::Connections(conns.iter().take(limit).cloned().collect())
        }
        IpcRequest::ListRules { profile } => match coord.store.lock().unwrap().list_rules(profile) {
            Ok(rules) => IpcResponse::Rules(rules),
            Err(e) => IpcResponse::Error {
                message: e.to_string(),
            },
        },
        IpcRequest::ListAlerts { limit } => match coord.store.lock().unwrap().list_alerts(limit) {
            Ok(alerts) => IpcResponse::Alerts(alerts),
            Err(e) => IpcResponse::Error {
                message: e.to_string(),
            },
        },
        IpcRequest::SubmitDecision {
            event_id,
            action,
            scope,
            challenge_confirmed,
            wildcard_host,
        } => match coord.submit_decision(
            &event_id,
            action,
            scope,
            challenge_confirmed,
            wildcard_host,
        ) {
            Ok(msg) => IpcResponse::Ack {
                ok: true,
                message: msg,
            },
            Err(msg) => IpcResponse::Error { message: msg },
        },
        IpcRequest::OverrideRule { rule_id, action } => {
            match coord.store.lock().unwrap().override_rule(&rule_id, action) {
                Ok(ok) => IpcResponse::Ack {
                    ok,
                    message: if ok { "rule updated" } else { "rule not found" }.into(),
                },
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        IpcRequest::DeleteRule { rule_id } => {
            match coord.store.lock().unwrap().delete_rule(&rule_id) {
                Ok(ok) => IpcResponse::Ack {
                    ok,
                    message: if ok { "rule deleted" } else { "rule not found" }.into(),
                },
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        IpcRequest::SetMode { mode } => {
            coord.set_mode(mode);
            IpcResponse::Ack {
                ok: true,
                message: "mode updated".into(),
            }
        }
        IpcRequest::SetProfile { profile } => {
            coord.set_profile(profile);
            IpcResponse::Ack {
                ok: true,
                message: "profile updated".into(),
            }
        }
        IpcRequest::SetAirGapFailClosed { enabled } => {
            coord.set_airgap_fail_closed(enabled);
            IpcResponse::Ack {
                ok: true,
                message: "airgap fail-closed updated".into(),
            }
        }
        IpcRequest::SetFirewallPaused { paused } => {
            coord.set_firewall_paused(paused);
            IpcResponse::Ack {
                ok: true,
                message: if paused { "firewall paused" } else { "firewall resumed" }.into(),
            }
        }
        IpcRequest::AddRule {
            profile,
            via_label,
            dst_host,
            dst_port,
            protocol,
            action,
            scope,
            notes,
        } => {
            match coord.store.lock().unwrap().insert_manual_rule(
                profile,
                &via_label,
                &dst_host,
                dst_port,
                protocol,
                action,
                scope,
                &notes,
            ) {
                Ok(rule) => IpcResponse::Ack {
                    ok: true,
                    message: rule.id,
                },
                Err(e) => IpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        IpcRequest::TriggerDemoEvent { kind } => {
            let ev = if kind.as_deref() == Some("win_powershell_tainted") {
                ai_snitch_os_windows::simulator::make_windows_demo_event(kind.as_deref())
            } else {
                simulator::make_demo_event(kind.as_deref())
            };
            let id = ev.id.clone();
            coord.process_event(ev);
            IpcResponse::Ack {
                ok: true,
                message: id,
            }
        }
        IpcRequest::CheckDns { fqdn } => IpcResponse::DnsCheck(dns_entropy::analyze_fqdn(&fqdn)),
        IpcRequest::ListConfigPins | IpcRequest::ScanConfigFiles => {
            let pins = coord.tamper_shield.lock().unwrap().scan_all();
            IpcResponse::ConfigPins(pins)
        }
        IpcRequest::PinConfigFile { path } => {
            match coord.tamper_shield.lock().unwrap().pin_file(Path::new(&path)) {
                Ok(rec) => IpcResponse::ConfigPins(vec![rec]),
                Err(e) => IpcResponse::Error {
                    message: format!("failed to pin {path}: {e}"),
                },
            }
        }
        IpcRequest::AutoDiscoverConfigPins => {
            let mut shield = coord.tamper_shield.lock().unwrap();
            for p in ai_snitch_tamper::discover_default_configs() {
                let _ = shield.pin_file(&p);
            }
            IpcResponse::ConfigPins(shield.scan_all())
        }
        IpcRequest::BlocklistStats => {
            let (domains, cidrs) = coord.blocklist.lock().unwrap().stats();
            IpcResponse::BlocklistStats { domains, cidrs }
        }
        IpcRequest::SetLocalLlmConfig { port, model } => {
            coord.set_local_llm_config(port, model);
            IpcResponse::Ack {
                ok: true,
                message: "local LLM config updated".into(),
            }
        }
        IpcRequest::AskLocalAdvisor { .. } | IpcRequest::TestLocalAdvisor { .. } => {
            IpcResponse::Error {
                message: "handled asynchronously".into(),
            }
        }
        IpcRequest::SubscribeEvents => IpcResponse::Subscribed,
    }
}

async fn write_json_line<T: serde::Serialize, W: AsyncWrite + Unpin>(
    writer: &mut W,
    val: &T,
) -> std::io::Result<()> {
    let mut line = serde_json::to_string(val).unwrap_or_else(|_| "{}".into());
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await
}
