mod ipc_client;

#[cfg(target_os = "linux")]
use ai_snitch_os_linux::autostart::LinuxAutostart;
use ai_snitch_platform_abi::AutostartManager;
use ai_snitch_protocol::{
    AlertEvent, ConfigPinRecord, ConnectionEvent, DaemonStatus, DecisionAction,
    DnsTunnelingFinding, IpcEvent, IpcRequest, IpcResponse, LocalLlmAdvice, NetworkProfile,
    OperationMode, Protocol, RuleRecord, RuleScope,
};
use std::sync::{Arc, Mutex};
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Emitter, Manager, WindowEvent,
};

struct LatestPrompt(Arc<Mutex<Option<ConnectionEvent>>>);

#[tauri::command]
async fn get_status() -> Result<DaemonStatus, String> {
    match ipc_client::send_request(IpcRequest::GetStatus).await {
        Ok(IpcResponse::Status(s)) => Ok(s),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn list_connections(limit: usize) -> Result<Vec<ConnectionEvent>, String> {
    match ipc_client::send_request(IpcRequest::ListConnections { limit }).await {
        Ok(IpcResponse::Connections(c)) => Ok(c),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn list_rules(profile: Option<NetworkProfile>) -> Result<Vec<RuleRecord>, String> {
    match ipc_client::send_request(IpcRequest::ListRules { profile }).await {
        Ok(IpcResponse::Rules(r)) => Ok(r),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn list_alerts(limit: usize) -> Result<Vec<AlertEvent>, String> {
    match ipc_client::send_request(IpcRequest::ListAlerts { limit }).await {
        Ok(IpcResponse::Alerts(a)) => Ok(a),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn submit_decision(
    event_id: String,
    action: DecisionAction,
    scope: RuleScope,
    challenge_confirmed: bool,
    wildcard_host: Option<bool>,
) -> Result<String, String> {
    match ipc_client::send_request(IpcRequest::SubmitDecision {
        event_id,
        action,
        scope,
        challenge_confirmed,
        wildcard_host: wildcard_host.unwrap_or(false),
    })
    .await
    {
        Ok(IpcResponse::Ack { ok: true, message }) => Ok(message),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn override_rule(rule_id: String, action: DecisionAction) -> Result<String, String> {
    match ipc_client::send_request(IpcRequest::OverrideRule { rule_id, action }).await {
        Ok(IpcResponse::Ack { ok: true, message }) => Ok(message),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn delete_rule(rule_id: String) -> Result<String, String> {
    match ipc_client::send_request(IpcRequest::DeleteRule { rule_id }).await {
        Ok(IpcResponse::Ack { ok: true, message }) => Ok(message),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn set_mode(mode: OperationMode) -> Result<String, String> {
    match ipc_client::send_request(IpcRequest::SetMode { mode }).await {
        Ok(IpcResponse::Ack { ok: true, message }) => Ok(message),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn set_profile(profile: NetworkProfile) -> Result<String, String> {
    match ipc_client::send_request(IpcRequest::SetProfile { profile }).await {
        Ok(IpcResponse::Ack { ok: true, message }) => Ok(message),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn set_airgap_fail_closed(enabled: bool) -> Result<String, String> {
    match ipc_client::send_request(IpcRequest::SetAirGapFailClosed { enabled }).await {
        Ok(IpcResponse::Ack { ok: true, message }) => Ok(message),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn set_firewall_paused(paused: bool) -> Result<String, String> {
    match ipc_client::send_request(IpcRequest::SetFirewallPaused { paused }).await {
        Ok(IpcResponse::Ack { ok: true, message }) => Ok(message),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn add_rule(
    profile: NetworkProfile,
    via_label: String,
    dst_host: String,
    dst_port: Option<u16>,
    protocol: Option<Protocol>,
    action: DecisionAction,
    scope: RuleScope,
    notes: String,
) -> Result<String, String> {
    match ipc_client::send_request(IpcRequest::AddRule {
        profile,
        via_label,
        dst_host,
        dst_port,
        protocol,
        action,
        scope,
        notes,
    })
    .await
    {
        Ok(IpcResponse::Ack { ok: true, message }) => Ok(message),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn trigger_demo_event(kind: Option<String>) -> Result<String, String> {
    match ipc_client::send_request(IpcRequest::TriggerDemoEvent { kind }).await {
        Ok(IpcResponse::Ack { ok: true, message }) => Ok(message),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn check_dns(fqdn: String) -> Result<DnsTunnelingFinding, String> {
    match ipc_client::send_request(IpcRequest::CheckDns { fqdn }).await {
        Ok(IpcResponse::DnsCheck(f)) => Ok(f),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn list_config_pins() -> Result<Vec<ConfigPinRecord>, String> {
    match ipc_client::send_request(IpcRequest::ListConfigPins).await {
        Ok(IpcResponse::ConfigPins(p)) => Ok(p),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn pin_config_file(path: String) -> Result<Vec<ConfigPinRecord>, String> {
    match ipc_client::send_request(IpcRequest::PinConfigFile { path }).await {
        Ok(IpcResponse::ConfigPins(p)) => Ok(p),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn scan_config_files() -> Result<Vec<ConfigPinRecord>, String> {
    match ipc_client::send_request(IpcRequest::ScanConfigFiles).await {
        Ok(IpcResponse::ConfigPins(p)) => Ok(p),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn auto_discover_config_pins() -> Result<Vec<ConfigPinRecord>, String> {
    match ipc_client::send_request(IpcRequest::AutoDiscoverConfigPins).await {
        Ok(IpcResponse::ConfigPins(p)) => Ok(p),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn ask_local_advisor(
    event_id: String,
    port: Option<u16>,
    model: Option<String>,
) -> Result<LocalLlmAdvice, String> {
    match ipc_client::send_request(IpcRequest::AskLocalAdvisor {
        event_id,
        port,
        model,
    })
    .await
    {
        Ok(IpcResponse::LocalAdvice(a)) => Ok(a),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn set_local_llm_config(port: u16, model: String) -> Result<String, String> {
    match ipc_client::send_request(IpcRequest::SetLocalLlmConfig { port, model }).await {
        Ok(IpcResponse::Ack { ok: true, message }) => Ok(message),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn test_local_advisor(port: u16, model: String) -> Result<LocalLlmAdvice, String> {
    match ipc_client::send_request(IpcRequest::TestLocalAdvisor { port, model }).await {
        Ok(IpcResponse::LocalAdvice(a)) => Ok(a),
        Ok(IpcResponse::Error { message }) => Err(message),
        Ok(_) => Err("unexpected response".into()),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
async fn get_autostart() -> Result<bool, String> {
    tokio::task::spawn_blocking(|| {
        #[cfg(target_os = "windows")]
        {
            return ai_snitch_os_windows::autostart::WindowsAutostart
                .is_enabled()
                .map_err(|e| e.to_string());
        }
        #[cfg(not(target_os = "windows"))]
        LinuxAutostart.is_enabled().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn set_autostart(enabled: bool) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let exe = std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| "ai-snitch-desktop".into());
        #[cfg(target_os = "windows")]
        {
            return ai_snitch_os_windows::autostart::WindowsAutostart
                .set_enabled(enabled, &exe)
                .map_err(|e| e.to_string());
        }
        #[cfg(not(target_os = "windows"))]
        LinuxAutostart
            .set_enabled(enabled, &exe)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn pick_config_file() -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(|| {
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let script = r#"
Add-Type -AssemblyName System.Windows.Forms
$owner = New-Object System.Windows.Forms.Form
$owner.TopMost = $true
$dlg = New-Object System.Windows.Forms.OpenFileDialog
$dlg.Title = 'Select AI Config or Agent File to Pin (SHA-256)'
$dlg.Filter = 'AI Config & Agent Files (*.md;*.json;*.toml;*.yaml;*.yml)|*.md;*.json;*.toml;*.yaml;*.yml|All Files (*.*)|*.*'
if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $dlg.FileName }
$owner.Dispose()
"#;
            let out = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-STA", "-Command", script])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| e.to_string())?;
            let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Ok(if path.is_empty() { None } else { Some(path) });
        }
        #[cfg(not(target_os = "windows"))]
        {
            let out = std::process::Command::new("zenity")
                .args(["--file-selection", "--title=Select AI Config or Agent File to Pin"])
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Ok(None);
            }
            let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            Ok(if path.is_empty() { None } else { Some(path) })
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn pick_config_folder() -> Result<Option<(String, Vec<String>)>, String> {
    tokio::task::spawn_blocking(|| {
        let folder: Option<String> = {
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                let script = r#"
Add-Type -AssemblyName System.Windows.Forms
$owner = New-Object System.Windows.Forms.Form
$owner.TopMost = $true
$dlg = New-Object System.Windows.Forms.FolderBrowserDialog
$dlg.Description = 'Select a folder to scan and SHA-256 pin AI config/agent files'
$dlg.ShowNewFolderButton = $false
if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $dlg.SelectedPath }
$owner.Dispose()
"#;
                let out = std::process::Command::new("powershell.exe")
                    .args(["-NoProfile", "-STA", "-Command", script])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .map_err(|e| e.to_string())?;
                let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if path.is_empty() { None } else { Some(path) }
            }
            #[cfg(not(target_os = "windows"))]
            {
                let out = std::process::Command::new("zenity")
                    .args(["--file-selection", "--directory", "--title=Select Folder to Pin AI Configs"])
                    .output()
                    .map_err(|e| e.to_string())?;
                if !out.status.success() {
                    None
                } else {
                    let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if path.is_empty() { None } else { Some(path) }
                }
            }
        };

        let Some(folder_path) = folder else {
            return Ok(None);
        };

        let root = std::path::PathBuf::from(&folder_path);
        let subdirs = ["", ".gemini", ".gemini/antigravity", ".cursor", ".windsurf", ".claude", ".agents"];
        let names = ["AGENTS.md", "CLAUDE.md", "GEMINI.md", "mcp_config.json", "mcp.json", "settings.json"];
        let mut matched = Vec::new();
        for sub in subdirs {
            let dir = if sub.is_empty() { root.clone() } else { root.join(sub) };
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    matched.push(candidate.to_string_lossy().to_string());
                }
            }
        }
        Ok(Some((folder_path, matched)))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn get_latest_prompt(state: tauri::State<'_, LatestPrompt>) -> Option<ConnectionEvent> {
    state.0.lock().unwrap().clone()
}

#[tauri::command]
fn dismiss_prompt_window(
    app: tauri::AppHandle,
    state: tauri::State<'_, LatestPrompt>,
) -> Result<(), String> {
    *state.0.lock().unwrap() = None;
    if let Some(win) = app.get_webview_window("prompt") {
        let _ = win.hide();
    }
    Ok(())
}

pub fn run() {
    let latest_prompt = Arc::new(Mutex::new(None::<ConnectionEvent>));
    let latest_for_loop = latest_prompt.clone();

    tauri::Builder::default()
        .manage(LatestPrompt(latest_prompt))
        .setup(move |app| {
            let show = MenuItem::with_id(app, "show", "Show Dashboard", true, None::<&str>)?;
            let m_inter = MenuItem::with_id(app, "mode_interactive", "Mode: Interactive", true, None::<&str>)?;
            let m_auto = MenuItem::with_id(app, "mode_autopilot", "Mode: Autopilot", true, None::<&str>)?;
            let m_deny = MenuItem::with_id(app, "mode_silent_deny", "Mode: Silent-Deny", true, None::<&str>)?;
            let p_home = MenuItem::with_id(app, "profile_home", "Profile: Home Dev", true, None::<&str>)?;
            let p_air = MenuItem::with_id(app, "profile_airgap", "Profile: Air-Gapped Local AI", true, None::<&str>)?;
            let fw_pause = MenuItem::with_id(app, "fw_pause", "Pause Firewall (Kill Switch)", true, None::<&str>)?;
            let fw_resume = MenuItem::with_id(app, "fw_resume", "Resume Firewall", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit AI-Snitch", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &m_inter, &m_auto, &m_deny, &p_home, &p_air, &fw_pause, &fw_resume, &quit])?;

            let mut tray = TrayIconBuilder::new().menu(&menu);
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.on_menu_event(|app, event| match event.id.as_ref() {
                "show" => {
                    if let Some(w) = app.get_webview_window("dashboard") {
                        let _ = w.show();
                        let _ = w.set_focus();
                    }
                }
                "mode_interactive" => {
                    tauri::async_runtime::spawn(async {
                        let _ = ipc_client::send_request(IpcRequest::SetMode {
                            mode: OperationMode::Interactive,
                        })
                        .await;
                    });
                }
                "mode_autopilot" => {
                    tauri::async_runtime::spawn(async {
                        let _ = ipc_client::send_request(IpcRequest::SetMode {
                            mode: OperationMode::Autopilot,
                        })
                        .await;
                    });
                }
                "mode_silent_deny" => {
                    tauri::async_runtime::spawn(async {
                        let _ = ipc_client::send_request(IpcRequest::SetMode {
                            mode: OperationMode::SilentDeny,
                        })
                        .await;
                    });
                }
                "profile_home" => {
                    tauri::async_runtime::spawn(async {
                        let _ = ipc_client::send_request(IpcRequest::SetProfile {
                            profile: NetworkProfile::HomeDev,
                        })
                        .await;
                    });
                }
                "profile_airgap" => {
                    tauri::async_runtime::spawn(async {
                        let _ = ipc_client::send_request(IpcRequest::SetProfile {
                            profile: NetworkProfile::AirGappedLocalAi,
                        })
                        .await;
                    });
                }
                "fw_pause" => {
                    tauri::async_runtime::spawn(async {
                        let _ = ipc_client::send_request(IpcRequest::SetFirewallPaused { paused: true }).await;
                    });
                }
                "fw_resume" => {
                    tauri::async_runtime::spawn(async {
                        let _ = ipc_client::send_request(IpcRequest::SetFirewallPaused { paused: false }).await;
                    });
                }
                "quit" => app.exit(0),
                _ => {}
            })
            .build(app)?;

            let handle = app.handle().clone();
            let lp = latest_for_loop.clone();
            tauri::async_runtime::spawn(async move {
                ipc_client::subscribe_loop(move |ev| {
                    if let IpcEvent::PendingPrompt(ref conn) = ev {
                        {
                            let mut guard = lp.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(conn.clone());
                            }
                        }
                        if let Some(win) = handle.get_webview_window("prompt") {
                            if !win.is_visible().unwrap_or(false) {
                                let _ = win.show();
                                let _ = win.set_focus();
                            }
                        }
                    }
                    let _ = handle.emit("ai-snitch://event", &ev);
                })
                .await;
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "dashboard" || window.label() == "prompt" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    if window.label() == "prompt" {
                        *window.state::<LatestPrompt>().0.lock().unwrap() = None;
                    }
                    let _ = window.hide();
                    api.prevent_close();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            list_connections,
            list_rules,
            list_alerts,
            submit_decision,
            override_rule,
            delete_rule,
            set_mode,
            set_profile,
            set_airgap_fail_closed,
            set_firewall_paused,
            add_rule,
            trigger_demo_event,
            check_dns,
            list_config_pins,
            pin_config_file,
            scan_config_files,
            auto_discover_config_pins,
            ask_local_advisor,
            set_local_llm_config,
            test_local_advisor,
            get_autostart,
            set_autostart,
            pick_config_file,
            pick_config_folder,
            get_latest_prompt,
            dismiss_prompt_window,
        ])
        .run(tauri::generate_context!())
        .expect("error while running AI-Snitch desktop");
}
