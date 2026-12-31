use ai_snitch_platform_abi::AutostartManager;
use anyhow::Result;

pub struct WindowsAutostart;

pub fn build_service_install_args(bin_path: &str) -> Vec<String> {
    vec![
        "create".into(),
        "AISnitchDaemon".into(),
        format!("binPath= \"{bin_path}\""),
        "start=".into(),
        "auto".into(),
    ]
}

impl AutostartManager for WindowsAutostart {
    fn is_enabled(&self) -> Result<bool> {
        #[cfg(target_os = "windows")]
        {
            let out = std::process::Command::new("reg")
                .args([
                    "query",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "AISnitch",
                ])
                .output()?;
            return Ok(out.status.success());
        }
        #[cfg(not(target_os = "windows"))]
        Ok(false)
    }

    fn set_enabled(&self, enabled: bool, exec_path: &str) -> Result<()> {
        #[cfg(target_os = "windows")]
        {
            if enabled {
                std::process::Command::new("reg")
                    .args([
                        "add",
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                        "/v",
                        "AISnitch",
                        "/t",
                        "REG_SZ",
                        "/d",
                        exec_path,
                        "/f",
                    ])
                    .status()?;
            } else {
                let _ = std::process::Command::new("reg")
                    .args([
                        "delete",
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                        "/v",
                        "AISnitch",
                        "/f",
                    ])
                    .status();
            }
        }
        let _ = (enabled, exec_path);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_sc_create_service_args() {
        let args = build_service_install_args(r"C:\Program Files\AI-Snitch\ai-snitchd.exe");
        assert_eq!(args[0], "create");
        assert_eq!(args[1], "AISnitchDaemon");
        assert!(args.contains(&"auto".to_string()));
    }
}
