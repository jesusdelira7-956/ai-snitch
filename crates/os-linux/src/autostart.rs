use ai_snitch_platform_abi::AutostartManager;
use anyhow::Result;
use std::fs;
use std::path::PathBuf;

pub struct LinuxAutostart;

impl LinuxAutostart {
    fn desktop_file() -> Option<PathBuf> {
        dirs::config_dir().map(|d| d.join("autostart").join("ai-snitch.desktop"))
    }
}

impl AutostartManager for LinuxAutostart {
    fn is_enabled(&self) -> Result<bool> {
        Ok(Self::desktop_file().is_some_and(|p| p.exists()))
    }

    fn set_enabled(&self, enabled: bool, exec_path: &str) -> Result<()> {
        let Some(path) = Self::desktop_file() else {
            return Ok(());
        };
        if enabled {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let content = format!(
                "[Desktop Entry]\n\
                 Type=Application\n\
                 Name=AI-Snitch\n\
                 Comment=Local-first AI application firewall\n\
                 Exec={exec_path}\n\
                 Terminal=false\n\
                 X-GNOME-Autostart-enabled=true\n"
            );
            fs::write(path, content)?;
        } else if path.exists() {
            fs::remove_file(path)?;
        }
        Ok(())
    }
}
