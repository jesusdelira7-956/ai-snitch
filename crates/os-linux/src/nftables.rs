use ai_snitch_protocol::NetworkProfile;
use anyhow::{bail, Context, Result};
use std::io::Write;
use std::process::{Command, Stdio};

pub fn build_ruleset(queue_num: u16, profile: NetworkProfile, airgap_fail_closed: bool) -> String {
    let fail_closed = profile == NetworkProfile::AirGappedLocalAi && airgap_fail_closed;
    let queue_flags = if fail_closed { "" } else { " bypass" };

    format!(
        "table inet ai_snitch\n\
         delete table inet ai_snitch\n\
         table inet ai_snitch {{\n\
             chain output {{\n\
                 type filter hook output priority 0; policy accept;\n\
                 oif \"lo\" accept\n\
                 ct state established,related accept\n\
                 ct state new queue num {queue_num}{queue_flags}\n\
             }}\n\
         }}\n"
    )
}

pub fn apply_ruleset(queue_num: u16, profile: NetworkProfile, airgap_fail_closed: bool) -> Result<()> {
    let script = build_ruleset(queue_num, profile, airgap_fail_closed);
    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn nft")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("nft failed: {err}");
    }
    Ok(())
}

pub fn cleanup_table() -> Result<()> {
    let out = Command::new("nft")
        .args(["delete", "table", "inet", "ai_snitch"])
        .output()
        .context("failed to run nft delete table")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if !err.contains("No such file or directory") {
            bail!("nft cleanup failed: {err}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_open_bypass_is_default() {
        let rules = build_ruleset(42, NetworkProfile::HomeDev, false);
        assert!(rules.contains("queue num 42 bypass"));
    }

    #[test]
    fn airgap_fail_closed_omits_bypass() {
        let rules = build_ruleset(42, NetworkProfile::AirGappedLocalAi, true);
        assert!(rules.contains("queue num 42\n"));
        assert!(!rules.contains("bypass"));
    }
}
