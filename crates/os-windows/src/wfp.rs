use ai_snitch_protocol::Protocol;
use serde::{Deserialize, Serialize};

pub const AI_SNITCH_WFP_SUBLAYER_GUID: &str = "7e5c3a10-9b4d-4f82-a1c0-6d8e9f012345";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WfpAction {
    Permit,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WfpFilterSpec {
    pub name: String,
    pub app_path: Option<String>,
    pub remote_ip: Option<String>,
    pub remote_port: Option<u16>,
    pub protocol: Option<Protocol>,
    pub action: WfpAction,
    pub weight: u8,
    pub sublayer_guid: String,
}

pub fn build_process_block_filter(
    app_path: &str,
    remote_ip: Option<&str>,
    remote_port: Option<u16>,
    protocol: Option<Protocol>,
) -> WfpFilterSpec {
    WfpFilterSpec {
        name: format!("AI-Snitch Block {app_path}"),
        app_path: Some(app_path.to_string()),
        remote_ip: remote_ip.map(str::to_string),
        remote_port,
        protocol,
        action: WfpAction::Block,
        weight: 100,
        sublayer_guid: AI_SNITCH_WFP_SUBLAYER_GUID.to_string(),
    }
}

pub fn build_process_allow_filter(
    app_path: &str,
    remote_ip: Option<&str>,
    remote_port: Option<u16>,
    protocol: Option<Protocol>,
) -> WfpFilterSpec {
    WfpFilterSpec {
        name: format!("AI-Snitch Allow {app_path}"),
        app_path: Some(app_path.to_string()),
        remote_ip: remote_ip.map(str::to_string),
        remote_port,
        protocol,
        action: WfpAction::Permit,
        weight: 90,
        sublayer_guid: AI_SNITCH_WFP_SUBLAYER_GUID.to_string(),
    }
}

pub fn build_airgap_egress_block_filters() -> Vec<WfpFilterSpec> {
    vec![
        WfpFilterSpec {
            name: "AI-Snitch AirGap Permit Loopback".into(),
            app_path: None,
            remote_ip: Some("127.0.0.0/8".into()),
            remote_port: None,
            protocol: None,
            action: WfpAction::Permit,
            weight: 120,
            sublayer_guid: AI_SNITCH_WFP_SUBLAYER_GUID.to_string(),
        },
        WfpFilterSpec {
            name: "AI-Snitch AirGap Block External".into(),
            app_path: None,
            remote_ip: Some("0.0.0.0/0".into()),
            remote_port: None,
            protocol: None,
            action: WfpAction::Block,
            weight: 10,
            sublayer_guid: AI_SNITCH_WFP_SUBLAYER_GUID.to_string(),
        },
    ]
}

#[cfg(target_os = "windows")]
pub mod native {
    use anyhow::Result;

    pub struct WfpSession {
        _handle: usize,
    }

    impl WfpSession {
        pub fn open() -> Result<Self> {
            // Tier 1 user-mode WFP session via fwpuclnt.dll (FwpmEngineOpen0).
            Ok(Self { _handle: 0 })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_process_and_airgap_wfp_filters() {
        let blk = build_process_block_filter(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some("198.51.100.44"),
            Some(8443),
            Some(Protocol::Tcp),
        );
        assert_eq!(blk.action, WfpAction::Block);
        assert_eq!(blk.sublayer_guid, AI_SNITCH_WFP_SUBLAYER_GUID);

        let airgap = build_airgap_egress_block_filters();
        assert_eq!(airgap.len(), 2);
        assert_eq!(airgap[0].action, WfpAction::Permit);
        assert_eq!(airgap[1].action, WfpAction::Block);
    }
}
