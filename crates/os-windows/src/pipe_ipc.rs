pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\ai-snitch-daemon";

pub fn resolve_pipe_name() -> String {
    std::env::var("AI_SNITCH_PIPE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_PIPE_NAME.to_string())
}

pub fn build_pipe_sddl(owner_sid: Option<&str>) -> String {
    match owner_sid {
        Some(sid) => format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})"),
        None => "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;OW)".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sddl_grants_system_admins_and_owner_only() {
        let sddl = build_pipe_sddl(None);
        assert!(sddl.contains("(A;;GA;;;SY)"));
        assert!(sddl.contains("(A;;GA;;;BA)"));
        assert!(sddl.contains("(A;;GRGW;;;OW)"));
        assert!(!sddl.contains("WD")); // No Everyone
    }
}
