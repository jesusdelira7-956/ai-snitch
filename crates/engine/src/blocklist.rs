use std::collections::HashSet;
use std::net::IpAddr;

#[derive(Debug, Default)]
pub struct BlocklistEngine {
    domains: HashSet<String>,
    v4_cidrs: Vec<(u32, u32, String)>,
    v6_cidrs: Vec<(u128, u128, String)>,
}

impl BlocklistEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_defaults() -> Self {
        let mut engine = Self::new();
        engine.load_hosts_str(
            "0.0.0.0 telemetry.example.invalid\n\
             0.0.0.0 metrics.ads.invalid\n\
             0.0.0.0 exfil-sink.invalid\n",
        );
        engine.load_cidr_str("198.51.100.0/24\n203.0.113.0/24\n");
        engine
    }

    pub fn stats(&self) -> (usize, usize) {
        (self.domains.len(), self.v4_cidrs.len() + self.v6_cidrs.len())
    }

    pub fn load_hosts_str(&mut self, text: &str) {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            let domain = if parts.len() >= 2 { parts[1] } else { parts[0] };
            let d = domain.trim_end_matches('.').to_ascii_lowercase();
            if !d.is_empty() && d != "localhost" {
                self.domains.insert(d);
            }
        }
    }

    pub fn load_cidr_str(&mut self, text: &str) {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let Some((ip_str, prefix_str)) = line.split_once('/') else {
                continue;
            };
            let Ok(prefix) = prefix_str.parse::<u32>() else {
                continue;
            };
            match ip_str.parse::<IpAddr>() {
                Ok(IpAddr::V4(v4)) if prefix <= 32 => {
                    let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
                    let net = u32::from(v4) & mask;
                    self.v4_cidrs.push((net, mask, line.to_string()));
                }
                Ok(IpAddr::V6(v6)) if prefix <= 128 => {
                    let mask = if prefix == 0 { 0 } else { !0u128 << (128 - prefix) };
                    let net = u128::from(v6) & mask;
                    self.v6_cidrs.push((net, mask, line.to_string()));
                }
                _ => {}
            }
        }
    }

    pub fn check(&self, domain: Option<&str>, ip: &str) -> Option<String> {
        if let Some(d) = domain {
            let mut curr = d.trim().trim_end_matches('.').to_ascii_lowercase();
            loop {
                if self.domains.contains(&curr) {
                    return Some(format!("domain:{curr}"));
                }
                let Some((_, rest)) = curr.split_once('.') else {
                    break;
                };
                curr = rest.to_string();
            }
        }

        match ip.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => {
                let addr = u32::from(v4);
                for (net, mask, raw) in &self.v4_cidrs {
                    if (addr & *mask) == *net {
                        return Some(format!("cidr:{raw}"));
                    }
                }
            }
            Ok(IpAddr::V6(v6)) => {
                let addr = u128::from(v6);
                for (net, mask, raw) in &self.v6_cidrs {
                    if (addr & *mask) == *net {
                        return Some(format!("cidr:{raw}"));
                    }
                }
            }
            Err(_) => {}
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_exact_and_parent_domain_and_cidrs() {
        let mut bl = BlocklistEngine::with_defaults();
        bl.load_cidr_str("2001:db8:abcd::/48");

        assert_eq!(
            bl.check(Some("sub.telemetry.example.invalid"), "1.1.1.1"),
            Some("domain:telemetry.example.invalid".into())
        );
        assert_eq!(
            bl.check(None, "198.51.100.44"),
            Some("cidr:198.51.100.0/24".into())
        );
        assert_eq!(
            bl.check(None, "2001:db8:abcd::1"),
            Some("cidr:2001:db8:abcd::/48".into())
        );
        assert_eq!(bl.check(Some("crates.io"), "54.230.18.40"), None);
    }
}
