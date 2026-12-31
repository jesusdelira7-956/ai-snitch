use ai_snitch_protocol::DnsTunnelingFinding;
use std::collections::HashMap;

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<u8, usize> = HashMap::new();
    for &b in s.as_bytes() {
        *counts.entry(b).or_insert(0) += 1;
    }
    let len = s.len() as f64;
    counts.values().fold(0.0, |acc, &c| {
        let p = c as f64 / len;
        acc - p * p.log2()
    })
}

pub fn analyze_fqdn(fqdn: &str) -> DnsTunnelingFinding {
    let clean = fqdn.trim().trim_end_matches('.');
    let labels: Vec<&str> = clean.split('.').filter(|l| !l.is_empty()).collect();
    let subdomain = if labels.len() > 2 {
        labels[..labels.len() - 2].join(".")
    } else {
        String::new()
    };

    let sub_no_dots: String = subdomain.chars().filter(|c| *c != '.').collect();
    let entropy = shannon_entropy(&sub_no_dots);
    let subdomain_len = subdomain.len();

    let (is_suspicious, reason) = if subdomain_len >= 32 && entropy >= 3.8 {
        (
            true,
            format!("High-entropy long subdomain (len={subdomain_len}, H={entropy:.2})"),
        )
    } else if clean.len() >= 120 {
        (
            true,
            format!("Excessive FQDN length ({} chars) consistent with DNS tunneling", clean.len()),
        )
    } else if labels.len() >= 5 && entropy >= 3.5 {
        (
            true,
            format!("Deeply nested high-entropy labels (labels={}, H={entropy:.2})", labels.len()),
        )
    } else {
        (false, "Normal DNS label entropy".to_string())
    };

    DnsTunnelingFinding {
        fqdn: clean.to_string(),
        subdomain,
        entropy,
        subdomain_len,
        is_suspicious,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn benign_domains_pass() {
        let f1 = analyze_fqdn("api.github.com");
        assert!(!f1.is_suspicious);
        let f2 = analyze_fqdn("crates.io");
        assert!(!f2.is_suspicious);
    }

    #[test]
    fn high_entropy_exfil_subdomain_is_flagged() {
        let f = analyze_fqdn("a9f8c2e1b4d709123456789abcdef0123456789abcdef.exfil.example.invalid");
        assert!(f.is_suspicious);
        assert!(f.entropy >= 3.8);
    }
}
