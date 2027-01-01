use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinPolicyTier {
    EssentialAllow,
    OptionalDenyPrivacy,
    MasqueradeCaution,
}

#[derive(Debug, Clone, Copy)]
pub struct WinProcessIntel {
    pub tier: WinPolicyTier,
    pub role: &'static str,
    pub recommendation: &'static str,
    pub if_denied: &'static str,
}

pub fn identify_ip_owner(ip: &str) -> Option<&'static str> {
    let Ok(addr) = ip.parse::<IpAddr>() else {
        return None;
    };
    let v4 = match addr {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            if (seg[0] == 0x2001 && seg[1] == 0x067c && (seg[2] == 0x1360 || seg[2] == 0x1560))
                || (seg[0] == 0x2620 && seg[1] == 0x002d && seg[2] == 0x4000)
            {
                return Some("Canonical Group Limited (Ubuntu / Zorin OS APT Archive, AS41231)");
            }
            if seg[0] == 0x2001 && seg[1] == 0x067c && seg[2] == 0x2564 {
                return Some("Debian Official Package Mirror");
            }
            if (seg[0] == 0x2610 && seg[1] == 0x0028 && seg[2] == 0x3090)
                || (seg[0] == 0x2604 && seg[1] == 0x1580 && seg[2] == 0xfe00)
            {
                return Some("Fedora / Red Hat Infrastructure (AS22625)");
            }
            if seg == [0x2a01, 0x04f9, 0xc010, 0x6b1f, 0, 0, 0, 1] {
                return Some("Arch Linux (pkgbuild.com / Hetzner AS24940)");
            }
            if seg[0] == 0x2a04 && seg[1] == 0x4e42 {
                return Some("Fastly CDN (crates.io / PyPI / Debian / Flathub)");
            }
            return None;
        }
    };
    let [a, b, c, d] = v4.octets();
    if (a == 8 && b == 8 && ((c == 8 && d == 8) || (c == 4 && d == 4)))
        || (a == 172 && b == 217)
        || (a == 142 && (b == 250 || b == 251))
        || (a == 172 && b == 253)
        || (a == 74 && b == 125)
    {
        return Some("Google LLC (Cloud / Gemini / DNS)");
    }
    if (a == 13 && (64..=107).contains(&b))
        || a == 20
        || (a == 40 && (64..=127).contains(&b))
        || (a == 52 && (96..=115).contains(&b))
        || (a == 150 && b == 171)
        || (a == 204 && b == 79 && c == 197)
    {
        return Some("Microsoft Corporation (Azure / Windows Services)");
    }
    if (a == 140 && b == 82 && (112..=127).contains(&c))
        || (a == 185 && b == 199 && (108..=111).contains(&c))
    {
        return Some("GitHub, Inc.");
    }
    if (a == 104 && (16..=31).contains(&b))
        || (a == 172 && (64..=71).contains(&b))
        || (a == 1 && b == 1 && c == 1 && d == 1)
        || (a == 1 && b == 0 && c == 0 && d == 1)
    {
        return Some("Cloudflare, Inc. (CDN / DNS)");
    }
    if (a == 151 && b == 101) || (a == 199 && b == 232) {
        return Some("Fastly CDN (crates.io / PyPI / Debian / Flathub)");
    }
    if (a == 91 && b == 189 && (88..=95).contains(&c))
        || (a == 185 && b == 125 && (188..=191).contains(&c))
    {
        return Some("Canonical Group Limited (Ubuntu / Zorin OS APT Archive, AS41231)");
    }
    if (a == 128 && b == 31) || (a == 130 && b == 89 && c == 148) {
        return Some("Debian Official Package Mirror");
    }
    if (a == 209 && b == 132 && (176..=191).contains(&c))
        || (a == 38 && b == 145 && (60..=63).contains(&c))
    {
        return Some("Fedora / Red Hat Infrastructure (AS22625)");
    }
    if a == 95 && b == 217 && c == 163 && d == 246 {
        return Some("Arch Linux (pkgbuild.com / Hetzner AS24940)");
    }
    None
}

pub fn classify_windows_process(
    via_label: &str,
    exe_path: &str,
    dst_port: u16,
) -> Option<WinProcessIntel> {
    if exe_path.starts_with('/') {
        let path_lower = exe_path.to_ascii_lowercase();
        let via_lower = via_label.to_ascii_lowercase();
        let leaf_name = path_lower.rsplit('/').next().unwrap_or(&path_lower);

        let linux_protected = matches!(
            leaf_name,
            "systemd-resolved" | "networkmanager" | "sshd" | "chronyd"
        );
        if linux_protected
            && (path_lower.starts_with("/tmp/")
                || path_lower.starts_with("/var/tmp/")
                || path_lower.starts_with("/dev/shm/"))
        {
            return Some(WinProcessIntel {
                tier: WinPolicyTier::MasqueradeCaution,
                role: "System binary name executing from temporary directory",
                recommendation: "CAUTION: Possible Masquerading Binary (Temp Path)",
                if_denied: "Blocks unverified binary masquerading as a Linux system daemon.",
            });
        }

        if matches!(leaf_name, "apport" | "whoopsie" | "ubuntu-report") {
            return Some(WinProcessIntel {
                tier: WinPolicyTier::OptionalDenyPrivacy,
                role: "Ubuntu / Zorin Crash & Telemetry Reporter",
                recommendation: "RECOMMENDED: DENY (Optional Linux Telemetry)",
                if_denied: "Blocks crash/telemetry upload; core Linux OS unaffected (safe to deny).",
            });
        }

        if !matches!(dst_port, 80 | 443 | 53 | 123) {
            return None;
        }

        if leaf_name == "systemd-resolved"
            && (path_lower.starts_with("/usr/lib/systemd/")
                || path_lower.starts_with("/lib/systemd/"))
        {
            return Some(WinProcessIntel {
                tier: WinPolicyTier::EssentialAllow,
                role: "Linux System DNS Resolver (systemd-resolved)",
                recommendation: "RECOMMENDED: ALLOW (Core Linux OS DNS)",
                if_denied: "Blocks system-wide DNS resolution on Linux.",
            });
        }

        if matches!(leaf_name, "systemd-timesyncd" | "chronyd")
            && (path_lower.starts_with("/usr/lib/systemd/")
                || path_lower.starts_with("/usr/sbin/"))
        {
            return Some(WinProcessIntel {
                tier: WinPolicyTier::EssentialAllow,
                role: "Linux NTP Time Synchronization",
                recommendation: "RECOMMENDED: ALLOW (Core Linux OS Service)",
                if_denied: "Disables automatic NTP clock synchronization.",
            });
        }

        if leaf_name == "networkmanager" && path_lower.starts_with("/usr/sbin/") {
            return Some(WinProcessIntel {
                tier: WinPolicyTier::EssentialAllow,
                role: "Linux NetworkManager Connectivity Check",
                recommendation: "RECOMMENDED: ALLOW (Core Linux OS Service)",
                if_denied: "May mark Wi-Fi/Ethernet as limited connectivity.",
            });
        }

        if path_lower.starts_with("/usr/lib/apt/methods/")
            || matches!(
                path_lower.as_str(),
                "/usr/libexec/packagekitd" | "/usr/bin/apt" | "/usr/bin/apt-get"
            )
        {
            return Some(WinProcessIntel {
                tier: WinPolicyTier::EssentialAllow,
                role: "Ubuntu / Zorin OS APT Package Manager",
                recommendation: "RECOMMENDED: ALLOW (Official OS Package Updates)",
                if_denied: "Blocks APT / Software Updater from fetching Ubuntu/Zorin OS package metadata and security updates.",
            });
        }

        if via_lower.contains("antigravity") || path_lower.contains("antigravity") {
            return Some(WinProcessIntel {
                tier: WinPolicyTier::EssentialAllow,
                role: "Google Antigravity AI IDE & Language Server",
                recommendation: "RECOMMENDED: ALLOW (Active AI Coding Environment)",
                if_denied: "Disconnects Antigravity IDE from Gemini / Google Cloud backend.",
            });
        }

        if matches!(
            leaf_name,
            "chrome" | "google-chrome" | "chromium" | "firefox"
        ) && (path_lower.starts_with("/opt/google/chrome/")
            || path_lower.starts_with("/usr/bin/")
            || path_lower.starts_with("/usr/lib/firefox/")
            || path_lower.starts_with("/snap/"))
        {
            return Some(WinProcessIntel {
                tier: WinPolicyTier::EssentialAllow,
                role: "Verified Linux Desktop Browser",
                recommendation: "RECOMMENDED: ALLOW (Trusted Desktop Application)",
                if_denied: "Blocks outbound HTTPS traffic for this browser.",
            });
        }

        return None;
    }

    if !exe_path.contains('\\') {
        return None;
    }

    let path_lower = exe_path.to_ascii_lowercase();
    let via_lower = via_label.to_ascii_lowercase();
    let leaf_name = path_lower.rsplit('\\').next().unwrap_or(&path_lower);

    let system_protected = matches!(
        leaf_name,
        "svchost.exe"
            | "lsass.exe"
            | "services.exe"
            | "csrss.exe"
            | "winlogon.exe"
            | "backgroundtaskhost.exe"
    );
    if system_protected && !path_lower.starts_with(r"c:\windows\") {
        return Some(WinProcessIntel {
            tier: WinPolicyTier::MasqueradeCaution,
            role: "System binary name executing outside C:\\Windows\\",
            recommendation: "CAUTION: Possible Masquerading Binary (Outside C:\\Windows\\)",
            if_denied: "Blocks unverified binary masquerading as a Windows system process.",
        });
    }

    if leaf_name == "backgroundtaskhost.exe" && path_lower.starts_with(r"c:\windows\") {
        return Some(WinProcessIntel {
            tier: WinPolicyTier::OptionalDenyPrivacy,
            role: "Windows UWP Background Task Host (Bing highlights, MSN Widgets, Store live tiles)",
            recommendation: "RECOMMENDED: DENY (Optional UWP Background Feed)",
            if_denied: "Blocks Windows UWP background feeds/widgets; core Windows OS, Defender, and apps stay unaffected (safe to deny).",
        });
    }

    if matches!(leaf_name, "compattelrunner.exe" | "diagtrack.exe") {
        return Some(WinProcessIntel {
            tier: WinPolicyTier::OptionalDenyPrivacy,
            role: "Windows Compatibility & Diagnostics Telemetry",
            recommendation: "RECOMMENDED: DENY (Windows Telemetry)",
            if_denied: "Blocks Windows diagnostic telemetry upload; core OS unaffected (safe to deny).",
        });
    }

    if matches!(
        leaf_name,
        "widgets.exe" | "widgetservice.exe" | "searchhost.exe" | "startmenuexperiencehost.exe"
    ) {
        return Some(WinProcessIntel {
            tier: WinPolicyTier::OptionalDenyPrivacy,
            role: "Windows Start / Search / Widgets Web Feed",
            recommendation: "RECOMMENDED: DENY (Optional Bing/MSN UI Feed)",
            if_denied: "Disables Bing web suggestions & MSN widget feeds in Start/Search; local file & app search continues working.",
        });
    }

    if matches!(
        leaf_name,
        "crossdeviceservice.exe" | "phoneexperiencehost.exe"
    ) {
        return Some(WinProcessIntel {
            tier: WinPolicyTier::OptionalDenyPrivacy,
            role: "Windows Cross-Device / Phone Link Sync",
            recommendation: "OPTIONAL: ALLOW if using Phone Link, else DENY",
            if_denied: "Disables Android / Phone Link cloud sync; core Windows unaffected.",
        });
    }

    if !matches!(dst_port, 80 | 443 | 53 | 123) {
        return None;
    }

    if matches!(
        leaf_name,
        "mpdefendercoreService.exe" | "mpdefendercore.exe" | "msmpeng.exe" | "nissrv.exe"
    ) || (leaf_name == "mpdefendercoreService.exe".to_ascii_lowercase()
        && (path_lower.starts_with(r"c:\programdata\microsoft\windows defender\")
            || path_lower.starts_with(r"c:\program files\windows defender\")))
    {
        if path_lower.starts_with(r"c:\programdata\microsoft\windows defender\")
            || path_lower.starts_with(r"c:\program files\windows defender\")
        {
            return Some(WinProcessIntel {
                tier: WinPolicyTier::EssentialAllow,
                role: "Microsoft Defender Antivirus & SmartScreen",
                recommendation: "RECOMMENDED: ALLOW (Core Endpoint Security)",
                if_denied: "Blocks Microsoft Defender cloud protection and malware definition updates.",
            });
        }
    }

    if leaf_name == "svchost.exe"
        && (via_lower == "svchost.exe" || via_lower == "services.exe via svchost.exe")
        && path_lower.starts_with(r"c:\windows\system32\svchost.exe")
    {
        return Some(WinProcessIntel {
            tier: WinPolicyTier::EssentialAllow,
            role: "Windows Core Service Host (NCSI, Time, Update, Crypto CTL)",
            recommendation: "RECOMMENDED: ALLOW (Core Windows OS Service)",
            if_denied: "May disrupt Windows internet connectivity checks, certificate validation, or Windows Update.",
        });
    }

    if via_lower.starts_with("antigravity.exe")
        && path_lower.contains(r"\appdata\local\programs\antigravity\")
    {
        return Some(WinProcessIntel {
            tier: WinPolicyTier::EssentialAllow,
            role: "Google Antigravity AI IDE & Language Server",
            recommendation: "RECOMMENDED: ALLOW (Active AI Coding Environment)",
            if_denied: "Disconnects Antigravity IDE from Gemini / Google Cloud backend.",
        });
    }

    if leaf_name == "msedgewebview2.exe"
        && (path_lower.starts_with(r"c:\program files (x86)\microsoft\edgewebview\")
            || via_lower.starts_with("ai-snitch-desktop.exe"))
    {
        return Some(WinProcessIntel {
            tier: WinPolicyTier::EssentialAllow,
            role: "Microsoft Edge WebView2 UI Runtime",
            recommendation: "RECOMMENDED: ALLOW (Desktop App WebView2 Runtime)",
            if_denied: "Blocks WebView2 runtime certificate/CRL checks.",
        });
    }

    if matches!(
        leaf_name,
        "chrome.exe" | "msedge.exe" | "firefox.exe" | "googledrivefs.exe" | "onedrive.exe" | "explorer.exe"
    ) && (path_lower.starts_with(r"c:\program files\")
        || path_lower.starts_with(r"c:\program files (x86)\")
        || path_lower.starts_with(r"c:\windows\explorer.exe")
        || path_lower.contains(r"\appdata\local\microsoft\onedrive\"))
    {
        return Some(WinProcessIntel {
            tier: WinPolicyTier::EssentialAllow,
            role: "Verified Desktop Browser / Cloud Sync / Shell",
            recommendation: "RECOMMENDED: ALLOW (Trusted Desktop Application)",
            if_denied: "Blocks outbound HTTPS traffic for this desktop application.",
        });
    }

    None
}
