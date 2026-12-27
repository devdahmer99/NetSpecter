//! Linux wireless interface capability detection and passive/OS-assisted `iw` scan parser.
//!
//! Safety guarantees:
//! - Never modifies interface state or disconnects active Wi-Fi connections.
//! - Never assumes monitor mode is supported; explicitly checks `iw phy <phy> info`.
//! - Never transmits deauthentication frames or captures third-party credentials.

use std::path::Path;
use std::process::Command;

use chrono::Utc;
use netspecter_core::{normalize_mac, NetSpecterError, OuiDatabase, Result};

use crate::channels::frequency_to_band_and_channel;
use crate::models::{WifiAccessPoint, WifiInterfaceInfo};

/// Enumerates local Linux wireless interfaces and detects monitor mode / 6 GHz capabilities.
pub fn discover_wifi_interfaces() -> Result<Vec<WifiInterfaceInfo>> {
    let mut interfaces = Vec::new();
    let net_dir = Path::new("/sys/class/net");
    let Ok(entries) = std::fs::read_dir(net_dir) else {
        return Ok(interfaces);
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let base = entry.path();
        let is_wifi = base.join("wireless").exists() || base.join("phy80211").exists();
        if !is_wifi {
            continue;
        }

        let phy = std::fs::read_to_string(base.join("phy80211/name"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let mac_address = std::fs::read_to_string(base.join("address"))
            .ok()
            .and_then(|s| normalize_mac(s.trim()).ok());

        let (supports_monitor_mode, supports_6ghz) = match phy.as_deref() {
            Some(phy_name) => query_phy_capabilities(phy_name),
            None => (false, false),
        };

        let current_mode = query_interface_mode(&name).unwrap_or_else(|| "managed".to_string());

        interfaces.push(WifiInterfaceInfo {
            name,
            phy,
            mac_address,
            current_mode,
            supports_monitor_mode,
            supports_6ghz,
        });
    }

    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(interfaces)
}

/// Scans observable Wi-Fi access points on `interface` using `iw dev <iface> scan [dump]`.
pub fn scan_wifi_networks(
    interface: Option<&str>,
    cached_only: bool,
    oui_db: &OuiDatabase,
) -> Result<Vec<WifiAccessPoint>> {
    let iface_name = match interface {
        Some(name) => name.to_string(),
        None => {
            let discovered = discover_wifi_interfaces()?;
            discovered
                .into_iter()
                .next()
                .ok_or_else(|| {
                    NetSpecterError::Discovery(
                        "no wireless interface found on this host".to_string(),
                    )
                })?
                .name
        }
    };

    let args: Vec<&str> = if cached_only {
        vec!["dev", &iface_name, "scan", "dump"]
    } else {
        vec!["dev", &iface_name, "scan"]
    };

    let output = Command::new("iw").args(&args).output().map_err(|e| {
        NetSpecterError::Discovery(format!(
            "failed to run `iw`: {e} (install with `sudo apt-get install -y iw`)"
        ))
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr
            .to_ascii_lowercase()
            .contains("operation not permitted")
            || stderr.to_ascii_lowercase().contains("permission")
        {
            return Err(NetSpecterError::PermissionDenied {
                operation: format!("Wi-Fi scan on '{iface_name}'"),
                hint: "run with sudo or use `--cached` to read existing kernel scan results"
                    .to_string(),
            });
        }
        return Err(NetSpecterError::Discovery(format!(
            "iw scan failed on '{iface_name}': {stderr}"
        )));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(parse_iw_scan_output(&stdout, oui_db))
}

/// Parses `iw phy <phy> info` output to detect monitor mode and 6 GHz band support.
#[must_use]
pub fn parse_iw_phy_capabilities(output: &str) -> (bool, bool) {
    let mut in_modes = false;
    let mut supports_monitor = false;
    let mut supports_6ghz = false;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Supported interface modes:") {
            in_modes = true;
            continue;
        }
        if in_modes {
            if trimmed.starts_with('*') {
                if trimmed.contains("monitor") {
                    supports_monitor = true;
                }
            } else {
                in_modes = false;
            }
        }
        if trimmed.contains("5955 MHz")
            || trimmed.contains("6115 MHz")
            || trimmed.contains("Band 4:")
        {
            supports_6ghz = true;
        }
    }

    (supports_monitor, supports_6ghz)
}

/// Parses `iw dev <iface> scan` output into structured [`WifiAccessPoint`] records.
#[must_use]
pub fn parse_iw_scan_output(output: &str, oui_db: &OuiDatabase) -> Vec<WifiAccessPoint> {
    let mut aps = Vec::new();
    let mut current: Option<WifiAccessPoint> = None;
    let mut saw_wpa = false;
    let mut saw_rsn = false;
    let mut saw_sae = false;
    let mut saw_privacy = false;
    let now = Utc::now();

    let flush = |aps: &mut Vec<WifiAccessPoint>,
                 cur: Option<WifiAccessPoint>,
                 wpa: bool,
                 rsn: bool,
                 sae: bool,
                 privacy: bool| {
        if let Some(mut ap) = cur {
            ap.security = classify_security(wpa, rsn, sae, privacy).to_string();
            aps.push(ap);
        }
    };

    for line in output.lines() {
        if let Some(rest) = line.strip_prefix("BSS ") {
            flush(
                &mut aps,
                current.take(),
                saw_wpa,
                saw_rsn,
                saw_sae,
                saw_privacy,
            );
            saw_wpa = false;
            saw_rsn = false;
            saw_sae = false;
            saw_privacy = false;

            let raw_bssid = rest.split(['(', ' ']).next().unwrap_or("");
            if let Ok(bssid) = normalize_mac(raw_bssid) {
                let vendor = oui_db.lookup(&bssid).map(ToString::to_string);
                current = Some(WifiAccessPoint {
                    bssid,
                    ssid: None,
                    vendor,
                    channel: 0,
                    frequency_mhz: 0,
                    band: crate::models::WifiBand::Unknown,
                    channel_width_mhz: 20,
                    rssi_dbm: None,
                    security: "Open".to_string(),
                    first_seen: now,
                    last_seen: now,
                });
            }
            continue;
        }

        let Some(ref mut ap) = current else {
            continue;
        };
        let trimmed = line.trim();

        if let Some(val) = trimmed.strip_prefix("freq:") {
            if let Ok(freq) = val.trim().split('.').next().unwrap_or("").parse::<u32>() {
                ap.frequency_mhz = freq;
                let (band, ch) = frequency_to_band_and_channel(freq);
                ap.band = band;
                if ap.channel == 0 {
                    ap.channel = ch;
                }
            }
        } else if let Some(val) = trimmed.strip_prefix("signal:") {
            if let Some(num) = val.split_whitespace().next() {
                if let Ok(dbm) = num.parse::<f32>() {
                    ap.rssi_dbm = Some(dbm.round() as i32);
                }
            }
        } else if let Some(val) = trimmed.strip_prefix("SSID:") {
            let ssid = val.trim();
            if !ssid.is_empty() {
                ap.ssid = Some(ssid.to_string());
            }
        } else if let Some(val) = trimmed.strip_prefix("DS Parameter set: channel ") {
            if let Ok(ch) = val.trim().parse::<u16>() {
                ap.channel = ch;
            }
        } else if let Some(val) = trimmed.strip_prefix("* primary channel:") {
            if let Ok(ch) = val.trim().parse::<u16>() {
                ap.channel = ch;
            }
        } else if trimmed.starts_with("* channel width:") {
            if trimmed.contains("160") {
                ap.channel_width_mhz = 160;
            } else if trimmed.contains("80") {
                ap.channel_width_mhz = 80;
            } else if trimmed.contains("40") {
                ap.channel_width_mhz = 40;
            }
        } else if trimmed.starts_with("capability:") && trimmed.contains("Privacy") {
            saw_privacy = true;
        } else if trimmed.starts_with("RSN:") {
            saw_rsn = true;
        } else if trimmed.starts_with("WPA:") {
            saw_wpa = true;
        } else if trimmed.contains("SAE") {
            saw_sae = true;
        }
    }

    flush(&mut aps, current, saw_wpa, saw_rsn, saw_sae, saw_privacy);
    aps.sort_by_key(|a| std::cmp::Reverse(a.rssi_dbm));
    aps
}

fn classify_security(wpa: bool, rsn: bool, sae: bool, privacy: bool) -> &'static str {
    if sae && rsn {
        "WPA2/WPA3-SAE"
    } else if sae {
        "WPA3-SAE"
    } else if rsn && wpa {
        "WPA/WPA2"
    } else if rsn {
        "WPA2"
    } else if wpa {
        "WPA"
    } else if privacy {
        "WEP/Protected"
    } else {
        "Open"
    }
}

fn query_phy_capabilities(phy_name: &str) -> (bool, bool) {
    match Command::new("iw").args(["phy", phy_name, "info"]).output() {
        Ok(out) if out.status.success() => {
            parse_iw_phy_capabilities(&String::from_utf8_lossy(&out.stdout))
        }
        _ => (false, false),
    }
}

fn query_interface_mode(iface: &str) -> Option<String> {
    let out = Command::new("iw")
        .args(["dev", iface, "info"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("type ") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::WifiBand;

    #[test]
    fn parses_iw_phy_monitor_and_6ghz_capabilities() {
        let fixture = "\
Wiphy phy0
\tSupported interface modes:
\t\t * IBSS
\t\t * managed
\t\t * monitor
\tBand 4:
\t\t\t* 5955 MHz [1] (20.0 dBm)
";
        let (monitor, ghz6) = parse_iw_phy_capabilities(fixture);
        assert!(monitor);
        assert!(ghz6);
    }

    #[test]
    fn parses_iw_scan_output_fixture() {
        let fixture = "\
BSS 74:83:c2:11:22:33(on wlan0)
\tfreq: 5180
\tsignal: -48.00 dBm
\tcapability: ESS Privacy (0x0011)
\tSSID: CorpLab-5G
\tRSN:\t * Version: 1
\t\t * Authentication suites: PSK SAE
\tVHT operation:
\t\t * channel width: 1 (80 MHz)
BSS f0:9f:c2:aa:bb:cc(on wlan0)
\tfreq: 2437
\tsignal: -67.00 dBm
\tcapability: ESS (0x0001)
\tSSID: Guest-Open
";
        let oui = OuiDatabase::default();
        let aps = parse_iw_scan_output(fixture, &oui);
        assert_eq!(aps.len(), 2);

        assert_eq!(aps[0].ssid.as_deref(), Some("CorpLab-5G"));
        assert_eq!(aps[0].band, WifiBand::Band5Ghz);
        assert_eq!(aps[0].channel, 36);
        assert_eq!(aps[0].channel_width_mhz, 80);
        assert_eq!(aps[0].rssi_dbm, Some(-48));
        assert_eq!(aps[0].security, "WPA2/WPA3-SAE");
        assert_eq!(aps[0].vendor.as_deref(), Some("Ubiquiti Inc."));

        assert_eq!(aps[1].ssid.as_deref(), Some("Guest-Open"));
        assert_eq!(aps[1].band, WifiBand::Band24Ghz);
        assert_eq!(aps[1].channel, 6);
        assert_eq!(aps[1].security, "Open");
    }
}
