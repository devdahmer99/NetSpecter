//! ARP and IPv6 Neighbor Discovery cache inspection on Linux.

use std::net::IpAddr;
use std::process::Command;

use netspecter_core::{normalize_mac, NeighborEntry, NeighborState, OuiDatabase, Result};

/// Reads the OS ARP cache (`/proc/net/arp`) and IPv6 neighbor cache (`ip -6 neigh show`),
/// enriching MAC addresses with OUI vendor names.
pub fn discover_neighbors(oui_db: &OuiDatabase) -> Result<Vec<NeighborEntry>> {
    let mut entries = Vec::new();

    if let Ok(arp_raw) = std::fs::read_to_string("/proc/net/arp") {
        entries.extend(parse_proc_net_arp(&arp_raw, oui_db));
    }

    if let Ok(output) = Command::new("ip").args(["-6", "neigh", "show"]).output() {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            entries.extend(parse_ip_neigh_output(&stdout, "NDP/IPv6", oui_db));
        }
    }

    Ok(entries)
}

/// Parses Linux `/proc/net/arp` table entries.
#[must_use]
pub fn parse_proc_net_arp(content: &str, oui_db: &OuiDatabase) -> Vec<NeighborEntry> {
    let mut entries = Vec::new();

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }

        let Ok(ip_address) = cols[0].parse::<IpAddr>() else {
            continue;
        };
        let flags = u32::from_str_radix(cols[2].trim_start_matches("0x"), 16).unwrap_or(0);
        let raw_mac = cols[3];
        let interface = cols[5].to_string();

        let mac_address = normalize_mac(raw_mac)
            .ok()
            .filter(|m| m != "00:00:00:00:00:00");
        let vendor = mac_address
            .as_deref()
            .and_then(|mac| oui_db.lookup(mac))
            .map(ToString::to_string);

        // ATF_COM (0x2) = complete entry, ATF_PERM (0x4) = permanent
        let state = if (flags & 0x4) != 0 {
            NeighborState::Permanent
        } else if (flags & 0x2) != 0 && mac_address.is_some() {
            NeighborState::Reachable
        } else {
            NeighborState::Incomplete
        };

        entries.push(NeighborEntry {
            ip_address,
            mac_address,
            vendor,
            interface,
            state,
            protocol: "ARP/IPv4".to_string(),
        });
    }

    entries
}

/// Parses `ip [-6] neigh show` output lines.
#[must_use]
pub fn parse_ip_neigh_output(
    content: &str,
    protocol: &str,
    oui_db: &OuiDatabase,
) -> Vec<NeighborEntry> {
    let mut entries = Vec::new();

    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }

        let Ok(ip_address) = cols[0].parse::<IpAddr>() else {
            continue;
        };

        let mut interface = String::new();
        let mut mac_address: Option<String> = None;
        let mut idx = 1usize;

        while idx < cols.len() {
            match cols[idx] {
                "dev" if idx + 1 < cols.len() => {
                    interface = cols[idx + 1].to_string();
                    idx += 2;
                }
                "lladdr" if idx + 1 < cols.len() => {
                    mac_address = normalize_mac(cols[idx + 1]).ok();
                    idx += 2;
                }
                _ => idx += 1,
            }
        }

        let state = match cols.last().copied().unwrap_or("") {
            "REACHABLE" => NeighborState::Reachable,
            "STALE" => NeighborState::Stale,
            "DELAY" => NeighborState::Delay,
            "PROBE" => NeighborState::Probe,
            "PERMANENT" => NeighborState::Permanent,
            "FAILED" => NeighborState::Failed,
            "INCOMPLETE" => NeighborState::Incomplete,
            _ => NeighborState::Unknown,
        };

        let vendor = mac_address
            .as_deref()
            .and_then(|mac| oui_db.lookup(mac))
            .map(ToString::to_string);

        entries.push(NeighborEntry {
            ip_address,
            mac_address,
            vendor,
            interface,
            state,
            protocol: protocol.to_string(),
        });
    }

    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_arp_fixture() {
        let fixture = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         52:54:00:12:34:56     *        eth0
192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        eth0
";
        let oui = OuiDatabase::default();
        let entries = parse_proc_net_arp(fixture, &oui);
        assert_eq!(entries.len(), 2);

        assert_eq!(
            entries[0].ip_address,
            "192.168.1.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(entries[0].mac_address.as_deref(), Some("52:54:00:12:34:56"));
        assert_eq!(entries[0].vendor.as_deref(), Some("QEMU / KVM Virtual NIC"));
        assert_eq!(entries[0].state, NeighborState::Reachable);

        assert_eq!(entries[1].mac_address, None);
        assert_eq!(entries[1].state, NeighborState::Incomplete);
    }

    #[test]
    fn parses_ipv6_neigh_output_fixture() {
        let fixture = "\
fe80::1 dev eth0 lladdr dc:a6:32:aa:bb:cc router REACHABLE
fe80::2 dev eth0 FAILED
";
        let oui = OuiDatabase::default();
        let entries = parse_ip_neigh_output(fixture, "NDP/IPv6", &oui);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].interface, "eth0");
        assert_eq!(
            entries[0].vendor.as_deref(),
            Some("Raspberry Pi Trading Ltd")
        );
        assert_eq!(entries[0].state, NeighborState::Reachable);
        assert_eq!(entries[1].state, NeighborState::Failed);
    }
}
