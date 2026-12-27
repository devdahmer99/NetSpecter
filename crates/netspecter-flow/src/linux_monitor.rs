//! Real-time Linux interface bandwidth counters (`/proc/net/dev`) and active socket
//! connection monitoring (`/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, `/proc/net/udp6`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use netspecter_core::Result;
use serde::{Deserialize, Serialize};

/// Cumulative interface byte/packet/error/drop counters from `/proc/net/dev`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceCounters {
    pub interface: String,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub rx_drops: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub tx_drops: u64,
}

/// Real-time bandwidth and packet rate delta computed between two `/proc/net/dev` snapshots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterfaceBandwidth {
    pub interface: String,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    pub rx_packets_per_sec: f64,
    pub tx_packets_per_sec: f64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub errors_and_drops: u64,
}

/// Live OS socket entry from `/proc/net/{tcp,tcp6,udp,udp6}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveConnection {
    pub protocol: String,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub state: String,
}

/// Reads current Linux interface counters from `/proc/net/dev`.
pub fn read_interface_counters() -> Result<Vec<InterfaceCounters>> {
    let raw = std::fs::read_to_string("/proc/net/dev")?;
    Ok(parse_proc_net_dev(&raw))
}

/// Parses Linux `/proc/net/dev` content into [`InterfaceCounters`].
#[must_use]
pub fn parse_proc_net_dev(content: &str) -> Vec<InterfaceCounters> {
    let mut out = Vec::new();
    for line in content.lines().skip(2) {
        let Some((iface_part, stats_part)) = line.split_once(':') else {
            continue;
        };
        let interface = iface_part.trim().to_string();
        let cols: Vec<u64> = stats_part
            .split_whitespace()
            .filter_map(|v| v.parse::<u64>().ok())
            .collect();
        if cols.len() < 12 {
            continue;
        }
        out.push(InterfaceCounters {
            interface,
            rx_bytes: cols[0],
            rx_packets: cols[1],
            rx_errors: cols[2],
            rx_drops: cols[3],
            tx_bytes: cols[8],
            tx_packets: cols[9],
            tx_errors: cols[10],
            tx_drops: cols[11],
        });
    }
    out
}

/// Computes per-interface RX/TX throughput (bytes/s and packets/s) between two snapshots.
#[must_use]
pub fn compute_bandwidth_rates(
    before: &[InterfaceCounters],
    after: &[InterfaceCounters],
    elapsed: Duration,
) -> Vec<InterfaceBandwidth> {
    let secs = elapsed.as_secs_f64().max(0.001);
    let prev_map: HashMap<&str, &InterfaceCounters> =
        before.iter().map(|c| (c.interface.as_str(), c)).collect();

    let mut rates = Vec::with_capacity(after.len());
    for cur in after {
        let (rx_b, tx_b, rx_p, tx_p) = match prev_map.get(cur.interface.as_str()) {
            Some(prev) => (
                cur.rx_bytes.saturating_sub(prev.rx_bytes) as f64 / secs,
                cur.tx_bytes.saturating_sub(prev.tx_bytes) as f64 / secs,
                cur.rx_packets.saturating_sub(prev.rx_packets) as f64 / secs,
                cur.tx_packets.saturating_sub(prev.tx_packets) as f64 / secs,
            ),
            None => (0.0, 0.0, 0.0, 0.0),
        };

        rates.push(InterfaceBandwidth {
            interface: cur.interface.clone(),
            rx_bytes_per_sec: rx_b,
            tx_bytes_per_sec: tx_b,
            rx_packets_per_sec: rx_p,
            tx_packets_per_sec: tx_p,
            total_rx_bytes: cur.rx_bytes,
            total_tx_bytes: cur.tx_bytes,
            errors_and_drops: cur.rx_errors + cur.rx_drops + cur.tx_errors + cur.tx_drops,
        });
    }

    rates.sort_by(|a, b| a.interface.cmp(&b.interface));
    rates
}

/// Reads active IPv4/IPv6 TCP and UDP connections from Linux procfs.
pub fn read_active_connections() -> Result<Vec<ActiveConnection>> {
    let mut conns = Vec::new();
    for (path, proto, is_v6) in [
        ("/proc/net/tcp", "TCP", false),
        ("/proc/net/tcp6", "TCP6", true),
        ("/proc/net/udp", "UDP", false),
        ("/proc/net/udp6", "UDP6", true),
    ] {
        if let Ok(raw) = std::fs::read_to_string(path) {
            conns.extend(parse_proc_net_sockets(&raw, proto, is_v6));
        }
    }
    Ok(conns)
}

/// Parses `/proc/net/{tcp,tcp6,udp,udp6}` socket tables.
#[must_use]
pub fn parse_proc_net_sockets(content: &str, protocol: &str, is_v6: bool) -> Vec<ActiveConnection> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let Some((local_ip, local_port)) = parse_hex_endpoint(cols[1], is_v6) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_hex_endpoint(cols[2], is_v6) else {
            continue;
        };
        let state = decode_linux_socket_state(cols[3]);

        out.push(ActiveConnection {
            protocol: protocol.to_string(),
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state: state.to_string(),
        });
    }
    out
}

fn parse_hex_endpoint(raw: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = raw.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    if !is_v6 {
        let addr_le = u32::from_str_radix(ip_hex, 16).ok()?;
        let ip = Ipv4Addr::from(u32::from_be(addr_le));
        Some((IpAddr::V4(ip), port))
    } else if ip_hex.len() == 32 {
        let mut bytes = [0u8; 16];
        for (i, word_idx) in (0..4).enumerate() {
            let word = u32::from_str_radix(&ip_hex[word_idx * 8..(word_idx + 1) * 8], 16).ok()?;
            let word_bytes = word.to_le_bytes();
            bytes[i * 4..i * 4 + 4].copy_from_slice(&word_bytes);
        }
        Some((IpAddr::V6(Ipv6Addr::from(bytes)), port))
    } else {
        None
    }
}

fn decode_linux_socket_state(hex: &str) -> &'static str {
    match hex {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_dev_and_computes_bandwidth_rates() {
        let before_raw = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0
";
        let after_raw = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
  eth0: 3000 30 0 0 0 0 0 0 6000 60 1 0 0 0 0 0
";
        let before = parse_proc_net_dev(before_raw);
        let after = parse_proc_net_dev(after_raw);
        let rates = compute_bandwidth_rates(&before, &after, Duration::from_secs(2));
        assert_eq!(rates.len(), 1);
        assert!((rates[0].rx_bytes_per_sec - 1000.0).abs() < 0.01);
        assert!((rates[0].tx_bytes_per_sec - 2000.0).abs() < 0.01);
        assert_eq!(rates[0].errors_and_drops, 1);
    }

    #[test]
    fn parses_proc_net_tcp_fixture() {
        let fixture = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345
";
        let conns = parse_proc_net_sockets(fixture, "TCP", false);
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0].local_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(conns[0].local_port, 80);
        assert_eq!(conns[0].state, "LISTEN");
    }
}
