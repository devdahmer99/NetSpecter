//! Linux IPv4 and IPv6 routing table & gateway discovery via `/proc/net/route` and `/proc/net/ipv6_route`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netspecter_core::{CidrBlock, Result, RouteEntry};

/// Discovers local IPv4 and IPv6 routes and gateways from Linux procfs.
pub fn discover_routes() -> Result<Vec<RouteEntry>> {
    let mut routes = Vec::new();

    if let Ok(v4_raw) = std::fs::read_to_string("/proc/net/route") {
        routes.extend(parse_proc_net_route(&v4_raw));
    }

    if let Ok(v6_raw) = std::fs::read_to_string("/proc/net/ipv6_route") {
        routes.extend(parse_proc_net_ipv6_route(&v6_raw));
    }

    Ok(routes)
}

/// Parses Linux `/proc/net/route` content into structured [`RouteEntry`] values.
#[must_use]
pub fn parse_proc_net_route(content: &str) -> Vec<RouteEntry> {
    let mut entries = Vec::new();

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }

        let iface = cols[0].to_string();
        let Ok(dest_raw) = u32::from_str_radix(cols[1], 16) else {
            continue;
        };
        let Ok(gw_raw) = u32::from_str_radix(cols[2], 16) else {
            continue;
        };
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        let metric: u32 = cols[6].parse().unwrap_or(0);
        let Ok(mask_raw) = u32::from_str_radix(cols[7], 16) else {
            continue;
        };

        // RTF_UP = 0x1
        if (flags & 0x1) == 0 {
            continue;
        }

        let dest_ip = Ipv4Addr::from(u32::from_be(dest_raw));
        let mask_u32 = u32::from_be(mask_raw);
        let prefix_len = mask_u32.count_ones() as u8;
        let is_default = dest_raw == 0 && mask_raw == 0;

        let destination = if is_default {
            "0.0.0.0/0".to_string()
        } else {
            CidrBlock::new(IpAddr::V4(dest_ip), prefix_len)
                .map(|c| c.to_string())
                .unwrap_or_else(|_| format!("{dest_ip}/{prefix_len}"))
        };

        let gateway = if gw_raw == 0 {
            None
        } else {
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(gw_raw))))
        };

        entries.push(RouteEntry {
            destination,
            gateway,
            interface: iface,
            metric,
            is_default,
            family: "IPv4".to_string(),
        });
    }

    entries
}

/// Parses Linux `/proc/net/ipv6_route` content into structured [`RouteEntry`] values.
#[must_use]
pub fn parse_proc_net_ipv6_route(content: &str) -> Vec<RouteEntry> {
    let mut entries = Vec::new();

    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }

        let Some(dest_ip) = parse_hex_ipv6(cols[0]) else {
            continue;
        };
        let Ok(prefix_len) = u8::from_str_radix(cols[1], 16) else {
            continue;
        };
        let next_hop = parse_hex_ipv6(cols[4]);
        let metric = u32::from_str_radix(cols[5], 16).unwrap_or(0);
        let flags = u32::from_str_radix(cols[8], 16).unwrap_or(0);
        let iface = cols[9].to_string();

        // RTF_UP = 0x1
        if (flags & 0x1) == 0 {
            continue;
        }

        let is_default = dest_ip.is_unspecified() && prefix_len == 0;
        let destination = CidrBlock::new(IpAddr::V6(dest_ip), prefix_len)
            .map(|c| c.to_string())
            .unwrap_or_else(|_| format!("{dest_ip}/{prefix_len}"));

        let gateway = next_hop
            .filter(|addr| !addr.is_unspecified())
            .map(IpAddr::V6);

        entries.push(RouteEntry {
            destination,
            gateway,
            interface: iface,
            metric,
            is_default,
            family: "IPv6".to_string(),
        });
    }

    entries
}

fn parse_hex_ipv6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let val = u128::from_str_radix(hex, 16).ok()?;
    Some(Ipv6Addr::from(val))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_route_fixture() {
        let fixture = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
        let routes = parse_proc_net_route(fixture);
        assert_eq!(routes.len(), 2);

        let default_route = &routes[0];
        assert!(default_route.is_default);
        assert_eq!(default_route.destination, "0.0.0.0/0");
        assert_eq!(
            default_route.gateway,
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );
        assert_eq!(default_route.interface, "eth0");
        assert_eq!(default_route.metric, 100);

        let local_subnet = &routes[1];
        assert!(!local_subnet.is_default);
        assert_eq!(local_subnet.destination, "192.168.1.0/24");
        assert_eq!(local_subnet.gateway, None);
    }

    #[test]
    fn parses_proc_net_ipv6_route_fixture() {
        let fixture = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth0
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0
";
        let routes = parse_proc_net_ipv6_route(fixture);
        assert_eq!(routes.len(), 2);
        assert!(routes[0].is_default);
        assert_eq!(routes[0].gateway, Some("fe80::1".parse().unwrap()));
        assert_eq!(routes[1].destination, "fe80::/64");
        assert_eq!(routes[1].gateway, None);
    }
}
