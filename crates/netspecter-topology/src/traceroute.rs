//! Scope-enforced traceroute path discovery for enriching [`crate::TopologyGraph`].

use std::net::IpAddr;
use std::process::Command;

use netspecter_core::{NetSpecterError, Result, ScopeConfig};
use serde::{Deserialize, Serialize};

use crate::graph::{EdgeRelation, NodeKind, TopologyBuilder, TopologyLayer, TopologyNode};

/// Single intermediate hop discovered along the path to a target IP.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TracerouteHop {
    pub ttl: u8,
    pub ip_address: Option<IpAddr>,
    pub rtt_ms: Option<f64>,
}

/// Runs a scope-validated traceroute to `target_ip` using `traceroute -n` (or `tracepath -n` fallback).
pub fn discover_path(
    target_ip: IpAddr,
    max_hops: u8,
    scope: &ScopeConfig,
) -> Result<Vec<TracerouteHop>> {
    scope.validate_ip(target_ip)?;

    let hops_str = max_hops.clamp(1, 30).to_string();
    let target_str = target_ip.to_string();

    if let Ok(out) = Command::new("traceroute")
        .args(["-n", "-w", "1", "-q", "1", "-m", &hops_str, &target_str])
        .output()
    {
        if out.status.success() {
            return Ok(parse_traceroute_output(&String::from_utf8_lossy(
                &out.stdout,
            )));
        }
    }

    if let Ok(out) = Command::new("tracepath")
        .args(["-n", "-m", &hops_str, &target_str])
        .output()
    {
        if out.status.success() {
            return Ok(parse_tracepath_output(&String::from_utf8_lossy(
                &out.stdout,
            )));
        }
    }

    Err(NetSpecterError::Discovery(
        "neither `traceroute` nor `tracepath` is available (install with `sudo apt-get install -y traceroute iputils-tracepath`)".to_string(),
    ))
}

/// Parses numeric `traceroute -n` output lines.
#[must_use]
pub fn parse_traceroute_output(output: &str) -> Vec<TracerouteHop> {
    let mut hops = Vec::new();
    for line in output.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        let Ok(ttl) = cols[0].parse::<u8>() else {
            continue;
        };
        if cols[1] == "*" {
            hops.push(TracerouteHop {
                ttl,
                ip_address: None,
                rtt_ms: None,
            });
            continue;
        }
        let ip_address = cols[1].parse::<IpAddr>().ok();
        let rtt_ms = cols.get(2).and_then(|v| v.parse::<f64>().ok());
        hops.push(TracerouteHop {
            ttl,
            ip_address,
            rtt_ms,
        });
    }
    hops
}

/// Parses numeric `tracepath -n` output lines.
#[must_use]
pub fn parse_tracepath_output(output: &str) -> Vec<TracerouteHop> {
    let mut hops = Vec::new();
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        let Some(ttl_str) = cols[0].strip_suffix(':') else {
            continue;
        };
        let Ok(ttl) = ttl_str.parse::<u8>() else {
            continue;
        };
        let ip_address = cols[1].parse::<IpAddr>().ok();
        let rtt_ms = cols
            .get(2)
            .and_then(|v| v.trim_end_matches("ms").parse::<f64>().ok());
        hops.push(TracerouteHop {
            ttl,
            ip_address,
            rtt_ms,
        });
    }
    hops
}

/// Adds discovered traceroute hops as `RoutingRelationship` nodes and edges into [`TopologyBuilder`].
pub fn ingest_traceroute_hops(
    builder: &mut TopologyBuilder,
    local_ip: Option<IpAddr>,
    hops: &[TracerouteHop],
) {
    let mut prev_ip = local_ip;
    for hop in hops {
        let Some(hop_ip) = hop.ip_address else {
            continue;
        };
        let hop_id = format!("host:{hop_ip}");
        builder.add_external_node(TopologyNode {
            id: hop_id.clone(),
            label: format!("Hop {} ({hop_ip})", hop.ttl),
            kind: NodeKind::Router,
            ip_address: Some(hop_ip),
            mac_address: None,
            confidence: 0.85,
        });

        if let Some(prev) = prev_ip {
            if prev != hop_ip {
                builder.add_external_edge(
                    &format!("host:{prev}"),
                    &hop_id,
                    EdgeRelation::RoutingRelationship,
                    TopologyLayer::LogicalTopology,
                    0.85,
                );
            }
        }
        prev_ip = Some(hop_ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_traceroute_and_tracepath_fixtures() {
        let tr = "\
traceroute to 192.168.10.5 (192.168.10.5), 15 hops max
 1  192.168.0.1  0.421 ms
 2  *
 3  192.168.10.5  1.842 ms
";
        let hops = parse_traceroute_output(tr);
        assert_eq!(hops.len(), 3);
        assert_eq!(hops[0].ip_address, Some("192.168.0.1".parse().unwrap()));
        assert_eq!(hops[1].ip_address, None);
        assert_eq!(hops[2].ttl, 3);

        let tp = "\
 1:  192.168.0.1                                           0.512ms
 2:  no reply
";
        let tp_hops = parse_tracepath_output(tp);
        assert_eq!(tp_hops.len(), 2);
        assert_eq!(tp_hops[0].ip_address, Some("192.168.0.1".parse().unwrap()));
    }
}
