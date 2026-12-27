//! Configurable rule evaluation across assets, services, flows, and decoded packets.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use netspecter_core::{AssetStatus, NetworkAsset, ServiceFingerprint};
use netspecter_flow::{ConnectionState, NetworkFlow};
use netspecter_protocol::DecodedPacket;
use serde::{Deserialize, Serialize};

use crate::models::{AlertSeverity, SecurityAlert};

/// Configurable thresholds and allowlists for anomaly detection rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionRulesConfig {
    /// Expected service ports; open services outside this set trigger an unexpected-port indicator.
    pub expected_ports: HashSet<u16>,
    /// Flow total-bytes threshold above which a volume anomaly is raised.
    pub flow_volume_threshold_bytes: u64,
    /// Minimum TCP retransmissions in a single flow to trigger a health alert.
    pub retransmission_threshold: u64,
    /// Distinct destination ports contacted by one source IP to raise a port-scan indicator.
    pub port_scan_distinct_ports_threshold: usize,
    /// DNS query name length above which a DNS anomaly indicator is raised.
    pub max_normal_dns_qname_len: usize,
}

impl Default for DetectionRulesConfig {
    fn default() -> Self {
        Self {
            expected_ports: [22, 53, 80, 123, 443, 8080, 8443].into_iter().collect(),
            flow_volume_threshold_bytes: 50_000_000,
            retransmission_threshold: 5,
            port_scan_distinct_ports_threshold: 10,
            max_normal_dns_qname_len: 75,
        }
    }
}

/// Evaluates network inventory, services, flows, and packets against configurable detection rules.
pub struct DetectionEngine {
    config: DetectionRulesConfig,
}

impl Default for DetectionEngine {
    fn default() -> Self {
        Self::new(DetectionRulesConfig::default())
    }
}

impl DetectionEngine {
    /// Creates a new [`DetectionEngine`] with the provided rule configuration.
    #[must_use]
    pub const fn new(config: DetectionRulesConfig) -> Self {
        Self { config }
    }

    /// Evaluates inventory assets for unresponsive or newly observed unknown hosts.
    #[must_use]
    pub fn evaluate_assets(&self, assets: &[NetworkAsset]) -> Vec<SecurityAlert> {
        let mut alerts = Vec::new();
        for asset in assets {
            if asset.status == AssetStatus::Inactive {
                alerts.push(SecurityAlert::new(
                    AlertSeverity::Low,
                    None,
                    Some(asset.ip_address.to_string()),
                    format!("Asset {} became inactive", asset.ip_address),
                    format!(
                        "last_seen={}, segment={}",
                        asset.last_seen.to_rfc3339(),
                        asset.network_segment
                    ),
                    "NS-ASSET-001",
                    0.55,
                    "Verify whether host maintenance, power-off, or firewall filtering occurred.",
                ));
            }
        }
        alerts
    }

    /// Evaluates discovered services for unexpected ports, legacy plaintext protocols, or expired TLS certs.
    #[must_use]
    pub fn evaluate_services(
        &self,
        services: &[(IpAddr, ServiceFingerprint)],
    ) -> Vec<SecurityAlert> {
        let mut alerts = Vec::new();

        for (ip, svc) in services {
            if !self.config.expected_ports.contains(&svc.port) {
                alerts.push(SecurityAlert::new(
                    AlertSeverity::Medium,
                    None,
                    Some(format!("{ip}:{}", svc.port)),
                    format!(
                        "Unexpected open service '{}' on {ip}:{}/{}",
                        svc.service_name, svc.port, svc.protocol
                    ),
                    format!(
                        "port={}, service={}, product={:?}, version={:?}",
                        svc.port, svc.service_name, svc.product, svc.version
                    ),
                    "NS-SVC-001",
                    0.70,
                    "Confirm whether this service is authorized in the environment baseline.",
                ));
            }

            if matches!(svc.service_name.as_str(), "telnet" | "ftp") {
                alerts.push(SecurityAlert::new(
                    AlertSeverity::High,
                    None,
                    Some(format!("{ip}:{}", svc.port)),
                    format!(
                        "Legacy cleartext protocol '{}' observed on {ip}:{}",
                        svc.service_name, svc.port
                    ),
                    format!("service={}, banner={:?}", svc.service_name, svc.banner),
                    "NS-SVC-002",
                    0.85,
                    "Review whether encrypted alternatives (SSH/SFTP) can replace this service.",
                ));
            }

            if let Some(ref tls) = svc.tls {
                if tls.is_expired {
                    alerts.push(SecurityAlert::new(
                        AlertSeverity::Medium,
                        None,
                        Some(format!("{ip}:{}", svc.port)),
                        format!("Expired TLS certificate observed on {ip}:{}", svc.port),
                        format!("subject={}, not_after={}", tls.subject, tls.not_after),
                        "NS-TLS-001",
                        0.95,
                        "Rotate the expired certificate and verify automated renewal.",
                    ));
                }
            }
        }

        alerts
    }

    /// Evaluates tracked flows for high volume, excessive retransmissions, resets, and port-scan indicators.
    #[must_use]
    pub fn evaluate_flows(&self, flows: &[NetworkFlow]) -> Vec<SecurityAlert> {
        let mut alerts = Vec::new();
        let mut src_dst_ports: HashMap<(IpAddr, IpAddr), HashSet<u16>> = HashMap::new();
        let mut src_resets: HashMap<IpAddr, u64> = HashMap::new();

        for flow in flows {
            src_dst_ports
                .entry((flow.source_ip, flow.destination_ip))
                .or_default()
                .insert(flow.destination_port);

            if flow.connection_state == ConnectionState::Reset || flow.reset_count > 0 {
                *src_resets.entry(flow.source_ip).or_insert(0) += flow.reset_count.max(1);
            }

            if flow.total_bytes() >= self.config.flow_volume_threshold_bytes {
                alerts.push(SecurityAlert::new(
                    AlertSeverity::Medium,
                    Some(format!("{}:{}", flow.source_ip, flow.source_port)),
                    Some(format!("{}:{}", flow.destination_ip, flow.destination_port)),
                    format!(
                        "Traffic volume indicator: {} bytes transferred in single flow",
                        flow.total_bytes()
                    ),
                    format!(
                        "proto={}, packets={}, threshold={}",
                        flow.protocol, flow.packet_count, self.config.flow_volume_threshold_bytes
                    ),
                    "NS-FLOW-001",
                    0.70,
                    "Validate whether this transfer corresponds to an expected backup or deployment.",
                ));
            }

            if flow.retransmissions >= self.config.retransmission_threshold {
                alerts.push(SecurityAlert::new(
                    AlertSeverity::Low,
                    Some(format!("{}:{}", flow.source_ip, flow.source_port)),
                    Some(format!("{}:{}", flow.destination_ip, flow.destination_port)),
                    format!(
                        "Excessive TCP retransmissions ({}) detected in flow",
                        flow.retransmissions
                    ),
                    format!(
                        "retransmissions={}, out_of_order={}, packets={}",
                        flow.retransmissions, flow.out_of_order_packets, flow.packet_count
                    ),
                    "NS-FLOW-002",
                    0.80,
                    "Check link congestion, MTU mismatches, or packet drops along the path.",
                ));
            }
        }

        for ((src, dst), ports) in src_dst_ports {
            if ports.len() >= self.config.port_scan_distinct_ports_threshold {
                alerts.push(SecurityAlert::new(
                    AlertSeverity::High,
                    Some(src.to_string()),
                    Some(dst.to_string()),
                    format!(
                        "Port scan indicator: {src} contacted {} distinct ports on {dst}",
                        ports.len()
                    ),
                    format!(
                        "distinct_ports={}, threshold={}",
                        ports.len(),
                        self.config.port_scan_distinct_ports_threshold
                    ),
                    "NS-FLOW-003",
                    0.75,
                    "Verify whether an authorized vulnerability/inventory scan was scheduled from this source.",
                ));
            }
        }

        for (src, resets) in src_resets {
            if resets >= 10 {
                alerts.push(SecurityAlert::new(
                    AlertSeverity::Medium,
                    Some(src.to_string()),
                    None,
                    format!("Excessive connection attempts/resets ({resets}) observed from {src}"),
                    format!("reset_count={resets}"),
                    "NS-FLOW-004",
                    0.65,
                    "Inspect firewall logs and host processes originating failed connections.",
                ));
            }
        }

        alerts
    }

    /// Evaluates decoded packets for anomalous DNS queries (e.g., unusually long qnames).
    #[must_use]
    pub fn evaluate_packets(&self, packets: &[DecodedPacket]) -> Vec<SecurityAlert> {
        let mut alerts = Vec::new();
        for pkt in packets {
            if pkt.application_protocol.as_deref() == Some("DNS") {
                if let Some(dns_layer) = pkt.layers.iter().find(|l| l.name == "DNS") {
                    if let Some(qname) = dns_layer.fields.get("qname") {
                        if qname.len() > self.config.max_normal_dns_qname_len {
                            alerts.push(SecurityAlert::new(
                                AlertSeverity::Medium,
                                pkt.source_ip.map(|ip| ip.to_string()),
                                pkt.destination_ip.map(|ip| ip.to_string()),
                                format!(
                                    "Anomalous DNS query length ({} chars) observed",
                                    qname.len()
                                ),
                                format!("qname={qname}"),
                                "NS-DNS-001",
                                0.65,
                                "Review whether the domain belongs to a known CDN/monitoring tool or anomalous tunneling.",
                            ));
                        }
                    }
                }
            }
        }
        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use netspecter_core::TransportProtocol;
    use std::collections::BTreeSet;
    use std::net::Ipv4Addr;
    use uuid::Uuid;

    #[test]
    fn detects_unexpected_port_and_cleartext_service() {
        let engine = DetectionEngine::default();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        let svc = ServiceFingerprint {
            port: 23,
            protocol: TransportProtocol::Tcp,
            service_name: "telnet".to_string(),
            product: None,
            version: None,
            banner: None,
            tls: None,
            confidence_score: 0.8,
        };

        let alerts = engine.evaluate_services(&[(ip, svc)]);
        assert!(alerts.iter().any(|a| a.rule_id == "NS-SVC-001"));
        assert!(alerts.iter().any(|a| a.rule_id == "NS-SVC-002"));
    }

    #[test]
    fn detects_port_scan_indicator_and_retransmissions() {
        let engine = DetectionEngine::new(DetectionRulesConfig {
            port_scan_distinct_ports_threshold: 3,
            retransmission_threshold: 2,
            ..DetectionRulesConfig::default()
        });

        let now = Utc::now();
        let mut flows = Vec::new();
        for port in [22u16, 80, 443] {
            flows.push(NetworkFlow {
                id: Uuid::new_v4(),
                source_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                destination_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                source_port: 50000 + port,
                destination_port: port,
                protocol: "TCP".to_string(),
                application_protocol: None,
                first_seen: now,
                last_seen: now,
                duration_ms: 10,
                bytes_sent: 120,
                bytes_received: 60,
                packet_count: 3,
                tcp_flags: BTreeSet::new(),
                connection_state: ConnectionState::Established,
                retransmissions: if port == 80 { 3 } else { 0 },
                out_of_order_packets: 0,
                reset_count: 0,
            });
        }

        let alerts = engine.evaluate_flows(&flows);
        assert!(alerts.iter().any(|a| a.rule_id == "NS-FLOW-002"));
        assert!(alerts.iter().any(|a| a.rule_id == "NS-FLOW-003"));
    }
}
