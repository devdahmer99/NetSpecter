//! Structured report data models covering executive summary, inventory, services, topology, and alerts.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use netspecter_core::{AssetStatus, NetworkAsset, NetworkInterface, ServiceFingerprint};
use netspecter_detect::{AlertSeverity, SecurityAlert};
use netspecter_topology::TopologyGraph;
use serde::{Deserialize, Serialize};

/// High-level executive summary counts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutiveSummary {
    pub total_interfaces: usize,
    pub total_hosts: usize,
    pub active_hosts: usize,
    pub unknown_hosts: usize,
    pub total_services: usize,
    pub topology_nodes: usize,
    pub topology_edges: usize,
    pub total_alerts: usize,
    pub high_or_critical_alerts: usize,
}

/// Service entry paired with its host IP for report tables.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportedService {
    pub ip_address: IpAddr,
    pub service: ServiceFingerprint,
}

/// Complete NetSpecter intelligence report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetSpecterReport {
    pub generated_at: DateTime<Utc>,
    pub title: String,
    pub summary: ExecutiveSummary,
    pub interfaces: Vec<NetworkInterface>,
    pub assets: Vec<NetworkAsset>,
    pub services: Vec<ReportedService>,
    pub topology: TopologyGraph,
    pub alerts: Vec<SecurityAlert>,
    pub observations: Vec<String>,
    pub limitations: Vec<String>,
}

impl NetSpecterReport {
    /// Builds a [`NetSpecterReport`] from collected inventory, services, topology, and alerts.
    #[must_use]
    pub fn build(
        title: impl Into<String>,
        interfaces: Vec<NetworkInterface>,
        assets: Vec<NetworkAsset>,
        services: Vec<ReportedService>,
        topology: TopologyGraph,
        alerts: Vec<SecurityAlert>,
    ) -> Self {
        let active_hosts = assets
            .iter()
            .filter(|a| a.status == AssetStatus::Active)
            .count();
        let unknown_hosts = assets
            .iter()
            .filter(|a| a.status == AssetStatus::Unknown)
            .count();
        let high_or_critical_alerts = alerts
            .iter()
            .filter(|a| matches!(a.severity, AlertSeverity::High | AlertSeverity::Critical))
            .count();

        let summary = ExecutiveSummary {
            total_interfaces: interfaces.len(),
            total_hosts: assets.len(),
            active_hosts,
            unknown_hosts,
            total_services: services.len(),
            topology_nodes: topology.nodes.len(),
            topology_edges: topology.edges.len(),
            total_alerts: alerts.len(),
            high_or_critical_alerts,
        };

        let mut observations = Vec::new();
        observations.push(format!(
            "Observed {active_hosts} active host(s) and {} open/fingerprinted service(s) across {} interface(s).",
            services.len(),
            interfaces.len()
        ));
        if high_or_critical_alerts > 0 {
            observations.push(format!(
                "{high_or_critical_alerts} high/critical anomaly indicator(s) require analyst review."
            ));
        }

        let limitations = vec![
            "Non-responding hosts are marked Unknown rather than confirmed offline (ICMP/TCP may be filtered).".to_string(),
            "Encrypted payloads without authorized TLS key material are analyzed by metadata only.".to_string(),
            "Physical L1/L2 switch links are not fabricated when not directly observable.".to_string(),
            "Alerts represent indicators requiring investigation, not automatically confirmed incidents.".to_string(),
        ];

        Self {
            generated_at: Utc::now(),
            title: title.into(),
            summary,
            interfaces,
            assets,
            services,
            topology,
            alerts,
            observations,
            limitations,
        }
    }
}
