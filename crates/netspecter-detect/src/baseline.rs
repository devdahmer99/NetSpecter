//! Authorized Network Baseline & Drift Detection Engine.
//!
//! Captures point-in-time inventory snapshots (assets + open services) and detects
//! rogue hosts, MAC address changes, newly exposed services, closed services, and
//! software product/version drift between baselines.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use chrono::{DateTime, Utc};
use netspecter_core::{
    NetSpecterError, NetworkAsset, Result, ServiceFingerprint, TransportProtocol,
};
use serde::{Deserialize, Serialize};

use crate::models::{AlertSeverity, SecurityAlert};

/// Baseline snapshot of a single authorized host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineHost {
    pub ip_address: IpAddr,
    pub mac_address: Option<String>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub network_segment: String,
}

/// Baseline snapshot of an authorized open service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineService {
    pub ip_address: IpAddr,
    pub port: u16,
    pub protocol: TransportProtocol,
    pub service_name: String,
    pub product: Option<String>,
    pub version: Option<String>,
}

/// Signed/timestamped authorized network baseline persisted as JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkBaseline {
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub hosts: Vec<BaselineHost>,
    pub services: Vec<BaselineService>,
}

/// MAC address change observed on an existing IP (potential ARP spoofing or NIC swap).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacDrift {
    pub ip_address: IpAddr,
    pub baseline_mac: Option<String>,
    pub current_mac: Option<String>,
}

/// Product or version change observed on an existing service port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceVersionDrift {
    pub ip_address: IpAddr,
    pub port: u16,
    pub protocol: TransportProtocol,
    pub baseline_fingerprint: String,
    pub current_fingerprint: String,
}

/// Structured diff report comparing current inventory against an authorized [`NetworkBaseline`].
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct BaselineDiff {
    pub baseline_name: String,
    pub compared_at: DateTime<Utc>,
    pub new_hosts: Vec<BaselineHost>,
    pub missing_hosts: Vec<BaselineHost>,
    pub mac_changes: Vec<MacDrift>,
    pub new_services: Vec<BaselineService>,
    pub closed_services: Vec<BaselineService>,
    pub service_version_changes: Vec<ServiceVersionDrift>,
}

impl BaselineDiff {
    /// Returns `true` if no drift was detected.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.new_hosts.is_empty()
            && self.missing_hosts.is_empty()
            && self.mac_changes.is_empty()
            && self.new_services.is_empty()
            && self.closed_services.is_empty()
            && self.service_version_changes.is_empty()
    }

    /// Converts all detected drift items into structured [`SecurityAlert`] records.
    #[must_use]
    pub fn to_alerts(&self) -> Vec<SecurityAlert> {
        let mut alerts = Vec::new();

        for h in &self.new_hosts {
            alerts.push(SecurityAlert::new(
                AlertSeverity::High,
                None,
                Some(h.ip_address.to_string()),
                format!(
                    "Baseline drift: unauthorized/new host {} observed (MAC={})",
                    h.ip_address,
                    h.mac_address.as_deref().unwrap_or("-")
                ),
                format!(
                    "baseline={}, segment={}, vendor={:?}",
                    self.baseline_name, h.network_segment, h.vendor
                ),
                "NS-DRIFT-001",
                0.85,
                "Verify whether this host was recently provisioned or is an unauthorized device.",
            ));
        }

        for m in &self.mac_changes {
            alerts.push(SecurityAlert::new(
                AlertSeverity::High,
                None,
                Some(m.ip_address.to_string()),
                format!(
                    "Baseline drift: MAC address changed on {} ({:?} -> {:?})",
                    m.ip_address, m.baseline_mac, m.current_mac
                ),
                format!("baseline={}", self.baseline_name),
                "NS-DRIFT-002",
                0.90,
                "Check for NIC replacement, DHCP lease reassignment, or ARP spoofing.",
            ));
        }

        for s in &self.new_services {
            alerts.push(SecurityAlert::new(
                AlertSeverity::Medium,
                None,
                Some(format!("{}:{}", s.ip_address, s.port)),
                format!(
                    "Baseline drift: newly exposed service '{}' on {}:{}/{}",
                    s.service_name, s.ip_address, s.port, s.protocol
                ),
                format!(
                    "baseline={}, product={:?}, version={:?}",
                    self.baseline_name, s.product, s.version
                ),
                "NS-DRIFT-003",
                0.85,
                "Confirm whether this service exposure is authorized and update firewall rules if not.",
            ));
        }

        for v in &self.service_version_changes {
            alerts.push(SecurityAlert::new(
                AlertSeverity::Low,
                None,
                Some(format!("{}:{}", v.ip_address, v.port)),
                format!(
                    "Baseline drift: service fingerprint changed on {}:{}/{} ({} -> {})",
                    v.ip_address, v.port, v.protocol, v.baseline_fingerprint, v.current_fingerprint
                ),
                format!("baseline={}", self.baseline_name),
                "NS-DRIFT-004",
                0.75,
                "Verify whether a planned software upgrade or service replacement occurred.",
            ));
        }

        alerts
    }
}

impl NetworkBaseline {
    /// Captures a new [`NetworkBaseline`] from current inventory assets and services.
    #[must_use]
    pub fn capture(
        name: impl Into<String>,
        assets: &[NetworkAsset],
        services: &[(IpAddr, ServiceFingerprint)],
    ) -> Self {
        let hosts = assets
            .iter()
            .map(|a| BaselineHost {
                ip_address: a.ip_address,
                mac_address: a.mac_address.clone(),
                hostname: a.hostname.clone(),
                vendor: a.vendor.clone(),
                network_segment: a.network_segment.clone(),
            })
            .collect();

        let svc_list = services
            .iter()
            .map(|(ip, s)| BaselineService {
                ip_address: *ip,
                port: s.port,
                protocol: s.protocol,
                service_name: s.service_name.clone(),
                product: s.product.clone(),
                version: s.version.clone(),
            })
            .collect();

        Self {
            name: name.into(),
            created_at: Utc::now(),
            hosts,
            services: svc_list,
        }
    }

    /// Saves this baseline to a JSON file.
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| NetSpecterError::Serialization(e.to_string()))?;
        std::fs::write(path, json)?;
        Ok(())
    }

    /// Loads a baseline from a JSON file.
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        serde_json::from_str(&raw).map_err(|e| NetSpecterError::Serialization(e.to_string()))
    }

    /// Computes a [`BaselineDiff`] between this baseline and the current inventory.
    #[must_use]
    pub fn diff(
        &self,
        current_assets: &[NetworkAsset],
        current_services: &[(IpAddr, ServiceFingerprint)],
    ) -> BaselineDiff {
        let base_hosts: HashMap<IpAddr, &BaselineHost> =
            self.hosts.iter().map(|h| (h.ip_address, h)).collect();
        let cur_hosts: HashMap<IpAddr, BaselineHost> = current_assets
            .iter()
            .map(|a| {
                (
                    a.ip_address,
                    BaselineHost {
                        ip_address: a.ip_address,
                        mac_address: a.mac_address.clone(),
                        hostname: a.hostname.clone(),
                        vendor: a.vendor.clone(),
                        network_segment: a.network_segment.clone(),
                    },
                )
            })
            .collect();

        let mut new_hosts = Vec::new();
        let mut mac_changes = Vec::new();
        for (ip, cur) in &cur_hosts {
            match base_hosts.get(ip) {
                None => new_hosts.push(cur.clone()),
                Some(base) => {
                    if cur.mac_address.is_some()
                        && base.mac_address.is_some()
                        && cur.mac_address != base.mac_address
                    {
                        mac_changes.push(MacDrift {
                            ip_address: *ip,
                            baseline_mac: base.mac_address.clone(),
                            current_mac: cur.mac_address.clone(),
                        });
                    }
                }
            }
        }

        let missing_hosts: Vec<BaselineHost> = self
            .hosts
            .iter()
            .filter(|h| !cur_hosts.contains_key(&h.ip_address))
            .cloned()
            .collect();

        let base_svcs: HashMap<(IpAddr, u16, TransportProtocol), &BaselineService> = self
            .services
            .iter()
            .map(|s| ((s.ip_address, s.port, s.protocol), s))
            .collect();
        let cur_svcs: HashMap<(IpAddr, u16, TransportProtocol), BaselineService> = current_services
            .iter()
            .map(|(ip, s)| {
                (
                    (*ip, s.port, s.protocol),
                    BaselineService {
                        ip_address: *ip,
                        port: s.port,
                        protocol: s.protocol,
                        service_name: s.service_name.clone(),
                        product: s.product.clone(),
                        version: s.version.clone(),
                    },
                )
            })
            .collect();

        let mut new_services = Vec::new();
        let mut service_version_changes = Vec::new();
        for (key, cur) in &cur_svcs {
            match base_svcs.get(key) {
                None => new_services.push(cur.clone()),
                Some(base) => {
                    let base_fp = format_svc_fp(base);
                    let cur_fp = format_svc_fp(cur);
                    if base_fp != cur_fp {
                        service_version_changes.push(ServiceVersionDrift {
                            ip_address: cur.ip_address,
                            port: cur.port,
                            protocol: cur.protocol,
                            baseline_fingerprint: base_fp,
                            current_fingerprint: cur_fp,
                        });
                    }
                }
            }
        }

        let closed_services: Vec<BaselineService> = self
            .services
            .iter()
            .filter(|s| !cur_svcs.contains_key(&(s.ip_address, s.port, s.protocol)))
            .cloned()
            .collect();

        BaselineDiff {
            baseline_name: self.name.clone(),
            compared_at: Utc::now(),
            new_hosts,
            missing_hosts,
            mac_changes,
            new_services,
            closed_services,
            service_version_changes,
        }
    }
}

fn format_svc_fp(s: &BaselineService) -> String {
    format!(
        "{}/{}/{}",
        s.service_name,
        s.product.as_deref().unwrap_or("-"),
        s.version.as_deref().unwrap_or("-")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use netspecter_core::AssetStatus;
    use std::net::Ipv4Addr;

    #[test]
    fn detects_rogue_host_mac_drift_and_new_service() {
        let ip1 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let ip2 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99));

        let mut base_asset = NetworkAsset::new(ip1, "192.168.1.0/24", AssetStatus::Active);
        base_asset.mac_address = Some("52:54:00:aa:bb:cc".to_string());
        let baseline = NetworkBaseline::capture("lab-v1", &[base_asset.clone()], &[]);

        // Current state: ip1 MAC changed, ip2 appeared, new port 8080 appeared
        let mut cur_asset1 = base_asset;
        cur_asset1.mac_address = Some("52:54:00:dd:ee:ff".to_string());
        let rogue = NetworkAsset::new(ip2, "192.168.1.0/24", AssetStatus::Active);
        let new_svc = ServiceFingerprint {
            port: 8080,
            protocol: TransportProtocol::Tcp,
            service_name: "http".to_string(),
            product: Some("nginx".to_string()),
            version: Some("1.26".to_string()),
            banner: None,
            tls: None,
            confidence_score: 0.9,
        };

        let diff = baseline.diff(&[cur_asset1, rogue], &[(ip2, new_svc)]);
        assert!(!diff.is_clean());
        assert_eq!(diff.new_hosts.len(), 1);
        assert_eq!(diff.mac_changes.len(), 1);
        assert_eq!(diff.new_services.len(), 1);

        let alerts = diff.to_alerts();
        assert!(alerts.iter().any(|a| a.rule_id == "NS-DRIFT-001"));
        assert!(alerts.iter().any(|a| a.rule_id == "NS-DRIFT-002"));
        assert!(alerts.iter().any(|a| a.rule_id == "NS-DRIFT-003"));
    }
}
