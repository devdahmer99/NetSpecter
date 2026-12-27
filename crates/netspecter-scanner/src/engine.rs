//! High-level scope-enforced Port & Service Scanner Engine.

use std::net::IpAddr;

use netspecter_core::{
    CidrBlock, NetSpecterConfig, NetSpecterError, PortScanResult, PortState, Result, ScanProfile,
};
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::profiles::ScanOptions;
use crate::service::identify_service;
use crate::tcp::scan_tcp_ports;
use crate::udp::scan_udp_ports;

/// Threshold above which `ScanProfile::Comprehensive` requires explicit user confirmation.
const WIDE_NETWORK_HOST_THRESHOLD: u128 = 16;

/// Complete port & service scan report for a single target host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostScanReport {
    pub ip_address: IpAddr,
    pub profile: ScanProfile,
    pub results: Vec<PortScanResult>,
    pub open_count: usize,
    pub filtered_count: usize,
    pub closed_count: usize,
}

/// Aggregated port & service scan report for a CIDR subnet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubnetScanReport {
    pub cidr: String,
    pub profile: ScanProfile,
    pub hosts: Vec<HostScanReport>,
}

/// Orchestrates scope validation, confirmation checks, TCP/UDP port scanning, and service detection.
pub struct ScannerEngine<'a> {
    config: &'a NetSpecterConfig,
}

impl<'a> ScannerEngine<'a> {
    /// Creates a new [`ScannerEngine`] bound to `config`.
    #[must_use]
    pub const fn new(config: &'a NetSpecterConfig) -> Self {
        Self { config }
    }

    /// Scans a single authorized target IP according to `options`.
    pub async fn scan_host(&self, ip: IpAddr, options: &ScanOptions) -> Result<HostScanReport> {
        self.config.scope.validate_ip(ip)?;

        info!(
            target = %ip,
            profile = %options.profile,
            tcp_ports = options.tcp_ports.len(),
            udp_ports = if options.include_udp { options.udp_ports.len() } else { 0 },
            "starting scoped host scan"
        );

        let mut results = scan_tcp_ports(
            ip,
            &options.tcp_ports,
            options.timeout,
            options.max_concurrency,
            options.rate_limit_delay,
        )
        .await;

        if options.include_udp && !options.udp_ports.is_empty() {
            let udp_results = scan_udp_ports(
                ip,
                &options.udp_ports,
                options.timeout,
                options.max_concurrency,
                options.rate_limit_delay,
            )
            .await;
            results.extend(udp_results);
        }

        if options.detect_services {
            for entry in &mut results {
                if matches!(entry.state, PortState::Open | PortState::OpenOrFiltered) {
                    let svc = identify_service(
                        ip,
                        entry.port,
                        entry.protocol,
                        options.timeout,
                        options.inspect_tls,
                    )
                    .await;
                    entry.service = Some(svc);
                }
            }
        }

        let open_count = results
            .iter()
            .filter(|r| r.state == PortState::Open)
            .count();
        let filtered_count = results
            .iter()
            .filter(|r| matches!(r.state, PortState::Filtered | PortState::OpenOrFiltered))
            .count();
        let closed_count = results
            .iter()
            .filter(|r| r.state == PortState::Closed)
            .count();

        Ok(HostScanReport {
            ip_address: ip,
            profile: options.profile,
            results,
            open_count,
            filtered_count,
            closed_count,
        })
    }

    /// Scans all usable hosts in an authorized CIDR subnet.
    ///
    /// Enforces explicit confirmation (`options.confirm_comprehensive = true`) whenever
    /// [`ScanProfile::Comprehensive`] is requested on subnets larger than 16 hosts.
    pub async fn scan_subnet(
        &self,
        cidr: CidrBlock,
        options: &ScanOptions,
    ) -> Result<SubnetScanReport> {
        self.config.scope.validate_cidr(cidr)?;

        if options.profile == ScanProfile::Comprehensive
            && cidr.usable_hosts() > WIDE_NETWORK_HOST_THRESHOLD
            && !options.confirm_comprehensive
        {
            return Err(NetSpecterError::ConfirmationRequired(format!(
                "comprehensive scan of '{}' ({} hosts) requires --confirm-comprehensive",
                cidr,
                cidr.usable_hosts()
            )));
        }

        let hosts_to_scan = cidr.enumerate_hosts(self.config.scope.max_hosts_per_run)?;
        let mut host_reports = Vec::with_capacity(hosts_to_scan.len());

        for ip in hosts_to_scan {
            let report = self.scan_host(ip, options).await?;
            host_reports.push(report);
        }

        Ok(SubnetScanReport {
            cidr: cidr.to_string(),
            profile: options.profile,
            hosts: host_reports,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn scans_local_ssh_banner_service_and_blocks_public_ip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();

        let server_task = tokio::spawn(async move {
            // Handle 2 connections: connect scan + banner grab
            for _ in 0..2 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let _ = sock.write_all(b"SSH-2.0-OpenSSH_9.6p1\r\n").await;
                }
            }
        });

        let cfg = NetSpecterConfig::default();
        let engine = ScannerEngine::new(&cfg);
        let mut opts = ScanOptions::from_profile(ScanProfile::Conservative);
        opts.tcp_ports = vec![port];
        opts.inspect_tls = false;

        let report = engine
            .scan_host(IpAddr::V4(Ipv4Addr::LOCALHOST), &opts)
            .await
            .expect("local scan");
        let _ = server_task.await;

        assert_eq!(report.open_count, 1);
        let svc = report.results[0].service.as_ref().expect("service");
        assert_eq!(svc.service_name, "ssh");
        assert_eq!(svc.product.as_deref(), Some("OpenSSH"));

        // Public IP must be rejected by default scope
        let public_err = engine
            .scan_host(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), &opts)
            .await
            .unwrap_err();
        assert!(matches!(public_err, NetSpecterError::ScopeViolation { .. }));
    }

    #[tokio::test]
    async fn requires_confirmation_for_wide_comprehensive_subnet_scan() {
        let cfg = NetSpecterConfig::default();
        let engine = ScannerEngine::new(&cfg);
        let cidr: CidrBlock = "192.168.50.0/24".parse().unwrap();
        let opts = ScanOptions::from_profile(ScanProfile::Comprehensive);

        let err = engine.scan_subnet(cidr, &opts).await.unwrap_err();
        assert!(matches!(err, NetSpecterError::ConfirmationRequired(_)));
    }
}
