//! Async, scope-enforced host discovery combining OS neighbor caches, ICMP reachability,
//! reverse DNS resolution, and OUI vendor enrichment.

use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use netspecter_core::{
    AssetStatus, CidrBlock, DeviceType, NetSpecterConfig, NetworkAsset, OuiDatabase, Result,
};
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::time::sleep;
use tracing::{debug, info};

use crate::interfaces::discover_interfaces;
use crate::neighbors::discover_neighbors;
use crate::routes::discover_routes;

/// Result summary of a subnet or local network discovery run.
#[derive(Debug, Clone)]
pub struct DiscoveryReport {
    pub scanned_cidrs: Vec<String>,
    pub assets: Vec<NetworkAsset>,
    pub active_count: usize,
    pub unknown_count: usize,
}

/// Discovers hosts across all active, non-loopback local IPv4 subnets attached to this machine.
pub async fn discover_local_networks(
    config: &NetSpecterConfig,
    oui_db: &OuiDatabase,
) -> Result<DiscoveryReport> {
    let interfaces = discover_interfaces(oui_db)?;
    let mut cidrs = Vec::new();
    let mut seen = HashSet::new();

    for iface in interfaces {
        if iface.is_loopback || !iface.is_up {
            continue;
        }
        for addr in iface.addresses {
            if addr.ip.is_ipv4() {
                if let Ok(block) = addr.cidr.parse::<CidrBlock>() {
                    if block.is_non_public() && seen.insert(block.to_string()) {
                        cidrs.push(block);
                    }
                }
            }
        }
    }

    let mut all_assets = Vec::new();
    let mut scanned_cidrs = Vec::new();

    for cidr in cidrs {
        if config.scope.validate_cidr(cidr).is_ok() {
            let report = discover_subnet(cidr, config, oui_db).await?;
            scanned_cidrs.extend(report.scanned_cidrs);
            all_assets.extend(report.assets);
        }
    }

    let active_count = all_assets
        .iter()
        .filter(|a| a.status == AssetStatus::Active)
        .count();
    let unknown_count = all_assets
        .iter()
        .filter(|a| a.status == AssetStatus::Unknown)
        .count();

    Ok(DiscoveryReport {
        scanned_cidrs,
        assets: all_assets,
        active_count,
        unknown_count,
    })
}

/// Performs scope-validated host discovery on a specific CIDR block.
///
/// Hosts that respond to reachability probes or appear in the OS ARP/ND neighbor table
/// are marked [`AssetStatus::Active`]. Non-responding hosts are recorded as
/// [`AssetStatus::Unknown`] (never assumed to be powered off from a single missed probe).
pub async fn discover_subnet(
    cidr: CidrBlock,
    config: &NetSpecterConfig,
    oui_db: &OuiDatabase,
) -> Result<DiscoveryReport> {
    config.scope.validate_cidr(cidr)?;
    let targets = cidr.enumerate_hosts(config.scope.max_hosts_per_run)?;
    let segment = cidr.to_string();

    info!(
        cidr = %segment,
        host_count = targets.len(),
        concurrency = config.discovery.max_concurrency,
        "starting scoped subnet discovery"
    );

    // Identify local IPs and gateways to enrich device classification.
    let local_ifaces = discover_interfaces(oui_db).unwrap_or_default();
    let mut local_ip_mac: HashMap<IpAddr, Option<String>> = HashMap::new();
    for iface in &local_ifaces {
        for addr in &iface.addresses {
            local_ip_mac.insert(addr.ip, iface.mac_address.clone());
        }
    }

    let gateway_ips: HashSet<IpAddr> = discover_routes()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| r.gateway)
        .collect();

    let semaphore = Arc::new(Semaphore::new(config.discovery.max_concurrency.max(1)));
    let timeout = Duration::from_millis(config.discovery.probe_timeout_ms.max(100));
    let rate_delay = Duration::from_millis(config.discovery.rate_limit_delay_ms);

    let mut handles = Vec::with_capacity(targets.len());

    for ip in targets {
        if !rate_delay.is_zero() {
            sleep(rate_delay).await;
        }
        let permit = semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| netspecter_core::NetSpecterError::Discovery(e.to_string()))?;

        let is_local = local_ip_mac.contains_key(&ip);
        let resolve_dns = config.discovery.resolve_hostnames;

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let responded = if is_local {
                true
            } else {
                probe_icmp_echo(ip, timeout).await
            };
            let hostname = if responded && resolve_dns {
                reverse_dns_lookup(ip).await
            } else {
                None
            };
            (ip, responded, hostname)
        }));
    }

    let mut probe_results = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Ok(res) = handle.await {
            probe_results.push(res);
        }
    }

    // Re-read ARP / IPv6 neighbor cache after probes to capture newly resolved MAC addresses.
    let neighbors_map: HashMap<IpAddr, (Option<String>, Option<String>)> =
        discover_neighbors(oui_db)
            .unwrap_or_default()
            .into_iter()
            .map(|n| (n.ip_address, (n.mac_address, n.vendor)))
            .collect();

    let now = Utc::now();
    let mut assets = Vec::with_capacity(probe_results.len());

    for (ip, responded, hostname) in probe_results {
        let neighbor_info = neighbors_map.get(&ip);
        let mac_address = local_ip_mac
            .get(&ip)
            .and_then(Clone::clone)
            .or_else(|| neighbor_info.and_then(|(mac, _)| mac.clone()));

        let vendor = mac_address
            .as_deref()
            .and_then(|mac| oui_db.lookup(mac))
            .map(ToString::to_string)
            .or_else(|| neighbor_info.and_then(|(_, v)| v.clone()));

        let observed_via_neighbor = mac_address.is_some();
        let status = if responded || observed_via_neighbor {
            AssetStatus::Active
        } else {
            AssetStatus::Unknown
        };

        let mut asset = NetworkAsset::new(ip, &segment, status);
        asset.mac_address = mac_address;
        asset.vendor = vendor;
        asset.hostname = hostname;
        asset.first_seen = now;
        asset.last_seen = now;

        if gateway_ips.contains(&ip) {
            asset.device_type = DeviceType::Router;
            asset.confidence_score = 0.95;
        } else if responded && asset.mac_address.is_some() {
            asset.confidence_score = 0.9;
        } else if responded || observed_via_neighbor {
            asset.confidence_score = 0.75;
        } else {
            asset.confidence_score = 0.2;
        }

        assets.push(asset);
    }

    assets.sort_by_key(|a| a.ip_address);

    let active_count = assets
        .iter()
        .filter(|a| a.status == AssetStatus::Active)
        .count();
    let unknown_count = assets
        .iter()
        .filter(|a| a.status == AssetStatus::Unknown)
        .count();

    debug!(
        cidr = %segment,
        active = active_count,
        unknown = unknown_count,
        "completed subnet discovery"
    );

    Ok(DiscoveryReport {
        scanned_cidrs: vec![segment],
        assets,
        active_count,
        unknown_count,
    })
}

/// Non-intrusive single ICMP echo probe using the system `ping` binary so unprivileged users
/// can run discovery without requiring raw socket capabilities.
async fn probe_icmp_echo(ip: IpAddr, timeout: Duration) -> bool {
    let wait_secs = timeout.as_secs().max(1).to_string();
    let mut cmd = Command::new("ping");
    match ip {
        IpAddr::V4(_) => {
            cmd.args(["-4", "-c", "1", "-W", &wait_secs, &ip.to_string()]);
        }
        IpAddr::V6(_) => {
            cmd.args(["-6", "-c", "1", "-W", &wait_secs, &ip.to_string()]);
        }
    }

    match tokio::time::timeout(timeout + Duration::from_millis(500), cmd.output()).await {
        Ok(Ok(output)) => output.status.success(),
        _ => false,
    }
}

/// Resolves the reverse DNS hostname (PTR) using `getnameinfo(3)` in a blocking worker thread.
async fn reverse_dns_lookup(ip: IpAddr) -> Option<String> {
    tokio::task::spawn_blocking(move || reverse_dns_blocking(ip))
        .await
        .ok()
        .flatten()
}

fn reverse_dns_blocking(ip: IpAddr) -> Option<String> {
    let mut host_buf = [0i8; libc::NI_MAXHOST as usize];
    let rc = match ip {
        IpAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: 0,
                sin_addr: libc::in_addr {
                    s_addr: u32::from(v4).to_be(),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                libc::getnameinfo(
                    (&raw const sin).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
        IpAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.octets(),
                },
                sin6_scope_id: 0,
            };
            unsafe {
                libc::getnameinfo(
                    (&raw const sin6).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    host_buf.as_mut_ptr(),
                    host_buf.len() as libc::socklen_t,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
    };

    if rc == 0 {
        let cstr = unsafe { CStr::from_ptr(host_buf.as_ptr()) };
        let name = cstr.to_string_lossy().trim().to_string();
        if !name.is_empty() && name != ip.to_string() {
            return Some(name);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn discovers_loopback_host_and_enforces_scope() {
        let cfg = NetSpecterConfig::default();
        let oui = OuiDatabase::default();

        // Loopback /32 is permitted and should be Active.
        let cidr: CidrBlock = "127.0.0.1/32".parse().unwrap();
        let report = discover_subnet(cidr, &cfg, &oui)
            .await
            .expect("loopback discovery");
        assert_eq!(report.assets.len(), 1);
        assert_eq!(report.assets[0].status, AssetStatus::Active);

        // Public CIDR must be rejected by default scope.
        let public_cidr: CidrBlock = "8.8.8.0/30".parse().unwrap();
        assert!(discover_subnet(public_cidr, &cfg, &oui).await.is_err());
    }
}
