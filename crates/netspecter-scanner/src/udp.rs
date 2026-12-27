//! Async UDP port discovery with ICMP-unreachable (`ECONNREFUSED`) and timeout classification.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use netspecter_core::{PortScanResult, PortState, TransportProtocol};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

/// Probes a list of UDP ports on `ip`.
///
/// Classifies each port as:
/// - [`PortState::Open`]: Target returned a UDP response datagram.
/// - [`PortState::Closed`]: Target returned ICMP Port Unreachable (`ECONNREFUSED`).
/// - [`PortState::OpenOrFiltered`]: No response within timeout (standard UDP ambiguity).
/// - [`PortState::Unknown`]: Unexpected local socket error.
pub async fn scan_udp_ports(
    ip: IpAddr,
    ports: &[u16],
    probe_timeout: Duration,
    max_concurrency: usize,
    rate_limit_delay: Duration,
) -> Vec<PortScanResult> {
    let semaphore = Arc::new(Semaphore::new(max_concurrency.max(1)));
    let mut handles = Vec::with_capacity(ports.len());

    for &port in ports {
        if !rate_limit_delay.is_zero() {
            sleep(rate_limit_delay).await;
        }
        let permit = match semaphore.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => break,
        };

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            probe_single_udp_port(ip, port, probe_timeout).await
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Ok(res) = handle.await {
            results.push(res);
        }
    }

    results.sort_by_key(|r| r.port);
    results
}

/// Probes a single UDP port using a connected UDP socket so kernel ICMP errors surface on `recv`.
pub async fn probe_single_udp_port(
    ip: IpAddr,
    port: u16,
    probe_timeout: Duration,
) -> PortScanResult {
    let bind_addr = match ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let target = SocketAddr::new(ip, port);
    let started = Instant::now();

    let Ok(socket) = UdpSocket::bind(bind_addr).await else {
        return PortScanResult {
            ip_address: ip,
            port,
            protocol: TransportProtocol::Udp,
            state: PortState::Unknown,
            latency_ms: None,
            service: None,
        };
    };

    if socket.connect(target).await.is_err() {
        return PortScanResult {
            ip_address: ip,
            port,
            protocol: TransportProtocol::Udp,
            state: PortState::Unknown,
            latency_ms: None,
            service: None,
        };
    }

    let payload = udp_probe_payload(port);
    if let Err(err) = socket.send(payload).await {
        let state = if err.kind() == ErrorKind::ConnectionRefused {
            PortState::Closed
        } else {
            PortState::Unknown
        };
        return PortScanResult {
            ip_address: ip,
            port,
            protocol: TransportProtocol::Udp,
            state,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            service: None,
        };
    }

    let mut buf = [0u8; 512];
    match timeout(probe_timeout, socket.recv(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => PortScanResult {
            ip_address: ip,
            port,
            protocol: TransportProtocol::Udp,
            state: PortState::Open,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            service: None,
        },
        Ok(Ok(_)) => PortScanResult {
            ip_address: ip,
            port,
            protocol: TransportProtocol::Udp,
            state: PortState::OpenOrFiltered,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            service: None,
        },
        Ok(Err(err)) => {
            let state = match err.kind() {
                ErrorKind::ConnectionRefused => PortState::Closed,
                ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable => PortState::Filtered,
                _ => PortState::Unknown,
            };
            PortScanResult {
                ip_address: ip,
                port,
                protocol: TransportProtocol::Udp,
                state,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                service: None,
            }
        }
        Err(_) => PortScanResult {
            ip_address: ip,
            port,
            protocol: TransportProtocol::Udp,
            state: PortState::OpenOrFiltered,
            latency_ms: None,
            service: None,
        },
    }
}

/// Returns a standards-compliant, non-intrusive UDP probe for common infrastructure ports.
fn udp_probe_payload(port: u16) -> &'static [u8] {
    match port {
        // Minimal DNS status query (header only, RD=0)
        53 => &[
            0x12, 0x34, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ],
        // Standard NTP v3 client mode request (48 bytes)
        123 => &[
            0x1b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        _ => b"\r\n",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn detects_open_local_udp_responder() {
        let server = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
        let port = server.local_addr().unwrap().port();

        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            if let Ok((_, peer)) = server.recv_from(&mut buf).await {
                let _ = server.send_to(b"OK", peer).await;
            }
        });

        let res = probe_single_udp_port(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            Duration::from_millis(500),
        )
        .await;
        let _ = echo_task.await;

        assert_eq!(res.state, PortState::Open);
    }
}
