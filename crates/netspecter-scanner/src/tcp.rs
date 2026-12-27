//! Async TCP Connect port state detection with concurrency and rate limiting.

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use netspecter_core::{PortScanResult, PortState, TransportProtocol};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

/// Probes a list of TCP ports on `ip` using standard OS TCP Connect sockets.
///
/// Classifies each port as:
/// - [`PortState::Open`]: TCP handshake completed.
/// - [`PortState::Closed`]: Target actively refused the connection (`ECONNREFUSED`).
/// - [`PortState::Filtered`]: Probe timed out or received host/network unreachable.
/// - [`PortState::Unknown`]: Unexpected OS I/O error.
pub async fn scan_tcp_ports(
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
            probe_single_tcp_port(ip, port, probe_timeout).await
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

/// Probes a single TCP port and classifies its state.
pub async fn probe_single_tcp_port(
    ip: IpAddr,
    port: u16,
    probe_timeout: Duration,
) -> PortScanResult {
    let addr = SocketAddr::new(ip, port);
    let started = Instant::now();

    match timeout(probe_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => PortScanResult {
            ip_address: ip,
            port,
            protocol: TransportProtocol::Tcp,
            state: PortState::Open,
            latency_ms: Some(started.elapsed().as_millis() as u64),
            service: None,
        },
        Ok(Err(err)) => {
            let state = match err.kind() {
                ErrorKind::ConnectionRefused => PortState::Closed,
                ErrorKind::TimedOut
                | ErrorKind::HostUnreachable
                | ErrorKind::NetworkUnreachable
                | ErrorKind::PermissionDenied => PortState::Filtered,
                _ => PortState::Unknown,
            };
            PortScanResult {
                ip_address: ip,
                port,
                protocol: TransportProtocol::Tcp,
                state,
                latency_ms: Some(started.elapsed().as_millis() as u64),
                service: None,
            }
        }
        Err(_) => PortScanResult {
            ip_address: ip,
            port,
            protocol: TransportProtocol::Tcp,
            state: PortState::Filtered,
            latency_ms: None,
            service: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn detects_open_and_closed_local_tcp_ports() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let open_port = listener.local_addr().unwrap().port();

        // Reserve and immediately drop a second port so it is closed.
        let closed_port = {
            let tmp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            tmp.local_addr().unwrap().port()
        };

        let results = scan_tcp_ports(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &[open_port, closed_port],
            Duration::from_millis(500),
            4,
            Duration::ZERO,
        )
        .await;

        let open_res = results.iter().find(|r| r.port == open_port).unwrap();
        let closed_res = results.iter().find(|r| r.port == closed_port).unwrap();

        assert_eq!(open_res.state, PortState::Open);
        assert_eq!(closed_res.state, PortState::Closed);
    }
}
