//! Table and JSON output formatters for NetSpecter CLI commands.

use anyhow::Result;
use comfy_table::{presets::UTF8_FULL_CONDENSED, ContentArrangement, Table};
use netspecter_core::{CidrDetails, NeighborEntry, NetworkAsset, NetworkInterface, RouteEntry};
use serde::Serialize;

use crate::cli::OutputFormat;

/// Renders any serializable payload as pretty JSON.
pub fn print_json<T: Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Prints discovered local network interfaces.
pub fn render_interfaces(interfaces: &[NetworkInterface], format: OutputFormat) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(&interfaces);
    }

    let mut table = new_table();
    table.set_header([
        "Interface",
        "Kind",
        "State",
        "MTU",
        "MAC Address",
        "Vendor",
        "Addresses",
    ]);

    for iface in interfaces {
        let addrs = if iface.addresses.is_empty() {
            "-".to_string()
        } else {
            iface
                .addresses
                .iter()
                .map(|a| format!("{}/{}", a.ip, a.prefix_len))
                .collect::<Vec<_>>()
                .join(", ")
        };

        table.add_row([
            iface.name.clone(),
            iface.kind.to_string(),
            iface.oper_state.clone(),
            iface
                .mtu
                .map(|m| m.to_string())
                .unwrap_or_else(|| "-".to_string()),
            iface.mac_address.clone().unwrap_or_else(|| "-".to_string()),
            iface.vendor.clone().unwrap_or_else(|| "-".to_string()),
            addrs,
        ]);
    }

    println!("{table}");
    Ok(())
}

/// Prints local IPv4/IPv6 routes and gateways.
pub fn render_routes(routes: &[RouteEntry], format: OutputFormat) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(&routes);
    }

    let mut table = new_table();
    table.set_header([
        "Family",
        "Destination",
        "Gateway",
        "Interface",
        "Metric",
        "Default",
    ]);

    for route in routes {
        table.add_row([
            route.family.clone(),
            route.destination.clone(),
            route
                .gateway
                .map(|g| g.to_string())
                .unwrap_or_else(|| "direct".to_string()),
            route.interface.clone(),
            route.metric.to_string(),
            if route.is_default { "yes" } else { "no" }.to_string(),
        ]);
    }

    println!("{table}");
    Ok(())
}

/// Prints ARP / IPv6 Neighbor Discovery table entries.
pub fn render_neighbors(neighbors: &[NeighborEntry], format: OutputFormat) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(&neighbors);
    }

    let mut table = new_table();
    table.set_header([
        "Protocol",
        "IP Address",
        "MAC Address",
        "Vendor",
        "Interface",
        "State",
    ]);

    for n in neighbors {
        table.add_row([
            n.protocol.clone(),
            n.ip_address.to_string(),
            n.mac_address.clone().unwrap_or_else(|| "-".to_string()),
            n.vendor.clone().unwrap_or_else(|| "-".to_string()),
            n.interface.clone(),
            n.state.to_string(),
        ]);
    }

    println!("{table}");
    Ok(())
}

/// Prints discovered or persisted network assets.
pub fn render_assets(assets: &[NetworkAsset], format: OutputFormat) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(&assets);
    }

    let mut table = new_table();
    table.set_header([
        "IP Address",
        "Status",
        "MAC Address",
        "Vendor",
        "Hostname",
        "Type",
        "Segment",
        "Conf.",
    ]);

    for asset in assets {
        table.add_row([
            asset.ip_address.to_string(),
            asset.status.to_string(),
            asset.mac_address.clone().unwrap_or_else(|| "-".to_string()),
            asset.vendor.clone().unwrap_or_else(|| "-".to_string()),
            asset.hostname.clone().unwrap_or_else(|| "-".to_string()),
            asset.device_type.to_string(),
            asset.network_segment.clone(),
            format!("{:.2}", asset.confidence_score),
        ]);
    }

    println!("{table}");
    Ok(())
}

/// Prints CIDR calculation details.
pub fn render_cidr_details(details: &CidrDetails, format: OutputFormat) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(details);
    }

    let mut table = new_table();
    table.set_header(["Field", "Value"]);
    table.add_row(["CIDR", &details.cidr]);
    table.add_row(["Family", &details.family]);
    table.add_row(["Network", &details.network.to_string()]);
    table.add_row(["Prefix Length", &format!("/{}", details.prefix_len)]);
    if let Some(mask) = details.netmask {
        table.add_row(["Netmask", &mask.to_string()]);
    }
    if let Some(bcast) = details.broadcast {
        table.add_row(["Broadcast", &bcast.to_string()]);
    }
    table.add_row(["First Host", &details.first_host.to_string()]);
    table.add_row(["Last Host", &details.last_host.to_string()]);
    table.add_row(["Usable Hosts", &details.usable_hosts.to_string()]);
    table.add_row([
        "Address Scope",
        if details.is_non_public {
            "Non-Public (Allowed by default)"
        } else {
            "Public (Requires explicit scope config)"
        },
    ]);

    println!("{table}");
    Ok(())
}

/// Prints a single host's port & service scan report.
pub fn render_host_scan(
    report: &netspecter_scanner::HostScanReport,
    all_states: bool,
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(report);
    }

    let mut table = new_table();
    table.set_header([
        "Host",
        "Port/Proto",
        "State",
        "Latency",
        "Service",
        "Product / Version",
        "TLS / Details",
    ]);

    for entry in &report.results {
        if !all_states
            && !matches!(
                entry.state,
                netspecter_core::PortState::Open | netspecter_core::PortState::OpenOrFiltered
            )
        {
            continue;
        }

        let port_proto = format!("{}/{}", entry.port, entry.protocol);
        let latency = entry
            .latency_ms
            .map(|ms| format!("{ms}ms"))
            .unwrap_or_else(|| "-".to_string());

        let (svc_name, prod_ver, details) = match &entry.service {
            Some(svc) => {
                let pv = match (&svc.product, &svc.version) {
                    (Some(p), Some(v)) => format!("{p} {v}"),
                    (Some(p), None) => p.clone(),
                    _ => "-".to_string(),
                };
                let det = if let Some(tls) = &svc.tls {
                    let status = if tls.is_expired { "EXPIRED" } else { "valid" };
                    format!("{} | {} ({})", tls.tls_version, tls.subject, status)
                } else if let Some(banner) = &svc.banner {
                    banner
                        .lines()
                        .next()
                        .unwrap_or("")
                        .chars()
                        .take(56)
                        .collect()
                } else {
                    "-".to_string()
                };
                (svc.service_name.clone(), pv, det)
            }
            None => ("-".to_string(), "-".to_string(), "-".to_string()),
        };

        table.add_row([
            report.ip_address.to_string(),
            port_proto,
            entry.state.to_string(),
            latency,
            svc_name,
            prod_ver,
            details,
        ]);
    }

    println!("{table}");
    println!(
        "Summary: host={} | profile={} | open={} | filtered={} | closed={}",
        report.ip_address,
        report.profile,
        report.open_count,
        report.filtered_count,
        report.closed_count
    );
    Ok(())
}

/// Prints an aggregated subnet scan report.
pub fn render_subnet_scan(
    report: &netspecter_scanner::SubnetScanReport,
    all_states: bool,
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(report);
    }

    for host in &report.hosts {
        if all_states || host.open_count > 0 || host.filtered_count > 0 {
            render_host_scan(host, all_states, OutputFormat::Table)?;
        }
    }

    let total_open: usize = report.hosts.iter().map(|h| h.open_count).sum();
    println!(
        "Subnet Summary: cidr={} | profile={} | hosts_scanned={} | total_open_ports={}",
        report.cidr,
        report.profile,
        report.hosts.len(),
        total_open
    );
    Ok(())
}

/// Prints libpcap capture devices.
pub fn render_capture_devices(
    devices: &[netspecter_capture::CaptureDeviceInfo],
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(&devices);
    }

    let mut table = new_table();
    table.set_header(["Device", "Description", "Addresses"]);
    for dev in devices {
        table.add_row([
            dev.name.clone(),
            dev.description.clone().unwrap_or_else(|| "-".to_string()),
            if dev.addresses.is_empty() {
                "-".to_string()
            } else {
                dev.addresses.join(", ")
            },
        ]);
    }
    println!("{table}");
    Ok(())
}

/// Prints a list of decoded packets as a summary table, packet trees, or JSON.
pub fn render_decoded_packets(
    packets: &[netspecter_protocol::DecodedPacket],
    show_tree: bool,
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(&packets);
    }

    if show_tree {
        for pkt in packets {
            print!("{}", netspecter_protocol::format_packet_tree(pkt, true));
        }
        return Ok(());
    }

    let mut table = new_table();
    table.set_header([
        "#",
        "Timestamp",
        "Source",
        "Destination",
        "Proto",
        "Len",
        "Info",
    ]);

    for pkt in packets {
        let src = format_endpoint(pkt.source_ip, pkt.source_port, pkt.source_mac.as_deref());
        let dst = format_endpoint(
            pkt.destination_ip,
            pkt.destination_port,
            pkt.destination_mac.as_deref(),
        );
        let proto = pkt
            .application_protocol
            .as_deref()
            .or(pkt.transport_protocol.as_deref())
            .or_else(|| pkt.layers.last().map(|l| l.name.as_str()))
            .unwrap_or("RAW");
        let info = pkt
            .layers
            .last()
            .map(|l| l.summary.clone())
            .unwrap_or_else(|| "-".to_string());

        table.add_row([
            pkt.packet_id.to_string(),
            pkt.timestamp.format("%H:%M:%S%.3f").to_string(),
            src,
            dst,
            proto.to_string(),
            pkt.captured_length.to_string(),
            info,
        ]);
    }

    println!("{table}");
    Ok(())
}

/// Prints detailed inspection of a single packet (Packet Tree + fields + optional Hex/ASCII dump).
pub fn render_single_packet(
    packet: &netspecter_protocol::DecodedPacket,
    show_hex: bool,
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(packet);
    }

    print!("{}", netspecter_protocol::format_packet_tree(packet, true));
    if show_hex && !packet.payload_metadata.preview_bytes.is_empty() {
        println!(
            "\nPayload Hex/ASCII ({} bytes shown):",
            packet.payload_metadata.preview_bytes.len()
        );
        print!(
            "{}",
            netspecter_protocol::format_hex_ascii(&packet.payload_metadata.preview_bytes)
        );
    }
    Ok(())
}

fn format_endpoint(ip: Option<std::net::IpAddr>, port: Option<u16>, mac: Option<&str>) -> String {
    match (ip, port) {
        (Some(addr), Some(p)) => format!("{addr}:{p}"),
        (Some(addr), None) => addr.to_string(),
        (None, _) => mac.unwrap_or("-").to_string(),
    }
}

/// Prints reconstructed bidirectional flows and Top Talkers/Protocols/Ports analytics.
pub fn render_flows_report(
    flows: &[netspecter_flow::NetworkFlow],
    analytics: &netspecter_flow::FlowAnalytics,
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(&serde_json::json!({
            "flows": flows,
            "analytics": analytics,
        }));
    }

    let mut table = new_table();
    table.set_header([
        "Source",
        "Destination",
        "Proto",
        "App",
        "State",
        "Pkts",
        "Sent / Recv",
        "Dur(ms)",
        "Retx/RST",
    ]);

    for f in flows.iter().take(50) {
        table.add_row([
            format!("{}:{}", f.source_ip, f.source_port),
            format!("{}:{}", f.destination_ip, f.destination_port),
            f.protocol.clone(),
            f.application_protocol
                .clone()
                .unwrap_or_else(|| "-".to_string()),
            f.connection_state.to_string(),
            f.packet_count.to_string(),
            format!("{}B / {}B", f.bytes_sent, f.bytes_received),
            f.duration_ms.to_string(),
            format!("{}/{}", f.retransmissions, f.reset_count),
        ]);
    }
    println!("{table}");

    println!(
        "Flow Summary: flows={} | packets={} | bytes={} | anomalies={}",
        analytics.total_flows,
        analytics.total_packets,
        analytics.total_bytes,
        analytics.anomalies.len()
    );

    if !analytics.top_talkers.is_empty() {
        let top_t: Vec<String> = analytics
            .top_talkers
            .iter()
            .take(5)
            .map(|m| format!("{} ({}B)", m.key, m.bytes))
            .collect();
        println!("Top Talkers: {}", top_t.join(", "));
    }
    if !analytics.top_protocols.is_empty() {
        let top_p: Vec<String> = analytics
            .top_protocols
            .iter()
            .take(5)
            .map(|m| format!("{} ({}B)", m.key, m.bytes))
            .collect();
        println!("Top Protocols: {}", top_p.join(", "));
    }
    Ok(())
}

/// Prints real-time interface bandwidth rates.
pub fn render_bandwidth(
    rates: &[netspecter_flow::InterfaceBandwidth],
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(&rates);
    }

    let mut table = new_table();
    table.set_header([
        "Interface",
        "RX Rate",
        "TX Rate",
        "RX pps",
        "TX pps",
        "Total RX",
        "Total TX",
        "Err/Drop",
    ]);

    for r in rates {
        table.add_row([
            r.interface.clone(),
            format_rate(r.rx_bytes_per_sec),
            format_rate(r.tx_bytes_per_sec),
            format!("{:.1}", r.rx_packets_per_sec),
            format!("{:.1}", r.tx_packets_per_sec),
            format_bytes(r.total_rx_bytes),
            format_bytes(r.total_tx_bytes),
            r.errors_and_drops.to_string(),
        ]);
    }

    println!("{table}");
    Ok(())
}

/// Prints active OS TCP/UDP connections.
pub fn render_connections(
    conns: &[netspecter_flow::ActiveConnection],
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(&conns);
    }

    let mut table = new_table();
    table.set_header(["Protocol", "Local Address", "Remote Address", "State"]);

    for c in conns {
        table.add_row([
            c.protocol.clone(),
            format!("{}:{}", c.local_ip, c.local_port),
            format!("{}:{}", c.remote_ip, c.remote_port),
            c.state.clone(),
        ]);
    }

    println!("{table}");
    println!("Active sockets: {}", conns.len());
    Ok(())
}

fn format_rate(bytes_per_sec: f64) -> String {
    if bytes_per_sec >= 1_000_000.0 {
        format!("{:.2} MB/s", bytes_per_sec / 1_000_000.0)
    } else if bytes_per_sec >= 1_000.0 {
        format!("{:.2} KB/s", bytes_per_sec / 1_000.0)
    } else {
        format!("{bytes_per_sec:.0} B/s")
    }
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1_000_000_000 {
        format!("{:.2} GB", bytes as f64 / 1_000_000_000.0)
    } else if bytes >= 1_000_000 {
        format!("{:.2} MB", bytes as f64 / 1_000_000.0)
    } else if bytes >= 1_000 {
        format!("{:.2} KB", bytes as f64 / 1_000.0)
    } else {
        format!("{bytes} B")
    }
}

/// Prints topology graph nodes and edges as formatted tables or JSON.
pub fn render_topology(
    graph: &netspecter_topology::TopologyGraph,
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(graph);
    }

    let mut nodes_table = new_table();
    nodes_table.set_header(["Node ID", "Label", "Kind", "IP", "MAC", "Conf."]);
    for n in &graph.nodes {
        nodes_table.add_row([
            n.id.clone(),
            n.label.clone(),
            n.kind.to_string(),
            n.ip_address
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "-".to_string()),
            n.mac_address.clone().unwrap_or_else(|| "-".to_string()),
            format!("{:.2}", n.confidence),
        ]);
    }
    println!("{nodes_table}");

    let mut edges_table = new_table();
    edges_table.set_header(["Source", "Target", "Relation", "Layer", "Conf."]);
    for e in &graph.edges {
        edges_table.add_row([
            e.source_id.clone(),
            e.target_id.clone(),
            e.relation.to_string(),
            e.layer.to_string(),
            format!("{:.2}", e.confidence),
        ]);
    }
    println!("{edges_table}");
    println!(
        "Topology Summary: nodes={} | edges={}",
        graph.nodes.len(),
        graph.edges.len()
    );
    Ok(())
}

/// Prints wireless adapters and monitor-mode / 6 GHz capabilities.
pub fn render_wifi_interfaces(
    ifaces: &[netspecter_wifi::WifiInterfaceInfo],
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(&ifaces);
    }

    let mut table = new_table();
    table.set_header([
        "Interface",
        "PHY",
        "Mode",
        "MAC Address",
        "Monitor Mode",
        "6 GHz",
    ]);
    for i in ifaces {
        table.add_row([
            i.name.clone(),
            i.phy.clone().unwrap_or_else(|| "-".to_string()),
            i.current_mode.clone(),
            i.mac_address.clone().unwrap_or_else(|| "-".to_string()),
            if i.supports_monitor_mode { "yes" } else { "no" }.to_string(),
            if i.supports_6ghz { "yes" } else { "no" }.to_string(),
        ]);
    }
    println!("{table}");
    Ok(())
}

/// Prints discovered or persisted Wi-Fi access points.
pub fn render_wifi_aps(
    aps: &[netspecter_wifi::WifiAccessPoint],
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(&aps);
    }

    let mut table = new_table();
    table.set_header([
        "SSID", "BSSID", "Vendor", "Band", "Ch", "Width", "RSSI", "Security",
    ]);
    for ap in aps {
        table.add_row([
            ap.ssid.clone().unwrap_or_else(|| "<hidden>".to_string()),
            ap.bssid.clone(),
            ap.vendor.clone().unwrap_or_else(|| "-".to_string()),
            ap.band.to_string(),
            ap.channel.to_string(),
            format!("{}MHz", ap.channel_width_mhz),
            ap.rssi_dbm
                .map(|r| format!("{r} dBm"))
                .unwrap_or_else(|| "-".to_string()),
            ap.security.clone(),
        ]);
    }
    println!("{table}");
    println!("Access Points: {}", aps.len());
    Ok(())
}

/// Prints per-channel overlap and congestion analysis.
pub fn render_wifi_channels(
    channels: &[netspecter_wifi::ChannelCongestion],
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(&channels);
    }

    let mut table = new_table();
    table.set_header([
        "Band",
        "Channel",
        "APs",
        "Overlapping APs",
        "Strongest RSSI",
        "Congestion",
    ]);
    for ch in channels {
        table.add_row([
            ch.band.to_string(),
            ch.channel.to_string(),
            ch.ap_count.to_string(),
            ch.overlapping_ap_count.to_string(),
            ch.strongest_rssi_dbm
                .map(|r| format!("{r} dBm"))
                .unwrap_or_else(|| "-".to_string()),
            ch.congestion.to_string(),
        ]);
    }
    println!("{table}");
    Ok(())
}

/// Prints anomaly alerts as a formatted table or JSON.
pub fn render_alerts(
    alerts: &[netspecter_detect::SecurityAlert],
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(&alerts);
    }

    let mut table = new_table();
    table.set_header([
        "Severity",
        "Rule",
        "Source",
        "Destination",
        "Conf.",
        "Description",
        "Investigation",
    ]);

    for al in alerts {
        table.add_row([
            al.severity.to_string(),
            al.rule_id.clone(),
            al.source.clone().unwrap_or_else(|| "-".to_string()),
            al.destination.clone().unwrap_or_else(|| "-".to_string()),
            format!("{:.2}", al.confidence),
            al.description.clone(),
            al.recommended_investigation.clone(),
        ]);
    }

    println!("{table}");
    println!("Alerts: {}", alerts.len());
    Ok(())
}

/// Prints baseline drift diff report as tables or JSON.
pub fn render_baseline_diff(
    diff: &netspecter_detect::BaselineDiff,
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(diff);
    }

    if diff.is_clean() {
        println!(
            "Baseline '{}' is CLEAN — zero host, MAC, or service drift detected.",
            diff.baseline_name
        );
        return Ok(());
    }

    let mut table = new_table();
    table.set_header(["Drift Category", "Target", "Details"]);

    for h in &diff.new_hosts {
        table.add_row([
            "NEW HOST".to_string(),
            h.ip_address.to_string(),
            format!(
                "mac={}, vendor={}, segment={}",
                h.mac_address.as_deref().unwrap_or("-"),
                h.vendor.as_deref().unwrap_or("-"),
                h.network_segment
            ),
        ]);
    }
    for h in &diff.missing_hosts {
        table.add_row([
            "MISSING HOST".to_string(),
            h.ip_address.to_string(),
            format!("segment={}", h.network_segment),
        ]);
    }
    for m in &diff.mac_changes {
        table.add_row([
            "MAC CHANGED".to_string(),
            m.ip_address.to_string(),
            format!(
                "{} -> {}",
                m.baseline_mac.as_deref().unwrap_or("-"),
                m.current_mac.as_deref().unwrap_or("-")
            ),
        ]);
    }
    for s in &diff.new_services {
        table.add_row([
            "NEW SERVICE".to_string(),
            format!("{}:{}/{}", s.ip_address, s.port, s.protocol),
            format!(
                "{} ({} {})",
                s.service_name,
                s.product.as_deref().unwrap_or("-"),
                s.version.as_deref().unwrap_or("")
            ),
        ]);
    }
    for s in &diff.closed_services {
        table.add_row([
            "CLOSED SERVICE".to_string(),
            format!("{}:{}/{}", s.ip_address, s.port, s.protocol),
            s.service_name.clone(),
        ]);
    }
    for v in &diff.service_version_changes {
        table.add_row([
            "VERSION DRIFT".to_string(),
            format!("{}:{}/{}", v.ip_address, v.port, v.protocol),
            format!("{} -> {}", v.baseline_fingerprint, v.current_fingerprint),
        ]);
    }

    println!("{table}");
    println!(
        "Drift Summary [{}]: new_hosts={} | missing={} | mac_changes={} | new_svcs={} | closed_svcs={} | ver_drift={}",
        diff.baseline_name,
        diff.new_hosts.len(),
        diff.missing_hosts.len(),
        diff.mac_changes.len(),
        diff.new_services.len(),
        diff.closed_services.len(),
        diff.service_version_changes.len()
    );
    Ok(())
}

/// Prints audit log entries.
pub fn render_audit_events(
    events: &[netspecter_core::AuditEvent],
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(&events);
    }

    let mut table = new_table();
    table.set_header(["Timestamp", "Action", "Target", "Outcome", "Details"]);
    for ev in events {
        table.add_row([
            ev.timestamp.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            ev.action.clone(),
            ev.target.clone(),
            ev.outcome.clone(),
            ev.details.clone().unwrap_or_else(|| "-".to_string()),
        ]);
    }
    println!("{table}");
    println!("Audit entries: {}", events.len());
    Ok(())
}

/// Benchmark stage result row.
#[derive(serde::Serialize)]
pub struct BenchMetric {
    pub benchmark: String,
    pub operations: usize,
    pub elapsed_ms: f64,
    pub ops_per_sec: f64,
}

/// Prints performance benchmark results.
pub fn render_bench_results(metrics: &[BenchMetric], format: OutputFormat) -> Result<()> {
    if format == OutputFormat::Json {
        return print_json(&metrics);
    }

    let mut table = new_table();
    table.set_header([
        "Benchmark Stage",
        "Operations",
        "Elapsed (ms)",
        "Throughput (ops/s)",
    ]);
    for m in metrics {
        table.add_row([
            m.benchmark.clone(),
            m.operations.to_string(),
            format!("{:.2}", m.elapsed_ms),
            format!("{:.0}", m.ops_per_sec),
        ]);
    }
    println!("{table}");
    Ok(())
}

fn new_table() -> Table {
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic);
    table
}
