//! Ratatui rendering for all 12 NetSpecter views plus headless `TestBackend` tests.

use netspecter_core::AssetStatus;
use netspecter_detect::AlertSeverity;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Sparkline, Table, Tabs, Wrap};
use ratatui::Frame;

use crate::app::{TuiState, TuiTab};

/// Renders the complete NetSpecter TUI layout (tab bar, active view, footer status bar).
pub fn render_ui(frame: &mut Frame<'_>, state: &TuiState) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
        ])
        .split(frame.area());

    render_tabs(frame, layout[0], state);

    match state.active_tab {
        TuiTab::Dashboard => render_dashboard(frame, layout[1], state),
        TuiTab::Discovery => render_discovery(frame, layout[1], state),
        TuiTab::Hosts => render_hosts(frame, layout[1], state),
        TuiTab::Services => render_services(frame, layout[1], state),
        TuiTab::Capture => render_capture(frame, layout[1], state),
        TuiTab::PacketInspector => render_inspector(frame, layout[1], state),
        TuiTab::Flows => render_flows(frame, layout[1], state),
        TuiTab::Topology => render_topology(frame, layout[1], state),
        TuiTab::Wifi => render_wifi(frame, layout[1], state),
        TuiTab::Alerts => render_alerts(frame, layout[1], state),
        TuiTab::Reports => render_reports(frame, layout[1], state),
        TuiTab::Settings => render_settings(frame, layout[1], state),
    }

    render_footer(frame, layout[2], state);
}

fn render_tabs(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let titles: Vec<Line<'_>> = TuiTab::ALL
        .iter()
        .map(|t| Line::from(Span::raw(t.title())))
        .collect();

    let tabs = Tabs::new(titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" NetSpecter — Network Intelligence TUI "),
        )
        .select(state.active_tab as usize)
        .style(Style::default().fg(Color::Gray))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_widget(tabs, area);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let text = if state.search_mode {
        format!(
            "Search filter: {}_ (Enter/Esc to apply)",
            state.search_query
        )
    } else if !state.search_query.is_empty() {
        format!(
            "Filter: '{}' | {}",
            state.search_query, state.status_message
        )
    } else {
        state.status_message.clone()
    };

    let footer = Paragraph::new(text)
        .style(Style::default().fg(Color::Yellow))
        .block(Block::default().borders(Borders::ALL).title(" Controls "));
    frame.render_widget(footer, area);
}

fn render_dashboard(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Length(6),
            Constraint::Min(6),
        ])
        .split(area);

    let active_hosts = state
        .assets
        .iter()
        .filter(|a| a.status == AssetStatus::Active)
        .count();
    let high_alerts = state
        .alerts
        .iter()
        .filter(|a| matches!(a.severity, AlertSeverity::High | AlertSeverity::Critical))
        .count();

    let kpi = Paragraph::new(format!(
        "Interfaces: {}   |   Hosts: {} (Active: {})   |   Services: {}   |   Active Sockets: {}   |   Topology: {} nodes / {} edges   |   Alerts: {} (High+: {})",
        state.interfaces.len(),
        state.assets.len(),
        active_hosts,
        state.services.len(),
        state.connections.len(),
        state.topology.nodes.len(),
        state.topology.edges.len(),
        state.alerts.len(),
        high_alerts
    ))
    .wrap(Wrap { trim: true })
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Network Health Overview "),
    );
    frame.render_widget(kpi, chunks[0]);

    let sparkline = Sparkline::default()
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Live Aggregate Bandwidth (KB/s) "),
        )
        .data(&state.bandwidth_history)
        .style(Style::default().fg(Color::Green));
    frame.render_widget(sparkline, chunks[1]);

    let rows: Vec<Row<'_>> = state
        .bandwidth
        .iter()
        .map(|b| {
            Row::new([
                Cell::from(b.interface.clone()),
                Cell::from(format!("{:.1} KB/s", b.rx_bytes_per_sec / 1024.0)),
                Cell::from(format!("{:.1} KB/s", b.tx_bytes_per_sec / 1024.0)),
                Cell::from(format!("{:.1}", b.rx_packets_per_sec)),
                Cell::from(format!("{:.1}", b.tx_packets_per_sec)),
                Cell::from(b.errors_and_drops.to_string()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(14),
            Constraint::Length(14),
            Constraint::Length(14),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
        ],
    )
    .header(
        Row::new([
            "Interface",
            "RX Rate",
            "TX Rate",
            "RX pps",
            "TX pps",
            "Err/Drop",
        ])
        .style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Interface Throughput "),
    );
    frame.render_widget(table, chunks[2]);
}

fn render_discovery(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);

    let iface_rows: Vec<Row<'_>> = state
        .interfaces
        .iter()
        .map(|i| {
            let addrs = i
                .addresses
                .iter()
                .map(|a| format!("{}/{}", a.ip, a.prefix_len))
                .collect::<Vec<_>>()
                .join(", ");
            Row::new([
                Cell::from(i.name.clone()),
                Cell::from(i.kind.to_string()),
                Cell::from(i.oper_state.clone()),
                Cell::from(i.mac_address.clone().unwrap_or_else(|| "-".to_string())),
                Cell::from(addrs),
            ])
        })
        .collect();

    let iface_table = Table::new(
        iface_rows,
        [
            Constraint::Length(14),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(20),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(["Interface", "Kind", "State", "MAC", "Addresses"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Local Interfaces "),
    );
    frame.render_widget(iface_table, chunks[0]);

    let neigh_rows: Vec<Row<'_>> = state
        .neighbors
        .iter()
        .map(|n| {
            Row::new([
                Cell::from(n.protocol.clone()),
                Cell::from(n.ip_address.to_string()),
                Cell::from(n.mac_address.clone().unwrap_or_else(|| "-".to_string())),
                Cell::from(n.vendor.clone().unwrap_or_else(|| "-".to_string())),
                Cell::from(n.interface.clone()),
                Cell::from(n.state.to_string()),
            ])
        })
        .collect();

    let neigh_table = Table::new(
        neigh_rows,
        [
            Constraint::Length(10),
            Constraint::Length(20),
            Constraint::Length(20),
            Constraint::Length(24),
            Constraint::Length(10),
            Constraint::Length(12),
        ],
    )
    .header(
        Row::new(["Proto", "IP", "MAC", "Vendor", "Iface", "State"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(Block::default().borders(Borders::ALL).title(format!(
        " ARP / IPv6 Neighbors ({}) | Routes ({}) ",
        state.neighbors.len(),
        state.routes.len()
    )));
    frame.render_widget(neigh_table, chunks[1]);
}

fn render_hosts(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let query = state.search_query.to_ascii_lowercase();
    let rows: Vec<Row<'_>> = state
        .assets
        .iter()
        .filter(|a| {
            query.is_empty()
                || a.ip_address.to_string().contains(&query)
                || a.hostname
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&query)
                || a.vendor
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&query)
        })
        .enumerate()
        .map(|(idx, a)| {
            let style = if idx == state.selected_row {
                Style::default().bg(Color::DarkGray)
            } else {
                Style::default()
            };
            Row::new([
                Cell::from(a.ip_address.to_string()),
                Cell::from(a.status.to_string()),
                Cell::from(a.mac_address.clone().unwrap_or_else(|| "-".to_string())),
                Cell::from(a.vendor.clone().unwrap_or_else(|| "-".to_string())),
                Cell::from(a.hostname.clone().unwrap_or_else(|| "-".to_string())),
                Cell::from(a.network_segment.clone()),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Length(10),
            Constraint::Length(19),
            Constraint::Length(24),
            Constraint::Length(22),
            Constraint::Min(16),
        ],
    )
    .header(
        Row::new(["IP", "Status", "MAC", "Vendor", "Hostname", "Segment"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Discovered Hosts ({}) ", state.assets.len())),
    );
    frame.render_widget(table, area);
}

fn render_services(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let query = state.search_query.to_ascii_lowercase();
    let rows: Vec<Row<'_>> = state
        .services
        .iter()
        .filter(|(ip, s)| {
            query.is_empty()
                || ip.to_string().contains(&query)
                || s.service_name.to_ascii_lowercase().contains(&query)
        })
        .map(|(ip, s)| {
            Row::new([
                Cell::from(ip.to_string()),
                Cell::from(format!("{}/{}", s.port, s.protocol)),
                Cell::from(s.service_name.clone()),
                Cell::from(s.product.clone().unwrap_or_else(|| "-".to_string())),
                Cell::from(s.version.clone().unwrap_or_else(|| "-".to_string())),
                Cell::from(format!("{:.2}", s.confidence_score)),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(16),
            Constraint::Length(12),
            Constraint::Length(16),
            Constraint::Length(18),
            Constraint::Length(16),
            Constraint::Length(8),
        ],
    )
    .header(
        Row::new([
            "Host",
            "Port/Proto",
            "Service",
            "Product",
            "Version",
            "Conf.",
        ])
        .style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(Block::default().borders(Borders::ALL).title(format!(
        " Fingerprinted Services ({}) ",
        state.services.len()
    )));
    frame.render_widget(table, area);
}

fn render_capture(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let rows: Vec<Row<'_>> = state
        .capture_devices
        .iter()
        .map(|d| {
            Row::new([
                Cell::from(d.name.clone()),
                Cell::from(d.description.clone().unwrap_or_else(|| "-".to_string())),
                Cell::from(d.addresses.join(", ")),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(20),
            Constraint::Length(42),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(["Device", "Description", "Addresses"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" libpcap Capture Devices (CLI: `netspecter capture -i <dev> -f <bpf>`) "),
    );
    frame.render_widget(table, area);
}

fn render_inspector(frame: &mut Frame<'_>, area: Rect, _state: &TuiState) {
    let body = Paragraph::new(
        "Packet Inspector Tree (Ethernet -> IPv4/IPv6 -> TCP/UDP -> L7)\n\n\
         Use CLI for deep offline PCAP packet inspection with full layer fields and Hex/ASCII dump:\n\
           netspecter analyze pcap <FILE> --tree\n\
           netspecter analyze packet <FILE> --id 1 --hex\n\n\
         Encrypted Traffic Notice:\n\
           TLS ClientHello metadata (SNI, ALPN, JA3) is extracted automatically.\n\
           When authorized TLS key material is unavailable, payloads display:\n\
           \"Payload encrypted — decryption material unavailable.\"",
    )
    .wrap(Wrap { trim: true })
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Packet Inspector "),
    );
    frame.render_widget(body, area);
}

fn render_flows(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let query = state.search_query.to_ascii_lowercase();
    let rows: Vec<Row<'_>> = state
        .connections
        .iter()
        .filter(|c| {
            query.is_empty()
                || c.protocol.to_ascii_lowercase().contains(&query)
                || c.state.to_ascii_lowercase().contains(&query)
                || c.local_ip.to_string().contains(&query)
                || c.remote_ip.to_string().contains(&query)
        })
        .map(|c| {
            Row::new([
                Cell::from(c.protocol.clone()),
                Cell::from(format!("{}:{}", c.local_ip, c.local_port)),
                Cell::from(format!("{}:{}", c.remote_ip, c.remote_port)),
                Cell::from(c.state.clone()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Length(28),
            Constraint::Length(28),
            Constraint::Length(14),
        ],
    )
    .header(
        Row::new(["Proto", "Local Endpoint", "Remote Endpoint", "State"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(Block::default().borders(Borders::ALL).title(format!(
        " Active Connections & Flows ({}) ",
        state.connections.len()
    )));
    frame.render_widget(table, area);
}

fn render_topology(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let rows: Vec<Row<'_>> = state
        .topology
        .edges
        .iter()
        .map(|e| {
            Row::new([
                Cell::from(e.source_id.clone()),
                Cell::from(e.target_id.clone()),
                Cell::from(e.relation.to_string()),
                Cell::from(e.layer.to_string()),
                Cell::from(format!("{:.2}", e.confidence)),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(22),
            Constraint::Length(22),
            Constraint::Length(24),
            Constraint::Length(26),
            Constraint::Length(8),
        ],
    )
    .header(
        Row::new(["Source", "Target", "Relation", "Layer", "Conf."]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(Block::default().borders(Borders::ALL).title(format!(
        " Topology Graph ({} nodes / {} edges) ",
        state.topology.nodes.len(),
        state.topology.edges.len()
    )));
    frame.render_widget(table, area);
}

fn render_wifi(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    let ap_rows: Vec<Row<'_>> = state
        .wifi_aps
        .iter()
        .map(|ap| {
            Row::new([
                Cell::from(ap.ssid.clone().unwrap_or_else(|| "<hidden>".to_string())),
                Cell::from(ap.bssid.clone()),
                Cell::from(ap.band.to_string()),
                Cell::from(ap.channel.to_string()),
                Cell::from(
                    ap.rssi_dbm
                        .map(|r| format!("{r} dBm"))
                        .unwrap_or_else(|| "-".to_string()),
                ),
                Cell::from(ap.security.clone()),
            ])
        })
        .collect();

    let ap_table = Table::new(
        ap_rows,
        [
            Constraint::Length(22),
            Constraint::Length(19),
            Constraint::Length(10),
            Constraint::Length(6),
            Constraint::Length(10),
            Constraint::Min(14),
        ],
    )
    .header(
        Row::new(["SSID", "BSSID", "Band", "Ch", "RSSI", "Security"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(Block::default().borders(Borders::ALL).title(format!(
        " Wi-Fi Access Points ({}) | Adapters ({}) ",
        state.wifi_aps.len(),
        state.wifi_interfaces.len()
    )));
    frame.render_widget(ap_table, chunks[0]);

    let ch_rows: Vec<Row<'_>> = state
        .wifi_channels
        .iter()
        .map(|c| {
            Row::new([
                Cell::from(c.band.to_string()),
                Cell::from(c.channel.to_string()),
                Cell::from(c.ap_count.to_string()),
                Cell::from(c.overlapping_ap_count.to_string()),
                Cell::from(c.congestion.to_string()),
            ])
        })
        .collect();

    let ch_table = Table::new(
        ch_rows,
        [
            Constraint::Length(12),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Length(16),
            Constraint::Length(12),
        ],
    )
    .header(
        Row::new(["Band", "Channel", "APs", "Overlapping", "Congestion"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Channel Congestion "),
    );
    frame.render_widget(ch_table, chunks[1]);
}

fn render_alerts(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let rows: Vec<Row<'_>> = state
        .alerts
        .iter()
        .map(|al| {
            let color = match al.severity {
                AlertSeverity::Critical | AlertSeverity::High => Color::Red,
                AlertSeverity::Medium => Color::Yellow,
                AlertSeverity::Low => Color::Cyan,
                AlertSeverity::Informational => Color::Gray,
            };
            Row::new([
                Cell::from(al.severity.to_string()).style(Style::default().fg(color)),
                Cell::from(al.rule_id.clone()),
                Cell::from(al.source.clone().unwrap_or_else(|| "-".to_string())),
                Cell::from(al.destination.clone().unwrap_or_else(|| "-".to_string())),
                Cell::from(al.description.clone()),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(14),
            Constraint::Length(14),
            Constraint::Length(18),
            Constraint::Length(18),
            Constraint::Min(30),
        ],
    )
    .header(
        Row::new(["Severity", "Rule", "Source", "Destination", "Description"]).style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Anomaly Alerts ({}) ", state.alerts.len())),
    );
    frame.render_widget(table, area);
}

fn render_reports(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let text = format!(
        "Report Data Ready in SQLite ({}):\n\
         - Interfaces: {}\n\
         - Hosts: {}\n\
         - Services: {}\n\
         - Topology: {} nodes / {} edges\n\
         - Alerts: {}\n\n\
         Export commands:\n\
           netspecter report --report-format markdown -o report.md\n\
           netspecter report --report-format html -o report.html\n\
           netspecter report --report-format json -o report.json\n\
           netspecter report --report-format csv -o report.csv\n\
           netspecter report --report-format dot -o topology.dot",
        state.config.storage.database_path.display(),
        state.interfaces.len(),
        state.assets.len(),
        state.services.len(),
        state.topology.nodes.len(),
        state.topology.edges.len(),
        state.alerts.len(),
    );

    let p = Paragraph::new(text)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Reports "));
    frame.render_widget(p, area);
}

fn render_settings(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let text = format!(
        "Active NetSpecter Configuration (Safe Defaults)\n\n\
         [Scope]\n\
           allow_private_by_default : {}\n\
           allow_public_targets     : {}\n\
           max_hosts_per_run        : {}\n\
           allowed_cidrs            : {:?}\n\
           excluded_cidrs           : {:?}\n\n\
         [Discovery]\n\
           max_concurrency          : {}\n\
           probe_timeout_ms         : {}\n\
           rate_limit_delay_ms      : {}\n\
           resolve_hostnames        : {}\n\n\
         [Storage]\n\
           database_path            : {}\n\
           retention_days           : {}\n\
           store_packet_payloads    : {}",
        state.config.scope.allow_private_by_default,
        state.config.scope.allow_public_targets,
        state.config.scope.max_hosts_per_run,
        state.config.scope.allowed_cidrs,
        state.config.scope.excluded_cidrs,
        state.config.discovery.max_concurrency,
        state.config.discovery.probe_timeout_ms,
        state.config.discovery.rate_limit_delay_ms,
        state.config.discovery.resolve_hostnames,
        state.config.storage.database_path.display(),
        state.config.storage.retention_days,
        state.config.storage.store_packet_payloads,
    );

    let p = Paragraph::new(text)
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title(" Settings "));
    frame.render_widget(p, area);
}

#[cfg(test)]
mod tests {
    use super::*;
    use netspecter_core::{NetSpecterConfig, OuiDatabase};
    use netspecter_storage::StorageEngine;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    #[test]
    fn renders_all_12_tui_views_without_panicking() {
        let storage = StorageEngine::open_in_memory().expect("in-memory db");
        let oui = OuiDatabase::default();
        let mut state = TuiState::load(NetSpecterConfig::default(), &storage, &oui);

        let backend = TestBackend::new(120, 35);
        let mut terminal = Terminal::new(backend).expect("test terminal");

        for tab in TuiTab::ALL {
            state.set_tab(tab);
            terminal.draw(|f| render_ui(f, &state)).expect("render tab");
        }
    }
}
