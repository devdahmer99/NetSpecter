//! Multi-format report exporters (JSON, CSV, Markdown, HTML, DOT).

use netspecter_core::{NetSpecterError, Result};
use netspecter_topology::export_dot;

use crate::models::NetSpecterReport;

/// Supported output formats for [`render_report`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportExportFormat {
    Json,
    Csv,
    Markdown,
    Html,
    Dot,
}

/// Renders a [`NetSpecterReport`] into the requested [`ReportExportFormat`].
pub fn render_report(report: &NetSpecterReport, format: ReportExportFormat) -> Result<String> {
    match format {
        ReportExportFormat::Json => serde_json::to_string_pretty(report)
            .map_err(|e| NetSpecterError::Serialization(e.to_string())),
        ReportExportFormat::Csv => Ok(render_csv(report)),
        ReportExportFormat::Markdown => Ok(render_markdown(report)),
        ReportExportFormat::Html => Ok(render_html(report)),
        ReportExportFormat::Dot => Ok(export_dot(&report.topology)),
    }
}

fn render_csv(report: &NetSpecterReport) -> String {
    let mut out = String::from(
        "record_type,ip_address,mac_address,hostname,vendor,status_or_severity,detail\n",
    );
    for a in &report.assets {
        out.push_str(&format!(
            "asset,{},{},{},{},{},{}\n",
            a.ip_address,
            csv_escape(a.mac_address.as_deref().unwrap_or("")),
            csv_escape(a.hostname.as_deref().unwrap_or("")),
            csv_escape(a.vendor.as_deref().unwrap_or("")),
            a.status,
            csv_escape(&a.network_segment),
        ));
    }
    for s in &report.services {
        out.push_str(&format!(
            "service,{},,,,{}/{},{}\n",
            s.ip_address,
            s.service.port,
            s.service.protocol,
            csv_escape(&s.service.service_name),
        ));
    }
    for al in &report.alerts {
        out.push_str(&format!(
            "alert,{},,,,{},{}\n",
            csv_escape(
                al.destination
                    .as_deref()
                    .or(al.source.as_deref())
                    .unwrap_or("")
            ),
            al.severity,
            csv_escape(&format!("[{}] {}", al.rule_id, al.description)),
        ));
    }
    out
}

fn render_markdown(report: &NetSpecterReport) -> String {
    let mut md = format!(
        "# {}\n\n_Generated at: {}_\n\n",
        report.title,
        report.generated_at.to_rfc3339()
    );

    md.push_str("## Executive Summary\n\n");
    md.push_str(&format!(
        "- **Interfaces:** {}\n- **Hosts:** {} (Active: {}, Unknown: {})\n- **Services:** {}\n- **Topology:** {} nodes, {} edges\n- **Alerts:** {} (High/Critical: {})\n\n",
        report.summary.total_interfaces,
        report.summary.total_hosts,
        report.summary.active_hosts,
        report.summary.unknown_hosts,
        report.summary.total_services,
        report.summary.topology_nodes,
        report.summary.topology_edges,
        report.summary.total_alerts,
        report.summary.high_or_critical_alerts,
    ));

    md.push_str("## Hosts\n\n| IP | Status | MAC | Vendor | Hostname | Segment |\n|---|---|---|---|---|---|\n");
    for a in &report.assets {
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            a.ip_address,
            a.status,
            a.mac_address.as_deref().unwrap_or("-"),
            a.vendor.as_deref().unwrap_or("-"),
            a.hostname.as_deref().unwrap_or("-"),
            a.network_segment,
        ));
    }

    md.push_str("\n## Open Services\n\n| Host | Port/Proto | Service | Product | Version |\n|---|---|---|---|---|\n");
    for s in &report.services {
        md.push_str(&format!(
            "| {} | {}/{} | {} | {} | {} |\n",
            s.ip_address,
            s.service.port,
            s.service.protocol,
            s.service.service_name,
            s.service.product.as_deref().unwrap_or("-"),
            s.service.version.as_deref().unwrap_or("-"),
        ));
    }

    md.push_str("\n## Alerts\n\n| Severity | Rule | Source | Destination | Description |\n|---|---|---|---|---|\n");
    for al in &report.alerts {
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            al.severity,
            al.rule_id,
            al.source.as_deref().unwrap_or("-"),
            al.destination.as_deref().unwrap_or("-"),
            al.description,
        ));
    }

    md.push_str("\n## Observations\n\n");
    for obs in &report.observations {
        md.push_str(&format!("- {obs}\n"));
    }

    md.push_str("\n## Limitations\n\n");
    for lim in &report.limitations {
        md.push_str(&format!("- {lim}\n"));
    }

    md
}

fn render_html(report: &NetSpecterReport) -> String {
    let mut html = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>{}</title>\n\
         <style>body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:2rem;}}\
         h1,h2{{color:#38bdf8;}}table{{border-collapse:collapse;width:100%;margin-bottom:1.5rem;}}\
         th,td{{border:1px solid #334155;padding:0.5rem 0.75rem;text-align:left;}}\
         th{{background:#1e293b;}}.grid{{display:flex;gap:1rem;flex-wrap:wrap;margin-bottom:1.5rem;}}\
         .card{{background:#1e293b;padding:1rem 1.25rem;border-radius:8px;min-width:140px;}}</style>\n\
         </head>\n<body>\n<h1>{}</h1>\n<p>Generated: {}</p>\n",
        html_escape(&report.title),
        html_escape(&report.title),
        html_escape(&report.generated_at.to_rfc3339())
    );

    html.push_str(&format!(
        "<div class=\"grid\">\
         <div class=\"card\"><strong>Hosts</strong><div>{} ({} active)</div></div>\
         <div class=\"card\"><strong>Services</strong><div>{}</div></div>\
         <div class=\"card\"><strong>Topology</strong><div>{} nodes / {} edges</div></div>\
         <div class=\"card\"><strong>Alerts</strong><div>{} ({} high+)</div></div>\
         </div>\n",
        report.summary.total_hosts,
        report.summary.active_hosts,
        report.summary.total_services,
        report.summary.topology_nodes,
        report.summary.topology_edges,
        report.summary.total_alerts,
        report.summary.high_or_critical_alerts,
    ));

    html.push_str("<h2>Hosts</h2><table><tr><th>IP</th><th>Status</th><th>MAC</th><th>Vendor</th><th>Hostname</th><th>Segment</th></tr>");
    for a in &report.assets {
        html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            a.ip_address,
            a.status,
            html_escape(a.mac_address.as_deref().unwrap_or("-")),
            html_escape(a.vendor.as_deref().unwrap_or("-")),
            html_escape(a.hostname.as_deref().unwrap_or("-")),
            html_escape(&a.network_segment),
        ));
    }
    html.push_str("</table>\n");

    html.push_str("<h2>Alerts</h2><table><tr><th>Severity</th><th>Rule</th><th>Description</th><th>Recommended Investigation</th></tr>");
    for al in &report.alerts {
        html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            al.severity,
            html_escape(&al.rule_id),
            html_escape(&al.description),
            html_escape(&al.recommended_investigation),
        ));
    }
    html.push_str("</table>\n<h2>Limitations</h2><ul>");
    for lim in &report.limitations {
        html.push_str(&format!("<li>{}</li>", html_escape(lim)));
    }
    html.push_str("</ul>\n</body>\n</html>\n");
    html
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use netspecter_core::{AssetStatus, NetworkAsset};
    use netspecter_topology::TopologyGraph;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn renders_all_five_report_formats() {
        let asset = NetworkAsset::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            "192.168.1.0/24",
            AssetStatus::Active,
        );
        let report = NetSpecterReport::build(
            "NetSpecter Lab Report",
            vec![],
            vec![asset],
            vec![],
            TopologyGraph::default(),
            vec![],
        );

        assert!(render_report(&report, ReportExportFormat::Json)
            .unwrap()
            .contains("NetSpecter Lab Report"));
        assert!(render_report(&report, ReportExportFormat::Csv)
            .unwrap()
            .contains("192.168.1.10"));
        assert!(render_report(&report, ReportExportFormat::Markdown)
            .unwrap()
            .contains("## Executive Summary"));
        assert!(render_report(&report, ReportExportFormat::Html)
            .unwrap()
            .contains("<!DOCTYPE html>"));
        assert!(render_report(&report, ReportExportFormat::Dot)
            .unwrap()
            .contains("digraph NetSpecterTopology"));
    }
}
