//! Graphviz DOT and JSON exporters for [`TopologyGraph`].

use netspecter_core::{NetSpecterError, Result};

use crate::graph::{NodeKind, TopologyGraph, TopologyLayer};

/// Exports a [`TopologyGraph`] to Graphviz DOT format.
#[must_use]
pub fn export_dot(graph: &TopologyGraph) -> String {
    let mut out = String::from("digraph NetSpecterTopology {\n");
    out.push_str("  rankdir=LR;\n");
    out.push_str("  node [fontname=\"Helvetica\", fontsize=10];\n");
    out.push_str("  edge [fontname=\"Helvetica\", fontsize=9];\n\n");

    for node in &graph.nodes {
        let shape = match node.kind {
            NodeKind::Router | NodeKind::Firewall => "diamond",
            NodeKind::Subnet => "box",
            NodeKind::Switch | NodeKind::AccessPoint => "hexagon",
            _ => "ellipse",
        };
        let label = escape_dot(&format!("{}\n[{}]", node.label, node.kind));
        out.push_str(&format!(
            "  \"{}\" [label=\"{}\", shape={}];\n",
            escape_dot(&node.id),
            label,
            shape
        ));
    }

    out.push('\n');

    for edge in &graph.edges {
        let style = match edge.layer {
            TopologyLayer::PhysicalTopology => "bold",
            TopologyLayer::LogicalTopology => "solid",
            TopologyLayer::ObservedCommunicationTopology => "dashed",
        };
        let label = escape_dot(&format!("{} ({:.2})", edge.relation, edge.confidence));
        out.push_str(&format!(
            "  \"{}\" -> \"{}\" [label=\"{}\", style={}];\n",
            escape_dot(&edge.source_id),
            escape_dot(&edge.target_id),
            label,
            style
        ));
    }

    out.push_str("}\n");
    out
}

/// Exports a [`TopologyGraph`] as pretty-printed JSON.
pub fn export_json(graph: &TopologyGraph) -> Result<String> {
    serde_json::to_string_pretty(graph).map_err(|e| NetSpecterError::Serialization(e.to_string()))
}

fn escape_dot(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::TopologyBuilder;
    use netspecter_core::{AssetStatus, DeviceType, NetworkAsset, RouteEntry};
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn builds_logical_topology_without_fabricating_physical_links_and_exports_dot() {
        let mut builder = TopologyBuilder::new();
        let mut gw = NetworkAsset::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            "192.168.1.0/24",
            AssetStatus::Active,
        );
        gw.device_type = DeviceType::Router;
        gw.hostname = Some("gw.local".to_string());

        let host = NetworkAsset::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            "192.168.1.0/24",
            AssetStatus::Active,
        );

        builder.ingest_assets(&[gw, host]);
        builder.ingest_routes(&[RouteEntry {
            destination: "0.0.0.0/0".to_string(),
            gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            interface: "eth0".to_string(),
            metric: 100,
            is_default: true,
            family: "IPv4".to_string(),
        }]);

        let graph = builder.build();
        assert!(graph.nodes.len() >= 3);
        assert!(graph
            .edges
            .iter()
            .all(|e| e.layer != TopologyLayer::PhysicalTopology));

        let dot = export_dot(&graph);
        assert!(dot.contains("digraph NetSpecterTopology"));
        assert!(dot.contains("gateway_relationship"));

        let json = export_json(&graph).expect("export json");
        assert!(json.contains("LogicalTopology"));
    }
}
