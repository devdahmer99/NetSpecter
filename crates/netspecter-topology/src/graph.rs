//! Topology graph data structures and deterministic builder.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use netspecter_core::{DeviceType, NeighborEntry, NetworkAsset, NetworkInterface, RouteEntry};
use netspecter_flow::NetworkFlow;
use serde::{Deserialize, Serialize};

/// Distinguishes physical, logical, and observed communication topology layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TopologyLayer {
    PhysicalTopology,
    LogicalTopology,
    ObservedCommunicationTopology,
}

impl fmt::Display for TopologyLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PhysicalTopology => write!(f, "PhysicalTopology"),
            Self::LogicalTopology => write!(f, "LogicalTopology"),
            Self::ObservedCommunicationTopology => write!(f, "ObservedCommunicationTopology"),
        }
    }
}

/// Classification of a node in the infrastructure graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Host,
    Router,
    Firewall,
    Switch,
    AccessPoint,
    Server,
    Client,
    IoT,
    Subnet,
}

impl From<DeviceType> for NodeKind {
    fn from(dt: DeviceType) -> Self {
        match dt {
            DeviceType::Router => Self::Router,
            DeviceType::Firewall => Self::Firewall,
            DeviceType::Switch => Self::Switch,
            DeviceType::AccessPoint => Self::AccessPoint,
            DeviceType::Server => Self::Server,
            DeviceType::Workstation => Self::Client,
            DeviceType::IoT => Self::IoT,
            DeviceType::Unknown => Self::Host,
        }
    }
}

impl fmt::Display for NodeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host => write!(f, "Host"),
            Self::Router => write!(f, "Router"),
            Self::Firewall => write!(f, "Firewall"),
            Self::Switch => write!(f, "Switch"),
            Self::AccessPoint => write!(f, "AccessPoint"),
            Self::Server => write!(f, "Server"),
            Self::Client => write!(f, "Client"),
            Self::IoT => write!(f, "IoT"),
            Self::Subnet => write!(f, "Subnet"),
        }
    }
}

/// Semantic relationship represented by an edge in the topology graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeRelation {
    ObservedCommunication,
    SameSubnet,
    GatewayRelationship,
    RoutingRelationship,
    NeighborRelationship,
}

impl fmt::Display for EdgeRelation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ObservedCommunication => write!(f, "observed_communication"),
            Self::SameSubnet => write!(f, "same_subnet"),
            Self::GatewayRelationship => write!(f, "gateway_relationship"),
            Self::RoutingRelationship => write!(f, "routing_relationship"),
            Self::NeighborRelationship => write!(f, "neighbor_relationship"),
        }
    }
}

/// Vertex in the topology graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopologyNode {
    pub id: String,
    pub label: String,
    pub kind: NodeKind,
    pub ip_address: Option<IpAddr>,
    pub mac_address: Option<String>,
    pub confidence: f32,
}

/// Directed or logical edge connecting two [`TopologyNode`] vertices.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopologyEdge {
    pub id: String,
    pub source_id: String,
    pub target_id: String,
    pub relation: EdgeRelation,
    pub layer: TopologyLayer,
    pub confidence: f32,
}

/// Complete network topology graph.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct TopologyGraph {
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
}

impl TopologyGraph {
    /// Returns a filtered copy of the graph containing only edges from `layer`
    /// and the nodes referenced by those edges.
    #[must_use]
    pub fn filter_layer(&self, layer: TopologyLayer) -> Self {
        let edges: Vec<TopologyEdge> = self
            .edges
            .iter()
            .filter(|e| e.layer == layer)
            .cloned()
            .collect();
        let mut referenced = std::collections::HashSet::new();
        for e in &edges {
            referenced.insert(e.source_id.as_str());
            referenced.insert(e.target_id.as_str());
        }
        let nodes = self
            .nodes
            .iter()
            .filter(|n| referenced.contains(n.id.as_str()))
            .cloned()
            .collect();
        Self { nodes, edges }
    }
}

/// Incrementally builds a [`TopologyGraph`] from observed interfaces, routes, neighbors,
/// discovered assets, and captured flows without inventing unobserved physical links.
#[derive(Debug, Default)]
pub struct TopologyBuilder {
    nodes: BTreeMap<String, TopologyNode>,
    edges: BTreeMap<String, TopologyEdge>,
}

impl TopologyBuilder {
    /// Creates an empty [`TopologyBuilder`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds local interfaces and their directly attached subnets (`LogicalTopology`).
    pub fn ingest_interfaces(&mut self, interfaces: &[NetworkInterface]) {
        for iface in interfaces {
            if iface.is_loopback || !iface.is_up {
                continue;
            }
            for addr in &iface.addresses {
                if !addr.ip.is_ipv4() {
                    continue;
                }
                let host_id = host_node_id(addr.ip);
                let subnet_id = subnet_node_id(&addr.cidr);

                self.upsert_node(TopologyNode {
                    id: host_id.clone(),
                    label: format!("{} ({})", addr.ip, iface.name),
                    kind: NodeKind::Host,
                    ip_address: Some(addr.ip),
                    mac_address: iface.mac_address.clone(),
                    confidence: 1.0,
                });

                self.upsert_node(TopologyNode {
                    id: subnet_id.clone(),
                    label: addr.cidr.clone(),
                    kind: NodeKind::Subnet,
                    ip_address: None,
                    mac_address: None,
                    confidence: 1.0,
                });

                self.upsert_edge(
                    &host_id,
                    &subnet_id,
                    EdgeRelation::SameSubnet,
                    TopologyLayer::LogicalTopology,
                    1.0,
                );
            }
        }
    }

    /// Adds routing and gateway relationships (`LogicalTopology`).
    pub fn ingest_routes(&mut self, routes: &[RouteEntry]) {
        for route in routes {
            let Some(gw) = route.gateway else {
                continue;
            };
            let gw_id = host_node_id(gw);
            self.upsert_node(TopologyNode {
                id: gw_id.clone(),
                label: format!("Gateway {gw}"),
                kind: NodeKind::Router,
                ip_address: Some(gw),
                mac_address: None,
                confidence: 0.95,
            });

            let dest_id = subnet_node_id(&route.destination);
            self.upsert_node(TopologyNode {
                id: dest_id.clone(),
                label: route.destination.clone(),
                kind: NodeKind::Subnet,
                ip_address: None,
                mac_address: None,
                confidence: 0.95,
            });

            let relation = if route.is_default {
                EdgeRelation::GatewayRelationship
            } else {
                EdgeRelation::RoutingRelationship
            };

            self.upsert_edge(
                &gw_id,
                &dest_id,
                relation,
                TopologyLayer::LogicalTopology,
                0.95,
            );
        }
    }

    /// Adds ARP / IPv6 Neighbor Discovery relationships (`LogicalTopology`).
    pub fn ingest_neighbors(&mut self, local_ips: &[IpAddr], neighbors: &[NeighborEntry]) {
        for n in neighbors {
            let n_id = host_node_id(n.ip_address);
            self.upsert_node(TopologyNode {
                id: n_id.clone(),
                label: n.ip_address.to_string(),
                kind: NodeKind::Host,
                ip_address: Some(n.ip_address),
                mac_address: n.mac_address.clone(),
                confidence: if n.mac_address.is_some() { 0.9 } else { 0.5 },
            });

            for &local_ip in local_ips {
                if local_ip.is_ipv4() == n.ip_address.is_ipv4() && local_ip != n.ip_address {
                    let local_id = host_node_id(local_ip);
                    if self.nodes.contains_key(&local_id) {
                        self.upsert_edge(
                            &local_id,
                            &n_id,
                            EdgeRelation::NeighborRelationship,
                            TopologyLayer::LogicalTopology,
                            0.9,
                        );
                    }
                }
            }
        }
    }

    /// Adds discovered [`NetworkAsset`] inventory items and their subnet membership.
    pub fn ingest_assets(&mut self, assets: &[NetworkAsset]) {
        for asset in assets {
            let host_id = host_node_id(asset.ip_address);
            let label = match &asset.hostname {
                Some(h) => format!("{h} ({})", asset.ip_address),
                None => asset.ip_address.to_string(),
            };
            self.upsert_node(TopologyNode {
                id: host_id.clone(),
                label,
                kind: asset.device_type.into(),
                ip_address: Some(asset.ip_address),
                mac_address: asset.mac_address.clone(),
                confidence: asset.confidence_score,
            });

            if !asset.network_segment.is_empty() && asset.network_segment != "scanned" {
                let subnet_id = subnet_node_id(&asset.network_segment);
                self.upsert_node(TopologyNode {
                    id: subnet_id.clone(),
                    label: asset.network_segment.clone(),
                    kind: NodeKind::Subnet,
                    ip_address: None,
                    mac_address: None,
                    confidence: 0.9,
                });
                self.upsert_edge(
                    &host_id,
                    &subnet_id,
                    EdgeRelation::SameSubnet,
                    TopologyLayer::LogicalTopology,
                    asset.confidence_score,
                );
            }
        }
    }

    /// Adds observed bidirectional flows (`ObservedCommunicationTopology`).
    pub fn ingest_flows(&mut self, flows: &[NetworkFlow]) {
        for flow in flows {
            let src_id = host_node_id(flow.source_ip);
            let dst_id = host_node_id(flow.destination_ip);

            self.upsert_node(TopologyNode {
                id: src_id.clone(),
                label: flow.source_ip.to_string(),
                kind: NodeKind::Host,
                ip_address: Some(flow.source_ip),
                mac_address: None,
                confidence: 0.85,
            });
            self.upsert_node(TopologyNode {
                id: dst_id.clone(),
                label: flow.destination_ip.to_string(),
                kind: NodeKind::Host,
                ip_address: Some(flow.destination_ip),
                mac_address: None,
                confidence: 0.85,
            });

            self.upsert_edge(
                &src_id,
                &dst_id,
                EdgeRelation::ObservedCommunication,
                TopologyLayer::ObservedCommunicationTopology,
                0.95,
            );
        }
    }

    /// Adds a node from an external discovery source (e.g., traceroute).
    pub fn add_external_node(&mut self, node: TopologyNode) {
        self.upsert_node(node);
    }

    /// Adds a directed edge from an external discovery source (e.g., traceroute).
    pub fn add_external_edge(
        &mut self,
        source_id: &str,
        target_id: &str,
        relation: EdgeRelation,
        layer: TopologyLayer,
        confidence: f32,
    ) {
        self.upsert_edge(source_id, target_id, relation, layer, confidence);
    }

    /// Finalizes the [`TopologyGraph`].
    #[must_use]
    pub fn build(self) -> TopologyGraph {
        TopologyGraph {
            nodes: self.nodes.into_values().collect(),
            edges: self.edges.into_values().collect(),
        }
    }

    fn upsert_node(&mut self, candidate: TopologyNode) {
        self.nodes
            .entry(candidate.id.clone())
            .and_modify(|existing| {
                if candidate.kind != NodeKind::Host && existing.kind == NodeKind::Host {
                    existing.kind = candidate.kind;
                }
                if existing.mac_address.is_none() && candidate.mac_address.is_some() {
                    existing.mac_address = candidate.mac_address.clone();
                }
                if candidate.confidence > existing.confidence {
                    existing.confidence = candidate.confidence;
                    existing.label = candidate.label.clone();
                }
            })
            .or_insert(candidate);
    }

    fn upsert_edge(
        &mut self,
        source_id: &str,
        target_id: &str,
        relation: EdgeRelation,
        layer: TopologyLayer,
        confidence: f32,
    ) {
        let edge_id = format!("{source_id}->{target_id}:{relation}:{layer}");
        self.edges
            .entry(edge_id.clone())
            .and_modify(|e| {
                if confidence > e.confidence {
                    e.confidence = confidence;
                }
            })
            .or_insert(TopologyEdge {
                id: edge_id,
                source_id: source_id.to_string(),
                target_id: target_id.to_string(),
                relation,
                layer,
                confidence,
            });
    }
}

fn host_node_id(ip: IpAddr) -> String {
    format!("host:{ip}")
}

fn subnet_node_id(cidr: &str) -> String {
    format!("subnet:{cidr}")
}
