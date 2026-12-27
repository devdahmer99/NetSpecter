//! # `netspecter-topology`
//!
//! Network infrastructure graph construction for **NetSpecter**.
//!
//! Strictly distinguishes:
//! - [`TopologyLayer::PhysicalTopology`] (only populated from direct L2/hardware evidence, never fabricated)
//! - [`TopologyLayer::LogicalTopology`] (subnets, gateways, routing, ARP/NDP neighbors)
//! - [`TopologyLayer::ObservedCommunicationTopology`] (observed bidirectional flows)

pub mod export;
pub mod graph;
pub mod traceroute;

pub use export::{export_dot, export_json};
pub use graph::{
    EdgeRelation, NodeKind, TopologyBuilder, TopologyEdge, TopologyGraph, TopologyLayer,
    TopologyNode,
};
pub use traceroute::{discover_path, ingest_traceroute_hops, TracerouteHop};
