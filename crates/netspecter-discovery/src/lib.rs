//! # `netspecter-discovery`
//!
//! Linux network interface, routing table, ARP/IPv6 neighbor cache, and
//! scope-enforced host discovery engine for **NetSpecter**.

pub mod hosts;
pub mod interfaces;
pub mod neighbors;
pub mod routes;

pub use hosts::{discover_local_networks, discover_subnet, DiscoveryReport};
pub use interfaces::discover_interfaces;
pub use neighbors::discover_neighbors;
pub use routes::discover_routes;
