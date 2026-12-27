//! SQLite repository implementing asset inventory persistence, change tracking,
//! interface/subnet caching, audit logging, and retention pruning.

use std::net::IpAddr;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use netspecter_core::{
    AssetStatus, AuditEvent, CidrDetails, DeviceType, NetSpecterError, NetworkAsset,
    NetworkInterface, PortScanResult, PortState, Result, ServiceFingerprint, TransportProtocol,
};
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use crate::migrations::apply_migrations;

/// Outcome of upserting a [`NetworkAsset`] into the SQLite inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetUpsertOutcome {
    Inserted,
    UpdatedWithChanges,
    Unchanged,
}

/// Thread-local / owned SQLite storage handle for NetSpecter.
pub struct StorageEngine {
    conn: Connection,
}

impl StorageEngine {
    /// Opens or creates a SQLite database at `path`, enables WAL + foreign keys,
    /// and applies all pending schema migrations.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut conn =
            Connection::open(path).map_err(|e| NetSpecterError::Storage(e.to_string()))?;
        configure_connection(&conn)?;
        apply_migrations(&mut conn)?;
        Ok(Self { conn })
    }

    /// Creates an in-memory SQLite database (primarily for tests).
    pub fn open_in_memory() -> Result<Self> {
        let mut conn =
            Connection::open_in_memory().map_err(|e| NetSpecterError::Storage(e.to_string()))?;
        configure_connection(&conn)?;
        apply_migrations(&mut conn)?;
        Ok(Self { conn })
    }

    /// Persists or updates a discovered local network interface.
    pub fn upsert_interface(&self, iface: &NetworkInterface) -> Result<()> {
        let addresses_json = serde_json::to_string(&iface.addresses)
            .map_err(|e| NetSpecterError::Serialization(e.to_string()))?;
        self.conn
            .execute(
                r#"
                INSERT INTO interfaces (
                    name, if_index, kind, mac_address, vendor, mtu,
                    is_up, is_loopback, oper_state, addresses_json, updated_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                ON CONFLICT(name) DO UPDATE SET
                    if_index = excluded.if_index,
                    kind = excluded.kind,
                    mac_address = excluded.mac_address,
                    vendor = excluded.vendor,
                    mtu = excluded.mtu,
                    is_up = excluded.is_up,
                    is_loopback = excluded.is_loopback,
                    oper_state = excluded.oper_state,
                    addresses_json = excluded.addresses_json,
                    updated_at = excluded.updated_at
                "#,
                params![
                    iface.name,
                    iface.index,
                    iface.kind.to_string(),
                    iface.mac_address,
                    iface.vendor,
                    iface.mtu,
                    i32::from(iface.is_up),
                    i32::from(iface.is_loopback),
                    iface.oper_state,
                    addresses_json,
                    Utc::now().to_rfc3339(),
                ],
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Persists or updates a discovered subnet record.
    pub fn upsert_subnet(
        &self,
        details: &CidrDetails,
        gateway: Option<IpAddr>,
        interface_name: Option<&str>,
    ) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        let usable = i64::try_from(details.usable_hosts).unwrap_or(i64::MAX);
        self.conn
            .execute(
                r#"
                INSERT INTO subnets (
                    id, cidr, family, gateway, interface_name,
                    usable_hosts, is_non_public, first_seen, last_seen
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                ON CONFLICT(cidr) DO UPDATE SET
                    gateway = COALESCE(excluded.gateway, subnets.gateway),
                    interface_name = COALESCE(excluded.interface_name, subnets.interface_name),
                    last_seen = excluded.last_seen
                "#,
                params![
                    Uuid::new_v4().to_string(),
                    details.cidr,
                    details.family,
                    gateway.map(|g| g.to_string()),
                    interface_name,
                    usable,
                    i32::from(details.is_non_public),
                    now,
                    now,
                ],
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Upserts a [`NetworkAsset`] by IP address, preserving `first_seen` and recording
    /// inventory changes (new host, MAC change, hostname change, status transition) in `network_events`.
    pub fn upsert_asset(&self, asset: &NetworkAsset) -> Result<AssetUpsertOutcome> {
        let ip_str = asset.ip_address.to_string();
        let existing = self.find_asset_by_ip(&ip_str)?;

        match existing {
            None => {
                self.conn
                    .execute(
                        r#"
                        INSERT INTO assets (
                            id, ip_address, mac_address, hostname, vendor,
                            operating_system_guess, device_type, network_segment,
                            first_seen, last_seen, status, confidence_score
                        )
                        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                        "#,
                        params![
                            asset.id.to_string(),
                            ip_str,
                            asset.mac_address,
                            asset.hostname,
                            asset.vendor,
                            asset.operating_system_guess,
                            serde_json::to_string(&asset.device_type)
                                .unwrap_or_else(|_| "\"unknown\"".to_string()),
                            asset.network_segment,
                            asset.first_seen.to_rfc3339(),
                            asset.last_seen.to_rfc3339(),
                            serde_json::to_string(&asset.status)
                                .unwrap_or_else(|_| "\"unknown\"".to_string()),
                            asset.confidence_score,
                        ],
                    )
                    .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

                self.record_network_event(
                    "asset_discovered",
                    &ip_str,
                    serde_json::json!({
                        "status": asset.status,
                        "mac": asset.mac_address,
                        "hostname": asset.hostname,
                        "segment": asset.network_segment
                    }),
                )?;
                Ok(AssetUpsertOutcome::Inserted)
            }
            Some(prev) => {
                let mut changes = Vec::new();
                if asset.mac_address.is_some() && asset.mac_address != prev.mac_address {
                    changes.push(format!(
                        "mac: {:?} -> {:?}",
                        prev.mac_address, asset.mac_address
                    ));
                }
                if asset.hostname.is_some() && asset.hostname != prev.hostname {
                    changes.push(format!(
                        "hostname: {:?} -> {:?}",
                        prev.hostname, asset.hostname
                    ));
                }
                if asset.status != prev.status {
                    changes.push(format!("status: {} -> {}", prev.status, asset.status));
                }

                let merged_mac = asset.mac_address.clone().or(prev.mac_address.clone());
                let merged_hostname = asset.hostname.clone().or(prev.hostname.clone());
                let merged_vendor = asset.vendor.clone().or(prev.vendor.clone());
                let merged_os = asset
                    .operating_system_guess
                    .clone()
                    .or(prev.operating_system_guess.clone());
                let merged_device_type = if asset.device_type != DeviceType::Unknown {
                    asset.device_type
                } else {
                    prev.device_type
                };

                self.conn
                    .execute(
                        r#"
                        UPDATE assets
                        SET mac_address = ?1,
                            hostname = ?2,
                            vendor = ?3,
                            operating_system_guess = ?4,
                            device_type = ?5,
                            network_segment = ?6,
                            last_seen = ?7,
                            status = ?8,
                            confidence_score = ?9
                        WHERE ip_address = ?10
                        "#,
                        params![
                            merged_mac,
                            merged_hostname,
                            merged_vendor,
                            merged_os,
                            serde_json::to_string(&merged_device_type)
                                .unwrap_or_else(|_| "\"unknown\"".to_string()),
                            asset.network_segment,
                            asset.last_seen.to_rfc3339(),
                            serde_json::to_string(&asset.status)
                                .unwrap_or_else(|_| "\"unknown\"".to_string()),
                            asset.confidence_score,
                            ip_str,
                        ],
                    )
                    .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

                if changes.is_empty() {
                    Ok(AssetUpsertOutcome::Unchanged)
                } else {
                    self.record_network_event(
                        "asset_changed",
                        &ip_str,
                        serde_json::json!({ "changes": changes }),
                    )?;
                    Ok(AssetUpsertOutcome::UpdatedWithChanges)
                }
            }
        }
    }

    /// Lists all persisted [`NetworkAsset`] entries, optionally filtered by segment or active-only.
    pub fn list_assets(
        &self,
        segment_filter: Option<&str>,
        active_only: bool,
    ) -> Result<Vec<NetworkAsset>> {
        let mut sql = String::from(
            "SELECT id, ip_address, mac_address, hostname, vendor, operating_system_guess,
                    device_type, network_segment, first_seen, last_seen, status, confidence_score
             FROM assets WHERE 1=1",
        );

        let mut bind_values: Vec<String> = Vec::new();
        if let Some(seg) = segment_filter {
            sql.push_str(" AND network_segment = ?");
            bind_values.push(seg.to_string());
        }
        if active_only {
            sql.push_str(" AND status = '\"active\"'");
        }
        sql.push_str(" ORDER BY ip_address ASC");

        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map(rusqlite::params_from_iter(bind_values.iter()), row_to_asset)
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        let mut assets = Vec::new();
        for row in rows {
            assets.push(row.map_err(|e| NetSpecterError::Storage(e.to_string()))?);
        }
        Ok(assets)
    }

    /// Records a structured network inventory change event.
    pub fn record_network_event(
        &self,
        event_type: &str,
        subject: &str,
        details: serde_json::Value,
    ) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO network_events (id, timestamp, event_type, subject, details_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    Uuid::new_v4().to_string(),
                    Utc::now().to_rfc3339(),
                    event_type,
                    subject,
                    details.to_string(),
                ],
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Persists an [`AuditEvent`] for accountability and traceability.
    pub fn record_audit_event(&self, event: &AuditEvent) -> Result<()> {
        self.conn
            .execute(
                "INSERT INTO audit_logs (id, timestamp, action, target, outcome, details)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    event.id.to_string(),
                    event.timestamp.to_rfc3339(),
                    event.action,
                    event.target,
                    event.outcome,
                    event.details,
                ],
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Applies retention policy, pruning historical events and packet metadata older than `retention_days`.
    pub fn prune_older_than_days(&self, retention_days: u32) -> Result<usize> {
        let cutoff = (Utc::now() - Duration::days(i64::from(retention_days))).to_rfc3339();
        let mut deleted = 0usize;

        deleted += self
            .conn
            .execute(
                "DELETE FROM network_events WHERE timestamp < ?1",
                params![cutoff],
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        deleted += self
            .conn
            .execute(
                "DELETE FROM packets_metadata WHERE captured_at < ?1",
                params![cutoff],
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        Ok(deleted)
    }

    /// Counts recorded inventory change events (useful for diagnostics and tests).
    pub fn count_network_events(&self) -> Result<u64> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM network_events", [], |row| row.get(0))
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Persists a [`PortScanResult`] (and its optional [`ServiceFingerprint`]), ensuring
    /// the parent asset record exists in `assets`.
    pub fn upsert_port_scan_result(&self, result: &PortScanResult) -> Result<()> {
        let ip_str = result.ip_address.to_string();
        let asset_id = match self.find_asset_by_ip(&ip_str)? {
            Some(existing) => existing.id,
            None => {
                let status = if result.state == PortState::Open {
                    AssetStatus::Active
                } else {
                    AssetStatus::Unknown
                };
                let asset = NetworkAsset::new(result.ip_address, "scanned", status);
                let id = asset.id;
                self.upsert_asset(&asset)?;
                id
            }
        };

        let now = Utc::now().to_rfc3339();
        let proto = result.protocol.to_string();
        let state = result.state.to_string();

        self.conn
            .execute(
                r#"
                INSERT INTO ports (id, asset_id, port, protocol, state, first_seen, last_seen)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                ON CONFLICT(asset_id, port, protocol) DO UPDATE SET
                    state = excluded.state,
                    last_seen = excluded.last_seen
                "#,
                params![
                    Uuid::new_v4().to_string(),
                    asset_id.to_string(),
                    i64::from(result.port),
                    proto,
                    state,
                    now,
                    now,
                ],
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        if let Some(svc) = &result.service {
            let existing_svc: Option<String> = self
                .conn
                .query_row(
                    "SELECT id FROM services WHERE asset_id = ?1 AND port = ?2 AND protocol = ?3",
                    params![asset_id.to_string(), i64::from(svc.port), proto],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

            match existing_svc {
                Some(svc_id) => {
                    self.conn
                        .execute(
                            r#"
                            UPDATE services
                            SET service_name = ?1,
                                product = ?2,
                                version = ?3,
                                banner = ?4,
                                confidence_score = ?5,
                                last_seen = ?6
                            WHERE id = ?7
                            "#,
                            params![
                                svc.service_name,
                                svc.product,
                                svc.version,
                                svc.banner,
                                svc.confidence_score,
                                now,
                                svc_id,
                            ],
                        )
                        .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
                }
                None => {
                    self.conn
                        .execute(
                            r#"
                            INSERT INTO services (
                                id, asset_id, port, protocol, service_name,
                                product, version, banner, confidence_score, first_seen, last_seen
                            )
                            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                            "#,
                            params![
                                Uuid::new_v4().to_string(),
                                asset_id.to_string(),
                                i64::from(svc.port),
                                proto,
                                svc.service_name,
                                svc.product,
                                svc.version,
                                svc.banner,
                                svc.confidence_score,
                                now,
                                now,
                            ],
                        )
                        .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

                    self.record_network_event(
                        "service_discovered",
                        &ip_str,
                        serde_json::json!({
                            "port": svc.port,
                            "protocol": proto,
                            "service": svc.service_name,
                            "product": svc.product,
                            "version": svc.version
                        }),
                    )?;
                }
            }
        }

        Ok(())
    }

    /// Lists all persisted [`ServiceFingerprint`] records for a given IP address.
    pub fn list_services_for_ip(&self, ip: IpAddr) -> Result<Vec<ServiceFingerprint>> {
        let mut stmt = self
            .conn
            .prepare(
                r#"
                SELECT s.port, s.protocol, s.service_name, s.product, s.version, s.banner, s.confidence_score
                FROM services s
                INNER JOIN assets a ON a.id = s.asset_id
                WHERE a.ip_address = ?1
                ORDER BY s.port ASC
                "#,
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map(params![ip.to_string()], |row| {
                let port: i64 = row.get(0)?;
                let proto_str: String = row.get(1)?;
                let protocol = if proto_str.eq_ignore_ascii_case("udp") {
                    TransportProtocol::Udp
                } else {
                    TransportProtocol::Tcp
                };
                Ok(ServiceFingerprint {
                    port: u16::try_from(port).unwrap_or(0),
                    protocol,
                    service_name: row.get(2)?,
                    product: row.get(3)?,
                    version: row.get(4)?,
                    banner: row.get(5)?,
                    tls: None,
                    confidence_score: row.get(6)?,
                })
            })
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        let mut services = Vec::new();
        for row in rows {
            services.push(row.map_err(|e| NetSpecterError::Storage(e.to_string()))?);
        }
        Ok(services)
    }

    /// Persists decoded packet metadata (never raw payload bytes) into `packets_metadata`.
    pub fn insert_packet_metadata(
        &self,
        packet: &netspecter_protocol::DecodedPacket,
        interface_name: Option<&str>,
    ) -> Result<()> {
        let layer_names: Vec<&str> = packet.layers.iter().map(|l| l.name.as_str()).collect();
        let layers_json = serde_json::to_string(&layer_names)
            .map_err(|e| NetSpecterError::Serialization(e.to_string()))?;

        self.conn
            .execute(
                r#"
                INSERT INTO packets_metadata (
                    captured_at, interface_name, captured_length, original_length,
                    src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
                    transport_protocol, application_protocol, layers_json
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                "#,
                params![
                    packet.timestamp.to_rfc3339(),
                    interface_name,
                    i64::try_from(packet.captured_length).unwrap_or(0),
                    i64::try_from(packet.original_length).unwrap_or(0),
                    packet.source_mac,
                    packet.destination_mac,
                    packet.source_ip.map(|ip| ip.to_string()),
                    packet.destination_ip.map(|ip| ip.to_string()),
                    packet.source_port.map(i64::from),
                    packet.destination_port.map(i64::from),
                    packet.transport_protocol,
                    packet.application_protocol,
                    layers_json,
                ],
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Persists or updates a [`netspecter_flow::NetworkFlow`] record in the `flows` table.
    pub fn upsert_flow(&self, flow: &netspecter_flow::NetworkFlow) -> Result<()> {
        self.conn
            .execute(
                r#"
                INSERT INTO flows (
                    id, src_ip, dst_ip, src_port, dst_port, protocol, app_protocol,
                    first_seen, last_seen, bytes_sent, bytes_received, packet_count, connection_state
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                ON CONFLICT(id) DO UPDATE SET
                    app_protocol = COALESCE(excluded.app_protocol, flows.app_protocol),
                    last_seen = excluded.last_seen,
                    bytes_sent = excluded.bytes_sent,
                    bytes_received = excluded.bytes_received,
                    packet_count = excluded.packet_count,
                    connection_state = excluded.connection_state
                "#,
                params![
                    flow.id.to_string(),
                    flow.source_ip.to_string(),
                    flow.destination_ip.to_string(),
                    i64::from(flow.source_port),
                    i64::from(flow.destination_port),
                    flow.protocol,
                    flow.application_protocol,
                    flow.first_seen.to_rfc3339(),
                    flow.last_seen.to_rfc3339(),
                    i64::try_from(flow.bytes_sent).unwrap_or(i64::MAX),
                    i64::try_from(flow.bytes_received).unwrap_or(i64::MAX),
                    i64::try_from(flow.packet_count).unwrap_or(i64::MAX),
                    flow.connection_state.to_string(),
                ],
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Persists a [`netspecter_topology::TopologyGraph`] into `topology_nodes` and `topology_edges`.
    pub fn save_topology_graph(&self, graph: &netspecter_topology::TopologyGraph) -> Result<()> {
        let now = Utc::now().to_rfc3339();
        for node in &graph.nodes {
            let kind_json =
                serde_json::to_string(&node.kind).unwrap_or_else(|_| "\"host\"".to_string());
            self.conn
                .execute(
                    r#"
                    INSERT INTO topology_nodes (id, label, node_type, ip_address, mac_address, confidence, updated_at)
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                    ON CONFLICT(id) DO UPDATE SET
                        label = excluded.label,
                        node_type = excluded.node_type,
                        ip_address = COALESCE(excluded.ip_address, topology_nodes.ip_address),
                        mac_address = COALESCE(excluded.mac_address, topology_nodes.mac_address),
                        confidence = excluded.confidence,
                        updated_at = excluded.updated_at
                    "#,
                    params![
                        node.id,
                        node.label,
                        kind_json,
                        node.ip_address.map(|ip| ip.to_string()),
                        node.mac_address,
                        node.confidence,
                        now,
                    ],
                )
                .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
        }

        for edge in &graph.edges {
            let rel_json = serde_json::to_string(&edge.relation)
                .unwrap_or_else(|_| "\"same_subnet\"".to_string());
            let layer_json = serde_json::to_string(&edge.layer)
                .unwrap_or_else(|_| "\"logical_topology\"".to_string());
            self.conn
                .execute(
                    r#"
                    INSERT INTO topology_edges (id, source_node_id, target_node_id, relation_type, topology_layer, confidence, updated_at)
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                    ON CONFLICT(id) DO UPDATE SET
                        confidence = excluded.confidence,
                        updated_at = excluded.updated_at
                    "#,
                    params![
                        edge.id,
                        edge.source_id,
                        edge.target_id,
                        rel_json,
                        layer_json,
                        edge.confidence,
                        now,
                    ],
                )
                .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
        }

        Ok(())
    }

    /// Loads the persisted [`netspecter_topology::TopologyGraph`] from SQLite.
    pub fn load_topology_graph(&self) -> Result<netspecter_topology::TopologyGraph> {
        let mut node_stmt = self
            .conn
            .prepare(
                "SELECT id, label, node_type, ip_address, mac_address, confidence FROM topology_nodes ORDER BY id ASC",
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
        let node_rows = node_stmt
            .query_map([], |row| {
                let kind_str: String = row.get(2)?;
                let ip_opt: Option<String> = row.get(3)?;
                Ok(netspecter_topology::TopologyNode {
                    id: row.get(0)?,
                    label: row.get(1)?,
                    kind: serde_json::from_str(&kind_str)
                        .unwrap_or(netspecter_topology::NodeKind::Host),
                    ip_address: ip_opt.and_then(|s| s.parse::<IpAddr>().ok()),
                    mac_address: row.get(4)?,
                    confidence: row.get(5)?,
                })
            })
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        let mut nodes = Vec::new();
        for n in node_rows {
            nodes.push(n.map_err(|e| NetSpecterError::Storage(e.to_string()))?);
        }

        let mut edge_stmt = self
            .conn
            .prepare(
                "SELECT id, source_node_id, target_node_id, relation_type, topology_layer, confidence FROM topology_edges ORDER BY id ASC",
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
        let edge_rows = edge_stmt
            .query_map([], |row| {
                let rel_str: String = row.get(3)?;
                let layer_str: String = row.get(4)?;
                Ok(netspecter_topology::TopologyEdge {
                    id: row.get(0)?,
                    source_id: row.get(1)?,
                    target_id: row.get(2)?,
                    relation: serde_json::from_str(&rel_str)
                        .unwrap_or(netspecter_topology::EdgeRelation::SameSubnet),
                    layer: serde_json::from_str(&layer_str)
                        .unwrap_or(netspecter_topology::TopologyLayer::LogicalTopology),
                    confidence: row.get(5)?,
                })
            })
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        let mut edges = Vec::new();
        for e in edge_rows {
            edges.push(e.map_err(|e| NetSpecterError::Storage(e.to_string()))?);
        }

        Ok(netspecter_topology::TopologyGraph { nodes, edges })
    }

    /// Persists or updates a discovered [`netspecter_wifi::WifiAccessPoint`].
    pub fn upsert_wifi_ap(&self, ap: &netspecter_wifi::WifiAccessPoint) -> Result<()> {
        self.conn
            .execute(
                r#"
                INSERT INTO wifi_access_points (
                    bssid, ssid, channel, frequency_mhz, channel_width_mhz,
                    rssi_dbm, security, first_seen, last_seen
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                ON CONFLICT(bssid) DO UPDATE SET
                    ssid = COALESCE(excluded.ssid, wifi_access_points.ssid),
                    channel = excluded.channel,
                    frequency_mhz = excluded.frequency_mhz,
                    channel_width_mhz = excluded.channel_width_mhz,
                    rssi_dbm = excluded.rssi_dbm,
                    security = excluded.security,
                    last_seen = excluded.last_seen
                "#,
                params![
                    ap.bssid,
                    ap.ssid,
                    i64::from(ap.channel),
                    i64::from(ap.frequency_mhz),
                    i64::from(ap.channel_width_mhz),
                    ap.rssi_dbm,
                    ap.security,
                    ap.first_seen.to_rfc3339(),
                    ap.last_seen.to_rfc3339(),
                ],
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Lists all persisted Wi-Fi access points ordered by signal strength descending.
    pub fn list_wifi_aps(
        &self,
        oui_db: &netspecter_core::OuiDatabase,
    ) -> Result<Vec<netspecter_wifi::WifiAccessPoint>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT bssid, ssid, channel, frequency_mhz, channel_width_mhz, rssi_dbm, security, first_seen, last_seen
                 FROM wifi_access_points
                 ORDER BY rssi_dbm DESC",
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map([], |row| {
                let bssid: String = row.get(0)?;
                let freq: i64 = row.get::<_, Option<i64>>(3)?.unwrap_or(0);
                let (band, _) = netspecter_wifi::frequency_to_band_and_channel(freq as u32);
                let first_str: String = row.get(7)?;
                let last_str: String = row.get(8)?;
                Ok(netspecter_wifi::WifiAccessPoint {
                    vendor: oui_db.lookup(&bssid).map(ToString::to_string),
                    bssid,
                    ssid: row.get(1)?,
                    channel: row.get::<_, Option<i64>>(2)?.unwrap_or(0) as u16,
                    frequency_mhz: freq as u32,
                    band,
                    channel_width_mhz: row.get::<_, Option<i64>>(4)?.unwrap_or(20) as u16,
                    rssi_dbm: row.get(5)?,
                    security: row
                        .get::<_, Option<String>>(6)?
                        .unwrap_or_else(|| "Unknown".to_string()),
                    first_seen: DateTime::parse_from_rfc3339(&first_str)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                    last_seen: DateTime::parse_from_rfc3339(&last_str)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                })
            })
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        let mut aps = Vec::new();
        for row in rows {
            aps.push(row.map_err(|e| NetSpecterError::Storage(e.to_string()))?);
        }
        Ok(aps)
    }

    /// Persists a [`netspecter_detect::SecurityAlert`] into the `alerts` table.
    pub fn insert_alert(&self, alert: &netspecter_detect::SecurityAlert) -> Result<()> {
        let sev_json = serde_json::to_string(&alert.severity)
            .unwrap_or_else(|_| "\"informational\"".to_string());
        self.conn
            .execute(
                r#"
                INSERT INTO alerts (
                    id, timestamp, severity, source, destination,
                    description, evidence, rule_id, confidence, recommended_investigation
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                "#,
                params![
                    alert.id.to_string(),
                    alert.timestamp.to_rfc3339(),
                    sev_json,
                    alert.source,
                    alert.destination,
                    alert.description,
                    alert.evidence,
                    alert.rule_id,
                    alert.confidence,
                    alert.recommended_investigation,
                ],
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Lists persisted [`netspecter_detect::SecurityAlert`] records ordered newest first.
    pub fn list_alerts(
        &self,
        min_severity: Option<netspecter_detect::AlertSeverity>,
    ) -> Result<Vec<netspecter_detect::SecurityAlert>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, timestamp, severity, source, destination, description, evidence, rule_id, confidence, recommended_investigation
                 FROM alerts
                 ORDER BY timestamp DESC",
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map([], |row| {
                let id_str: String = row.get(0)?;
                let ts_str: String = row.get(1)?;
                let sev_str: String = row.get(2)?;
                Ok(netspecter_detect::SecurityAlert {
                    id: Uuid::parse_str(&id_str).unwrap_or_else(|_| Uuid::new_v4()),
                    timestamp: DateTime::parse_from_rfc3339(&ts_str)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                    severity: serde_json::from_str(&sev_str)
                        .unwrap_or(netspecter_detect::AlertSeverity::Informational),
                    source: row.get(3)?,
                    destination: row.get(4)?,
                    description: row.get(5)?,
                    evidence: row.get::<_, Option<String>>(6)?.unwrap_or_default(),
                    rule_id: row.get(7)?,
                    confidence: row.get(8)?,
                    recommended_investigation: row.get::<_, Option<String>>(9)?.unwrap_or_default(),
                })
            })
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        let mut alerts = Vec::new();
        for row in rows {
            let alert = row.map_err(|e| NetSpecterError::Storage(e.to_string()))?;
            if let Some(min) = min_severity {
                if alert.severity < min {
                    continue;
                }
            }
            alerts.push(alert);
        }
        Ok(alerts)
    }

    /// Lists all persisted services paired with their host IP address.
    pub fn list_all_services(&self) -> Result<Vec<(IpAddr, ServiceFingerprint)>> {
        let mut stmt = self
            .conn
            .prepare(
                r#"
                SELECT a.ip_address, s.port, s.protocol, s.service_name, s.product, s.version, s.banner, s.confidence_score
                FROM services s
                INNER JOIN assets a ON a.id = s.asset_id
                ORDER BY a.ip_address ASC, s.port ASC
                "#,
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map([], |row| {
                let ip_str: String = row.get(0)?;
                let port: i64 = row.get(1)?;
                let proto_str: String = row.get(2)?;
                let ip = ip_str
                    .parse::<IpAddr>()
                    .unwrap_or_else(|_| IpAddr::from([0, 0, 0, 0]));
                let protocol = if proto_str.eq_ignore_ascii_case("udp") {
                    TransportProtocol::Udp
                } else {
                    TransportProtocol::Tcp
                };
                Ok((
                    ip,
                    ServiceFingerprint {
                        port: u16::try_from(port).unwrap_or(0),
                        protocol,
                        service_name: row.get(3)?,
                        product: row.get(4)?,
                        version: row.get(5)?,
                        banner: row.get(6)?,
                        tls: None,
                        confidence_score: row.get(7)?,
                    },
                ))
            })
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| NetSpecterError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    /// Lists recorded [`AuditEvent`] entries ordered newest first.
    pub fn list_audit_events(
        &self,
        action_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditEvent>> {
        let mut sql = String::from(
            "SELECT id, timestamp, action, target, outcome, details FROM audit_logs WHERE 1=1",
        );
        let mut binds: Vec<String> = Vec::new();
        if let Some(act) = action_filter {
            sql.push_str(" AND action LIKE ?");
            binds.push(format!("%{act}%"));
        }
        sql.push_str(" ORDER BY timestamp DESC LIMIT ");
        sql.push_str(&limit.max(1).to_string());

        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map(rusqlite::params_from_iter(binds.iter()), |row| {
                let id_str: String = row.get(0)?;
                let ts_str: String = row.get(1)?;
                Ok(AuditEvent {
                    id: Uuid::parse_str(&id_str).unwrap_or_else(|_| Uuid::new_v4()),
                    timestamp: DateTime::parse_from_rfc3339(&ts_str)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                    action: row.get(2)?,
                    target: row.get(3)?,
                    outcome: row.get(4)?,
                    details: row.get(5)?,
                })
            })
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

        let mut events = Vec::new();
        for row in rows {
            events.push(row.map_err(|e| NetSpecterError::Storage(e.to_string()))?);
        }
        Ok(events)
    }

    fn find_asset_by_ip(&self, ip: &str) -> Result<Option<NetworkAsset>> {
        self.conn
            .query_row(
                "SELECT id, ip_address, mac_address, hostname, vendor, operating_system_guess,
                        device_type, network_segment, first_seen, last_seen, status, confidence_score
                 FROM assets WHERE ip_address = ?1",
                params![ip],
                row_to_asset,
            )
            .optional()
            .map_err(|e| NetSpecterError::Storage(e.to_string()))
    }
}

fn configure_connection(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA synchronous = NORMAL;",
    )
    .map_err(|e| NetSpecterError::Storage(e.to_string()))
}

fn row_to_asset(row: &rusqlite::Row<'_>) -> rusqlite::Result<NetworkAsset> {
    let id_str: String = row.get(0)?;
    let ip_str: String = row.get(1)?;
    let device_type_str: String = row.get(6)?;
    let first_seen_str: String = row.get(8)?;
    let last_seen_str: String = row.get(9)?;
    let status_str: String = row.get(10)?;

    let id = Uuid::parse_str(&id_str).unwrap_or_else(|_| Uuid::new_v4());
    let ip_address = ip_str
        .parse::<IpAddr>()
        .unwrap_or_else(|_| IpAddr::from([0, 0, 0, 0]));
    let device_type: DeviceType =
        serde_json::from_str(&device_type_str).unwrap_or(DeviceType::Unknown);
    let status: AssetStatus = serde_json::from_str(&status_str).unwrap_or(AssetStatus::Unknown);
    let first_seen = DateTime::parse_from_rfc3339(&first_seen_str)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let last_seen = DateTime::parse_from_rfc3339(&last_seen_str)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());

    Ok(NetworkAsset {
        id,
        ip_address,
        mac_address: row.get(2)?,
        hostname: row.get(3)?,
        vendor: row.get(4)?,
        operating_system_guess: row.get(5)?,
        device_type,
        network_segment: row.get(7)?,
        first_seen,
        last_seen,
        status,
        confidence_score: row.get(11)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::{current_schema_version, LATEST_SCHEMA_VERSION};
    use netspecter_core::CidrBlock;
    use std::net::Ipv4Addr;

    #[test]
    fn applies_migrations_idempotently() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("netspecter_test.db");

        {
            let engine = StorageEngine::open(&db_path).expect("open db");
            assert_eq!(
                current_schema_version(&engine.conn).unwrap(),
                LATEST_SCHEMA_VERSION
            );
        }

        // Re-opening must be idempotent.
        let engine = StorageEngine::open(&db_path).expect("reopen db");
        assert_eq!(
            current_schema_version(&engine.conn).unwrap(),
            LATEST_SCHEMA_VERSION
        );
    }

    #[test]
    fn tracks_asset_discovery_and_inventory_changes() {
        let storage = StorageEngine::open_in_memory().expect("in-memory db");
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 10, 5));

        let mut asset = NetworkAsset::new(ip, "192.168.10.0/24", AssetStatus::Active);
        asset.mac_address = Some("52:54:00:11:22:33".to_string());
        asset.vendor = Some("QEMU / KVM Virtual NIC".to_string());

        let first = storage.upsert_asset(&asset).expect("insert");
        assert_eq!(first, AssetUpsertOutcome::Inserted);
        assert_eq!(storage.count_network_events().unwrap(), 1);

        // Same observation again -> Unchanged.
        let second = storage.upsert_asset(&asset).expect("unchanged");
        assert_eq!(second, AssetUpsertOutcome::Unchanged);
        assert_eq!(storage.count_network_events().unwrap(), 1);

        // Hostname discovered -> UpdatedWithChanges + new event.
        asset.hostname = Some("lab-gateway.local".to_string());
        let third = storage.upsert_asset(&asset).expect("changed");
        assert_eq!(third, AssetUpsertOutcome::UpdatedWithChanges);
        assert_eq!(storage.count_network_events().unwrap(), 2);

        let listed = storage
            .list_assets(Some("192.168.10.0/24"), true)
            .expect("list assets");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].hostname.as_deref(), Some("lab-gateway.local"));
    }

    #[test]
    fn persists_subnets_and_audit_logs() {
        let storage = StorageEngine::open_in_memory().expect("in-memory db");
        let cidr: CidrBlock = "10.20.0.0/24".parse().unwrap();
        storage
            .upsert_subnet(
                &cidr.details(),
                Some(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1))),
                Some("eth0"),
            )
            .expect("upsert subnet");

        let event = AuditEvent::new("discovery.subnet", "10.20.0.0/24", "ok", None);
        storage.record_audit_event(&event).expect("audit log");
    }

    #[test]
    fn persists_ports_and_services_for_asset() {
        let storage = StorageEngine::open_in_memory().expect("in-memory db");
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 10, 20));
        let scan_res = PortScanResult {
            ip_address: ip,
            port: 22,
            protocol: TransportProtocol::Tcp,
            state: PortState::Open,
            latency_ms: Some(3),
            service: Some(ServiceFingerprint {
                port: 22,
                protocol: TransportProtocol::Tcp,
                service_name: "ssh".to_string(),
                product: Some("OpenSSH".to_string()),
                version: Some("9.6p1".to_string()),
                banner: Some("SSH-2.0-OpenSSH_9.6p1".to_string()),
                tls: None,
                confidence_score: 0.95,
            }),
        };

        storage.upsert_port_scan_result(&scan_res).expect("upsert");
        let services = storage.list_services_for_ip(ip).expect("list services");
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].service_name, "ssh");
        assert_eq!(services[0].product.as_deref(), Some("OpenSSH"));
    }
}
