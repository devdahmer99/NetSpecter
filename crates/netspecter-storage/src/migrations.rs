//! Versioned SQLite schema migrations for NetSpecter.
//!
//! Creates the complete foundational schema covering networks, subnets, assets, interfaces,
//! services, ports, flows, packet metadata (without full payload storage by default), alerts,
//! Wi-Fi access points, network events, topology nodes/edges, and audit logs.

use netspecter_core::{NetSpecterError, Result};
use rusqlite::Connection;

/// Current latest schema version.
pub const LATEST_SCHEMA_VERSION: u32 = 1;

struct Migration {
    version: u32,
    name: &'static str,
    sql: &'static str,
}

const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "initial_netspecter_schema",
    sql: r#"
CREATE TABLE IF NOT EXISTS networks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS subnets (
    id TEXT PRIMARY KEY,
    network_id TEXT REFERENCES networks(id) ON DELETE SET NULL,
    cidr TEXT NOT NULL UNIQUE,
    family TEXT NOT NULL,
    gateway TEXT,
    interface_name TEXT,
    usable_hosts INTEGER NOT NULL,
    is_non_public INTEGER NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS interfaces (
    name TEXT PRIMARY KEY,
    if_index INTEGER NOT NULL,
    kind TEXT NOT NULL,
    mac_address TEXT,
    vendor TEXT,
    mtu INTEGER,
    is_up INTEGER NOT NULL,
    is_loopback INTEGER NOT NULL,
    oper_state TEXT NOT NULL,
    addresses_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    ip_address TEXT NOT NULL UNIQUE,
    mac_address TEXT,
    hostname TEXT,
    vendor TEXT,
    operating_system_guess TEXT,
    device_type TEXT NOT NULL,
    network_segment TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    status TEXT NOT NULL,
    confidence_score REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_assets_segment ON assets(network_segment);
CREATE INDEX IF NOT EXISTS idx_assets_status ON assets(status);

CREATE TABLE IF NOT EXISTS ports (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    state TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(asset_id, port, protocol)
);

CREATE TABLE IF NOT EXISTS services (
    id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    service_name TEXT NOT NULL,
    product TEXT,
    version TEXT,
    banner TEXT,
    confidence_score REAL NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS flows (
    id TEXT PRIMARY KEY,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL,
    dst_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    app_protocol TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    bytes_sent INTEGER NOT NULL DEFAULT 0,
    bytes_received INTEGER NOT NULL DEFAULT 0,
    packet_count INTEGER NOT NULL DEFAULT 0,
    connection_state TEXT
);

CREATE TABLE IF NOT EXISTS packets_metadata (
    packet_id INTEGER PRIMARY KEY AUTOINCREMENT,
    captured_at TEXT NOT NULL,
    interface_name TEXT,
    captured_length INTEGER NOT NULL,
    original_length INTEGER NOT NULL,
    src_mac TEXT,
    dst_mac TEXT,
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    transport_protocol TEXT,
    application_protocol TEXT,
    layers_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    severity TEXT NOT NULL,
    source TEXT,
    destination TEXT,
    description TEXT NOT NULL,
    evidence TEXT,
    rule_id TEXT NOT NULL,
    confidence REAL NOT NULL,
    recommended_investigation TEXT
);

CREATE TABLE IF NOT EXISTS wifi_access_points (
    bssid TEXT PRIMARY KEY,
    ssid TEXT,
    channel INTEGER,
    frequency_mhz INTEGER,
    channel_width_mhz INTEGER,
    rssi_dbm INTEGER,
    security TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS network_events (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    subject TEXT NOT NULL,
    details_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_network_events_timestamp ON network_events(timestamp);

CREATE TABLE IF NOT EXISTS topology_nodes (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    node_type TEXT NOT NULL,
    ip_address TEXT,
    mac_address TEXT,
    confidence REAL NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS topology_edges (
    id TEXT PRIMARY KEY,
    source_node_id TEXT NOT NULL REFERENCES topology_nodes(id) ON DELETE CASCADE,
    target_node_id TEXT NOT NULL REFERENCES topology_nodes(id) ON DELETE CASCADE,
    relation_type TEXT NOT NULL,
    topology_layer TEXT NOT NULL,
    confidence REAL NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    outcome TEXT NOT NULL,
    details TEXT
);
"#,
}];

/// Returns the highest applied migration version (`0` if none have been applied).
pub fn current_schema_version(conn: &Connection) -> Result<u32> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );",
    )
    .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

    let version: u32 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .map_err(|e| NetSpecterError::Storage(e.to_string()))?;

    Ok(version)
}

/// Applies all pending SQLite migrations inside transactions.
pub fn apply_migrations(conn: &mut Connection) -> Result<u32> {
    let mut current = current_schema_version(conn)?;

    for migration in MIGRATIONS {
        if migration.version > current {
            let tx = conn
                .transaction()
                .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
            tx.execute_batch(migration.sql).map_err(|e| {
                NetSpecterError::Storage(format!("migration v{}: {e}", migration.version))
            })?;
            tx.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    migration.version,
                    migration.name,
                    chrono::Utc::now().to_rfc3339()
                ],
            )
            .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
            tx.commit()
                .map_err(|e| NetSpecterError::Storage(e.to_string()))?;
            current = migration.version;
        }
    }

    Ok(current)
}
