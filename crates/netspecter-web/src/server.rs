//! Axum REST API handlers, optional Bearer token auth, and embedded Web Dashboard server.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Json};
use axum::routing::get;
use axum::Router;
use netspecter_core::{AssetStatus, NetSpecterError, OuiDatabase, Result};
use netspecter_detect::{summarize_mitre_coverage, AlertSeverity};
use netspecter_discovery::{discover_interfaces, discover_neighbors, discover_routes};
use netspecter_flow::{read_active_connections, read_interface_counters};
use netspecter_storage::StorageEngine;
use netspecter_topology::export_dot;
use netspecter_wifi::{analyze_channels, discover_wifi_interfaces};
use serde_json::json;
use tracing::info;

const DASHBOARD_HTML: &str = include_str!("dashboard.html");

/// Runtime configuration for the embedded NetSpecter Web UI & API server.
#[derive(Debug, Clone)]
pub struct WebServerConfig {
    pub bind_addr: SocketAddr,
    pub database_path: PathBuf,
    pub api_token: Option<String>,
}

#[derive(Clone)]
struct AppState {
    db_path: PathBuf,
    api_token: Option<String>,
    oui_db: Arc<OuiDatabase>,
}

/// Builds the Axum [`Router`] for both production serving and integration tests.
pub fn build_router(config: &WebServerConfig, oui_db: OuiDatabase) -> Router {
    let state = AppState {
        db_path: config.database_path.clone(),
        api_token: config.api_token.clone(),
        oui_db: Arc::new(oui_db),
    };

    Router::new()
        .route("/", get(serve_dashboard))
        .route("/ws/live", get(ws_live_handler))
        .route("/metrics", get(api_metrics))
        .route("/api/overview", get(api_overview))
        .route("/api/assets", get(api_assets))
        .route("/api/services", get(api_services))
        .route("/api/topology", get(api_topology))
        .route("/api/alerts", get(api_alerts))
        .route("/api/mitre", get(api_mitre))
        .route("/api/connections", get(api_connections))
        .route("/api/wifi", get(api_wifi))
        .route("/api/audit", get(api_audit))
        .with_state(state)
}

/// Starts the embedded Axum web server on `config.bind_addr`.
pub async fn serve_web(config: WebServerConfig, oui_db: OuiDatabase) -> Result<()> {
    let app = build_router(&config, oui_db);
    let listener = tokio::net::TcpListener::bind(config.bind_addr)
        .await
        .map_err(|e| {
            NetSpecterError::Discovery(format!(
                "failed to bind web server on {}: {e}",
                config.bind_addr
            ))
        })?;

    info!(addr = %config.bind_addr, "NetSpecter Web UI listening");
    println!(
        "NetSpecter Web Dashboard listening on http://{}",
        config.bind_addr
    );
    if config.api_token.is_some() {
        println!("API Bearer authentication: ENABLED");
    }

    axum::serve(listener, app)
        .await
        .map_err(|e| NetSpecterError::Discovery(format!("web server error: {e}")))
}

fn check_auth(headers: &HeaderMap, state: &AppState) -> std::result::Result<(), StatusCode> {
    let Some(expected) = &state.api_token else {
        return Ok(());
    };
    let provided = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    if provided == Some(expected.as_str()) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn serve_dashboard() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn ws_live_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
    State(state): State<AppState>,
) -> std::result::Result<impl IntoResponse, StatusCode> {
    if let Some(expected) = &state.api_token {
        let header_ok = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            == Some(expected.as_str());
        let query_ok = params.get("token").map(String::as_str) == Some(expected.as_str());
        if !header_ok && !query_ok {
            return Err(StatusCode::UNAUTHORIZED);
        }
    }
    Ok(ws.on_upgrade(move |socket| stream_live_telemetry(socket, state)))
}

async fn stream_live_telemetry(mut socket: WebSocket, state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(2));
    loop {
        interval.tick().await;
        let payload = build_live_snapshot(&state);
        if socket.send(Message::Text(payload.into())).await.is_err() {
            break;
        }
    }
}

fn build_live_snapshot(state: &AppState) -> String {
    let storage = StorageEngine::open(&state.db_path).ok();
    let interfaces = discover_interfaces(&state.oui_db).unwrap_or_default();
    let connections = read_active_connections().unwrap_or_default();
    let counters = read_interface_counters().unwrap_or_default();
    let assets = storage
        .as_ref()
        .and_then(|s| s.list_assets(None, false).ok())
        .unwrap_or_default();
    let services: Vec<_> = storage
        .as_ref()
        .and_then(|s| s.list_all_services().ok())
        .unwrap_or_default()
        .into_iter()
        .map(|(ip, svc)| json!({ "ip_address": ip, "service": svc }))
        .collect();
    let alerts = storage
        .as_ref()
        .and_then(|s| s.list_alerts(None).ok())
        .unwrap_or_default();
    let topology = storage
        .as_ref()
        .and_then(|s| s.load_topology_graph().ok())
        .unwrap_or_default();
    let dot = export_dot(&topology);

    let active_hosts = assets
        .iter()
        .filter(|a| a.status == AssetStatus::Active)
        .count();
    let high_alerts = alerts
        .iter()
        .filter(|a| matches!(a.severity, AlertSeverity::High | AlertSeverity::Critical))
        .count();

    json!({
        "overview": {
            "timestamp": chrono::Utc::now(),
            "version": env!("CARGO_PKG_VERSION"),
            "kpis": {
                "interfaces": interfaces.len(),
                "hosts_total": assets.len(),
                "hosts_active": active_hosts,
                "services": services.len(),
                "topology_nodes": topology.nodes.len(),
                "topology_edges": topology.edges.len(),
                "active_sockets": connections.len(),
                "alerts_total": alerts.len(),
                "alerts_high_plus": high_alerts
            },
            "interfaces": interfaces,
            "counters": counters
        },
        "assets": assets,
        "services": services,
        "connections": connections,
        "topology": { "graph": topology, "dot": dot },
        "alerts": alerts
    })
    .to_string()
}

async fn api_overview(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> std::result::Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &state)?;
    let storage =
        StorageEngine::open(&state.db_path).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let interfaces = discover_interfaces(&state.oui_db).unwrap_or_default();
    let routes = discover_routes().unwrap_or_default();
    let neighbors = discover_neighbors(&state.oui_db).unwrap_or_default();
    let assets = storage.list_assets(None, false).unwrap_or_default();
    let services = storage.list_all_services().unwrap_or_default();
    let alerts = storage.list_alerts(None).unwrap_or_default();
    let topology = storage.load_topology_graph().unwrap_or_default();
    let connections = read_active_connections().unwrap_or_default();
    let counters = read_interface_counters().unwrap_or_default();

    let active_hosts = assets
        .iter()
        .filter(|a| a.status == AssetStatus::Active)
        .count();
    let high_alerts = alerts
        .iter()
        .filter(|a| matches!(a.severity, AlertSeverity::High | AlertSeverity::Critical))
        .count();

    Ok(Json(json!({
        "timestamp": chrono::Utc::now(),
        "version": env!("CARGO_PKG_VERSION"),
        "kpis": {
            "interfaces": interfaces.len(),
            "routes": routes.len(),
            "neighbors": neighbors.len(),
            "hosts_total": assets.len(),
            "hosts_active": active_hosts,
            "services": services.len(),
            "topology_nodes": topology.nodes.len(),
            "topology_edges": topology.edges.len(),
            "active_sockets": connections.len(),
            "alerts_total": alerts.len(),
            "alerts_high_plus": high_alerts
        },
        "interfaces": interfaces,
        "counters": counters
    })))
}

async fn api_assets(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> std::result::Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &state)?;
    let storage =
        StorageEngine::open(&state.db_path).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let assets = storage.list_assets(None, false).unwrap_or_default();
    Ok(Json(assets))
}

async fn api_services(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> std::result::Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &state)?;
    let storage =
        StorageEngine::open(&state.db_path).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let services: Vec<_> = storage
        .list_all_services()
        .unwrap_or_default()
        .into_iter()
        .map(|(ip, svc)| json!({ "ip_address": ip, "service": svc }))
        .collect();
    Ok(Json(services))
}

async fn api_topology(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> std::result::Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &state)?;
    let storage =
        StorageEngine::open(&state.db_path).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let graph = storage.load_topology_graph().unwrap_or_default();
    let dot = export_dot(&graph);
    Ok(Json(json!({
        "graph": graph,
        "dot": dot
    })))
}

async fn api_alerts(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> std::result::Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &state)?;
    let storage =
        StorageEngine::open(&state.db_path).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let alerts = storage.list_alerts(None).unwrap_or_default();
    Ok(Json(alerts))
}

async fn api_mitre(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> std::result::Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &state)?;
    let storage =
        StorageEngine::open(&state.db_path).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let alerts = storage.list_alerts(None).unwrap_or_default();
    let coverage = summarize_mitre_coverage(&alerts);
    Ok(Json(coverage))
}

async fn api_connections(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> std::result::Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &state)?;
    let conns = read_active_connections().unwrap_or_default();
    Ok(Json(conns))
}

async fn api_wifi(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> std::result::Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &state)?;
    let storage =
        StorageEngine::open(&state.db_path).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let adapters = discover_wifi_interfaces().unwrap_or_default();
    let aps = storage.list_wifi_aps(&state.oui_db).unwrap_or_default();
    let channels = analyze_channels(&aps);
    Ok(Json(json!({
        "adapters": adapters,
        "access_points": aps,
        "channels": channels
    })))
}

async fn api_audit(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> std::result::Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &state)?;
    let storage =
        StorageEngine::open(&state.db_path).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let events = storage.list_audit_events(None, 100).unwrap_or_default();
    Ok(Json(events))
}

async fn api_metrics(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> std::result::Result<impl IntoResponse, StatusCode> {
    check_auth(&headers, &state)?;
    let body = render_prometheus_metrics(&state);
    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    ))
}

/// Renders live NetSpecter metrics in Prometheus / OpenMetrics text exposition format.
#[must_use]
fn render_prometheus_metrics(state: &AppState) -> String {
    let storage = StorageEngine::open(&state.db_path).ok();
    let interfaces = discover_interfaces(&state.oui_db).unwrap_or_default();
    let connections = read_active_connections().unwrap_or_default();
    let counters = read_interface_counters().unwrap_or_default();
    let assets = storage
        .as_ref()
        .and_then(|s| s.list_assets(None, false).ok())
        .unwrap_or_default();
    let services = storage
        .as_ref()
        .and_then(|s| s.list_all_services().ok())
        .unwrap_or_default();
    let alerts = storage
        .as_ref()
        .and_then(|s| s.list_alerts(None).ok())
        .unwrap_or_default();
    let topology = storage
        .as_ref()
        .and_then(|s| s.load_topology_graph().ok())
        .unwrap_or_default();

    let active_hosts = assets
        .iter()
        .filter(|a| a.status == AssetStatus::Active)
        .count();

    let mut out = String::new();
    out.push_str("# HELP netspecter_interfaces_total Total local network interfaces\n");
    out.push_str("# TYPE netspecter_interfaces_total gauge\n");
    out.push_str(&format!(
        "netspecter_interfaces_total {}\n",
        interfaces.len()
    ));

    out.push_str("# HELP netspecter_hosts_total Total discovered hosts in inventory\n");
    out.push_str("# TYPE netspecter_hosts_total gauge\n");
    out.push_str(&format!("netspecter_hosts_total {}\n", assets.len()));

    out.push_str("# HELP netspecter_hosts_active Active hosts in inventory\n");
    out.push_str("# TYPE netspecter_hosts_active gauge\n");
    out.push_str(&format!("netspecter_hosts_active {active_hosts}\n"));

    out.push_str("# HELP netspecter_services_total Open fingerprinted services\n");
    out.push_str("# TYPE netspecter_services_total gauge\n");
    out.push_str(&format!("netspecter_services_total {}\n", services.len()));

    out.push_str("# HELP netspecter_active_sockets_total Active OS TCP/UDP sockets\n");
    out.push_str("# TYPE netspecter_active_sockets_total gauge\n");
    out.push_str(&format!(
        "netspecter_active_sockets_total {}\n",
        connections.len()
    ));

    out.push_str("# HELP netspecter_topology_nodes_total Topology graph nodes\n");
    out.push_str("# TYPE netspecter_topology_nodes_total gauge\n");
    out.push_str(&format!(
        "netspecter_topology_nodes_total {}\n",
        topology.nodes.len()
    ));

    out.push_str("# HELP netspecter_topology_edges_total Topology graph edges\n");
    out.push_str("# TYPE netspecter_topology_edges_total gauge\n");
    out.push_str(&format!(
        "netspecter_topology_edges_total {}\n",
        topology.edges.len()
    ));

    out.push_str("# HELP netspecter_alerts_total Security alerts by severity\n");
    out.push_str("# TYPE netspecter_alerts_total gauge\n");
    for sev in [
        AlertSeverity::Informational,
        AlertSeverity::Low,
        AlertSeverity::Medium,
        AlertSeverity::High,
        AlertSeverity::Critical,
    ] {
        let count = alerts.iter().filter(|a| a.severity == sev).count();
        let label = sev.to_string().to_ascii_lowercase();
        out.push_str(&format!(
            "netspecter_alerts_total{{severity=\"{label}\"}} {count}\n"
        ));
    }

    out.push_str("# HELP netspecter_interface_rx_bytes_total Cumulative RX bytes per interface\n");
    out.push_str("# TYPE netspecter_interface_rx_bytes_total counter\n");
    for c in &counters {
        out.push_str(&format!(
            "netspecter_interface_rx_bytes_total{{interface=\"{}\"}} {}\n",
            c.interface, c.rx_bytes
        ));
    }

    out.push_str("# HELP netspecter_interface_tx_bytes_total Cumulative TX bytes per interface\n");
    out.push_str("# TYPE netspecter_interface_tx_bytes_total counter\n");
    for c in &counters {
        out.push_str(&format!(
            "netspecter_interface_tx_bytes_total{{interface=\"{}\"}} {}\n",
            c.interface, c.tx_bytes
        ));
    }

    out.push_str(
        "# HELP netspecter_interface_errors_drops_total Cumulative RX/TX errors and drops\n",
    );
    out.push_str("# TYPE netspecter_interface_errors_drops_total counter\n");
    for c in &counters {
        let errs = c.rx_errors + c.rx_drops + c.tx_errors + c.tx_drops;
        out.push_str(&format!(
            "netspecter_interface_errors_drops_total{{interface=\"{}\"}} {errs}\n",
            c.interface
        ));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_web_router_and_renders_prometheus_metrics() {
        let cfg = WebServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            database_path: PathBuf::from(":memory:"),
            api_token: Some("secret-token".to_string()),
        };
        let _router = build_router(&cfg, OuiDatabase::default());

        let state = AppState {
            db_path: PathBuf::from(":memory:"),
            api_token: None,
            oui_db: Arc::new(OuiDatabase::default()),
        };
        let prom = render_prometheus_metrics(&state);
        assert!(prom.contains("netspecter_interfaces_total"));
        assert!(prom.contains("netspecter_alerts_total{severity=\"high\"}"));
    }
}
