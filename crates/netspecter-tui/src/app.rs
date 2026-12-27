//! TUI state management, live data refresh, and terminal event loop.

use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use netspecter_capture::{list_capture_devices, CaptureDeviceInfo};
use netspecter_core::{
    NeighborEntry, NetSpecterConfig, NetworkAsset, NetworkInterface, OuiDatabase, Result,
    RouteEntry, ServiceFingerprint,
};
use netspecter_detect::SecurityAlert;
use netspecter_discovery::{discover_interfaces, discover_neighbors, discover_routes};
use netspecter_flow::{
    compute_bandwidth_rates, read_active_connections, read_interface_counters, ActiveConnection,
    InterfaceBandwidth, InterfaceCounters,
};
use netspecter_storage::StorageEngine;
use netspecter_topology::TopologyGraph;
use netspecter_wifi::{
    analyze_channels, discover_wifi_interfaces, ChannelCongestion, WifiAccessPoint,
    WifiInterfaceInfo,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use crate::ui::render_ui;

/// The 12 interactive NetSpecter TUI views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiTab {
    Dashboard = 0,
    Discovery = 1,
    Hosts = 2,
    Services = 3,
    Capture = 4,
    PacketInspector = 5,
    Flows = 6,
    Topology = 7,
    Wifi = 8,
    Alerts = 9,
    Reports = 10,
    Settings = 11,
}

impl TuiTab {
    /// Ordered list of all 12 tabs.
    pub const ALL: [Self; 12] = [
        Self::Dashboard,
        Self::Discovery,
        Self::Hosts,
        Self::Services,
        Self::Capture,
        Self::PacketInspector,
        Self::Flows,
        Self::Topology,
        Self::Wifi,
        Self::Alerts,
        Self::Reports,
        Self::Settings,
    ];

    /// Display title for the tab bar.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Dashboard => "1:Dashboard",
            Self::Discovery => "2:Discovery",
            Self::Hosts => "3:Hosts",
            Self::Services => "4:Services",
            Self::Capture => "5:Capture",
            Self::PacketInspector => "6:Inspector",
            Self::Flows => "7:Flows",
            Self::Topology => "8:Topology",
            Self::Wifi => "9:Wi-Fi",
            Self::Alerts => "10:Alerts",
            Self::Reports => "11:Reports",
            Self::Settings => "12:Settings",
        }
    }

    /// Advances to the next tab (wrapping around).
    #[must_use]
    pub const fn next(self) -> Self {
        Self::ALL[((self as usize) + 1) % Self::ALL.len()]
    }

    /// Moves to the previous tab (wrapping around).
    #[must_use]
    pub const fn prev(self) -> Self {
        Self::ALL[((self as usize) + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

/// Complete in-memory state rendered by the Ratatui UI.
pub struct TuiState {
    pub active_tab: TuiTab,
    pub selected_row: usize,
    pub search_mode: bool,
    pub search_query: String,
    pub status_message: String,
    pub config: NetSpecterConfig,
    pub interfaces: Vec<NetworkInterface>,
    pub routes: Vec<RouteEntry>,
    pub neighbors: Vec<NeighborEntry>,
    pub assets: Vec<NetworkAsset>,
    pub services: Vec<(IpAddr, ServiceFingerprint)>,
    pub capture_devices: Vec<CaptureDeviceInfo>,
    pub connections: Vec<ActiveConnection>,
    pub bandwidth: Vec<InterfaceBandwidth>,
    pub bandwidth_history: Vec<u64>,
    pub topology: TopologyGraph,
    pub wifi_interfaces: Vec<WifiInterfaceInfo>,
    pub wifi_aps: Vec<WifiAccessPoint>,
    pub wifi_channels: Vec<ChannelCongestion>,
    pub alerts: Vec<SecurityAlert>,
    prev_counters: Vec<InterfaceCounters>,
    last_counter_ts: Instant,
}

impl TuiState {
    /// Initializes [`TuiState`] with a live snapshot from OS interfaces and SQLite storage.
    pub fn load(config: NetSpecterConfig, storage: &StorageEngine, oui_db: &OuiDatabase) -> Self {
        let prev_counters = read_interface_counters().unwrap_or_default();
        let mut state = Self {
            active_tab: TuiTab::Dashboard,
            selected_row: 0,
            search_mode: false,
            search_query: String::new(),
            status_message:
                "Ready | Tab/Shift+Tab: Views | j/k: Navigate | /: Search | r: Refresh | q: Quit"
                    .to_string(),
            config,
            interfaces: Vec::new(),
            routes: Vec::new(),
            neighbors: Vec::new(),
            assets: Vec::new(),
            services: Vec::new(),
            capture_devices: Vec::new(),
            connections: Vec::new(),
            bandwidth: Vec::new(),
            bandwidth_history: vec![0; 40],
            topology: TopologyGraph::default(),
            wifi_interfaces: Vec::new(),
            wifi_aps: Vec::new(),
            wifi_channels: Vec::new(),
            alerts: Vec::new(),
            prev_counters,
            last_counter_ts: Instant::now(),
        };
        state.refresh(storage, oui_db);
        state
    }

    /// Refreshes live OS metrics and SQLite inventory without blocking.
    pub fn refresh(&mut self, storage: &StorageEngine, oui_db: &OuiDatabase) {
        self.interfaces = discover_interfaces(oui_db).unwrap_or_default();
        self.routes = discover_routes().unwrap_or_default();
        self.neighbors = discover_neighbors(oui_db).unwrap_or_default();
        self.assets = storage.list_assets(None, false).unwrap_or_default();
        self.services = storage.list_all_services().unwrap_or_default();
        self.capture_devices = list_capture_devices().unwrap_or_default();
        self.connections = read_active_connections().unwrap_or_default();
        self.topology = storage.load_topology_graph().unwrap_or_default();
        self.wifi_interfaces = discover_wifi_interfaces().unwrap_or_default();
        self.wifi_aps = storage.list_wifi_aps(oui_db).unwrap_or_default();
        self.wifi_channels = analyze_channels(&self.wifi_aps);
        self.alerts = storage.list_alerts(None).unwrap_or_default();

        if let Ok(cur_counters) = read_interface_counters() {
            let elapsed = self.last_counter_ts.elapsed();
            self.bandwidth = compute_bandwidth_rates(&self.prev_counters, &cur_counters, elapsed);
            let total_kbps: u64 = self
                .bandwidth
                .iter()
                .map(|b| ((b.rx_bytes_per_sec + b.tx_bytes_per_sec) / 1024.0) as u64)
                .sum();
            self.bandwidth_history.push(total_kbps);
            if self.bandwidth_history.len() > 60 {
                self.bandwidth_history.remove(0);
            }
            self.prev_counters = cur_counters;
            self.last_counter_ts = Instant::now();
        }
    }

    /// Moves selection down within the active view.
    pub fn select_next(&mut self) {
        self.selected_row = self.selected_row.saturating_add(1);
    }

    /// Moves selection up within the active view.
    pub fn select_prev(&mut self) {
        self.selected_row = self.selected_row.saturating_sub(1);
    }

    /// Switches tab and resets row selection.
    pub fn set_tab(&mut self, tab: TuiTab) {
        self.active_tab = tab;
        self.selected_row = 0;
    }
}

/// Launches the interactive Ratatui terminal interface and restores terminal state on exit.
pub fn run_tui(
    config: NetSpecterConfig,
    storage: &StorageEngine,
    oui_db: &OuiDatabase,
) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut state = TuiState::load(config, storage, oui_db);
    let tick_rate = Duration::from_millis(1000);
    let mut last_tick = Instant::now();

    let loop_result: Result<()> = loop {
        terminal.draw(|frame| render_ui(frame, &state))?;

        let timeout = tick_rate
            .checked_sub(last_tick.elapsed())
            .unwrap_or(Duration::from_millis(50));

        if event::poll(timeout)? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }

                if state.search_mode {
                    match key.code {
                        KeyCode::Esc | KeyCode::Enter => state.search_mode = false,
                        KeyCode::Backspace => {
                            state.search_query.pop();
                        }
                        KeyCode::Char(c) => state.search_query.push(c),
                        _ => {}
                    }
                    continue;
                }

                match (key.code, key.modifiers) {
                    (KeyCode::Char('q'), _) | (KeyCode::Char('c'), KeyModifiers::CONTROL) => {
                        break Ok(())
                    }
                    (KeyCode::Tab, _) | (KeyCode::Right, _) | (KeyCode::Char('l'), _) => {
                        state.set_tab(state.active_tab.next());
                    }
                    (KeyCode::BackTab, _) | (KeyCode::Left, _) | (KeyCode::Char('h'), _) => {
                        state.set_tab(state.active_tab.prev());
                    }
                    (KeyCode::Down, _) | (KeyCode::Char('j'), _) => state.select_next(),
                    (KeyCode::Up, _) | (KeyCode::Char('k'), _) => state.select_prev(),
                    (KeyCode::Char('/'), _) => {
                        state.search_mode = true;
                        state.search_query.clear();
                    }
                    (KeyCode::Char('r'), _) => {
                        state.refresh(storage, oui_db);
                        state.status_message =
                            "Refreshed live telemetry and SQLite inventory".to_string();
                    }
                    (KeyCode::Char('1'), _) => state.set_tab(TuiTab::Dashboard),
                    (KeyCode::Char('2'), _) => state.set_tab(TuiTab::Discovery),
                    (KeyCode::Char('3'), _) => state.set_tab(TuiTab::Hosts),
                    (KeyCode::Char('4'), _) => state.set_tab(TuiTab::Services),
                    (KeyCode::Char('5'), _) => state.set_tab(TuiTab::Capture),
                    (KeyCode::Char('6'), _) => state.set_tab(TuiTab::PacketInspector),
                    (KeyCode::Char('7'), _) => state.set_tab(TuiTab::Flows),
                    (KeyCode::Char('8'), _) => state.set_tab(TuiTab::Topology),
                    (KeyCode::Char('9'), _) => state.set_tab(TuiTab::Wifi),
                    (KeyCode::Char('0'), _) => state.set_tab(TuiTab::Alerts),
                    (KeyCode::Char('-'), _) => state.set_tab(TuiTab::Reports),
                    (KeyCode::Char('='), _) => state.set_tab(TuiTab::Settings),
                    _ => {}
                }
            }
        }

        if last_tick.elapsed() >= tick_rate {
            state.refresh(storage, oui_db);
            last_tick = Instant::now();
        }
    };

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    loop_result
}
