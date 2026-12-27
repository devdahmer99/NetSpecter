//! Command-line argument definitions and validation for NetSpecter.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Output format for CLI commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Table,
    Json,
}

/// CLI scan profile selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ScanProfileArg {
    Conservative,
    Standard,
    Comprehensive,
}

impl From<ScanProfileArg> for netspecter_core::ScanProfile {
    fn from(value: ScanProfileArg) -> Self {
        match value {
            ScanProfileArg::Conservative => Self::Conservative,
            ScanProfileArg::Standard => Self::Standard,
            ScanProfileArg::Comprehensive => Self::Comprehensive,
        }
    }
}

/// NetSpecter — Professional Network Intelligence & Security Monitoring CLI.
#[derive(Debug, Parser)]
#[command(
    name = "netspecter",
    version,
    about = "Professional Network Intelligence, Discovery, and Security Monitoring tool",
    long_about = "NetSpecter discovers, inventories, maps, and monitors authorized internal networks.\n\nSafe by default: public targets are blocked unless explicitly configured in netspecter.toml.",
    after_help = "EXAMPLES:\n  netspecter interfaces\n  netspecter discovery local\n  netspecter discovery subnet 192.168.1.0/24\n  netspecter discovery hosts --active-only\n  netspecter discovery routes\n  netspecter discovery neighbors\n  netspecter scan host 192.168.1.1 --profile standard\n  netspecter scan ports 192.168.1.1 --ports 22,80,443,8080\n  netspecter scan services 192.168.1.1\n  netspecter scan subnet 192.168.1.0/28 --profile conservative\n  netspecter cidr 10.10.0.0/24"
)]
pub struct Cli {
    /// Path to an external TOML configuration file.
    #[arg(short, long, global = true, env = "NETSPECTER_CONFIG")]
    pub config: Option<PathBuf>,

    /// Path to the SQLite inventory database (overrides config).
    #[arg(long, global = true, env = "NETSPECTER_DB")]
    pub db: Option<PathBuf>,

    /// Output format (`table` or `json`).
    #[arg(short, long, global = true, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,

    /// Enable verbose diagnostic logging to stderr.
    #[arg(short, long, global = true)]
    pub verbose: bool,

    /// Suppress the ASCII startup banner.
    #[arg(long, global = true)]
    pub no_banner: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Enumerate local Linux network interfaces (Ethernet, Wi-Fi, IPv4/IPv6, MAC, OUI).
    Interfaces,

    /// Network discovery operations (local subnets, CIDR probes, routes, neighbors, inventory).
    Discovery(DiscoveryArgs),

    /// Scoped TCP/UDP port scanning, service fingerprinting, and TLS certificate inspection.
    Scan(ScanArgs),

    /// Live packet capture via libpcap with BPF filtering and optional PCAP recording.
    Capture(CaptureArgs),

    /// Offline PCAP/PCAPNG analysis and deep packet inspection.
    Analyze(AnalyzeArgs),

    /// Real-time interface bandwidth, active connections, and live host telemetry.
    Monitor(MonitorArgs),

    /// Network topology graph discovery, visualization, and DOT/JSON export.
    Topology(TopologyArgs),

    /// Linux Wi-Fi intelligence, channel congestion analysis, and access point inventory.
    Wifi(WifiArgs),

    /// Evaluate detection rules and view anomaly alerts.
    Alerts(AlertsArgs),

    /// Generate and export intelligence reports (JSON, CSV, Markdown, HTML, DOT).
    Report(ReportArgs),

    /// Launch the interactive 12-view Ratatui terminal interface.
    Tui,

    /// Launch the embedded Web Dashboard and REST API (`http://127.0.0.1:8080` by default).
    Web(WebArgs),

    /// Run continuous watch mode for baseline drift and SIEM/Syslog alerting.
    Watch(WatchArgs),

    /// Export persisted alerts in SIEM formats (ECS JSON, CEF, NDJSON, RFC 5424 Syslog).
    Siem(SiemArgs),

    /// Audit a TLS endpoint for certificate expiration, self-signed status, and deprecated TLS versions.
    AuditTls(AuditTlsArgs),

    /// Generate shell autocompletion scripts (`bash`, `zsh`, `fish`).
    Completions {
        /// Target shell (`bash`, `zsh`, `fish`).
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },

    /// Save authorized network baselines and detect inventory/service/MAC drift.
    Baseline(BaselineArgs),

    /// Inspect the tamper-evident SQLite audit log of NetSpecter actions.
    Audit(AuditArgs),

    /// Run built-in performance benchmarks (packet decoding, flow tracking, SQLite throughput).
    Bench(BenchArgs),

    /// Inspect CIDR subnet math (network, netmask, broadcast, host bounds, scope status).
    Cidr {
        /// CIDR block in `<ip>/<prefix>` notation (e.g., `192.168.1.0/24` or `fd00::/64`).
        cidr: String,
    },

    /// Manage the IEEE OUI MAC-vendor database (`update`).
    Oui(OuiArgs),

    /// Run self-diagnostics checking Linux tools, libpcap, privileges, SQLite, and OUI database.
    Doctor,

    /// Configuration utilities.
    Config(ConfigArgs),
}

#[derive(Debug, Args)]
pub struct OuiArgs {
    #[command(subcommand)]
    pub command: OuiCommand,
}

#[derive(Debug, Subcommand)]
pub enum OuiCommand {
    /// Download and verify the official IEEE OUI database (`oui.txt`).
    Update {
        /// Destination file path for the downloaded OUI database.
        #[arg(short, long, default_value = "oui.txt")]
        output: PathBuf,

        /// Source URL for the IEEE OUI text file.
        #[arg(long, default_value = "https://standards-oui.ieee.org/oui/oui.txt")]
        url: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SiemFormatArg {
    Ecs,
    Cef,
    Ndjson,
    Syslog,
}

impl From<SiemFormatArg> for netspecter_detect::SiemFormat {
    fn from(v: SiemFormatArg) -> Self {
        match v {
            SiemFormatArg::Ecs => Self::Ecs,
            SiemFormatArg::Cef => Self::Cef,
            SiemFormatArg::Ndjson => Self::Ndjson,
            SiemFormatArg::Syslog => Self::Syslog,
        }
    }
}

#[derive(Debug, Args)]
pub struct WebArgs {
    /// Socket address to bind (`127.0.0.1:8080` by default; use `0.0.0.0:8080` for LAN/VPS).
    #[arg(long, default_value = "127.0.0.1:8080")]
    pub bind: String,

    /// Optional Bearer token required in `Authorization: Bearer <TOKEN>` header for `/api/*`.
    #[arg(long, env = "NETSPECTER_API_TOKEN")]
    pub api_token: Option<String>,
}

#[derive(Debug, Args)]
pub struct WatchArgs {
    /// Polling interval in seconds between discovery/drift cycles.
    #[arg(long, default_value_t = 60)]
    pub interval_secs: u64,

    /// Optional baseline JSON file to compare against on every cycle.
    #[arg(long)]
    pub baseline: Option<PathBuf>,

    /// Optional file path to append SIEM/Syslog formatted alerts.
    #[arg(long)]
    pub siem_log: Option<PathBuf>,

    /// Format for SIEM/Syslog alert output.
    #[arg(long, value_enum, default_value_t = SiemFormatArg::Ecs)]
    pub siem_format: SiemFormatArg,

    /// Optional Discord, Slack, or generic JSON webhook URL for real-time alert notifications.
    #[arg(long, env = "NETSPECTER_WEBHOOK_URL")]
    pub webhook_url: Option<String>,

    /// Number of watch cycles (`0` = run indefinitely until Ctrl+C).
    #[arg(short = 'n', long, default_value_t = 0)]
    pub iterations: u32,
}

#[derive(Debug, Args)]
pub struct SiemArgs {
    /// SIEM output format (`ecs`, `cef`, `ndjson`, `syslog`).
    #[arg(long = "siem-format", value_enum, default_value_t = SiemFormatArg::Ecs)]
    pub siem_format: SiemFormatArg,

    /// Optional output file path (prints to stdout if omitted).
    #[arg(short, long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct AuditTlsArgs {
    /// Target IPv4 or IPv6 address (subject to scope validation).
    pub ip: String,

    /// Target TLS port (default: 443).
    #[arg(short, long, default_value_t = 443)]
    pub port: u16,

    /// Optional SNI hostname to send in the ClientHello.
    #[arg(long)]
    pub sni: Option<String>,

    /// Timeout in milliseconds.
    #[arg(long, default_value_t = 1500)]
    pub timeout_ms: u64,
}

#[derive(Debug, Args)]
pub struct BaselineArgs {
    #[command(subcommand)]
    pub command: BaselineCommand,
}

#[derive(Debug, Subcommand)]
pub enum BaselineCommand {
    /// Save the current SQLite assets and services as an authorized JSON baseline snapshot.
    Save {
        /// Logical name for this baseline snapshot.
        #[arg(long, default_value = "default-baseline")]
        name: String,

        /// Destination JSON file path.
        #[arg(short, long, default_value = "baseline.json")]
        output: PathBuf,
    },

    /// Compare the current SQLite inventory against a saved baseline to detect drift.
    Diff {
        /// Path to the saved baseline JSON file.
        file: PathBuf,

        /// Persist all detected drift indicators as SecurityAlerts in SQLite.
        #[arg(long)]
        emit_alerts: bool,
    },
}

#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Filter audit log entries by action substring (e.g., `scan`, `discovery`, `baseline`).
    #[arg(long)]
    pub action: Option<String>,

    /// Maximum number of recent audit log entries to display.
    #[arg(short = 'n', long, default_value_t = 50)]
    pub limit: usize,
}

#[derive(Debug, Args)]
pub struct BenchArgs {
    /// Number of synthetic packets/operations per benchmark stage.
    #[arg(short = 'n', long, default_value_t = 10_000)]
    pub iterations: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AlertSeverityArg {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl From<AlertSeverityArg> for netspecter_detect::AlertSeverity {
    fn from(v: AlertSeverityArg) -> Self {
        match v {
            AlertSeverityArg::Informational => Self::Informational,
            AlertSeverityArg::Low => Self::Low,
            AlertSeverityArg::Medium => Self::Medium,
            AlertSeverityArg::High => Self::High,
            AlertSeverityArg::Critical => Self::Critical,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormatArg {
    Json,
    Csv,
    Markdown,
    Html,
    Dot,
}

impl From<ReportFormatArg> for netspecter_report::ReportExportFormat {
    fn from(v: ReportFormatArg) -> Self {
        match v {
            ReportFormatArg::Json => Self::Json,
            ReportFormatArg::Csv => Self::Csv,
            ReportFormatArg::Markdown => Self::Markdown,
            ReportFormatArg::Html => Self::Html,
            ReportFormatArg::Dot => Self::Dot,
        }
    }
}

#[derive(Debug, Args)]
pub struct AlertsArgs {
    /// Minimum severity to display (`informational`, `low`, `medium`, `high`, `critical`).
    #[arg(long, value_enum)]
    pub min_severity: Option<AlertSeverityArg>,

    /// Run detection rules against current SQLite inventory (and optional `--pcap`) before listing.
    #[arg(long)]
    pub evaluate: bool,

    /// Optional `.pcap`/`.pcapng` file to evaluate packet & flow detection rules against.
    #[arg(long)]
    pub pcap: Option<PathBuf>,

    /// Optional external TOML rules file overriding default detection thresholds.
    #[arg(long)]
    pub rules: Option<PathBuf>,

    /// Optional directory containing executable JSON-over-stdin/stdout detection plugins.
    #[arg(long)]
    pub plugin_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Report title.
    #[arg(long, default_value = "NetSpecter Network Intelligence Report")]
    pub title: String,

    /// Report export format (`json`, `csv`, `markdown`, `html`, `dot`).
    #[arg(long = "report-format", value_enum, default_value_t = ReportFormatArg::Markdown)]
    pub report_format: ReportFormatArg,

    /// Optional destination file path (prints to stdout if omitted).
    #[arg(short, long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct WifiArgs {
    #[command(subcommand)]
    pub command: WifiCommand,
}

#[derive(Debug, Subcommand)]
pub enum WifiCommand {
    /// Scan observable Wi-Fi access points (2.4/5/6 GHz) without altering interface state.
    Scan {
        /// Wireless interface name (auto-detected if omitted).
        #[arg(short, long)]
        interface: Option<String>,

        /// Read cached kernel scan results (`iw scan dump`) instead of triggering a new scan.
        #[arg(long)]
        cached: bool,
    },

    /// Analyze 2.4/5/6 GHz channel overlap and congestion from scanned or persisted APs.
    Channels {
        /// Optional wireless interface to scan live before analyzing (uses SQLite cache if omitted).
        #[arg(short, long)]
        interface: Option<String>,

        /// Use cached kernel scan results (`iw scan dump`).
        #[arg(long)]
        cached: bool,
    },

    /// List persisted Wi-Fi access points (or wireless adapter capabilities with `--adapters`).
    AccessPoints {
        /// Show local wireless adapters and monitor-mode / 6 GHz capabilities instead of APs.
        #[arg(long)]
        adapters: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TopologyLayerArg {
    Physical,
    Logical,
    Communication,
}

impl From<TopologyLayerArg> for netspecter_topology::TopologyLayer {
    fn from(v: TopologyLayerArg) -> Self {
        match v {
            TopologyLayerArg::Physical => Self::PhysicalTopology,
            TopologyLayerArg::Logical => Self::LogicalTopology,
            TopologyLayerArg::Communication => Self::ObservedCommunicationTopology,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TopologyExportFormat {
    Dot,
    Json,
}

#[derive(Debug, Args)]
pub struct TopologyArgs {
    #[command(subcommand)]
    pub command: TopologyCommand,
}

#[derive(Debug, Subcommand)]
pub enum TopologyCommand {
    /// Discover and persist network topology from local interfaces, routes, neighbors, and inventory.
    Discover,

    /// Display the persisted network topology nodes and edges.
    Show {
        /// Optional topology layer filter (`physical`, `logical`, `communication`).
        #[arg(long, value_enum)]
        layer: Option<TopologyLayerArg>,
    },

    /// Export the persisted network topology to Graphviz DOT or JSON.
    Export {
        /// Export format (`dot` or `json`).
        #[arg(long = "export-format", value_enum, default_value_t = TopologyExportFormat::Dot)]
        export_format: TopologyExportFormat,

        /// Optional topology layer filter (`physical`, `logical`, `communication`).
        #[arg(long, value_enum)]
        layer: Option<TopologyLayerArg>,

        /// Optional output file path (prints to stdout if omitted).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Run a scope-validated traceroute and merge intermediate hops into the topology graph.
    Traceroute {
        /// Target IPv4 or IPv6 address.
        ip: String,

        /// Maximum TTL hops (default: 15).
        #[arg(long, default_value_t = 15)]
        max_hops: u8,
    },
}

#[derive(Debug, Args)]
pub struct MonitorArgs {
    #[command(subcommand)]
    pub command: MonitorCommand,
}

#[derive(Debug, Subcommand)]
pub enum MonitorCommand {
    /// Continuous live monitoring of interface throughput, active sockets, and health summary.
    Live {
        /// Sampling interval in milliseconds.
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,

        /// Number of samples to print (defaults to 1 snapshot; use higher values for continuous polling).
        #[arg(short = 'n', long, default_value_t = 1)]
        iterations: u32,
    },

    /// Measure real-time RX/TX bandwidth (bytes/s and packets/s) per network interface.
    Bandwidth {
        /// Filter output to a specific interface name.
        #[arg(short, long)]
        interface: Option<String>,

        /// Sampling interval in milliseconds.
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,

        /// Number of sampling intervals.
        #[arg(short = 'n', long, default_value_t = 1)]
        iterations: u32,
    },

    /// Inspect live OS TCP/UDP connections and listening sockets.
    Connections {
        /// Filter by protocol (`tcp`, `tcp6`, `udp`, `udp6`).
        #[arg(long)]
        protocol: Option<String>,

        /// Filter by socket state (e.g., `ESTABLISHED`, `LISTEN`).
        #[arg(long)]
        state: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct CaptureArgs {
    /// List available libpcap capture devices and exit.
    #[arg(long)]
    pub list_devices: bool,

    /// Network interface to capture on (defaults to system default device).
    #[arg(short, long)]
    pub interface: Option<String>,

    /// BPF capture filter expression (e.g., `tcp port 443 or udp port 53`).
    #[arg(short = 'f', long)]
    pub filter: Option<String>,

    /// Maximum number of packets to capture before stopping.
    #[arg(short = 'c', long, default_value_t = 50)]
    pub count: u64,

    /// Maximum capture duration in seconds.
    #[arg(short = 'd', long)]
    pub duration: Option<u64>,

    /// Enable promiscuous mode on the interface.
    #[arg(long)]
    pub promisc: bool,

    /// Optional `.pcap` output file path to record captured packets.
    #[arg(short = 'w', long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct AnalyzeArgs {
    #[command(subcommand)]
    pub command: AnalyzeCommand,
}

#[derive(Debug, Subcommand)]
pub enum AnalyzeCommand {
    /// Decode and summarize packets from a `.pcap` or `.pcapng` file.
    Pcap {
        /// Path to the `.pcap` or `.pcapng` file.
        file: PathBuf,

        /// Optional BPF filter applied during replay.
        #[arg(short = 'f', long)]
        filter: Option<String>,

        /// Filter by source or destination IP address.
        #[arg(long)]
        ip: Option<String>,

        /// Filter by source or destination port.
        #[arg(long)]
        port: Option<u16>,

        /// Filter by protocol name (e.g., `dns`, `tls`, `http`, `tcp`, `arp`).
        #[arg(long)]
        protocol: Option<String>,

        /// Filter by TCP flag (e.g., `SYN`, `RST`).
        #[arg(long)]
        tcp_flag: Option<String>,

        /// Maximum number of matching packets to display.
        #[arg(long, default_value_t = 100)]
        limit: usize,

        /// Render full Packet Tree for each displayed packet.
        #[arg(long)]
        tree: bool,
    },

    /// Inspect a single packet from a PCAP/PCAPNG file with full layer tree, fields, and hex/ASCII dump.
    Packet {
        /// Path to the `.pcap` or `.pcapng` file.
        file: PathBuf,

        /// 1-based packet ID inside the capture file.
        #[arg(long, default_value_t = 1)]
        id: u64,

        /// Show hexadecimal + ASCII payload dump.
        #[arg(long)]
        hex: bool,
    },

    /// Reconstruct bidirectional TCP/UDP flows, Top Talkers/Protocols/Ports, and anomalies from a PCAP file.
    Flows {
        /// Path to the `.pcap` or `.pcapng` file.
        file: PathBuf,

        /// Optional BPF filter applied during replay.
        #[arg(short = 'f', long)]
        filter: Option<String>,

        /// Number of top talkers/protocols/ports to include in the analytics summary.
        #[arg(long, default_value_t = 10)]
        top: usize,
    },

    /// Reassemble and follow bidirectional TCP streams from a `.pcap` or `.pcapng` file.
    Stream {
        /// Path to the `.pcap` or `.pcapng` file.
        file: PathBuf,

        /// Optional BPF filter applied during replay.
        #[arg(short = 'f', long)]
        filter: Option<String>,

        /// Specific 0-based TCP stream index to display (displays all streams if omitted).
        #[arg(long)]
        stream_index: Option<usize>,

        /// Also render Hex/ASCII dump for each chunk.
        #[arg(long)]
        hex: bool,
    },

    /// Analyze DNS queries in a PCAP file (top domains and Shannon entropy anomaly detection).
    Dns {
        /// Path to the `.pcap` or `.pcapng` file.
        file: PathBuf,

        /// Number of top queried domains to display.
        #[arg(long, default_value_t = 15)]
        top: usize,
    },

    /// Detect periodic C2/beaconing traffic patterns in a PCAP file with MITRE ATT&CK mapping.
    Beacon {
        /// Path to the `.pcap` or `.pcapng` file.
        file: PathBuf,

        /// Optional BPF filter applied during replay.
        #[arg(short = 'f', long)]
        filter: Option<String>,

        /// Minimum number of distinct check-ins required to score periodicity.
        #[arg(long, default_value_t = 5)]
        min_observations: usize,

        /// Maximum allowed interval coefficient of variation (`stddev / mean`, e.g. `0.25`).
        #[arg(long, default_value_t = 0.25)]
        max_cv: f64,

        /// Persist detected beacon candidates as `NS-BEACON-001` SecurityAlerts in SQLite.
        #[arg(long)]
        emit_alerts: bool,
    },
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    #[command(subcommand)]
    pub command: ScanCommand,
}

/// Shared scan tuning flags.
#[derive(Debug, Args, Clone)]
pub struct ScanCommonOpts {
    /// Scan intensity profile (`conservative`, `standard`, `comprehensive`).
    #[arg(long, value_enum, default_value_t = ScanProfileArg::Standard)]
    pub profile: ScanProfileArg,

    /// Custom TCP port specification (e.g., `22,80,443,8000-8010`). Overrides profile TCP ports.
    #[arg(short, long)]
    pub ports: Option<String>,

    /// Include UDP discovery probes in addition to TCP Connect.
    #[arg(long)]
    pub udp: bool,

    /// Per-probe timeout in milliseconds (overrides profile default).
    #[arg(long)]
    pub timeout_ms: Option<u64>,

    /// Maximum concurrent probes (overrides profile default).
    #[arg(long)]
    pub concurrency: Option<usize>,

    /// Display all port states (including Closed/Filtered) in table output.
    #[arg(long)]
    pub all_states: bool,
}

#[derive(Debug, Subcommand)]
pub enum ScanCommand {
    /// Scan a single authorized host (ports + non-intrusive service & TLS inspection).
    Host {
        /// Target IPv4 or IPv6 address.
        ip: String,

        #[command(flatten)]
        opts: ScanCommonOpts,
    },

    /// Scan all usable hosts in an authorized CIDR subnet.
    Subnet {
        /// Target CIDR block (e.g., `192.168.1.0/28`).
        cidr: String,

        /// Required when running `--profile comprehensive` on subnets larger than 16 hosts.
        #[arg(long)]
        confirm_comprehensive: bool,

        #[command(flatten)]
        opts: ScanCommonOpts,
    },

    /// Perform fast port state detection on a target host without service fingerprinting.
    Ports {
        /// Target IPv4 or IPv6 address.
        ip: String,

        #[command(flatten)]
        opts: ScanCommonOpts,
    },

    /// Scan open ports and perform non-intrusive service banner, version, and TLS inspection.
    Services {
        /// Target IPv4 or IPv6 address.
        ip: String,

        #[command(flatten)]
        opts: ScanCommonOpts,
    },
}

#[derive(Debug, Args)]
pub struct DiscoveryArgs {
    #[command(subcommand)]
    pub command: DiscoveryCommand,
}

#[derive(Debug, Subcommand)]
pub enum DiscoveryCommand {
    /// Discover active hosts across all attached non-public local subnets.
    Local {
        /// Only display hosts confirmed active (still persists full inventory).
        #[arg(long)]
        active_only: bool,
    },

    /// Perform scope-validated host discovery on a specific CIDR block.
    Subnet {
        /// Target CIDR block (e.g., `192.168.1.0/24`).
        cidr: String,

        /// Only display hosts confirmed active (still persists full inventory).
        #[arg(long)]
        active_only: bool,
    },

    /// List discovered hosts stored in the SQLite inventory.
    Hosts {
        /// Filter inventory by network segment CIDR.
        #[arg(long)]
        segment: Option<String>,

        /// Show only hosts with `Active` status.
        #[arg(long)]
        active_only: bool,
    },

    /// Inspect local IPv4 and IPv6 routing tables and gateways.
    Routes,

    /// Inspect the OS ARP and IPv6 Neighbor Discovery tables.
    Neighbors,
}

#[derive(Debug, Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub command: ConfigCommand,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Write a default `netspecter.toml` configuration file.
    Init {
        /// Destination file path.
        #[arg(default_value = "netspecter.toml")]
        output: PathBuf,

        /// Overwrite existing file if present.
        #[arg(long)]
        force: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_phase1_cli_commands() {
        let cli = Cli::try_parse_from(["netspecter", "interfaces"]).unwrap();
        assert!(matches!(cli.command, Commands::Interfaces));

        let cli = Cli::try_parse_from([
            "netspecter",
            "--format",
            "json",
            "discovery",
            "subnet",
            "192.168.1.0/24",
            "--active-only",
        ])
        .unwrap();
        assert_eq!(cli.format, OutputFormat::Json);
        assert!(matches!(
            cli.command,
            Commands::Discovery(DiscoveryArgs {
                command: DiscoveryCommand::Subnet {
                    active_only: true,
                    ..
                }
            })
        ));
    }
}
