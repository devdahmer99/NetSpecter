//! # `netspecter-detect`
//!
//! Configurable anomaly detection engine for **NetSpecter**.
//!
//! Generates evidence-backed [`SecurityAlert`] findings across severity levels
//! (`Informational`, `Low`, `Medium`, `High`, `Critical`) without classifying
//! observations as confirmed incidents without sufficient evidence.

pub mod baseline;
pub mod beacon;
pub mod engine;
pub mod mitre;
pub mod models;
pub mod plugins;
pub mod siem;
pub mod webhook;

pub use baseline::{
    BaselineDiff, BaselineHost, BaselineService, MacDrift, NetworkBaseline, ServiceVersionDrift,
};
pub use beacon::{detect_beacons, BeaconConfig, BeaconFinding};
pub use engine::{DetectionEngine, DetectionRulesConfig};
pub use mitre::{map_rule_to_mitre, summarize_mitre_coverage, MitreSummaryEntry, MitreTechnique};
pub use models::{AlertSeverity, SecurityAlert};
pub use plugins::{load_rules_from_toml, run_plugins_in_dir};
pub use siem::{export_alerts_siem, format_cef_line, format_syslog_rfc5424, SiemFormat};
pub use webhook::{build_webhook_payload, send_webhook_alerts};
