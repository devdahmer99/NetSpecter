//! # `netspecter-report`
//!
//! Multi-format reporting engine exporting NetSpecter inventory, services, topology,
//! and anomaly alerts to **JSON**, **CSV**, **Markdown**, **HTML**, and **Graphviz DOT**.

pub mod exporter;
pub mod models;

pub use exporter::{render_report, ReportExportFormat};
pub use models::{ExecutiveSummary, NetSpecterReport, ReportedService};
