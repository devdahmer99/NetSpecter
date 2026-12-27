//! # `netspecter-detect`
//!
//! Configurable anomaly detection engine for **NetSpecter**.
//!
//! Generates evidence-backed [`SecurityAlert`] findings across severity levels
//! (`Informational`, `Low`, `Medium`, `High`, `Critical`) without classifying
//! observations as confirmed incidents without sufficient evidence.

pub mod baseline;
pub mod engine;
pub mod models;

pub use baseline::{
    BaselineDiff, BaselineHost, BaselineService, MacDrift, NetworkBaseline, ServiceVersionDrift,
};
pub use engine::{DetectionEngine, DetectionRulesConfig};
pub use models::{AlertSeverity, SecurityAlert};
