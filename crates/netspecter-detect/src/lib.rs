//! # `netspecter-detect`
//!
//! Configurable anomaly detection engine for **NetSpecter**.
//!
//! Generates evidence-backed [`SecurityAlert`] findings across severity levels
//! (`Informational`, `Low`, `Medium`, `High`, `Critical`) without classifying
//! observations as confirmed incidents without sufficient evidence.

pub mod engine;
pub mod models;

pub use engine::{DetectionEngine, DetectionRulesConfig};
pub use models::{AlertSeverity, SecurityAlert};
