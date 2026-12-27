//! Alert severity levels and structured [`SecurityAlert`] model.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Alert severity classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for AlertSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Informational => write!(f, "Informational"),
            Self::Low => write!(f, "Low"),
            Self::Medium => write!(f, "Medium"),
            Self::High => write!(f, "High"),
            Self::Critical => write!(f, "Critical"),
        }
    }
}

/// Structured anomaly alert emitted by [`crate::DetectionEngine`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub severity: AlertSeverity,
    pub source: Option<String>,
    pub destination: Option<String>,
    pub description: String,
    pub evidence: String,
    pub rule_id: String,
    /// Confidence score (`0.0..=1.0`).
    pub confidence: f32,
    pub recommended_investigation: String,
}

impl SecurityAlert {
    /// Constructs a new timestamped [`SecurityAlert`].
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        severity: AlertSeverity,
        source: Option<String>,
        destination: Option<String>,
        description: impl Into<String>,
        evidence: impl Into<String>,
        rule_id: impl Into<String>,
        confidence: f32,
        recommended_investigation: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            severity,
            source,
            destination,
            description: description.into(),
            evidence: evidence.into(),
            rule_id: rule_id.into(),
            confidence: confidence.clamp(0.0, 1.0),
            recommended_investigation: recommended_investigation.into(),
        }
    }
}
