//! Explicit, typed error definitions for NetSpecter.

use std::net::IpAddr;
use thiserror::Error;

/// Unified result alias used across NetSpecter crates.
pub type Result<T> = std::result::Result<T, NetSpecterError>;

/// Top-level error enum representing all recoverable failures in NetSpecter.
#[derive(Debug, Error)]
pub enum NetSpecterError {
    /// Invalid CIDR string or prefix length.
    #[error("invalid CIDR '{input}': {reason}")]
    InvalidCidr { input: String, reason: String },

    /// Invalid IP address string.
    #[error("invalid IP address '{0}'")]
    InvalidIp(String),

    /// Invalid MAC address format.
    #[error("invalid MAC address '{0}'")]
    InvalidMac(String),

    /// Target IP or subnet is outside the authorized scope.
    #[error("target '{target}' is outside authorized scope: {reason}")]
    ScopeViolation { target: String, reason: String },

    /// Target subnet exceeds the configured host enumeration limit.
    #[error("subnet '{cidr}' has {host_count} hosts, exceeding maximum allowed limit of {limit}")]
    SubnetTooLarge {
        cidr: String,
        host_count: u128,
        limit: usize,
    },

    /// Configuration loading or parsing failure.
    #[error("configuration error: {0}")]
    Config(String),

    /// Network interface or OS discovery failure.
    #[error("discovery error: {0}")]
    Discovery(String),

    /// Insufficient privileges for a requested operation.
    #[error("permission denied for {operation}: {hint}")]
    PermissionDenied { operation: String, hint: String },

    /// Database / storage layer failure.
    #[error("storage error: {0}")]
    Storage(String),

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Serialization / deserialization error.
    #[error("serialization error: {0}")]
    Serialization(String),

    /// Generic target validation error.
    #[error("invalid target IP '{0}'")]
    InvalidTargetIp(IpAddr),

    /// Invalid port specification (e.g., `80,443,8000-8010`).
    #[error("invalid port specification '{0}'")]
    InvalidPortSpec(String),

    /// Wide comprehensive scan requires explicit user confirmation.
    #[error("confirmation required: {0}")]
    ConfirmationRequired(String),
}
