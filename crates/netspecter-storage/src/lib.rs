//! # `netspecter-storage`
//!
//! SQLite persistence engine, versioned schema migrations, asset inventory change tracking,
//! audit logging, and configurable data retention for **NetSpecter**.

pub mod migrations;
pub mod repository;

pub use migrations::{apply_migrations, current_schema_version, LATEST_SCHEMA_VERSION};
pub use repository::{AssetUpsertOutcome, StorageEngine};
