//! # `netspecter-tui`
//!
//! Interactive 12-view Ratatui terminal interface for **NetSpecter** featuring
//! keyboard navigation, live bandwidth sparklines, search filtering, and real-time
//! refresh without blocking terminal input.

pub mod app;
pub mod ui;

pub use app::{run_tui, TuiState, TuiTab};
pub use ui::render_ui;
