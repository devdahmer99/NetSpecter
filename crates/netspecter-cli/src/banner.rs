//! Kali-style ASCII/ANSI startup banner for NetSpecter CLI.

use std::io::IsTerminal;

/// Raw ASCII art logo for NetSpecter.
pub const ASCII_LOGO: &str = r#" _   _      _   ____                  _            
| \ | | ___| |_/ ___| _ __   ___  ___| |_ ___ _ __ 
|  \| |/ _ \ __\___ \| '_ \ / _ \/ __| __/ _ \ '__|
| |\  |  __/ |_ ___) | |_) |  __/ (__| ||  __/ |   
|_| \_|\___|\__|____/| .__/ \___|\___|\__\___|_|   
                     |_|                           "#;

/// Formats the NetSpecter banner with optional ANSI color styling.
#[must_use]
pub fn format_banner(color: bool) -> String {
    let version = env!("CARGO_PKG_VERSION");
    if color {
        format!(
            "\x1b[1;36m{ASCII_LOGO}\x1b[0m\n\
             \x1b[1;34m  [ NetSpecter v{version} :: Network Intelligence & Security Observability ]\x1b[0m\n\
             \x1b[2;37m  [ Authorized Labs & Infrastructure Only | Safe-by-Design | Rust ]\x1b[0m\n"
        )
    } else {
        format!(
            "{ASCII_LOGO}\n\
             \x20 [ NetSpecter v{version} :: Network Intelligence & Security Observability ]\n\
             \x20 [ Authorized Labs & Infrastructure Only | Safe-by-Design | Rust ]\n"
        )
    }
}

/// Prints the banner to stderr so stdout remains clean for piping (DOT/JSON/HTML/CSV).
pub fn print_banner() {
    let use_color = std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    eprintln!("{}", format_banner(use_color));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_plain_and_colored_banners() {
        let plain = format_banner(false);
        assert!(plain.contains("NetSpecter v"));
        assert!(!plain.contains("\x1b["));

        let colored = format_banner(true);
        assert!(colored.contains("\x1b[1;36m"));
    }
}
