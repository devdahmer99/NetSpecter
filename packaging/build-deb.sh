#!/usr/bin/env bash
set -euo pipefail

VERSION="$(grep -m1 '^version = ' Cargo.toml | sed 's/version = "\(.*\)"/\1/')"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
PKG_DIR="target/deb/netspecter_${VERSION}_${ARCH}"

echo "[*] Building NetSpecter release binary..."
cargo build --release

rm -rf "${PKG_DIR}"
mkdir -p "${PKG_DIR}/DEBIAN"
mkdir -p "${PKG_DIR}/usr/local/bin"
mkdir -p "${PKG_DIR}/etc/netspecter"
mkdir -p "${PKG_DIR}/usr/share/bash-completion/completions"
mkdir -p "${PKG_DIR}/usr/share/zsh/vendor-completions"
mkdir -p "${PKG_DIR}/usr/share/fish/vendor_completions.d"

install -m 0755 target/release/netspecter "${PKG_DIR}/usr/local/bin/netspecter"
install -m 0644 config/netspecter.example.toml "${PKG_DIR}/etc/netspecter/netspecter.toml"
install -m 0644 config/rules.example.toml "${PKG_DIR}/etc/netspecter/rules.toml"

./target/release/netspecter completions bash > "${PKG_DIR}/usr/share/bash-completion/completions/netspecter"
./target/release/netspecter completions zsh > "${PKG_DIR}/usr/share/zsh/vendor-completions/_netspecter"
./target/release/netspecter completions fish > "${PKG_DIR}/usr/share/fish/vendor_completions.d/netspecter.fish"

cat > "${PKG_DIR}/DEBIAN/control" <<EOF
Package: netspecter
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Depends: libpcap0.8 | libpcap0.8t64, iproute2, iputils-ping
Recommends: iw, traceroute
Maintainer: NetSpecter Engineering <netspecter@local>
Description: Professional Network Intelligence, Discovery, and Security Monitoring CLI/TUI/Web tool
 NetSpecter discovers, inventories, maps, analyzes, and monitors authorized
 internal networks on Linux with CLI, 12-view Ratatui TUI, and embedded Web UI.
EOF

dpkg-deb --build "${PKG_DIR}"
echo "[+] Built Debian package: ${PKG_DIR}.deb"
