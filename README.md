# NetSpecter

```text
 _   _      _   ____                  _            
| \ | | ___| |_/ ___| _ __   ___  ___| |_ ___ _ __ 
|  \| |/ _ \ __\___ \| '_ \ / _ \/ __| __/ _ \ '__|
| |\  |  __/ |_ ___) | |_) |  __/ (__| ||  __/ |   
|_| \_|\___|\__|____/| .__/ \___|\___|\__\___|_|   
                     |_|                           
```

Ferramenta profissional de **Network Intelligence, Descoberta, Análise de Protocolos, Monitoramento e Observabilidade de Segurança** escrita em **Rust** para Linux (**Kali Linux**, **Debian**, **Ubuntu** e **Parrot OS**), com **CLI**, **TUI interativa (12 views)** e **Interface Web embarcada**.

> **Uso Autorizado:** Desenvolvido exclusivamente para laboratórios, VPS e ambientes de infraestrutura autorizados. Alvos públicos são bloqueados por padrão.

---

## Arquitetura do Workspace (14 Crates)

| Crate | Responsabilidade |
|---|---|
| `crates/netspecter-core` | Modelos de domínio (`NetworkAsset`, `NetworkInterface`, `RouteEntry`, `NeighborEntry`, `PortScanResult`, `ServiceFingerprint`, `TlsCertificateInfo`, `AuditEvent`), aritmética CIDR IPv4/IPv6, consulta de fabricantes OUI, configuração TOML e validação explícita de escopo. |
| `crates/netspecter-discovery` | Descoberta de interfaces Linux (`getifaddrs` + `/sys/class/net`), tabelas de rotas e gateways IPv4/IPv6 (`/proc/net/route`, `/proc/net/ipv6_route`), cache ARP/NDP (`/proc/net/arp`, `ip -6 neigh`) e descoberta assíncrona de hosts com rate limiting e DNS reverso (`getnameinfo`). |
| `crates/netspecter-scanner` | Varredura de portas TCP Connect e UDP com escopo validado, perfis (`Conservative`, `Standard`, `Comprehensive` com confirmação explícita para redes amplas), fingerprinting não intrusivo de serviços/banners e inspeção de certificados TLS X.509 em Rust puro (`x509-parser`). |
| `crates/netspecter-protocol` | Dissectors L2–L7 resilientes a pacotes truncados/malformados (Ethernet II, VLAN 802.1Q, ARP, Wi-Fi 802.11, IPv4, IPv6, ICMP, ICMPv6, TCP, UDP, DNS, DHCP, HTTP, TLS ClientHello/SNI/ALPN/TLS 1.3/JA3/JA4, SSH, FTP, SMTP, SMB, SNMP, NTP, MQTT, QUIC, Modbus), Packet Tree, dump Hex/ASCII, reconstrução de streams TCP, auditoria DNS por entropia de Shannon e suporte a `SSLKEYLOGFILE` autorizado. |
| `crates/netspecter-capture` | Engine de captura baseada em `libpcap` (`LiveCaptureProvider` e `PcapFileProvider` para PCAP/PCAPNG) com filtros BPF, estatísticas de drop, gravação `.pcap` e pipeline assíncrono não-bloqueante. |
| `crates/netspecter-flow` | Rastreamento bidirecional de fluxos TCP/UDP, Top Talkers/Protocols/Ports, detecção de anomalias TCP (retransmissões, fora de ordem, resets, conexões longas e volume) e monitoramento em tempo real de banda (`/proc/net/dev`) e sockets ativos (`/proc/net/{tcp,udp}`). |
| `crates/netspecter-topology` | Construtor de grafos distinguindo `PhysicalTopology`, `LogicalTopology` e `ObservedCommunicationTopology` com escore de confiança, descoberta de caminho por Traceroute e exportação **Graphviz DOT** e **JSON**. |
| `crates/netspecter-wifi` | Inteligência Wi-Fi em Linux: detecção de adaptadores e capacidades (*monitor mode* e 6 GHz sem desconectar a interface ativa), parser de `iw scan`, mapeamento de canais 2.4/5/6 GHz, detecção de sobreposição e congestionamento. |
| `crates/netspecter-detect` | Engine de detecção com regras configuráveis (embutidas ou via TOML externo), mapeamento **MITRE ATT&CK®**, detector estatístico de **Beaconing periódico**, **Baseline & Drift**, sistema de plugins (JSON via stdin/stdout), **Webhooks** (Discord/Slack/JSON) e exportação **SIEM** (`ECS` com `threat.technique.*`, `CEF`, `NDJSON`, `Syslog RFC 5424`). |
| `crates/netspecter-report` | Geração de relatórios estruturados em **JSON**, **CSV**, **Markdown**, **HTML** e **DOT**. |
| `crates/netspecter-storage` | Persistência em SQLite (`rusqlite` embutido, modo WAL, foreign keys), migrations versionadas, histórico de mudanças (`network_events`), trilha de auditoria (`audit_logs`) e retenção configurável. |
| `crates/netspecter-tui` | Interface interativa em terminal com **Ratatui** contendo **12 views**, busca ao vivo e gráfico sparkline de banda. |
| `crates/netspecter-web` | Servidor **Axum** com REST API (`/api/*`, `/api/mitre`), WebSocket ao vivo (`/ws/live`), métricas **Prometheus** (`/metrics`), autenticação opcional via `Bearer` token e Dashboard Web dark-mode 100% offline com **grafo SVG interativo de topologia** e painel **MITRE ATT&CK®**. |
| `crates/netspecter-cli` | Binário `netspecter` com banner ASCII estilo Kali (`--no-banner`), diagnóstico `doctor`, atualização OUI IEEE (`oui update`), saída `table`/`json`, autocompletar nativo e benchmarks integrados. |

---

## Dependências Nativas (Kali / Debian / Ubuntu / Parrot OS)

```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libpcap-dev iproute2 iputils-ping iw traceroute
```

Para permitir captura de pacotes ao vivo sem rodar como `root`:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip ./target/release/netspecter
```

---

## Compilação, Testes, `.deb`, Docker e Stack Grafana

```bash
# Verificações de qualidade e testes
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test

# Compilar binário otimizado
cargo build --release

# Gerar pacote .deb instalável (Kali / Debian / Ubuntu / Parrot)
bash packaging/build-deb.sh
sudo dpkg -i target/deb/netspecter_0.2.0_amd64.deb

# Subir apenas o NetSpecter Web + Prometheus /metrics via Docker
docker compose up -d --build

# Subir stack completa de observabilidade (NetSpecter + Prometheus + Grafana pré-provisionado)
docker compose -f deploy/docker-compose.observability.yml up -d --build
```

- **NetSpecter Web Dashboard & API:** `http://localhost:8080`
- **Métricas Prometheus:** `http://localhost:8080/metrics` ([`deploy/prometheus.yml.example`](deploy/prometheus.yml.example))
- **Grafana pré-provisionado:** `http://localhost:3000` (`admin` / `admin`) com dashboard pronto em [`deploy/grafana/dashboards/netspecter-overview.json`](deploy/grafana/dashboards/netspecter-overview.json)
- **VPS com HTTPS automático:** [`deploy/Caddyfile.example`](deploy/Caddyfile.example) e [`deploy/netspecter.service`](deploy/netspecter.service)

---

## Referência de Comandos CLI

```bash
# Autodiagnóstico do ambiente e atualização da base IEEE OUI
netspecter doctor
netspecter oui update -o oui.txt

# Interfaces locais e cálculo de CIDR
netspecter interfaces
netspecter cidr 192.168.1.0/24

# Descoberta de rede e inventário
netspecter discovery local
netspecter discovery subnet 192.168.1.0/24
netspecter discovery hosts --active-only
netspecter discovery routes
netspecter discovery neighbors

# Scanner de portas, serviços e certificados TLS (com escopo validado)
netspecter scan host 192.168.1.1 --profile standard
netspecter scan subnet 192.168.1.0/28 --profile conservative
netspecter scan ports 192.168.1.1 --ports 22,80,443,8080 --udp
netspecter scan services 192.168.1.1
netspecter audit-tls 192.168.1.1 --port 443

# Captura ao vivo e análise offline de PCAP/PCAPNG (incluindo Beaconing Purple Team)
netspecter capture --list-devices
netspecter capture -i eth0 -f "tcp port 443 or udp port 53" -c 100 -w lab.pcap
netspecter analyze pcap lab.pcap --protocol tls --tree
netspecter analyze packet lab.pcap --id 1 --hex
netspecter analyze stream lab.pcap --stream-index 0 --hex
netspecter analyze flows lab.pcap --top 10
netspecter analyze dns lab.pcap --top 15
netspecter analyze beacon lab.pcap --min-observations 5 --max-cv 0.25 --emit-alerts

# Monitoramento em tempo real
netspecter monitor live --interval-ms 1000 -n 10
netspecter monitor bandwidth -i eth0
netspecter monitor connections --state ESTABLISHED

# Topologia e Traceroute
netspecter topology discover
netspecter topology traceroute 192.168.1.1 --max-hops 15
netspecter topology show --layer logical
netspecter topology export --export-format dot -o topology.dot

# Inteligência Wi-Fi
netspecter wifi access-points --adapters
netspecter wifi scan --cached
netspecter wifi channels

# Detecção de anomalias, Baseline Drift, Watch Mode (SIEM + Webhooks) e Relatórios
netspecter alerts --evaluate --rules config/rules.example.toml --plugin-dir ~/.config/netspecter/plugins
netspecter baseline save --name prod-lab -o baseline.json
netspecter baseline diff baseline.json --emit-alerts
netspecter siem --siem-format ecs -o alerts.ecs.ndjson
netspecter siem --siem-format cef
netspecter siem --siem-format syslog
netspecter watch --interval-secs 60 --baseline baseline.json --siem-log watch.ecs.ndjson --webhook-url "https://discord.com/api/webhooks/..."
netspecter report --report-format html -o relatorio.html
netspecter report --report-format markdown -o relatorio.md

# Auditoria, Benchmarks e Autocompletar
netspecter audit --limit 25
netspecter bench --iterations 10000
netspecter completions bash > ~/.local/share/bash-completion/completions/netspecter

# TUI interativa (12 abas) e Dashboard Web (+ /ws/live e /metrics)
netspecter tui
netspecter web --bind 127.0.0.1:8080
netspecter web --bind 0.0.0.0:8080 --api-token "troque-por-um-token-forte"
```

> Use `--format json` em qualquer comando para integração com scripts/pipelines, ou `--no-banner` para omitir o banner ASCII.

---

## Atalhos da TUI (`netspecter tui`)

* `Tab` / `Shift+Tab`, `l` / `h` ou `1`–`9`, `0`, `-`, `=`: alternar entre as 12 views
* `j` / `k` ou `↓` / `↑`: navegar nas linhas da tabela
* `/`: filtro de busca interativo (`Enter`/`Esc` para aplicar)
* `r`: atualizar telemetria do SO e inventário SQLite manualmente
* `q` ou `Ctrl+C`: encerrar restaurando o terminal

---

## Segurança por Design

* **Bloqueio de alvos públicos por padrão** (`scope.allow_public_targets = false`), restringindo operações a faixas privadas/locais (RFC 1918, RFC 6598, loopback, link-local e IPv6 ULA).
* **Confirmação obrigatória** (`--confirm-comprehensive`) para varreduras amplas (`> 16` hosts) no perfil `Comprehensive`.
* **Sem operações ofensivas ou destrutivas:** sem SYN stealth raw, sem MITM automático, sem ataques de desautenticação Wi-Fi e sem coleta de credenciais de terceiros.
* **Privacidade de captura:** payloads brutos não são armazenados no SQLite por padrão (`storage.store_packet_payloads = false`).
* **Trilha de auditoria:** todas as operações ativas são registradas na tabela `audit_logs` e consultáveis via `netspecter audit`.
