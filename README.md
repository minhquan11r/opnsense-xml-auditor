# opnsense-xml-auditor

Zero-runtime-dependency Python CLI tool for auditing OPNsense `config.xml` backups against firewall, NAT, system, kernel sysctl, and proxy hardening checks.

## Features

- **Safe XML Parsing**: Rejects `<!DOCTYPE>` and `<!ENTITY>` declarations to block XXE and entity-expansion payloads, and validates the `<opnsense>` root schema.
- **Rule Engine**:
  - **System (`SYS-*`)**: SSH hardening (`permitrootlogin`, `passwordauth`, interface binding, WAN exposure), active default `root`/`admin` accounts, plaintext/empty password detection, and WebGUI HTTPS/CSRF/DNS-rebind checks.
  - **Firewall (`FW-*`)**: WAN allow-any rules (`CRITICAL`, downgraded to `LOW` for `icmp`/`ipv6-icmp`), VPN/WireGuard (`wg*`, `ovpn*`, `enc*`, `tailscale*`, and mapped `<interfaces><optX><if>`) allow-any or broad subnet/alias to destination `any` rules (`HIGH`), internal allow-any rules, exposed WAN management ports, missing WAN/VPN packet logging, and WAN bogon/RFC1918 blocking.
  - **NAT (`NAT-*`)**: Missing NAT DNS redirect on port 53 (`HIGH`), overly permissive inbound WAN NAT port forwards, and disabled outbound NAT detection.
  - **Sysctl (`SYSCTL-*`)**: Non-default `net.isr.dispatch` (`deferred`) checks, insecure kernel tunable overrides (`<value>default</value>` is treated as default rather than insecure), and baseline FreeBSD security sysctl pinning checks.
  - **Services (`SVC-*`)**: OPNsense Squid Web Proxy status and hardening (WAN open-proxy exposure, missing authentication, missing access logging, and optional `--require-proxy` policy).
- **Audit Profiles (`--profile`)**: Choose between `strict` (default) and `homelab-double-nat` for homelab firewalls deployed behind an upstream RFC1918 ISP router.
- **Output Formats**: `text`, `json`, `markdown`, and `sarif` (SARIF 2.1.0 for GitHub Code Scanning / CI).
- **CI/CD Ready**: Configurable `--fail-on` severity threshold, `--min-severity`, `--ignore RULE_ID`, stdin (`-`) support, and deterministic exit codes (`0` pass, `1` findings >= threshold, `2` parse/IO error).

## Installation

```bash
# Install isolated CLI with pipx
pipx install opnsense-xml-auditor

# Or install with pip
pip install opnsense-xml-auditor

# Local development install
pip install -e ".[dev]"
```

## Usage

```bash
# Audit a config.xml file with the default strict profile
opnsense-xml-auditor /path/to/config.xml

# Audit a double-NAT homelab firewall behind an upstream ISP router
opnsense-xml-auditor /path/to/config.xml --profile homelab-double-nat

# Output JSON, Markdown, or SARIF
opnsense-xml-auditor config.xml --format json
opnsense-xml-auditor config.xml --format markdown -o audit_report.md
opnsense-xml-auditor config.xml --format sarif -o results.sarif

# Customize CI failure threshold and ignore specific rules
opnsense-xml-auditor config.xml --fail-on critical --ignore SYSCTL-003

# List all built-in rules
opnsense-xml-auditor --list-rules
```

## Audit Profiles (`--profile`)

- `strict` *(default)*: Full hardening baseline for edge/production OPNsense deployments.
- `homelab-double-nat`: Tuned for OPNsense firewalls sitting behind an upstream RFC1918 router without weakening core security controls:
  - Downgrades `FW-006` (WAN `blockpriv`/`blockbogons`) to `INFO` (0 score penalty).
  - Downgrades `SYS-003` (active default `root`/`admin` account) to `LOW`.
  - Exempts default outbound internet allow-any rules on `lan` from `FW-003` penalties (other internal/VLAN interfaces remain enforced).
  - Caps total score deduction from `SYSCTL-003` at 5 points.
  - Preserves `HIGH`/`CRITICAL` enforcement for `FW-002` (VPN `optX`/`wgX`), `NAT-001` (missing DNS port 53 redirect), `SYS-001` (unhardened SSH), and WAN exposure rules (`FW-001`, `SYS-002`, `NAT-002`, `SVC-002`).

## Running Tests

```bash
pytest
```
