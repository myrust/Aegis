# Aegis

<p align="center">
  <a href="README.md">繁體中文</a> | <strong>English</strong>
</p>

<p align="center">
  Security Gateway integrating <strong>AdGuard Home</strong>, <strong>sing-box</strong>, and an <strong>nftables Firewall</strong>
</p>

---

Aegis is built on top of [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome), integrating the `sing-box` proxy core and `nftables` firewall management into a unified Web UI (embedded in a single binary) with a ready-to-use `systemd` service unit.

## Key Features

- **DNS Filtering & Ad Blocking (AdGuard Home)**: Retains AdGuard Home's DNS filtering, query log, statistics dashboard, client management, and encrypted DNS features.
- **sing-box Management (`internal/singbox`)**:
  - Dynamic `sing-box` JSON config generation and process lifecycle management (start / stop / restart / status)
  - Rule-set (`.srs`) subscription syncing
  - Cloudflare WARP config generation and connectivity checks
  - `sing-box` core update checking and upgrades
  - Outbound traffic statistics
- **nftables Firewall (`internal/firewall`)**:
  - Configurable rate limiting, ICMP flood protection, and private-network blocking rules
  - Rule validation, rendering, and one-click apply / remove
- **Modern Web UI (`client/`)**:
  - Includes Overview, Dashboard, Protection Engine, sing-box, and Firewall settings views
  - Light and dark theme support
  - Frontend static assets are embedded into the Go binary via `go:embed`

## Project Structure

```text
.
├── client/                  # React / TypeScript frontend (embedded into the binary)
├── internal/
│   ├── firewall/            # nftables firewall config and management
│   ├── singbox/             # sing-box config, rule sync, WARP, updater, and stats
│   └── home/                # HTTP control API (incl. control_singbox.go, control_firewall.go)
├── scripts/
│   └── tproxy-incus.sh      # Helper script for TProxy / Incus setups
├── systemd/
│   └── aegis.service        # systemd service unit
└── Makefile                 # Build, test, and lint targets
```

## Build from Source

### Prerequisites

- Go (see [go.mod](go.mod) for the required version)
- Node.js and npm

### Build Commands

```bash
# Install dependencies and build (frontend + Go backend)
make build

# Quick build (skip dependency installation)
make quick-build

# Build individually
make js-build
make go-build
```

## systemd Deployment

A default systemd unit file is provided at [systemd/aegis.service](systemd/aegis.service).

```bash
# 1. Create the directory and install the binary
sudo mkdir -p /opt/aegis
sudo cp dist/aegis /opt/aegis/aegis
sudo chmod +x /opt/aegis/aegis

# 2. Install and enable the systemd service
sudo cp systemd/aegis.service /etc/systemd/system/aegis.service
sudo systemctl daemon-reload
sudo systemctl enable --now aegis

# 3. Check service status and logs
sudo systemctl status aegis
sudo journalctl -u aegis -f
```

Default unit settings (`systemd/aegis.service`):
- Working directory and config: `/opt/aegis`, `/opt/aegis/AdGuardHome.yaml`
- Web UI listen address: `--web-addr 0.0.0.0:8080`
- First-run install wizard port: `ADGUARD_HOME_DEFAULT_WEB_PORT=8080`
- Runs as `root` (requires `CAP_NET_ADMIN` for the TUN device and `nftables`)

## Control API Overview

In addition to the standard AdGuard Home API, Aegis adds the following endpoints:

### sing-box API

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/control/singbox/status` | Get sing-box runtime status |
| `GET` | `/control/singbox/config` | Get sing-box configuration |
| `POST` | `/control/singbox/config/update` | Update sing-box configuration |
| `POST` | `/control/singbox/start` | Start sing-box |
| `POST` | `/control/singbox/stop` | Stop sing-box |
| `POST` | `/control/singbox/restart` | Restart sing-box |
| `POST` | `/control/singbox/update/check` | Check for core updates |
| `POST` | `/control/singbox/update/perform` | Perform core update |
| `POST` | `/control/singbox/sync_rules` | Sync rule-set subscriptions |
| `POST` | `/control/singbox/warp/generate` | Generate WARP config |
| `POST` | `/control/singbox/warp/check` | Check WARP status |

### Firewall API

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/control/firewall/status` | Get firewall status |
| `GET` | `/control/firewall/config` | Get firewall configuration |
| `POST` | `/control/firewall/config/update` | Update firewall configuration |
| `POST` | `/control/firewall/apply` | Apply firewall rules |
| `POST` | `/control/firewall/remove` | Remove firewall rules |

## Testing & Linting

```bash
make test       # Run frontend and Go tests
make go-test    # Run Go tests (with race detector)
make js-test    # Run frontend tests
make lint       # Run frontend and Go linters
```

## License & Acknowledgments

This project is modified from [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome) and follows its original license. See [LICENSE.txt](LICENSE.txt) for details.
