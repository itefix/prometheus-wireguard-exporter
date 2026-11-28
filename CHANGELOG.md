# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.1.0] - 2026-11-28

### Added

- `peer_name` label on peer metrics. In Docker socket mode, wg-easy client names are read from the target container. `PEER_NAMES_FILE` maps public keys to names in every mode. Peers without a name get their short public key.

### Changed

- Because of the new label, Prometheus starts new peer time series after the upgrade.
- The Grafana dashboard shows peer names, and the handshake column shows the time since the latest handshake.

### Fixed

- Grafana dashboard: interfaces and peers of different instances are no longer merged into one table row.
- Grafana dashboard: handshake colors reflect the age of the handshake, and peers without a handshake show "Never" instead of a date in 1970.

## [2.0.0] - 2026-11-28

### Added

- Multi-arch container image (`linux/amd64`, `linux/arm64`) published to the GitHub Container Registry when a version tag is pushed.
- Compose files for WireGuard on the host, in another container through the Docker socket, and in another container through its network namespace.
- Weekly GitHub Actions workflow that removes untagged images older than 30 days.
- Example Prometheus configuration.

### Changed

- Rewritten in Go. The supported way to run the exporter is as a Docker container.
- Containers are queried through the Docker Engine API; the Docker CLI is no longer needed. TLS client certificates for the Docker daemon are not supported.
- `/metrics` returns HTTP 500 and `/health` returns HTTP 503 when WireGuard data cannot be collected.
- Settings are read from environment variables only. `MAX_CONNECTIONS` is no longer used.

### Removed

- The bash scripts, the configuration files and the systemd service.

### Fixed

- All samples of a metric are grouped under its `HELP` and `TYPE` lines.
- `wireguard_peer_allowed_ips_count` is `0` instead of `1` for a peer without allowed IPs.

## [1.0.0] - 2025-11-23

### Added

- Bash exporter for WireGuard interface and peer statistics, with Docker container support, a systemd service and a Grafana dashboard.

[2.1.0]: https://github.com/itefix/prometheus-wireguard-exporter/releases/tag/2.1.0
[2.0.0]: https://github.com/itefix/prometheus-wireguard-exporter/releases/tag/2.0.0
