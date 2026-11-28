![Grafana dashboard](grafana-dashboard-wireguard.png)

# Prometheus WireGuard Exporter

[![CI](https://github.com/itefix/prometheus-wireguard-exporter/actions/workflows/ci.yml/badge.svg)](https://github.com/itefix/prometheus-wireguard-exporter/actions/workflows/ci.yml)

A lightweight Prometheus exporter for WireGuard interface and peer statistics, written in Go. The supported way to run the exporter is as a Docker container. It monitors WireGuard on the Docker host or inside another container, such as [wg-easy](https://github.com/wg-easy/wg-easy).

## Features

- Interface status, listen port and peer count
- Per-peer connection status, latest handshake, transferred bytes, keepalive interval and allowed IP count
- Monitors all WireGuard interfaces or a selected one
- Readable peer names, taken from wg-easy or from a names file
- Three deployment modes: host, container through the Docker socket, container through its network namespace
- Small Alpine-based image with a single static binary and `wg`
- Includes an example Prometheus configuration and a Grafana dashboard

## Requirements

- Docker Engine on a Linux host
- WireGuard running on that host or in a container on it
- For container monitoring through the Docker socket, the `wg` command in the target container

## Published image

Tagged releases are built by GitHub Actions and published to the GitHub Container Registry for `linux/amd64` and `linux/arm64`:

```bash
docker pull ghcr.io/itefix/prometheus-wireguard-exporter:latest
```

To build the image from the repository instead:

```bash
docker build -t ghcr.io/itefix/prometheus-wireguard-exporter:latest .
```

## Run

Choose the mode that matches where WireGuard runs. Each mode has a `docker run` command and a Compose file. To build from source with Compose, add `--build`.

| WireGuard runs | Mode | Compose file | Access needed |
|---|---|---|---|
| On the Docker host | Host | [compose.host.yaml](compose.host.yaml) | Host network, `NET_ADMIN` |
| In a container | Docker socket | [compose.container.yaml](compose.container.yaml) | Docker socket |
| In a container | Network namespace | [compose.netns.yaml](compose.netns.yaml) | Target network namespace, `NET_ADMIN` |

### WireGuard on the Docker host

```bash
docker run -d \
  --name wireguard-exporter \
  --restart unless-stopped \
  --network host \
  --cap-drop ALL --cap-add NET_ADMIN \
  --read-only \
  ghcr.io/itefix/prometheus-wireguard-exporter:latest
```

or:

```bash
docker compose -f compose.host.yaml up -d
```

With the host network, the exporter listens on every host address. Set `LISTEN_ADDRESS` to restrict it, for example to the address Prometheus connects to.

### WireGuard in a container, through the Docker socket

The exporter runs `wg` in the target container through the Docker Engine API. Replace `wg-easy` with your container name:

```bash
docker run -d \
  --name wireguard-exporter \
  --restart unless-stopped \
  -p 9586:9586 \
  --cap-drop ALL \
  --read-only \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -e WIREGUARD_DOCKER_CONTAINER=wg-easy \
  ghcr.io/itefix/prometheus-wireguard-exporter:latest
```

or:

```bash
WIREGUARD_DOCKER_CONTAINER=wg-easy docker compose -f compose.container.yaml up -d
```

> **Security:** Access to the Docker socket is effectively root access to the host. Mounting it read-only does not restrict Docker API operations. Only run a trusted exporter image, or use the network namespace mode.

### WireGuard in a container, through its network namespace

The exporter joins the network namespace of the target container and reads the interfaces with its own `wg`. It does not need the Docker socket.

```bash
WIREGUARD_CONTAINER=wg-easy docker compose -f compose.netns.yaml up -d
```

The exporter shares the network of the target container, so it cannot publish ports itself:

- Prometheus on the same Docker network scrapes `wg-easy:9586`.
- To reach the exporter from elsewhere, publish port `9586` on the **target** container.

> **Restarts and updates:** The exporter stays attached to the network namespace it started in. After the target container restarts, the exporter reports no interfaces. After the target is recreated, for example by an update, it can keep reporting old data. `/health` returns `200 OK` in both cases. Recreate the exporter after either event:
>
> ```bash
> WIREGUARD_CONTAINER=wg-easy docker compose -f compose.netns.yaml up -d --force-recreate
> ```
>
> If the target is restarted or updated automatically, use the Docker socket mode, which follows the container by name.

### Check the exporter

```bash
docker logs wireguard-exporter
curl http://localhost:9586/metrics
```

In network namespace mode without a published port, use `docker exec wireguard-exporter wget -qO- http://127.0.0.1:9586/metrics`.

## Configuration

The exporter is configured with environment variables:

| Variable | Default | Description |
|---|---|---|
| `LISTEN_ADDRESS` | `0.0.0.0` | HTTP bind address inside the container |
| `LISTEN_PORT` | `9586` | HTTP port inside the container |
| `WIREGUARD_INTERFACE` | empty | Limit collection to one interface; empty collects all |
| `WIREGUARD_DOCKER_CONTAINER` | empty | Container to query through the Docker API; leave empty in the other modes |
| `DOCKER_HOST` | `unix:///var/run/docker.sock` | Docker Engine API endpoint: `unix://`, `tcp://`, `http://` or `https://` |
| `METRICS_PREFIX` | `wireguard` | Prefix of the metric names |
| `PEER_NAMES_FILE` | empty | File inside the container that maps public keys to names |
| `PEER_NAMES_FROM_CONTAINER` | `true` | In Docker socket mode, read client names from the WireGuard configuration in the target container |
| `TIMEOUT` | `30` | Collection timeout in seconds |

`compose.container.yaml` publishes `LISTEN_PORT` as the host port and keeps `9586` inside the container. `DOCKER_HOST` can point to a socket proxy that permits the `/version` request and creating, starting and inspecting exec instances. TLS client certificates are not supported.

## Peer names

Peer metrics carry a `peer_name` label. A peer without a known name gets its short public key.

**wg-easy, Docker socket mode:** names are read automatically. The exporter runs `grep` in the target container on `/etc/wireguard/<interface>.conf` and reads only the `# Client:` comments and `PublicKey` lines, never private or preshared keys. Set `PEER_NAMES_FROM_CONTAINER=false` to turn this off.

**Names file, every mode:** write one public key and name per line:

```text
# <public key> <name>
6Zr0mXoJ2p8aVbq3nN1cQmJk4tYw9sLd5eHf7gUiRkA= office-router
```

`wg show <interface> public-key` prints the public key of a host. Mount the directory that holds the file and point `PEER_NAMES_FILE` to it:

```bash
docker run -d \
  --name wireguard-exporter \
  --restart unless-stopped \
  --network host \
  --cap-drop ALL --cap-add NET_ADMIN \
  --read-only \
  -v "$PWD/names:/etc/wireguard-exporter:ro" \
  -e PEER_NAMES_FILE=/etc/wireguard-exporter/peer-names \
  ghcr.io/itefix/prometheus-wireguard-exporter:latest
```

Changes to the file apply at the next scrape. The exporter does not start if the file is missing or invalid. Mount the directory rather than the file, because editors that replace a file leave a single-file mount pointing to the old one. Names in the file take precedence over names from the container.

## Endpoints

| Path | Description |
|---|---|
| `/metrics` | Prometheus metrics; HTTP 500 if collection fails |
| `/health` | `200 OK` if WireGuard data can be collected, otherwise HTTP 503 |
| `/` | Landing page |

The endpoints have no authentication. Limit access to them with your network or firewall settings.

## Metrics

| Metric | Type | Description |
|---|---|---|
| `wireguard_version_info` | gauge | Version of the queried `wg` command, in the `version` label |
| `wireguard_interfaces_total` | gauge | Number of WireGuard interfaces |
| `wireguard_interface_up` | gauge | `1` if the interface exists, `0` if the selected interface is missing |
| `wireguard_interface_listen_port` | gauge | Listen port |
| `wireguard_interface_peers` | gauge | Number of configured peers |
| `wireguard_peer_connected` | gauge | `1` if the latest handshake is less than 180 seconds old |
| `wireguard_peer_latest_handshake_seconds` | gauge | UNIX timestamp of the latest handshake, `0` if none |
| `wireguard_peer_receive_bytes_total` | counter | Bytes received from the peer |
| `wireguard_peer_transmit_bytes_total` | counter | Bytes sent to the peer |
| `wireguard_peer_persistent_keepalive_interval` | gauge | Keepalive interval in seconds, `0` if off |
| `wireguard_peer_allowed_ips_count` | gauge | Number of allowed IP ranges |

Interface metrics have an `interface` label. Peer metrics have `interface`, `public_key` (first eight characters), `peer_name` and `endpoint` labels. Private and preshared keys are never exported.

## Prometheus configuration

```yaml
scrape_configs:
  - job_name: wireguard-exporter
    static_configs:
      - targets: ["localhost:9586"]
    scrape_interval: 30s
```

A complete example is available in [prometheus-config-example.yml](prometheus-config-example.yml). Useful queries:

```promql
# Connected peers
sum(wireguard_peer_connected)

# Traffic per peer in bytes per second
rate(wireguard_peer_receive_bytes_total[5m])
rate(wireguard_peer_transmit_bytes_total[5m])

# Seconds since the latest handshake
time() - (wireguard_peer_latest_handshake_seconds > 0)
```

## Grafana dashboard

Import [grafana-dashboard.json](grafana-dashboard.json) into Grafana and select your Prometheus datasource. It filters by instance and interface and shows interface status, handshake age and traffic per peer. Peer names require exporter 2.1.0 or later.

## Troubleshooting

- **`Operation not permitted`:** Host and network namespace modes need `NET_ADMIN`.
- **No interfaces in host mode:** Check that the exporter uses the host network and that `wg show` lists the interface on the host. Userspace implementations such as `wireguard-go` are not visible to the container.
- **`No such container`:** Check the name with `docker ps --format '{{.Names}}'`.
- **Socket permission denied:** Run the exporter as root (the image default). With rootless Docker or user namespace remapping, mount the socket your daemon actually uses and check its permissions.
- **No interfaces with wg-easy:** Interfaces created with AmneziaWG (`awg`) are not supported.
- **`operation not permitted` when the container starts:** Some installations, such as Docker from the Snap Store, cannot start containers with `no-new-privileges`. Remove that option if you added it.

## Upgrading from 1.x

Version 2.0.0 replaces the bash scripts and the systemd service with the container image. Stop and disable the old service first, because both use port `9586`:

```bash
sudo systemctl disable --now wireguard-exporter
```

Metric names are unchanged. See the [CHANGELOG](CHANGELOG.md) for other differences.

## Development

The exporter uses only the Go standard library. With Go 1.27 or later:

```bash
go test ./...
go vet ./...
docker build -t prometheus-wireguard-exporter:local .
```

The image build also runs the tests. GitHub Actions runs formatting checks, tests, vet and an image build for pushes to `main` and for pull requests.

## Versioning and releases

The project follows [Semantic Versioning](https://semver.org/) and keeps a [CHANGELOG](CHANGELOG.md). To release:

1. Add a new `## [X.Y.Z] - YYYY-MM-DD` section to `CHANGELOG.md` describing the changes, and add its link at the bottom.
2. Commit and push to `main`.
3. Tag and push: `git tag X.Y.Z && git push origin X.Y.Z`.

The tag push triggers [build-image.yml](.github/workflows/build-image.yml), which publishes `X.Y.Z`, `X.Y`, `X` and `latest`. [cleanup-images.yml](.github/workflows/cleanup-images.yml) runs weekly and can be started manually with an optional dry run.

## License

This project is licensed under the BSD 2-Clause License; see [LICENSE](LICENSE).
