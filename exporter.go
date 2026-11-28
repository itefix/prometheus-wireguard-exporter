package main

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// connectedWindow is how recent a handshake must be for a peer to count as connected.
const connectedWindow = 180 * time.Second

type commandRunner interface {
	run(context.Context, ...string) (string, error)
}

type exporter struct {
	runner        commandRunner
	interfaceName string
	metricsPrefix string
	timeout       time.Duration
	now           func() time.Time
	names         *peerNames
}

type wireGuardInterface struct {
	name       string
	up         bool
	listenPort uint64
	peers      []wireGuardPeer
}

type wireGuardPeer struct {
	publicKey            string
	name                 string
	endpoint             string
	allowedIPsCount      int
	latestHandshake      int64
	receiveBytes         uint64
	transmitBytes        uint64
	keepaliveIntervalSec uint64
}

func newExporter(runner commandRunner, interfaceName, metricsPrefix string, timeout time.Duration) *exporter {
	return &exporter{
		runner:        runner,
		interfaceName: interfaceName,
		metricsPrefix: metricsPrefix,
		timeout:       timeout,
		now:           time.Now,
	}
}

func (e *exporter) collect(ctx context.Context) ([]wireGuardInterface, string, error) {
	versionOutput, err := e.runner.run(ctx, "--version")
	if err != nil {
		return nil, "", fmt.Errorf("run wg --version: %w", err)
	}
	versionFields := strings.Fields(versionOutput)
	version := "unknown"
	if len(versionFields) > 0 {
		version = versionFields[0]
		if len(versionFields) > 1 {
			version = versionFields[1]
		}
	}

	dump, err := e.runner.run(ctx, "show", "all", "dump")
	if err != nil {
		return nil, "", fmt.Errorf("run wg show all dump: %w", err)
	}
	interfaces, err := parseDump(dump)
	if err != nil {
		return nil, "", err
	}
	if e.interfaceName != "" {
		filtered := interfaces[:0]
		for _, iface := range interfaces {
			if iface.name == e.interfaceName {
				filtered = append(filtered, iface)
			}
		}
		if len(filtered) == 0 {
			filtered = append(filtered, wireGuardInterface{name: e.interfaceName})
		}
		interfaces = filtered
	}
	return interfaces, version, nil
}

func parseDump(dump string) ([]wireGuardInterface, error) {
	interfaces := make([]wireGuardInterface, 0)
	indexes := make(map[string]int)
	scanner := bufio.NewScanner(strings.NewReader(dump))
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) == 5 {
			port, err := strconv.ParseUint(fields[3], 10, 16)
			if err != nil {
				return nil, fmt.Errorf("invalid listen port on wg dump line %d: %w", lineNumber, err)
			}
			if _, exists := indexes[fields[0]]; exists {
				return nil, fmt.Errorf("duplicate interface %q on wg dump line %d", fields[0], lineNumber)
			}
			indexes[fields[0]] = len(interfaces)
			interfaces = append(interfaces, wireGuardInterface{name: fields[0], up: true, listenPort: port})
			continue
		}
		if len(fields) != 9 {
			return nil, fmt.Errorf("unexpected wg dump format on line %d: got %d fields", lineNumber, len(fields))
		}
		interfaceIndex, exists := indexes[fields[0]]
		if !exists {
			return nil, fmt.Errorf("peer appears before interface %q on wg dump line %d", fields[0], lineNumber)
		}
		handshake, err := strconv.ParseInt(fields[5], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid peer handshake on wg dump line %d: %w", lineNumber, err)
		}
		received, err := strconv.ParseUint(fields[6], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid received bytes on wg dump line %d: %w", lineNumber, err)
		}
		transmitted, err := strconv.ParseUint(fields[7], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid transmitted bytes on wg dump line %d: %w", lineNumber, err)
		}
		keepalive := uint64(0)
		if fields[8] != "off" {
			keepalive, err = strconv.ParseUint(fields[8], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("invalid keepalive interval on wg dump line %d: %w", lineNumber, err)
			}
		}
		allowedIPsCount := 0
		if fields[4] != "" && fields[4] != "(none)" {
			allowedIPsCount = len(strings.Split(fields[4], ","))
		}
		interfaces[interfaceIndex].peers = append(interfaces[interfaceIndex].peers, wireGuardPeer{
			publicKey:            fields[1],
			endpoint:             fields[3],
			allowedIPsCount:      allowedIPsCount,
			latestHandshake:      handshake,
			receiveBytes:         received,
			transmitBytes:        transmitted,
			keepaliveIntervalSec: keepalive,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read wg dump: %w", err)
	}
	return interfaces, nil
}

func (e *exporter) renderMetrics(interfaces []wireGuardInterface, version string) string {
	prefix := e.metricsPrefix
	if prefix != "" {
		prefix += "_"
	}
	var out strings.Builder
	header := func(name, help, metricType string) {
		fmt.Fprintf(&out, "# HELP %s%s %s\n# TYPE %s%s %s\n", prefix, name, help, prefix, name, metricType)
	}

	header("version_info", "WireGuard version information", "gauge")
	writeSample(&out, prefix+"version_info", []label{{"version", version}}, "1")
	header("interfaces_total", "Total number of WireGuard interfaces", "gauge")
	writeSample(&out, prefix+"interfaces_total", nil, strconv.Itoa(len(interfaces)))
	if len(interfaces) == 0 {
		return out.String()
	}

	// All samples of a metric family must follow its HELP and TYPE lines.
	for _, metric := range interfaceMetrics {
		header(metric.name, metric.help, "gauge")
		for _, iface := range interfaces {
			writeSample(&out, prefix+metric.name, []label{{"interface", iface.name}}, metric.value(iface))
		}
	}

	if !slices.ContainsFunc(interfaces, func(iface wireGuardInterface) bool { return len(iface.peers) > 0 }) {
		return out.String()
	}
	now := e.now()
	for _, metric := range peerMetrics {
		header(metric.name, metric.help, metric.metricType)
		for _, iface := range interfaces {
			for _, peer := range iface.peers {
				labels := []label{
					{"interface", iface.name},
					{"public_key", shortKey(peer.publicKey)},
					{"peer_name", peerName(peer)},
					{"endpoint", peer.endpoint},
				}
				writeSample(&out, prefix+metric.name, labels, metric.value(peer, now))
			}
		}
	}
	return out.String()
}

var interfaceMetrics = []struct {
	name, help string
	value      func(wireGuardInterface) string
}{
	{"interface_up", "WireGuard interface status (1=up, 0=down)",
		func(i wireGuardInterface) string { return boolValue(i.up) }},
	{"interface_listen_port", "WireGuard interface listen port",
		func(i wireGuardInterface) string { return strconv.FormatUint(i.listenPort, 10) }},
	{"interface_peers", "Number of peers configured on interface",
		func(i wireGuardInterface) string { return strconv.Itoa(len(i.peers)) }},
}

var peerMetrics = []struct {
	name, help, metricType string
	value                  func(wireGuardPeer, time.Time) string
}{
	{"peer_connected", "Peer connection status (1=connected, 0=disconnected)", "gauge",
		func(p wireGuardPeer, now time.Time) string {
			return boolValue(p.latestHandshake != 0 && now.Sub(time.Unix(p.latestHandshake, 0)) < connectedWindow)
		}},
	{"peer_latest_handshake_seconds", "UNIX timestamp of the last handshake", "gauge",
		func(p wireGuardPeer, _ time.Time) string { return strconv.FormatInt(p.latestHandshake, 10) }},
	{"peer_receive_bytes_total", "Total bytes received from peer", "counter",
		func(p wireGuardPeer, _ time.Time) string { return strconv.FormatUint(p.receiveBytes, 10) }},
	{"peer_transmit_bytes_total", "Total bytes transmitted to peer", "counter",
		func(p wireGuardPeer, _ time.Time) string { return strconv.FormatUint(p.transmitBytes, 10) }},
	{"peer_persistent_keepalive_interval", "Persistent keepalive interval in seconds", "gauge",
		func(p wireGuardPeer, _ time.Time) string { return strconv.FormatUint(p.keepaliveIntervalSec, 10) }},
	{"peer_allowed_ips_count", "Number of allowed IP ranges for peer", "gauge",
		func(p wireGuardPeer, _ time.Time) string { return strconv.Itoa(p.allowedIPsCount) }},
}

type label struct {
	name, value string
}

func boolValue(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// peerName is the readable name of a peer, or its short key if it has none.
func peerName(peer wireGuardPeer) string {
	if peer.name != "" {
		return peer.name
	}
	return shortKey(peer.publicKey)
}

// addPeerNames sets the names of the peers that are known by one of the sources.
func (e *exporter) addPeerNames(ctx context.Context, interfaces []wireGuardInterface) {
	if e.names == nil {
		return
	}
	names := e.names.resolve(ctx, interfaces)
	for _, iface := range interfaces {
		for i := range iface.peers {
			iface.peers[i].name = names[iface.peers[i].publicKey]
		}
	}
}

func shortKey(key string) string {
	if len(key) > 8 {
		return key[:8]
	}
	return key
}

func writeSample(out *strings.Builder, name string, labels []label, value string) {
	out.WriteString(name)
	if len(labels) > 0 {
		out.WriteByte('{')
		for i, l := range labels {
			if i > 0 {
				out.WriteByte(',')
			}
			out.WriteString(l.name)
			out.WriteString("=\"")
			out.WriteString(escapeLabelValue(l.value))
			out.WriteByte('"')
		}
		out.WriteByte('}')
	}
	out.WriteByte(' ')
	out.WriteString(value)
	out.WriteByte('\n')
}

func escapeLabelValue(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	return strings.ReplaceAll(value, `"`, `\"`)
}

func (e *exporter) serveMetrics(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), e.timeout)
	defer cancel()
	interfaces, version, err := e.collect(ctx)
	if err != nil {
		log.Printf("Metrics collection failed: %v", err)
		http.Error(w, "failed to collect WireGuard metrics: "+err.Error(), http.StatusInternalServerError)
		return
	}
	e.addPeerNames(ctx, interfaces)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(e.renderMetrics(interfaces, version)))
}

func (e *exporter) serveHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), e.timeout)
	defer cancel()
	if _, _, err := e.collect(ctx); err != nil {
		log.Printf("Health check failed: %v", err)
		http.Error(w, "WireGuard collection failed: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = fmt.Fprintln(w, "OK")
}
