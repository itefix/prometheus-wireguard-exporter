package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeRunner struct {
	version string
	dump    string
	err     error
}

func (f fakeRunner) run(_ context.Context, args ...string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	if len(args) == 1 && args[0] == "--version" {
		return f.version, nil
	}
	return f.dump, nil
}

func TestCollectAndRenderMetrics(t *testing.T) {
	fixture := "wg0\t(private)\t(public)\t51820\toff\n" +
		"wg0\tabcdefgh12345678\t(preshared)\t(none)\t10.0.0.2/32,fd00::2/128\t1700000000\t42\t84\t25\n"
	runner := fakeRunner{version: "wireguard-tools v1.0.20210914 (https://git.zx2c4.com/wireguard-tools/)", dump: fixture}
	exporter := newExporter(runner, "", "wireguard", time.Second)
	exporter.now = func() time.Time { return time.Unix(1700000010, 0) }
	interfaces, version, err := exporter.collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(interfaces) != 1 || len(interfaces[0].peers) != 1 {
		t.Fatalf("unexpected parsed interfaces: %#v", interfaces)
	}
	metrics := exporter.renderMetrics(interfaces, version)
	for _, expected := range []string{
		`wireguard_version_info{version="v1.0.20210914"} 1`,
		`wireguard_interfaces_total 1`,
		`wireguard_interface_up{interface="wg0"} 1`,
		`wireguard_peer_connected{interface="wg0",public_key="abcdefgh",peer_name="abcdefgh",endpoint="(none)"} 1`,
		`wireguard_peer_receive_bytes_total{interface="wg0",public_key="abcdefgh",peer_name="abcdefgh",endpoint="(none)"} 42`,
		`wireguard_peer_allowed_ips_count{interface="wg0",public_key="abcdefgh",peer_name="abcdefgh",endpoint="(none)"} 2`,
	} {
		if !strings.Contains(metrics, expected) {
			t.Errorf("metrics do not include %q", expected)
		}
	}
}

func TestParseDumpRejectsMalformedPeer(t *testing.T) {
	_, err := parseDump("wg0\t(private)\t(public)\t51820\toff\nwg0\tpeer\t(preshared)\t(none)\t10.0.0.2/32\tbad\t0\t0\toff\n")
	if err == nil {
		t.Fatal("expected malformed handshake timestamp to fail")
	}
}

func TestParseDumpPreservesEmptyAllowedIPs(t *testing.T) {
	dump := "wg0\t(private)\t(public)\t51820\toff\n" +
		"wg0\tabcdefgh12345678\t(preshared)\t(none)\t\t0\t0\t0\toff\n"
	interfaces, err := parseDump(dump)
	if err != nil {
		t.Fatal(err)
	}
	if got := interfaces[0].peers[0].allowedIPsCount; got != 0 {
		t.Fatalf("expected no allowed IPs, got %d", got)
	}
}

func TestCollectAddsMissingSelectedInterface(t *testing.T) {
	runner := fakeRunner{version: "wg version", dump: ""}
	exporter := newExporter(runner, "wg-missing", "wireguard", time.Second)
	interfaces, _, err := exporter.collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	metrics := exporter.renderMetrics(interfaces, "version")
	if !strings.Contains(metrics, `wireguard_interface_up{interface="wg-missing"} 0`) {
		t.Fatalf("missing interface should be reported down: %s", metrics)
	}
}

func TestMetricsEndpointReturnsCollectionFailures(t *testing.T) {
	exporter := newExporter(fakeRunner{err: errors.New("wg unavailable")}, "", "wireguard", time.Second)
	recorder := httptest.NewRecorder()
	exporter.serveMetrics(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("expected HTTP 500, got %d", recorder.Code)
	}
	if !strings.Contains(recorder.Body.String(), "wg unavailable") {
		t.Fatalf("expected collection error in response, got %q", recorder.Body.String())
	}
}

func TestEscapeLabelValue(t *testing.T) {
	got := escapeLabelValue("quote\" slash\\ newline\n")
	if got != `quote\" slash\\ newline\n` {
		t.Fatalf("unexpected escaped label: %q", got)
	}
}

func TestDockerRunnerUsesEngineExecAPI(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/version":
			_, _ = fmt.Fprint(w, `{"ApiVersion":"1.47"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1.47/containers/wg-easy/exec":
			var request struct {
				Cmd []string `json:"Cmd"`
				Tty bool     `json:"Tty"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode exec request: %v", err)
			}
			if strings.Join(request.Cmd, " ") != "wg show all dump" || request.Tty {
				t.Errorf("unexpected exec request: %#v", request)
			}
			_, _ = fmt.Fprint(w, `{"Id":"exec-id"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1.47/exec/exec-id/start":
			_, _ = fmt.Fprint(w, frame(2, "a warning\n")+frame(1, "wg0\t(private)\t(public)\t51820\toff\n"))
		case r.Method == http.MethodGet && r.URL.Path == "/v1.47/exec/exec-id/json":
			_, _ = fmt.Fprint(w, `{"Running":false,"ExitCode":0}`)
		default:
			t.Errorf("unexpected Docker API request: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	runner, err := newDockerRunner(server.URL, "wg-easy")
	if err != nil {
		t.Fatal(err)
	}
	output, err := runner.run(context.Background(), "show", "all", "dump")
	if err != nil {
		t.Fatal(err)
	}
	if output != "wg0\t(private)\t(public)\t51820\toff\n" {
		t.Fatalf("unexpected Docker exec output: %q", output)
	}
}

func TestSamplesAreGroupedByMetricFamily(t *testing.T) {
	fixture := "wg0\t(private)\t(public)\t51820\toff\n" +
		"wg0\tabcdefgh12345678\t(preshared)\t(none)\t10.0.0.2/32\t0\t0\t0\toff\n" +
		"wg0\tijklmnop12345678\t(preshared)\t(none)\t10.0.0.3/32\t0\t0\t0\toff\n" +
		"wg1\t(private)\t(public)\t51821\toff\n" +
		"wg1\tqrstuvwx12345678\t(preshared)\t(none)\t10.0.1.2/32\t0\t0\t0\toff\n"
	exporter := newExporter(fakeRunner{version: "wg v1", dump: fixture}, "", "wireguard", time.Second)
	interfaces, version, err := exporter.collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	metrics := exporter.renderMetrics(interfaces, version)

	declared := make(map[string]bool)
	current := ""
	samples := 0
	for _, line := range strings.Split(strings.TrimSuffix(metrics, "\n"), "\n") {
		if rest, ok := strings.CutPrefix(line, "# TYPE "); ok {
			current = strings.Fields(rest)[0]
			if declared[current] {
				t.Errorf("family %s declared twice", current)
			}
			declared[current] = true
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		name := line[:strings.IndexAny(line, "{ ")]
		if name != current {
			t.Errorf("sample %q is outside its family (current family %q)", line, current)
		}
		if name == "wireguard_peer_connected" {
			samples++
		}
	}
	if samples != 3 {
		t.Fatalf("expected three peer samples, got %d", samples)
	}
}

// frame builds one frame of a multiplexed Docker output stream.
func frame(stream byte, payload string) string {
	header := []byte{stream, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(header[4:], uint32(len(payload)))
	return string(header) + payload
}

func TestDemultiplexRejectsTruncatedStream(t *testing.T) {
	complete := frame(1, "output")
	for _, stream := range []string{complete[:4], complete[:len(complete)-1], frame(7, "x")} {
		if _, _, err := demultiplex(stream); err == nil {
			t.Errorf("expected an error for stream %q", stream)
		}
	}
}

func TestDockerRunnerErrorOmitsStandardOutput(t *testing.T) {
	inspections := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			_, _ = fmt.Fprint(w, `{"ApiVersion":"1.47"}`)
		case "/v1.47/containers/wg-easy/exec":
			_, _ = fmt.Fprint(w, `{"Id":"exec-id"}`)
		case "/v1.47/exec/exec-id/start":
			_, _ = fmt.Fprint(w, frame(1, "wg0\tSECRET\n")+frame(2, "Unable to access interface\n"))
		case "/v1.47/exec/exec-id/json":
			inspections++
			if inspections == 1 {
				_, _ = fmt.Fprint(w, `{"Running":true,"ExitCode":null}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"Running":false,"ExitCode":1}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	runner, err := newDockerRunner(server.URL, "wg-easy")
	if err != nil {
		t.Fatal(err)
	}
	_, err = runner.run(context.Background(), "show", "all", "dump")
	if err == nil {
		t.Fatal("expected a failing wg command to return an error")
	}
	if strings.Contains(err.Error(), "SECRET") || !strings.Contains(err.Error(), "Unable to access interface") {
		t.Fatalf("error must report stderr only, got %q", err)
	}
}

func TestLocalRunnerErrorOmitsStandardOutput(t *testing.T) {
	directory := t.TempDir()
	script := "#!/bin/sh\necho SECRET\necho 'permission denied' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(directory, "wg"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", directory)
	_, err := localRunner{}.run(context.Background(), "show", "all", "dump")
	if err == nil {
		t.Fatal("expected a failing wg command to return an error")
	}
	if strings.Contains(err.Error(), "SECRET") || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("error must report stderr only, got %q", err)
	}
}
