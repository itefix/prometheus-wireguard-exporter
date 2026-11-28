package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Public keys: 32 bytes in base64.
const (
	keyA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	keyB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA="
	keyC = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA="
)

type fakeReader struct {
	config string
	err    error
	paths  []string
}

func (f *fakeReader) grep(_ context.Context, _, path string) (string, error) {
	f.paths = append(f.paths, path)
	return f.config, f.err
}

func TestParseClientComments(t *testing.T) {
	config := "# Client: Anna's phone (1)\n" +
		"PublicKey = " + keyA + "\n" +
		"PublicKey = " + keyB + "\n" +
		"# Client: Laptop (work) (7f9c0a52-1b7e-4a0c-9d2e-0123456789ab)\n" +
		"PublicKey=" + keyC + "\n"
	names := parseClientComments(config)
	if len(names) != 2 || names[keyA] != "Anna's phone" || names[keyC] != "Laptop (work)" {
		t.Fatalf("unexpected names: %#v", names)
	}
}

func TestContainerPatternNeverMatchesSecretKeys(t *testing.T) {
	pattern := regexp.MustCompile(containerNamePattern)
	for _, line := range []string{"PrivateKey = " + keyA, "PresharedKey = " + keyA, "# PrivateKey = " + keyA} {
		if pattern.MatchString(line) {
			t.Errorf("pattern matches %q", line)
		}
	}
}

func TestParsePeerNames(t *testing.T) {
	names, err := parsePeerNames(strings.NewReader("# mesh\n\n" + keyA + " x10\n" + keyB + "\t Office router \r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 || names[keyA] != "x10" || names[keyB] != "Office router" {
		t.Fatalf("unexpected names: %#v", names)
	}
}

func TestParsePeerNamesRejectsBadLinesWithoutQuotingThem(t *testing.T) {
	for _, content := range []string{"SECRETVALUE x10", keyA, keyA + " a\n" + keyA + " b"} {
		_, err := parsePeerNames(strings.NewReader(content))
		if err == nil {
			t.Errorf("expected an error for %q", content)
		} else if strings.Contains(err.Error(), "SECRETVALUE") || strings.Contains(err.Error(), keyA) {
			t.Errorf("error quotes the file: %v", err)
		}
	}
}

func TestMetricsUseNamesWithFilePrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peer-names")
	if err := os.WriteFile(path, []byte(keyB+" from \"file\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dump := "wg0\t(private)\t(public)\t51820\toff\n"
	for _, key := range []string{keyA, keyB, keyC} {
		dump += fmt.Sprintf("wg0\t%s\t(none)\t(none)\t10.0.0.2/32\t0\t0\t0\toff\n", key)
	}
	reader := &fakeReader{config: "# Client: phone (1)\nPublicKey = " + keyA + "\n# Client: laptop (2)\nPublicKey = " + keyB + "\n"}
	exporter := newExporter(fakeRunner{version: "wg v1", dump: dump}, "", "wireguard", time.Second)
	exporter.names = &peerNames{file: path, container: reader}

	recorder := httptest.NewRecorder()
	exporter.serveMetrics(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, expected := range []string{
		`public_key="AAAAAAAA",peer_name="phone"`,
		`public_key="BBBBBBBB",peer_name="from \"file\""`,
		`public_key="CCCCCCCC",peer_name="CCCCCCCC"`,
	} {
		if !strings.Contains(recorder.Body.String(), expected) {
			t.Errorf("metrics do not include %q", expected)
		}
	}
	if len(reader.paths) != 1 || reader.paths[0] != "/etc/wireguard/wg0.conf" {
		t.Errorf("unexpected files read: %v", reader.paths)
	}
}

func TestUnreadableNameSourcesKeepMetricsAndLogOnce(t *testing.T) {
	logged := 0
	exporter := newExporter(fakeRunner{version: "wg v1", dump: "wg0\t(private)\t(public)\t51820\toff\n" +
		"wg0\t" + keyA + "\t(none)\t(none)\t\t0\t0\t0\toff\n"}, "", "wireguard", time.Second)
	exporter.names = &peerNames{
		file:      filepath.Join(t.TempDir(), "absent"),
		container: &fakeReader{err: errors.New("no such file")},
		logf:      func(string, ...any) { logged++ },
	}
	for range 3 {
		recorder := httptest.NewRecorder()
		exporter.serveMetrics(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `peer_name="AAAAAAAA"`) {
			t.Fatalf("unexpected response %d: %s", recorder.Code, recorder.Body.String())
		}
	}
	if logged != 2 {
		t.Fatalf("expected one log line for each of the two sources, got %d", logged)
	}
}

func TestLoadConfigRejectsBrokenPeerNameSettings(t *testing.T) {
	t.Setenv("PEER_NAMES_FILE", filepath.Join(t.TempDir(), "absent"))
	if _, err := loadConfig(); err == nil {
		t.Error("expected a missing names file to be rejected")
	}
	t.Setenv("PEER_NAMES_FILE", "")
	t.Setenv("PEER_NAMES_FROM_CONTAINER", "maybe")
	if _, err := loadConfig(); err == nil {
		t.Error("expected an invalid boolean to be rejected")
	}
}
