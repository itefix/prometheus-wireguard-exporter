package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
)

// containerNamePattern selects the only lines read from a WireGuard
// configuration file in a container: the client name comments written by
// wg-easy and the public keys. Private and preshared keys never match.
const containerNamePattern = `^(# Client: |PublicKey[[:space:]]*=)`

// clientIDSuffix is the identifier wg-easy appends to a client name.
var clientIDSuffix = regexp.MustCompile(` \([0-9A-Fa-f-]+\)$`)

// fileReader reads selected lines of a file where WireGuard runs.
type fileReader interface {
	grep(ctx context.Context, pattern, path string) (string, error)
}

// peerNames resolves public keys to readable names. Names from the file take
// precedence over names from the container configuration.
type peerNames struct {
	file      string
	container fileReader
	logf      func(format string, args ...any)

	mu       sync.Mutex
	failures map[string]string
}

// resolve returns the known names by public key. A source that cannot be read
// is skipped, so that missing names never stop the metrics.
func (p *peerNames) resolve(ctx context.Context, interfaces []wireGuardInterface) map[string]string {
	names := make(map[string]string)
	if p.container != nil {
		for _, iface := range interfaces {
			if len(iface.peers) == 0 {
				continue
			}
			path := "/etc/wireguard/" + iface.name + ".conf"
			config, err := p.container.grep(ctx, containerNamePattern, path)
			p.report(path, err)
			for key, name := range parseClientComments(config) {
				names[key] = name
			}
		}
	}
	if p.file != "" {
		fromFile, err := readPeerNamesFile(p.file)
		p.report(p.file, err)
		for key, name := range fromFile {
			names[key] = name
		}
	}
	return names
}

// report logs a failure of a name source when it first occurs or changes,
// instead of on every scrape.
func (p *peerNames) report(source string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failures == nil {
		p.failures = make(map[string]string)
	}
	message := ""
	if err != nil {
		message = err.Error()
	}
	if message != "" && message != p.failures[source] && p.logf != nil {
		p.logf("No peer names from %s: %s", source, message)
	}
	p.failures[source] = message
}

// parseClientComments reads "# Client: <name> (<id>)" comments, each of which
// names the next public key.
func parseClientComments(config string) map[string]string {
	names := make(map[string]string)
	pending := ""
	scanner := bufio.NewScanner(strings.NewReader(config))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if comment, ok := strings.CutPrefix(line, "# Client: "); ok {
			pending = cleanName(clientIDSuffix.ReplaceAllString(comment, ""))
			continue
		}
		if rest, ok := strings.CutPrefix(line, "PublicKey"); ok {
			key, found := strings.CutPrefix(strings.TrimSpace(rest), "=")
			// The key itself ends in "=", so only the separator is removed.
			if key = strings.TrimSpace(key); found && key != "" && pending != "" {
				names[key] = pending
			}
			pending = ""
		}
	}
	return names
}

func readPeerNamesFile(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return parsePeerNames(file)
}

// parsePeerNames reads lines of the form "<public key> <name>". Empty lines and
// lines starting with "#" are ignored. Errors identify lines by number only, so
// that a private key placed in the file by mistake is not logged.
func parsePeerNames(r io.Reader) (map[string]string, error) {
	names := make(map[string]string)
	scanner := bufio.NewScanner(r)
	for number := 1; scanner.Scan(); number++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		key := fields[0]
		name := cleanName(strings.TrimPrefix(line, key))
		if decoded, err := base64.StdEncoding.DecodeString(key); err != nil || len(decoded) != 32 {
			return nil, fmt.Errorf("line %d does not start with a WireGuard public key", number)
		}
		if name == "" {
			return nil, fmt.Errorf("line %d has no name after the public key", number)
		}
		if _, exists := names[key]; exists {
			return nil, fmt.Errorf("line %d repeats a public key", number)
		}
		names[key] = name
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return names, nil
}

// cleanName makes a name usable as a Prometheus label value.
func cleanName(name string) string {
	return strings.TrimSpace(strings.ToValidUTF8(name, "?"))
}
