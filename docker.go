package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type dockerRunner struct {
	client     *http.Client
	baseURL    string
	apiVersion string
	container  string
}

func newDockerRunner(host, container string) (*dockerRunner, error) {
	baseURL := host
	transport := &http.Transport{}
	switch {
	case strings.HasPrefix(host, "unix://"):
		socketPath := strings.TrimPrefix(host, "unix://")
		if socketPath == "" {
			return nil, fmt.Errorf("DOCKER_HOST unix socket path is empty")
		}
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
		}
		baseURL = "http://docker"
	case strings.HasPrefix(host, "tcp://"):
		baseURL = "http://" + strings.TrimPrefix(host, "tcp://")
	case strings.HasPrefix(host, "http://") || strings.HasPrefix(host, "https://"):
	default:
		return nil, fmt.Errorf("DOCKER_HOST must use unix://, tcp://, http://, or https://")
	}
	runner := &dockerRunner{
		client:    &http.Client{Transport: transport},
		baseURL:   strings.TrimRight(baseURL, "/"),
		container: container,
	}
	var version struct {
		APIVersion string `json:"ApiVersion"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := runner.request(ctx, http.MethodGet, "/version", nil, &version); err != nil {
		return nil, fmt.Errorf("connect to Docker daemon: %w", err)
	}
	if version.APIVersion == "" {
		return nil, fmt.Errorf("Docker daemon returned an empty API version")
	}
	runner.apiVersion = version.APIVersion
	return runner, nil
}

func (d *dockerRunner) run(ctx context.Context, args ...string) (string, error) {
	return d.exec(ctx, append([]string{"wg"}, args...)...)
}

// grep returns the lines of a file in the container that match pattern.
func (d *dockerRunner) grep(ctx context.Context, pattern, path string) (string, error) {
	return d.exec(ctx, "grep", "-E", "-e", pattern, "--", path)
}

// exec runs a command in the container and returns its standard output.
func (d *dockerRunner) exec(ctx context.Context, command ...string) (string, error) {
	createBody, err := json.Marshal(struct {
		AttachStdout bool     `json:"AttachStdout"`
		AttachStderr bool     `json:"AttachStderr"`
		Tty          bool     `json:"Tty"`
		Cmd          []string `json:"Cmd"`
	}{
		AttachStdout: true,
		AttachStderr: true,
		Cmd:          command,
	})
	if err != nil {
		return "", err
	}
	containerPath := url.PathEscape(d.container)
	var created struct {
		ID string `json:"Id"`
	}
	path := fmt.Sprintf("/containers/%s/exec", containerPath)
	if err := d.request(ctx, http.MethodPost, path, createBody, &created); err != nil {
		return "", fmt.Errorf("create exec in container %q: %w", d.container, err)
	}
	if created.ID == "" {
		return "", fmt.Errorf("Docker daemon returned an empty exec ID for container %q", d.container)
	}
	startBody := []byte(`{"Detach":false,"Tty":false}`)
	startPath := d.versionedPath(fmt.Sprintf("/exec/%s/start", url.PathEscape(created.ID)))
	response, err := d.requestStream(ctx, http.MethodPost, startPath, startBody)
	if err != nil {
		return "", fmt.Errorf("execute %s in container %q: %w", command[0], d.container, err)
	}
	stdout, stderr, err := demultiplex(response)
	if err != nil {
		return "", fmt.Errorf("read %s output from container %q: %w", command[0], d.container, err)
	}
	exitCode, err := d.waitForExit(ctx, created.ID)
	if err != nil {
		return "", fmt.Errorf("inspect %s command in container %q: %w", command[0], d.container, err)
	}
	if exitCode != 0 {
		// Only stderr is reported: stdout of "wg show dump" contains private keys.
		// A command that cannot be started is described on stdout by Docker.
		detail := strings.TrimSpace(stderr)
		if detail == "" && (exitCode == 126 || exitCode == 127) {
			detail = strings.TrimSpace(stdout)
		}
		return "", fmt.Errorf("%s command exited with status %d in container %q: %s", command[0], exitCode, d.container, detail)
	}
	return stdout, nil
}

// waitForExit returns the exit code of an exec instance. The daemon may still
// report it as running for a moment after its output stream has ended.
func (d *dockerRunner) waitForExit(ctx context.Context, execID string) (int, error) {
	for {
		var inspection struct {
			Running  bool `json:"Running"`
			ExitCode *int `json:"ExitCode"`
		}
		if err := d.request(ctx, http.MethodGet, fmt.Sprintf("/exec/%s/json", url.PathEscape(execID)), nil, &inspection); err != nil {
			return 0, err
		}
		if !inspection.Running {
			if inspection.ExitCode == nil {
				return 0, fmt.Errorf("Docker daemon returned no exit code")
			}
			return *inspection.ExitCode, nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// demultiplex splits the output stream of an exec without a TTY. Each frame has
// an 8 byte header: the stream type, three zero bytes and the payload length.
func demultiplex(stream string) (string, string, error) {
	var stdout, stderr strings.Builder
	for len(stream) > 0 {
		if len(stream) < 8 {
			return "", "", fmt.Errorf("truncated Docker stream header")
		}
		size := binary.BigEndian.Uint32([]byte(stream[4:8]))
		if uint64(size) > uint64(len(stream)-8) {
			return "", "", fmt.Errorf("truncated Docker stream frame")
		}
		payload := stream[8 : 8+int(size)]
		switch stream[0] {
		case 1:
			stdout.WriteString(payload)
		case 2:
			stderr.WriteString(payload)
		default:
			return "", "", fmt.Errorf("unexpected Docker stream type %d", stream[0])
		}
		stream = stream[8+int(size):]
	}
	return stdout.String(), stderr.String(), nil
}

func (d *dockerRunner) request(ctx context.Context, method, path string, body []byte, result any) error {
	if d.apiVersion != "" && path != "/version" {
		path = d.versionedPath(path)
	}
	responseBody, err := d.requestStream(ctx, method, path, body)
	if err != nil {
		return err
	}
	if result != nil {
		if err := json.Unmarshal([]byte(responseBody), result); err != nil {
			return fmt.Errorf("decode Docker response: %w", err)
		}
	}
	return nil
}

func (d *dockerRunner) versionedPath(path string) string {
	return "/v" + d.apiVersion + path
}

func (d *dockerRunner) requestStream(ctx context.Context, method, path string, body []byte) (string, error) {
	request, err := http.NewRequestWithContext(ctx, method, d.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := d.client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	if err != nil {
		return "", err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", fmt.Errorf("Docker API returned %s: %s", response.Status, strings.TrimSpace(string(responseBody)))
	}
	return string(responseBody), nil
}
