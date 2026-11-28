package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

type config struct {
	listenAddress string
	listenPort    string
	interfaceName string
	containerName string
	dockerHost    string
	metricsPrefix string
	timeout       time.Duration

	peerNamesFile          string
	peerNamesFromContainer bool
}

func loadConfig() (config, error) {
	cfg := config{
		listenAddress: envOrDefault("LISTEN_ADDRESS", "0.0.0.0"),
		listenPort:    envOrDefault("LISTEN_PORT", "9586"),
		interfaceName: os.Getenv("WIREGUARD_INTERFACE"),
		containerName: os.Getenv("WIREGUARD_DOCKER_CONTAINER"),
		dockerHost:    envOrDefault("DOCKER_HOST", "unix:///var/run/docker.sock"),
		metricsPrefix: envOrDefault("METRICS_PREFIX", "wireguard"),
		peerNamesFile: os.Getenv("PEER_NAMES_FILE"),
	}

	fromContainer, err := strconv.ParseBool(envOrDefault("PEER_NAMES_FROM_CONTAINER", "true"))
	if err != nil {
		return config{}, fmt.Errorf("PEER_NAMES_FROM_CONTAINER must be true or false")
	}
	cfg.peerNamesFromContainer = fromContainer
	// A broken file is reported at startup; later changes are read on each scrape.
	if cfg.peerNamesFile != "" {
		if _, err := readPeerNamesFile(cfg.peerNamesFile); err != nil {
			return config{}, fmt.Errorf("PEER_NAMES_FILE %s: %w", cfg.peerNamesFile, err)
		}
	}

	port, err := strconv.Atoi(cfg.listenPort)
	if err != nil || port < 1 || port > 65535 {
		return config{}, fmt.Errorf("LISTEN_PORT must be an integer between 1 and 65535")
	}
	timeoutSeconds := 30
	if raw := os.Getenv("TIMEOUT"); raw != "" {
		timeoutSeconds, err = strconv.Atoi(raw)
		if err != nil || timeoutSeconds < 1 {
			return config{}, fmt.Errorf("TIMEOUT must be a positive integer number of seconds")
		}
	}
	cfg.timeout = time.Duration(timeoutSeconds) * time.Second
	if cfg.metricsPrefix != "" && !validMetricName(cfg.metricsPrefix) {
		return config{}, fmt.Errorf("METRICS_PREFIX must be a valid Prometheus metric name")
	}
	return cfg, nil
}

func envOrDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatal(err)
	}

	var runner commandRunner = localRunner{}
	names := &peerNames{file: cfg.peerNamesFile, logf: log.Printf}
	if cfg.containerName != "" {
		docker, err := newDockerRunner(cfg.dockerHost, cfg.containerName)
		if err != nil {
			log.Fatalf("configure Docker container monitoring: %v", err)
		}
		runner = docker
		if cfg.peerNamesFromContainer {
			names.container = docker
		}
	}
	exporter := newExporter(runner, cfg.interfaceName, cfg.metricsPrefix, cfg.timeout)
	exporter.names = names

	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", exporter.serveMetrics)
	mux.HandleFunc("/health", exporter.serveHealth)
	mux.HandleFunc("/", serveIndex)

	server := &http.Server{
		Addr:              net.JoinHostPort(cfg.listenAddress, cfg.listenPort),
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Printf("HTTP server shutdown failed: %v", err)
		}
	}()

	log.Printf("Starting WireGuard exporter on %s", server.Addr)
	if cfg.containerName != "" {
		log.Printf("Monitoring Docker container %q", cfg.containerName)
	}
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("HTTP server failed: %v", err)
	}
}

func serveIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprint(w, `<!doctype html><html><head><title>WireGuard Exporter</title></head><body><h1>WireGuard Prometheus Exporter</h1><p><a href="/metrics">Metrics</a> | <a href="/health">Health</a></p></body></html>`)
}

func validMetricName(name string) bool {
	if name == "" || !isMetricNameStart(rune(name[0])) {
		return false
	}
	for _, char := range name[1:] {
		if !isMetricNameStart(char) && (char < '0' || char > '9') {
			return false
		}
	}
	return true
}

func isMetricNameStart(char rune) bool {
	return char == '_' || char == ':' || char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
}
