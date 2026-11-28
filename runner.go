package main

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

type localRunner struct{}

func (localRunner) run(ctx context.Context, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	command := exec.CommandContext(ctx, "wg", args...)
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		// Only stderr is reported: stdout of "wg show dump" contains private keys.
		return "", commandError("wg "+strings.Join(args, " "), stderr.Bytes(), err)
	}
	return stdout.String(), nil
}

func commandError(command string, output []byte, err error) error {
	detail := strings.TrimSpace(string(output))
	if detail != "" {
		return fmt.Errorf("%s failed: %s: %w", command, detail, err)
	}
	return fmt.Errorf("%s failed: %w", command, err)
}
