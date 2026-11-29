//go:build !windows

package main

import (
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
)

func upstreamBareCommand(command string) bool { return !strings.Contains(command, "/") }

func lookupUpstreamInPath(command string, dirs []string, _ map[string]string) (string, error) {
	for _, dir := range dirs {
		candidate := filepath.Join(dir, command)
		if _, e := exec.LookPath(candidate); e == nil {
			return candidate, nil
		}
	}
	return "", errors.New("UPSTREAM_EXECUTABLE_MISSING")
}

func validateUpstreamExecutable(program string) error {
	if _, e := exec.LookPath(program); e != nil {
		return errors.New("UPSTREAM_EXECUTABLE_MISSING")
	}
	return nil
}
