//go:build darwin

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func environmentCapacityControlPrivacy(path string, establish bool) error {
	before, err := os.Lstat(path)
	if err != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return errors.New("ENVIRONMENT_CAPACITY_CONTROL_DIRECTORY_INVALID")
	}
	identity, ok := before.Sys().(*syscall.Stat_t)
	if !ok || identity.Uid != uint32(os.Geteuid()) {
		return errors.New("ENVIRONMENT_CAPACITY_CONTROL_OWNER_MISMATCH")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if establish {
		// This is only the newly created, still-empty product controller. It
		// changes no SIP/TCC/system setting and never visits a customer folder.
		if err = exec.CommandContext(ctx, "/bin/chmod", "-N", path).Run(); err != nil {
			return errors.New("ENVIRONMENT_CAPACITY_CONTROL_INHERITED_ACL_REMOVE_FAILED")
		}
		if err = os.Chmod(path, 0700); err != nil {
			return errors.New("ENVIRONMENT_CAPACITY_CONTROL_PRIVATE_MODE_FAILED")
		}
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) || after.Mode().Perm() != 0700 {
		return errors.New("ENVIRONMENT_CAPACITY_CONTROL_PRIVATE_MODE_NOT_VERIFIED")
	}
	output, err := exec.CommandContext(ctx, "/bin/ls", "-lde", path).Output()
	fields := strings.Fields(string(output))
	if err != nil || len(output) > 16<<10 || len(fields) == 0 || strings.Contains(fields[0], "+") {
		return errors.New("ENVIRONMENT_CAPACITY_CONTROL_ACL_NOT_VERIFIED")
	}
	return nil
}
