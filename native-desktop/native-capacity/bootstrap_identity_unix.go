//go:build darwin || linux

package capacity

import (
	"fmt"
	"os"
	"syscall"
)

func bootstrapDirectoryIdentity(path string) (string, error) {
	before, err := checkedPath(path, true)
	if err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", failure("CAPACITY_BOOTSTRAP_DIRECTORY_IDENTITY_UNKNOWN")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return "", failure("CAPACITY_BOOTSTRAP_DIRECTORY_IDENTITY_CHANGED")
	}
	id, err := nativeFileIdentity(f)
	if err != nil {
		return "", err
	}
	after, err := os.Lstat(path)
	if err != nil || linked(after) || !os.SameFile(before, after) {
		return "", failure("CAPACITY_BOOTSTRAP_DIRECTORY_IDENTITY_CHANGED")
	}
	return id, nil
}

func nativeFileIdentity(f *os.File) (string, error) {
	info, err := f.Stat()
	if err != nil {
		return "", failure("CAPACITY_NATIVE_FILE_IDENTITY_UNKNOWN")
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", failure("CAPACITY_NATIVE_FILE_IDENTITY_UNKNOWN")
	}
	return digest([]byte(fmt.Sprintf("capacity-bootstrap-unix-file-v1|%d|%d", s.Dev, s.Ino))), nil
}
