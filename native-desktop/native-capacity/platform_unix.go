//go:build darwin || linux

package capacity

import (
	"context"
	"fmt"
	"os"
	"syscall"
	"time"
)

func linked(info os.FileInfo) bool { return info.Mode()&os.ModeSymlink != 0 }
func fileFacts(f *os.File) (uint64, uint64, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, 0, failure("CAPACITY_FILE_STAT_UNKNOWN")
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok || s.Nlink != 1 || s.Size < 0 || s.Blocks < 0 {
		return 0, 0, failure("CAPACITY_FILE_LINK_OR_ALLOCATION_UNKNOWN")
	}
	allocated, err := multiply(uint64(s.Blocks), 512)
	if err != nil {
		return 0, 0, err
	}
	return uint64(s.Size), allocated, nil
}
func nativeSpace(path string) (Space, error) {
	var s syscall.Statfs_t
	if syscall.Statfs(path, &s) != nil || s.Bsize <= 0 || s.Bsize > 16<<20 {
		return Space{}, failure("CAPACITY_DISK_FREE_UNKNOWN")
	}
	available, err := multiply(uint64(s.Bavail), uint64(s.Bsize))
	if err != nil {
		return Space{}, err
	}
	return Space{available, uint64(s.Bsize), fmt.Sprintf("%v", s.Fsid)}, nil
}
func lockHandle(ctx context.Context, f *os.File) (func(), error) {
	for {
		if contextOK(ctx) != nil {
			return nil, failure("CAPACITY_LOCK_CANCELLED")
		}
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			return nil, failure("CAPACITY_OS_LOCK_FAILED")
		}
		select {
		case <-ctx.Done():
			return nil, failure("CAPACITY_LOCK_CANCELLED")
		case <-time.After(10 * time.Millisecond):
		}
	}
}
func identityText(info os.FileInfo) string {
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "UNKNOWN"
	}
	return fmt.Sprintf("%d:%d:%d:%d", s.Dev, s.Ino, info.Size(), info.ModTime().UnixNano())
}
