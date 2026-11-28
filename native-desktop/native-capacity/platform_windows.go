//go:build windows

package capacity

import (
	"context"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var kernel = syscall.NewLazyDLL("kernel32.dll")
var lockFileEx = kernel.NewProc("LockFileEx")
var unlockFileEx = kernel.NewProc("UnlockFileEx")
var fileInformationEx = kernel.NewProc("GetFileInformationByHandleEx")
var diskSpaceEx = kernel.NewProc("GetDiskFreeSpaceExW")
var volumePathName = kernel.NewProc("GetVolumePathNameW")
var diskSpace = kernel.NewProc("GetDiskFreeSpaceW")

func linked(info os.FileInfo) bool {
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return info.Mode()&os.ModeSymlink != 0 || (ok && data.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

func fileFacts(f *os.File) (uint64, uint64, error) {
	var basic syscall.ByHandleFileInformation
	if syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &basic) != nil || basic.NumberOfLinks != 1 {
		return 0, 0, failure("CAPACITY_FILE_LINK_OR_IDENTITY_UNKNOWN")
	}
	var standard struct {
		AllocationSize int64
		EndOfFile      int64
		NumberOfLinks  uint32
		DeletePending  byte
		Directory      byte
		Padding        [2]byte
	}
	r, _, _ := fileInformationEx.Call(f.Fd(), 1, uintptr(unsafe.Pointer(&standard)), unsafe.Sizeof(standard))
	if r == 0 || standard.AllocationSize < 0 || standard.EndOfFile < 0 || standard.NumberOfLinks != 1 || standard.Directory != 0 || standard.DeletePending != 0 {
		return 0, 0, failure("CAPACITY_ALLOCATION_UNKNOWN")
	}
	return uint64(standard.EndOfFile), uint64(standard.AllocationSize), nil
}

func nativeSpace(path string) (Space, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return Space{}, failure("CAPACITY_VOLUME_PATH_INVALID")
	}
	var available, total, free uint64
	r, _, _ := diskSpaceEx.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&available)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&free)))
	if r == 0 {
		return Space{}, failure("CAPACITY_DISK_FREE_UNKNOWN")
	}
	buffer := make([]uint16, 32768)
	r, _, _ = volumePathName.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)))
	if r == 0 {
		return Space{}, failure("CAPACITY_VOLUME_UNKNOWN")
	}
	volume := syscall.UTF16ToString(buffer)
	vp, _ := syscall.UTF16PtrFromString(volume)
	var sectors, bytesPerSector, freeClusters, totalClusters uint32
	r, _, _ = diskSpace.Call(uintptr(unsafe.Pointer(vp)), uintptr(unsafe.Pointer(&sectors)), uintptr(unsafe.Pointer(&bytesPerSector)), uintptr(unsafe.Pointer(&freeClusters)), uintptr(unsafe.Pointer(&totalClusters)))
	unit := uint64(sectors) * uint64(bytesPerSector)
	if r == 0 || unit == 0 || unit > 16<<20 {
		return Space{}, failure("CAPACITY_ALLOCATION_UNIT_UNKNOWN")
	}
	return Space{available, unit, strings.ToLower(volume)}, nil
}

func lockHandle(ctx context.Context, f *os.File) (func(), error) {
	var over syscall.Overlapped
	for {
		if contextOK(ctx) != nil {
			return nil, failure("CAPACITY_LOCK_CANCELLED")
		}
		r, _, err := lockFileEx.Call(f.Fd(), 3, 0, 1, 0, uintptr(unsafe.Pointer(&over)))
		if r != 0 {
			return func() { unlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&over))) }, nil
		}
		if err != syscall.Errno(33) { // ERROR_LOCK_VIOLATION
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
	return fmt.Sprintf("%d:%d:%d", info.Size(), info.ModTime().UnixNano(), info.Mode())
}
