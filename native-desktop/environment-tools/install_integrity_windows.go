//go:build windows

package main

import (
	"os"
	"syscall"
)

func plainMCPInstallObject(info os.FileInfo) bool {
	if info == nil || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return false
	}
	attributes, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && attributes != nil && attributes.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT == 0
}
