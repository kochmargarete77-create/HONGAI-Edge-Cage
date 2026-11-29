//go:build !windows

package main

import "os"

func plainMCPInstallObject(info os.FileInfo) bool {
	return info != nil && info.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0
}
