package capacity

import (
	"os"
	"path/filepath"
	"strings"
)

// ValidateDedicatedDirectory is a pure path-policy check for a proposed NEW
// product data root. It creates nothing, reads no directory contents, changes
// no ACL and proves neither ownership nor absence of symlinks. Those checks
// remain separate. Installers call it BEFORE writing owner/ACL to an unowned
// root; an already authenticated existing installation is not re-owned here.
func ValidateDedicatedDirectory(path string) error {
	p, err := cleanAbsolute(path)
	if err != nil || p != path {
		return failure("CAPACITY_DEDICATED_DIRECTORY_PATH_INVALID")
	}
	switch strings.ToLower(filepath.Base(p)) {
	case "desktop", "downloads", "documents", "appdata", "local", "roaming", "users", "home", "applications", "program files", "windows":
		return failure("CAPACITY_SHARED_DIRECTORY_REJECTED")
	}
	parent := strings.ToLower(filepath.Base(filepath.Dir(p)))
	if parent == "users" || parent == "home" {
		return failure("CAPACITY_USER_ROOT_DIRECTORY_REJECTED")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" && pathKey(p) == pathKey(home) {
		return failure("CAPACITY_USER_ROOT_DIRECTORY_REJECTED")
	}
	return nil
}
