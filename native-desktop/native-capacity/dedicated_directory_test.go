package capacity

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDedicatedDirectoryRejectsSharedDriveAndUserRootsWithoutWriting(t *testing.T) {
	base := fixtureRoot(t)
	paths := []string{filepath.Join(base, "Desktop"), filepath.Join(base, "Downloads"), filepath.Join(base, "Documents"), filepath.Join(base, "Users"), filepath.Join(base, "Users", "fixture-user"), filepath.Join(base, "home", "fixture-user")}
	volumeRoot := string(os.PathSeparator)
	if v := filepath.VolumeName(base); v != "" {
		volumeRoot = v + string(os.PathSeparator)
	}
	paths = append(paths, volumeRoot)
	for _, p := range paths {
		if err := ValidateDedicatedDirectory(p); err == nil {
			t.Fatalf("shared path accepted: %q", p)
		}
	}
	for _, p := range paths[:len(paths)-1] {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatal("pure check created or modified an unrelated directory")
		}
	}
	if err := ValidateDedicatedDirectory(filepath.Join(base, "Users", "fixture-user", "HONGAI-Environment")); err != nil {
		t.Fatal("dedicated child beneath a user root was rejected", err)
	}
	if err := ValidateDedicatedDirectory(filepath.Join(base, "HONGAI-Environment")); err != nil {
		t.Fatal(err)
	}
}

func TestDedicatedDirectoryRejectsCurrentUserHomeOutsideConventionalLayout(t *testing.T) {
	base := fixtureRoot(t)
	home := filepath.Join(base, "custom-profile-location")
	if os.PathSeparator == '\\' {
		t.Setenv("USERPROFILE", home)
	} else {
		t.Setenv("HOME", home)
	}
	if err := ValidateDedicatedDirectory(home); err == nil {
		t.Fatal("current user home accepted as dedicated product root")
	}
	if _, err := os.Lstat(home); !os.IsNotExist(err) {
		t.Fatal("user-home check wrote a directory")
	}
	if err := ValidateDedicatedDirectory(filepath.Join(home, "HONGAI-Environment")); err != nil {
		t.Fatal("dedicated child under home rejected", err)
	}
}

func TestManifestReusesDedicatedDirectoryPolicyBeforeInitialization(t *testing.T) {
	f := fixtureDeclaration(t)
	root := filepath.Join(f.base, "Users", "fixture-user")
	if err := os.Mkdir(filepath.Dir(root), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	f.manifest.Resources[1].Path = root
	_, err := Create(f.control, f.manifest, Options{})
	if err == nil || err.Error() != "CAPACITY_USER_ROOT_DIRECTORY_REJECTED" {
		t.Fatal("manifest policy drifted from exported check", err)
	}
	if entries, _ := os.ReadDir(f.control); len(entries) != 0 {
		t.Fatal("unsafe manifest initialized controller")
	}
}
