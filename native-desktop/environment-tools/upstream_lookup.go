package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// Validate the selected server's explicit environment before command lookup.
// This does not read a shell startup file or change the installer's environment.
func selectedUpstreamEnvironment(node map[string]any, fold bool) (map[string]string, error) {
	env := map[string]string{}
	raw, exists := node["env"]
	if !exists {
		return env, nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("UPSTREAM_ENVIRONMENT_INVALID")
	}
	seen := map[string]bool{}
	for k, v := range m {
		s, ok := v.(string)
		if !ok || k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(s, 0) {
			return nil, errors.New("UPSTREAM_ENVIRONMENT_INVALID")
		}
		key := k
		if fold {
			key = strings.ToUpper(k)
		}
		if seen[key] {
			return nil, errors.New("UPSTREAM_ENVIRONMENT_CASE_COLLISION")
		}
		seen[key] = true
		env[k] = s
	}
	return env, nil
}

func selectedEnvironmentValue(env map[string]string, name string) (string, bool) {
	for key, value := range env {
		if key == name || (runtime.GOOS == "windows" && strings.EqualFold(key, name)) {
			return value, true
		}
	}
	return "", false
}

func lookupSelectedUpstream(command string, env map[string]string) (string, error) {
	if strings.ContainsRune(command, 0) {
		return "", errors.New("UPSTREAM_EXECUTABLE_MISSING")
	}
	searchPath, explicit := selectedEnvironmentValue(env, "PATH")
	if !explicit || !upstreamBareCommand(command) {
		// Preserve existing lookup semantics when the selected entry does not
		// explicitly supply PATH, or when the command already names a path.
		program, e := exec.LookPath(command)
		if e != nil {
			return "", errors.New("UPSTREAM_EXECUTABLE_MISSING")
		}
		return program, nil
	}
	dirs := filepath.SplitList(searchPath)
	if len(dirs) == 0 {
		return "", errors.New("UPSTREAM_SEARCH_PATH_INVALID")
	}
	for _, dir := range dirs {
		if dir == "" || !filepath.IsAbs(dir) {
			return "", errors.New("UPSTREAM_SEARCH_PATH_INVALID")
		}
	}
	return lookupUpstreamInPath(command, dirs, env)
}

// Only the executable explicitly selected by the customer may follow symlinks
// (for example Homebrew's bin links). Other ownership/path guards stay strict.
func resolveSelectedUpstream(program string) (string, error) {
	abs, e := filepath.Abs(program)
	if e != nil {
		return "", errors.New("UPSTREAM_EXECUTABLE_MISSING")
	}
	resolved, e := filepath.EvalSymlinks(abs)
	if e != nil {
		return "", errors.New("UPSTREAM_EXECUTABLE_MISSING")
	}
	info, e := os.Lstat(resolved)
	if e != nil || !info.Mode().IsRegular() {
		return "", errors.New("UPSTREAM_EXECUTABLE_NOT_REGULAR")
	}
	if e = validateUpstreamExecutable(resolved); e != nil {
		return "", e
	}
	return resolved, nil
}
