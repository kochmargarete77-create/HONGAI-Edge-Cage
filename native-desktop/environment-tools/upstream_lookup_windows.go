package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func upstreamBareCommand(command string) bool { return !strings.ContainsAny(command, `:\/`) }

func upstreamPathExtensions(env map[string]string) ([]string, error) {
	value, explicit := selectedEnvironmentValue(env, "PATHEXT")
	if !explicit {
		value = os.Getenv("PATHEXT")
	}
	if value == "" && !explicit {
		value = ".COM;.EXE;.BAT;.CMD"
	}
	result := []string{}
	for _, ext := range strings.Split(value, ";") {
		if ext == "" {
			continue
		}
		if ext[0] != '.' {
			ext = "." + ext
		}
		if len(ext) < 2 || strings.ContainsAny(ext[1:], `.:/\`+"\x00") {
			return nil, errors.New("UPSTREAM_SEARCH_EXTENSIONS_INVALID")
		}
		result = append(result, ext)
	}
	return result, nil
}

func lookupUpstreamInPath(command string, dirs []string, env map[string]string) (string, error) {
	exts, e := upstreamPathExtensions(env)
	if e != nil {
		return "", e
	}
	for _, dir := range dirs {
		candidate := filepath.Join(dir, command)
		if filepath.Ext(command) != "" {
			if info, e := os.Stat(candidate); e == nil && info.Mode().IsRegular() {
				return candidate, nil
			}
			// An explicitly suffixed selected command is a literal filename.
			// Do not reinterpret tool.exe as tool.exe.exe or tool.exe.cmd.
			continue
		}
		if len(exts) == 0 {
			if info, e := os.Stat(candidate); e == nil && info.Mode().IsRegular() {
				return candidate, nil
			}
		}
		for _, ext := range exts {
			path := candidate + ext
			if info, e := os.Stat(path); e == nil && info.Mode().IsRegular() {
				return path, nil
			}
		}
	}
	return "", errors.New("UPSTREAM_EXECUTABLE_MISSING")
}

func validateUpstreamExecutable(program string) error {
	// An extensionless absolute Cmd.Path can be expanded again by os/exec
	// using the parent PATHEXT. Do not persist an ambiguous selected file.
	if filepath.Ext(program) == "" {
		return errors.New("UPSTREAM_EXECUTABLE_EXTENSION_REQUIRED")
	}
	return nil
}
