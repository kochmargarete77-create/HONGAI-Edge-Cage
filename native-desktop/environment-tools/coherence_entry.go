//go:build coherence_only

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Shared sources refer to these symbols. The read-only entry does not expose
// installation, restoration, tool launching or official-client launch commands.
const version = "0.1.1-tools-preview"

var buildID = "development"

func main() {
	args := os.Args[1:]
	if len(args) == 1 && args[0] == "version" {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"name": "HONG AI Real Coherence Check", "version": coherenceVersion, "buildID": buildID, "readOnly": true, "fullEnvironmentAccepted": false})
		return
	}
	if len(args) == 0 {
		self, err := os.Executable()
		if err != nil {
			fmt.Fprintln(os.Stderr, "COHERENCE_EXECUTABLE_PATH_UNAVAILABLE")
			os.Exit(2)
		}
		args = []string{"--output", filepath.Join(filepath.Dir(self), "HONGAI-Coherence-Reports"), "--open"}
	} else if args[0] == "coherence" {
		args = args[1:]
	}
	if err := executeCoherence(args); err != nil {
		fmt.Fprintln(os.Stderr, safeEnvironmentCode(err))
		os.Exit(2)
	}
}
