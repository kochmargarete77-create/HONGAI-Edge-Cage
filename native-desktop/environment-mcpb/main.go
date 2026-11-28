package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

func main() {
	f := flag.NewFlagSet("hongai-mcpb-build", flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	var c BuildConfig
	f.StringVar(&c.Binary, "binary", "", "Absolute, explicitly selected native-tools executable")
	f.StringVar(&c.ExpectedSHA256, "sha256", "", "Trusted SHA-256 of the selected executable")
	f.StringVar(&c.Target, "target", "", "win32 or darwin; must match the actual build host")
	f.StringVar(&c.Architecture, "arch", "", "amd64, arm64, or universal (macOS only)")
	f.StringVar(&c.ExpectedVersion, "expected-version", "", "Exact expected native-tools version output")
	f.StringVar(&c.ExpectedBuildID, "expected-build-id", "", "Optional exact native-tools build identifier")
	f.StringVar(&c.BundleVersion, "bundle-version", "0.1.0", "MCPB semantic version")
	f.StringVar(&c.Output, "out", "", "Absolute .mcpb output path; never overwritten")
	if err := f.Parse(os.Args[1:]); err != nil || f.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "INVALID_BUILD_ARGUMENTS")
		os.Exit(2)
	}
	r, err := Build(c)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		os.Exit(2)
	}
	if err = json.NewEncoder(os.Stdout).Encode(r); err != nil {
		fmt.Fprintln(os.Stderr, "BUILD_RECEIPT_WRITE_FAILED")
		os.Exit(2)
	}
}
