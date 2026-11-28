package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/macho"
	"debug/pe"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

//go:embed LICENSE.Go-BSD
var goLicense []byte

//go:embed schema/LICENSE.mcpb
var mcpbLicense []byte

type BuildConfig struct {
	Binary, ExpectedSHA256, Target, Architecture, ExpectedVersion, ExpectedBuildID, BundleVersion, Output string
}

type BuildReceipt struct {
	Schema                       string `json:"schema"`
	Target                       string `json:"target"`
	Architecture                 string `json:"architecture"`
	NativeSHA256                 string `json:"nativeSha256"`
	NativeVersion                string `json:"nativeVersion"`
	NativeBuildID                string `json:"nativeBuildId"`
	NativeVersionExecuted        bool   `json:"nativeVersionExecuted"`
	ExecutionPlatform            string `json:"executionPlatform"`
	ExecutionArchitecture        string `json:"executionArchitecture"`
	ManifestSchemaSHA256         string `json:"manifestSchemaSha256"`
	ArchiveSHA256                string `json:"archiveSha256,omitempty"`
	ArchiveBytes                 int    `json:"archiveBytes,omitempty"`
	OfficialClientInstalled      bool   `json:"officialClientInstalled"`
	OfficialClientTested         bool   `json:"officialClientTested"`
	HardwareSimulation           bool   `json:"hardwareSimulation"`
	CustomerConfigurationRead    bool   `json:"customerConfigurationRead"`
	CustomerConfigurationChanged bool   `json:"customerConfigurationChanged"`
	PublisherSigningVerified     bool   `json:"publisherSigningVerified"`
}

func digest(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }

type boundedOutput struct {
	bytes.Buffer
	maximum int
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > b.maximum-b.Len() {
		return 0, errors.New("VERSION_OUTPUT_LIMIT")
	}
	return b.Buffer.Write(p)
}

func hostTarget() string {
	if runtime.GOOS == "windows" {
		return "win32"
	}
	return runtime.GOOS
}

func verifyImage(data []byte, target, arch string) error {
	if target == "win32" {
		f, err := pe.NewFile(bytes.NewReader(data))
		if err != nil {
			return errors.New("WINDOWS_NATIVE_IMAGE_REQUIRED")
		}
		defer f.Close()
		machine := map[string]uint16{"amd64": pe.IMAGE_FILE_MACHINE_AMD64, "arm64": pe.IMAGE_FILE_MACHINE_ARM64}
		if machine[arch] == 0 || f.Machine != machine[arch] {
			return errors.New("NATIVE_IMAGE_ARCHITECTURE_MISMATCH")
		}
		return nil
	}
	if target != "darwin" {
		return errors.New("TARGET_NOT_SUPPORTED")
	}
	if arch == "universal" {
		f, err := macho.NewFatFile(bytes.NewReader(data))
		if err != nil {
			return errors.New("MAC_UNIVERSAL_IMAGE_REQUIRED")
		}
		defer f.Close()
		found := map[macho.Cpu]bool{}
		for _, a := range f.Arches {
			found[a.Cpu] = true
		}
		if !found[macho.CpuAmd64] || !found[macho.CpuArm64] || len(found) != 2 {
			return errors.New("MAC_UNIVERSAL_ARCHITECTURES_MISMATCH")
		}
		return nil
	}
	f, err := macho.NewFile(bytes.NewReader(data))
	if err != nil {
		return errors.New("MAC_NATIVE_IMAGE_REQUIRED")
	}
	defer f.Close()
	cpu := map[string]macho.Cpu{"amd64": macho.CpuAmd64, "arm64": macho.CpuArm64}
	if cpu[arch] == 0 || f.Cpu != cpu[arch] {
		return errors.New("NATIVE_IMAGE_ARCHITECTURE_MISMATCH")
	}
	return nil
}

func checkedVersion(binary, expectedVersion, expectedBuildID string) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, binary, "version")
	out := &boundedOutput{maximum: 65536}
	errout := &boundedOutput{maximum: 65536}
	c.Stdout, c.Stderr = out, errout
	if err := c.Run(); err != nil {
		return "", "", errors.New("NATIVE_VERSION_EXECUTION_FAILED")
	}
	return validateVersionOutput(out.Bytes(), expectedVersion, expectedBuildID)
}

func validateVersionOutput(output []byte, expectedVersion, expectedBuildID string) (string, string, error) {
	// Missing false-valued coverage flags must not be confused with an actual
	// declaration by the native runtime. Require the complete known contract.
	var fields map[string]json.RawMessage
	if json.Unmarshal(output, &fields) != nil {
		return "", "", errors.New("NATIVE_VERSION_RESPONSE_REJECTED")
	}
	for _, key := range []string{"componentOnly", "fullEnvironmentSimulation", "physicalHardwareSimulation", "officialClientBundled"} {
		raw, exists := fields[key]
		if !exists || (string(raw) != "true" && string(raw) != "false") {
			return "", "", errors.New("NATIVE_VERSION_RESPONSE_REJECTED")
		}
	}
	var version struct {
		Name          string `json:"name"`
		Version       string `json:"version"`
		BuildID       string `json:"buildID"`
		ComponentOnly bool   `json:"componentOnly"`
		Full          bool   `json:"fullEnvironmentSimulation"`
		Hardware      bool   `json:"physicalHardwareSimulation"`
		Bundled       bool   `json:"officialClientBundled"`
	}
	if json.Unmarshal(output, &version) != nil || version.Name != "HONG AI Native Environment Workbench and Tool Privacy" || version.Version != expectedVersion || !version.ComponentOnly || version.Full || version.Hardware || version.Bundled || version.BuildID == "" || len(version.BuildID) > 128 || strings.ContainsAny(version.BuildID, "\r\n\x00") {
		return "", "", errors.New("NATIVE_VERSION_RESPONSE_REJECTED")
	}
	if expectedBuildID != "" && version.BuildID != expectedBuildID {
		return "", "", errors.New("NATIVE_BUILD_ID_MISMATCH")
	}
	return version.Version, version.BuildID, nil
}

func Build(c BuildConfig) (BuildReceipt, error) {
	r := BuildReceipt{}
	if c.Target != "win32" && c.Target != "darwin" {
		return r, errors.New("TARGET_NOT_SUPPORTED")
	}
	if c.Target != hostTarget() {
		return r, errors.New("NATIVE_TARGET_HOST_REQUIRED_NO_CROSS_PLATFORM_VERSION_CLAIM")
	}
	if c.Architecture != "amd64" && c.Architecture != "arm64" && !(c.Target == "darwin" && c.Architecture == "universal") {
		return r, errors.New("ARCHITECTURE_NOT_SUPPORTED")
	}
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$`).MatchString(c.BundleVersion) || c.ExpectedVersion == "" {
		return r, errors.New("EXPLICIT_VALID_VERSIONS_REQUIRED")
	}
	if !regexp.MustCompile(`^[a-fA-F0-9]{64}$`).MatchString(c.ExpectedSHA256) {
		return r, errors.New("TRUSTED_BINARY_SHA256_REQUIRED")
	}
	if !filepath.IsAbs(c.Binary) || !filepath.IsAbs(c.Output) || strings.ToLower(filepath.Ext(c.Output)) != ".mcpb" {
		return r, errors.New("ABSOLUTE_BINARY_AND_MCPB_OUTPUT_REQUIRED")
	}
	info, err := os.Lstat(c.Binary)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 32<<20 {
		return r, errors.New("SELECTED_BINARY_INVALID_OR_TOO_LARGE")
	}
	data, err := os.ReadFile(c.Binary)
	if err != nil {
		return r, errors.New("SELECTED_BINARY_UNREADABLE")
	}
	if digest(data) != strings.ToLower(c.ExpectedSHA256) {
		return r, errors.New("TRUSTED_BINARY_SHA256_MISMATCH")
	}
	if err = verifyImage(data, c.Target, c.Architecture); err != nil {
		return r, err
	}
	version, buildID, err := checkedVersion(c.Binary, c.ExpectedVersion, c.ExpectedBuildID)
	if err != nil {
		return r, err
	}
	after, err := os.ReadFile(c.Binary)
	if err != nil || digest(after) != digest(data) {
		return r, errors.New("BINARY_CHANGED_DURING_VERSION_CHECK")
	}
	name := "hongai-tools"
	if c.Target == "win32" {
		name += ".exe"
	}
	manifest := makeManifest(c.Target, name, c.BundleVersion)
	if err = validateOfficialManifest(manifest); err != nil {
		return r, err
	}
	manifestJSON, _ := json.MarshalIndent(manifest, "", "  ")
	manifestJSON = append(manifestJSON, '\n')
	r = BuildReceipt{Schema: "hongai.native-mcpb-build.v1", Target: c.Target, Architecture: c.Architecture, NativeSHA256: digest(data), NativeVersion: version, NativeBuildID: buildID, NativeVersionExecuted: true, ExecutionPlatform: runtime.GOOS, ExecutionArchitecture: runtime.GOARCH, ManifestSchemaSHA256: digest(officialSchema)}
	receiptJSON, _ := json.MarshalIndent(r, "", "  ")
	receiptJSON = append(receiptJSON, '\n')
	files := map[string][]byte{"manifest.json": manifestJSON, "server/" + name: data, "PACKAGING.json": receiptJSON, "README.txt": []byte(bundleReadme), "LICENSE.Go-BSD.txt": goLicense, "LICENSE.MCPB.txt": mcpbLicense, "THIRD-PARTY-NOTICES.txt": []byte(thirdPartyNotices)}
	names := []string{}
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var sums strings.Builder
	for _, name := range names {
		sums.WriteString(digest(files[name]) + "  " + name + "\n")
	}
	files["SHA256SUMS"] = []byte(sums.String())
	names = append(names, "SHA256SUMS")
	sort.Strings(names)
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for _, name := range names {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		h.SetModTime(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
		h.SetMode(0644)
		if strings.HasPrefix(name, "server/") {
			h.SetMode(0755)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			return BuildReceipt{}, errors.New("ARCHIVE_ENTRY_FAILED")
		}
		if _, err = w.Write(files[name]); err != nil {
			return BuildReceipt{}, errors.New("ARCHIVE_WRITE_FAILED")
		}
	}
	if err = zw.Close(); err != nil {
		return BuildReceipt{}, errors.New("ARCHIVE_FINALIZE_FAILED")
	}
	if err = verifyArchiveBytes(archive.Bytes(), files); err != nil {
		return BuildReceipt{}, err
	}
	// O_EXCL preserves an earlier delivery artifact. No customer paths are read
	// or serialized by the builder. Only this explicitly chosen output is made.
	f, err := os.OpenFile(c.Output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return BuildReceipt{}, errors.New("OUTPUT_EXISTS_OR_PARENT_UNAVAILABLE")
	}
	_, writeErr := io.Copy(f, bytes.NewReader(archive.Bytes()))
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return BuildReceipt{}, errors.New("OUTPUT_WRITE_INCOMPLETE_REVIEW_SELECTED_FILE")
	}
	// Verify what was actually persisted, not just the in-memory ZIP and its
	// expected receipt. A changed/truncated artifact must never return success.
	persisted, err := os.ReadFile(c.Output)
	if err != nil || digest(persisted) != digest(archive.Bytes()) {
		return BuildReceipt{}, errors.New("OUTPUT_READBACK_SHA256_MISMATCH")
	}
	if err = verifyArchiveBytes(persisted, files); err != nil {
		return BuildReceipt{}, err
	}
	r.ArchiveSHA256, r.ArchiveBytes = digest(persisted), len(persisted)
	return r, nil
}

func verifyArchiveBytes(data []byte, expected map[string][]byte) error {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(z.File) != len(expected) {
		return errors.New("ARCHIVE_READBACK_INVALID")
	}
	seen := map[string]bool{}
	for _, file := range z.File {
		want, exists := expected[file.Name]
		if !exists || seen[file.Name] || !file.Mode().IsRegular() || file.UncompressedSize64 != uint64(len(want)) {
			return errors.New("ARCHIVE_READBACK_ENTRY_MISMATCH")
		}
		seen[file.Name] = true
		reader, err := file.Open()
		if err != nil {
			return errors.New("ARCHIVE_READBACK_ENTRY_FAILED")
		}
		got, readErr := io.ReadAll(io.LimitReader(reader, int64(len(want))+1))
		closeErr := reader.Close()
		if readErr != nil || closeErr != nil || !bytes.Equal(got, want) {
			return errors.New("ARCHIVE_READBACK_CONTENT_MISMATCH")
		}
	}
	return nil
}

const thirdPartyNotices = `HONG AI Tool Privacy - third-party notices

The bundled native Go executable includes the Go runtime and standard library.
Copyright 2009 The Go Authors. See LICENSE.Go-BSD.txt for the complete BSD
copyright notice, redistribution conditions and disclaimer. This inclusion
does not imply endorsement by Google LLC or the Go contributors.

This package uses the public MCPB manifest format. The source builder mirrors
the official MCPB JSON schema and preserves the upstream project's applicable
licensing notice and full license text unchanged in LICENSE.MCPB.txt. Source
provenance is retained in native-mcpb/schema/SOURCE.md. This notice does not
replace or simplify the upstream licensing transition terms. Neither that
license nor this packaging receipt is an endorsement or certification by
Anthropic or the Model Context Protocol project.

The component does not bundle the official Claude application. The selected
third-party upstream MCP server is not included and retains its own license.
`

const bundleReadme = `HONG AI Tool Privacy: selected local MCP bridge

Import this MCPB using Claude Desktop's custom Desktop Extensions interface.
Select the existing approved native-tools data root and ONE protected .binding
file prepared for the same customer account and root. There are no path defaults.
The native program launches only: bridge --binding <selection> --data-root <root>.

No bindings are generated at startup. This extension does not scan customer
files, change Claude configuration directly, modify host networking, download
Claude, replace hardware/OS signals, or inspect account credentials. Claude's
own extension installation naturally registers the chosen extension.

Preparation is currently a separate explicitly approved step: native-tools
install --request <chosen-request> uses the selected policy and DOES change the
MCP configuration named in that request, with protected backup and conflict-safe
restore. Do not run that step implicitly or while Claude is running. Review the
existing native-tools preparation/restore guide first. This MCPB does not remove
or replace the existing prepared server entry: disable that one entry in the
client UI if the duplicate is not wanted. Never delete the protected data root.

Coverage is only the selected local stdio tool and the approved supported
policy fields/encodings. Other tools, remote MCP, native Claude requests,
arbitrary child processes and unknown encodings remain outside this component.
This is not complete environment simulation or an account-safety guarantee.

Missing, wrong-root, wrong-user or altered bindings stop with a symbolic error.
Normal macOS Keychain and OS security prompts may still require user approval.
No administrator/root mode or disabled signature checks are required by this
extension. Do not bypass OS security warnings for an untrusted download.

The package has a native version/hash build receipt, not a publisher signature
or proof of acceptance by an installed official Claude client. Verify delivery
hashes out of band. For removal, uninstall this extension through Claude; keep
the approved data root for any existing prepared entries and recovery data.
`
