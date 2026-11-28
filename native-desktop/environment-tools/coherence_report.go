package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"html/template"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

//go:embed coherence_report.html
var coherencePage string

const coherenceOutputMarker = "HONGAI-REAL-COHERENCE-REPORTS-v1\n"

func reserveCoherenceDirectory(output string) (string, error) {
	if !filepath.IsAbs(output) || filepath.Dir(output) == output || len(filepath.Base(output)) < 4 {
		return "", errors.New("COHERENCE_DEDICATED_ABSOLUTE_OUTPUT_REQUIRED")
	}
	output = filepath.Clean(output)
	if _, err := realPath(filepath.Dir(output), true); err != nil {
		return "", errors.New("COHERENCE_EXISTING_LOCAL_PARENT_REQUIRED")
	}
	created := false
	if _, err := os.Lstat(output); os.IsNotExist(err) {
		if err = os.Mkdir(output, 0700); err != nil {
			return "", errors.New("COHERENCE_OUTPUT_CREATE_FAILED")
		}
		created = true
	}
	if _, err := realPath(output, true); err != nil {
		return "", errors.New("COHERENCE_OUTPUT_LINK_OR_TYPE_REQUIRES_REVIEW")
	}
	marker := filepath.Join(output, ".hongai-coherence-output")
	if created {
		if err := writeCoherenceExclusive(marker, []byte(coherenceOutputMarker)); err != nil {
			return "", err
		}
	}
	content, err := readSmall(marker)
	if err != nil || string(content) != coherenceOutputMarker {
		return "", errors.New("COHERENCE_UNOWNED_OUTPUT_DIRECTORY")
	}
	release, err := environmentTransitionGuard(output)
	if err != nil {
		return "", errors.New("COHERENCE_OUTPUT_RESERVATION_BUSY_OR_UNAVAILABLE")
	}
	defer release()
	entries, err := os.ReadDir(output)
	if err != nil {
		return "", errors.New("COHERENCE_OUTPUT_UNREADABLE")
	}
	count := 0
	for _, entry := range entries {
		if entry.Name() == ".hongai-coherence-output" || entry.Name() == ".environment-operations.guard" {
			continue
		}
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !strings.HasPrefix(entry.Name(), "run-") {
			return "", errors.New("COHERENCE_OUTPUT_UNKNOWN_FILES_PRESERVED")
		}
		count++
	}
	if count >= 20 {
		return "", errors.New("COHERENCE_REPORT_LIMIT_REACHED_KEEP_EXISTING")
	}
	directory, err := os.MkdirTemp(output, "run-")
	if err != nil {
		return "", errors.New("COHERENCE_RUN_DIRECTORY_CREATE_FAILED")
	}
	return directory, nil
}

func writeCoherenceExclusive(path string, content []byte) error {
	if len(content) > 2*1024*1024 {
		return errors.New("COHERENCE_REPORT_SIZE_LIMIT")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("COHERENCE_REPORT_CREATE_FAILED")
	}
	_, err = f.Write(content)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return errors.New("COHERENCE_REPORT_WRITE_FAILED")
	}
	return nil
}

func renderCoherenceReport(report coherenceReport) ([]byte, error) {
	t, err := template.New("coherence").Funcs(template.FuncMap{"resultLabel": coherenceDisplayResult, "statusLabel": coherenceStatusLabel, "capacity": coherenceCapacity}).Parse(coherencePage)
	if err != nil {
		return nil, errors.New("COHERENCE_REPORT_TEMPLATE_INVALID")
	}
	var output bytes.Buffer
	if err := t.Execute(&output, report); err != nil {
		return nil, errors.New("COHERENCE_REPORT_RENDER_FAILED")
	}
	if output.Len() > 2*1024*1024 {
		return nil, errors.New("COHERENCE_REPORT_SIZE_LIMIT")
	}
	return output.Bytes(), nil
}

func saveCoherenceReport(directory string, report coherenceReport) (string, error) {
	if _, err := realPath(directory, true); err != nil {
		return "", errors.New("COHERENCE_RUN_DIRECTORY_INVALID")
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", errors.New("COHERENCE_REPORT_JSON_FAILED")
	}
	page, err := renderCoherenceReport(report)
	if err != nil {
		return "", err
	}
	data = append(data, '\n')
	files := map[string][]byte{"HONGAI-真实环境自洽检查.json": data, "HONGAI-真实环境自洽检查.html": page}
	manifest := map[string]any{"schema": "hongai.real-coherence-manifest.v1", "runId": report.RunID, "files": map[string]string{}, "fullEnvironmentAccepted": false}
	for name, content := range files {
		if err := writeCoherenceExclusive(filepath.Join(directory, name), content); err != nil {
			return "", err
		}
		manifest["files"].(map[string]string)[name] = digest(content)
	}
	encoded, _ := json.MarshalIndent(manifest, "", "  ")
	if err := writeCoherenceExclusive(filepath.Join(directory, "SHA256SUMS.json"), append(encoded, '\n')); err != nil {
		return "", err
	}
	return filepath.Join(directory, "HONGAI-真实环境自洽检查.html"), nil
}

func openCoherenceReport(path string) error {
	if _, err := realPath(path, false); err != nil || !strings.HasSuffix(path, ".html") {
		return errors.New("COHERENCE_REPORT_OPEN_PATH_INVALID")
	}
	var command *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		windows := os.Getenv("WINDIR")
		if !filepath.IsAbs(windows) || strings.HasPrefix(windows, `\\`) {
			return errors.New("COHERENCE_BROWSER_UNAVAILABLE")
		}
		command = exec.Command(filepath.Join(windows, "System32", "rundll32.exe"), "url.dll,FileProtocolHandler", path)
	case "darwin":
		command = exec.Command("/usr/bin/open", path)
	default:
		return errors.New("WINDOWS_OR_MACOS_REQUIRED")
	}
	if err := command.Start(); err != nil {
		return errors.New("COHERENCE_BROWSER_OPEN_FAILED")
	}
	go func() { _ = command.Wait() }()
	return nil
}
