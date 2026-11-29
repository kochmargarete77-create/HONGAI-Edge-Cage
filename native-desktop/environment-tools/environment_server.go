package main

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed environment_ui.html
var environmentUI []byte

//go:embed environment_ui.js
var environmentJS []byte

type workbenchAddress struct {
	PID      int    `json:"pid"`
	BaseURL  string `json:"baseUrl"`
	Token    string `json:"token"`
	Instance string `json:"instance"`
}
type environmentOperations struct {
	inventory    func(context.Context) (EnvironmentInventory, error)
	coherence    func(context.Context) (coherenceReport, error)
	probe        func(context.Context, EnvironmentSettings) (ProxyObservation, error)
	launch       func(context.Context, OfficialClient) error
	reveal       func(context.Context, string) error
	readSettings func(context.Context, string) (EnvironmentSettings, error)
}
type environmentServer struct {
	root, token, baseURL, instance string
	mu                             sync.Mutex
	busy                           bool
	operation                      string
	lastCode                       string
	configurationIssue             string
	inventory                      *EnvironmentInventory
	coherence                      *coherenceReport
	coherenceStatus                string
	probe                          *ProxyObservation
	settings                       *EnvironmentSettings
	ops                            environmentOperations
	shutdown                       func()
	ctx                            context.Context
	cancel                         context.CancelFunc
	workers                        sync.WaitGroup
	closing                        bool
}

func newEnvironmentServer(root, base, token string, ops environmentOperations) *environmentServer {
	ctx, cancel := context.WithCancel(context.Background())
	s := &environmentServer{root: root, baseURL: base, token: token, instance: randomName(), ops: ops, lastCode: "READY_FOR_INVENTORY", coherenceStatus: "NOT_RUN", ctx: ctx, cancel: cancel}
	if previous, err := loadEnvironmentCoherence(root); err != nil {
		s.coherenceStatus = "RESTORE_REVIEW"
	} else if previous != nil {
		s.coherence, s.coherenceStatus = previous, "PREVIOUS_SESSION"
	}
	readSettings := ops.readSettings
	if readSettings == nil {
		readSettings = func(_ context.Context, root string) (EnvironmentSettings, error) {
			return loadEnvironmentSettings(root)
		}
	}
	if c, e := readSettings(ctx, root); e == nil {
		s.settings = &c
	} else if _, statError := os.Lstat(filepath.Join(root, "environment-settings.sealed")); !os.IsNotExist(statError) {
		s.lastCode = "EXISTING_SETTINGS_UNREADABLE_RESTORE_OR_REVIEW_REQUIRED"
		s.configurationIssue = s.lastCode
	}
	return s
}

// An explicit recovery read must not refresh cleanup markers, create a key or
// rewrite ciphertext. platformOpen only requests an existing platform key.
func readExistingEnvironmentSettings(ctx context.Context, root string) (EnvironmentSettings, error) {
	var settings EnvironmentSettings
	if ctx.Err() != nil {
		return settings, errors.New("SETTINGS_RELOAD_CANCELLED")
	}
	if !validEnvironmentOwner(root) {
		return settings, errors.New("ENVIRONMENT_OWNERSHIP_REQUIRED")
	}
	sealed, err := readSmall(filepath.Join(root, "environment-settings.sealed"))
	if err != nil {
		return settings, err
	}
	plain, err := platformOpen(sealed, root)
	if err != nil {
		return settings, err
	}
	if ctx.Err() != nil {
		return settings, errors.New("SETTINGS_RELOAD_CANCELLED")
	}
	if json.Unmarshal(plain, &settings) != nil {
		return settings, errors.New("ENVIRONMENT_SETTINGS_INVALID")
	}
	return settings, validateEnvironmentSettings(settings)
}
func apiError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": code})
}
func safeEnvironmentCode(e error) string {
	if e == nil {
		return "SUCCESS"
	}
	c := e.Error()
	for _, r := range c {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_') {
			return "OPERATION_FAILED_RAW_DETAILS_NOT_LOGGED"
		}
	}
	if len(c) > 100 || len(c) == 0 {
		return "OPERATION_FAILED_RAW_DETAILS_NOT_LOGGED"
	}
	return c
}

func environmentJSONContentType(r *http.Request) bool {
	media, parameters, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" {
		return false
	}
	for name, value := range parameters {
		if name != "charset" || !strings.EqualFold(value, "utf-8") {
			return false
		}
	}
	return true
}

// Reject an oversized valid prefix, duplicate members, case aliases and trailing
// JSON instead of accepting whichever value encoding/json happens to choose.
func readEnvironmentObject(r *http.Request, maximum int64, allowed ...string) ([]byte, error) {
	b, e := io.ReadAll(io.LimitReader(r.Body, maximum+1))
	if e != nil || int64(len(b)) > maximum {
		return nil, errors.New("REQUEST_BODY_LIMIT_EXCEEDED")
	}
	object, e := parseObject(b)
	if e != nil {
		return nil, errors.New("REQUEST_JSON_INVALID")
	}
	for member := range object {
		permitted := false
		for _, name := range allowed {
			if member == name {
				permitted = true
				break
			}
		}
		if !permitted {
			return nil, errors.New("REQUEST_FIELD_NOT_SUPPORTED")
		}
	}
	return b, nil
}

func (s *environmentServer) markClosing() {
	s.mu.Lock()
	s.closing = true
	s.cancel()
	s.mu.Unlock()
}
func (s *environmentServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	uHost := strings.TrimPrefix(s.baseURL, "http://")
	if r.Host != uHost {
		apiError(w, 403, "LOCAL_HOST_MISMATCH")
		return
	}
	if r.URL.RawQuery != "" {
		apiError(w, 400, "QUERY_ARGUMENTS_NOT_SUPPORTED")
		return
	}
	if r.URL.Path == "/" && r.Method == "GET" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(environmentUI)
		return
	}
	if r.URL.Path == "/workbench.js" && r.Method == "GET" {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write(environmentJS)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		apiError(w, 404, "NOT_FOUND")
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+s.token)) != 1 {
		apiError(w, 401, "LOCAL_SESSION_AUTHENTICATION_REQUIRED")
		return
	}
	if r.Method != "GET" && r.Header.Get("Origin") != s.baseURL {
		apiError(w, 403, "LOCAL_ORIGIN_MISMATCH")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	switch {
	case r.URL.Path == "/api/ping" && r.Method == "GET":
		_ = json.NewEncoder(w).Encode(map[string]any{"instance": s.instance, "version": environmentVersion})
	case (r.URL.Path == "/api/support" && r.Method == "GET") || (r.URL.Path == "/api/support/export" && r.Method == "POST"):
		if r.Method == "POST" {
			if !environmentJSONContentType(r) {
				apiError(w, 415, "JSON_CONTENT_TYPE_REQUIRED")
				return
			}
			if _, e := readEnvironmentObject(r, 128); e != nil {
				apiError(w, 400, safeEnvironmentCode(e))
				return
			}
		}
		s.mu.Lock()
		if s.closing || s.ctx.Err() != nil || s.busy {
			s.mu.Unlock()
			apiError(w, 409, "WORKBENCH_IS_STOPPING")
			return
		}
		var cached *EnvironmentInventory
		if s.inventory != nil {
			value := *s.inventory
			cached = &value
		}
		var cachedSettings *EnvironmentSettings
		if s.settings != nil {
			value := *s.settings
			cachedSettings = &value
		}
		cachedCoherence, cachedCoherenceStatus := s.coherence, s.coherenceStatus
		s.busy = true
		s.workers.Add(1)
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			s.busy = false
			s.mu.Unlock()
			s.workers.Done()
		}()
		ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
		defer cancel()
		report, e := environmentSupportReport(ctx, s.root, func(context.Context) (EnvironmentInventory, error) {
			if cached == nil {
				return EnvironmentInventory{}, errors.New("INVENTORY_NOT_READY_REFRESH_FIRST")
			}
			return *cached, nil
		}, environmentSupportOptions{SettingsCached: true, Settings: cachedSettings, CoherenceCached: true, Coherence: cachedCoherence, CoherenceStatus: cachedCoherenceStatus})
		if e != nil {
			apiError(w, 409, safeEnvironmentCode(e))
			return
		}
		if r.Method == "POST" {
			path, e := saveEnvironmentSupportExport(s.root, report)
			if e != nil {
				apiError(w, 409, safeEnvironmentCode(e))
				return
			}
			revealRequested := false
			if s.ops.reveal != nil && s.ctx.Err() == nil {
				revealRequested = s.ops.reveal(ctx, s.root) == nil
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "DIAGNOSTIC_SAVED", "filePath": path, "folderOpenRequested": revealRequested})
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="HONGAI-Support.json"`)
		_ = json.NewEncoder(w).Encode(report)
	case r.URL.Path == "/api/status" && r.Method == "GET":
		s.mu.Lock()
		snapshot := map[string]any{"version": environmentVersion, "busy": s.busy, "operation": s.operation, "lastCode": s.lastCode, "configurationIssue": s.configurationIssue, "inventory": s.inventory, "probe": s.probe, "settings": s.settings, "realCoherence": s.coherence, "realCoherenceStatus": s.coherenceStatus, "cleanupProtection": environmentCleanupSummary(s.root), "capabilities": map[string]bool{"officialPackageIdentityPreserved": true, "hostNetworkMutation": false, "accountRequiredForPreparation": false, "realFactCoherenceCheck": true, "cleanupProtectionMarkers": true, "externalCleanerInterception": false, "hardwareSimulation": false, "nativeAllEgressEnforcement": false, "authenticatedBusinessAccepted": false, "fullEnvironmentAccepted": false}}
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(snapshot)
	case r.URL.Path == "/api/settings" && r.Method == "POST":
		if !environmentJSONContentType(r) {
			apiError(w, 415, "JSON_CONTENT_TYPE_REQUIRED")
			return
		}
		var c EnvironmentSettings
		b, e := readEnvironmentObject(r, 8192, "version", "proxyUrl", "expectedExit", "timeZone", "hostAssessmentConfirmed")
		if e != nil {
			apiError(w, 400, safeEnvironmentCode(e))
			return
		}
		decoder := json.NewDecoder(strings.NewReader(string(b)))
		decoder.DisallowUnknownFields()
		if e = decoder.Decode(&c); e != nil {
			apiError(w, 400, "SETTINGS_FIELDS_INVALID")
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closing || s.ctx.Err() != nil {
			apiError(w, 409, "WORKBENCH_IS_STOPPING")
			return
		}
		if s.busy {
			apiError(w, 409, "OPERATION_ALREADY_RUNNING")
			return
		}
		if s.configurationIssue != "" {
			apiError(w, 409, "EXISTING_SETTINGS_UNREADABLE_RESTORE_OR_REVIEW_REQUIRED")
			return
		}
		if e = appendEnvironmentEvent(s.root, "SETTINGS", "SAVE_REQUESTED"); e != nil {
			apiError(w, 409, safeEnvironmentCode(e))
			return
		}
		if e = saveEnvironmentSettings(s.root, c); e != nil {
			apiError(w, 400, safeEnvironmentCode(e))
			return
		}
		s.settings = &c
		s.probe = nil
		s.lastCode = "SETTINGS_SAVED_NO_HOST_CHANGE"
		if appendEnvironmentEvent(s.root, "SETTINGS", "SAVED_NO_HOST_CHANGE") != nil {
			s.lastCode = "SETTINGS_SAVED_AUDIT_REVIEW_REQUIRED"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": s.lastCode})
	case r.URL.Path == "/api/action" && r.Method == "POST":
		if !environmentJSONContentType(r) {
			apiError(w, 415, "JSON_CONTENT_TYPE_REQUIRED")
			return
		}
		var input struct {
			Action string `json:"action"`
		}
		b, e := readEnvironmentObject(r, 1024, "action")
		if e != nil || json.Unmarshal(b, &input) != nil {
			apiError(w, 400, "ACTION_INVALID")
			return
		}
		if input.Action != "inventory" && input.Action != "probe" && input.Action != "launch" && input.Action != "coherence" && input.Action != "reload-settings" {
			apiError(w, 400, "ACTION_NOT_SUPPORTED")
			return
		}
		if e := s.startAction(input.Action); e != nil {
			apiError(w, 409, safeEnvironmentCode(e))
			return
		}
		w.WriteHeader(202)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "STARTED", "action": input.Action})
	case r.URL.Path == "/api/stop" && r.Method == "POST":
		// The stop body is optional, but if supplied it must be one bounded empty
		// object. Closing admission is synchronous, before Shutdown runs elsewhere.
		if r.Body != nil {
			b, e := io.ReadAll(io.LimitReader(r.Body, 1025))
			if e != nil || len(b) > 1024 {
				apiError(w, 400, "STOP_BODY_INVALID")
				return
			}
			if len(strings.TrimSpace(string(b))) != 0 {
				v, e := parseObject(b)
				if e != nil || len(v) != 0 {
					apiError(w, 400, "STOP_BODY_INVALID")
					return
				}
			}
		}
		s.markClosing()
		if s.shutdown != nil {
			go s.shutdown()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "WORKBENCH_STOPPING_OFFICIAL_CLIENT_UNCHANGED"})
	default:
		apiError(w, 405, "METHOD_OR_PATH_NOT_SUPPORTED")
	}
}
func (s *environmentServer) startAction(action string) error {
	if action != "inventory" && action != "probe" && action != "launch" && action != "coherence" && action != "reload-settings" {
		return errors.New("ACTION_NOT_SUPPORTED")
	}
	s.mu.Lock()
	if s.closing || s.ctx.Err() != nil {
		s.mu.Unlock()
		return errors.New("WORKBENCH_IS_STOPPING")
	}
	if s.busy {
		s.mu.Unlock()
		return errors.New("OPERATION_ALREADY_RUNNING")
	}
	var cfg EnvironmentSettings
	if action == "probe" || action == "launch" {
		if s.configurationIssue != "" {
			s.mu.Unlock()
			return errors.New("EXISTING_SETTINGS_UNREADABLE_RESTORE_OR_REVIEW_REQUIRED")
		}
		if s.settings == nil {
			s.mu.Unlock()
			return errors.New("APPROVED_CONFIGURATION_REQUIRED")
		}
		cfg = *s.settings
		if action == "launch" && !cfg.HostAssessmentConfirmed {
			s.mu.Unlock()
			return errors.New("COMPLETE_STAGE_ONE_ASSESSMENT_FIRST")
		}
	}
	eventKind, requestedCode := strings.ToUpper(action), "REQUESTED"
	if action == "reload-settings" {
		eventKind, requestedCode = "SETTINGS", "RELOAD_REQUESTED"
	}
	if e := appendEnvironmentEvent(s.root, eventKind, requestedCode); e != nil {
		s.mu.Unlock()
		return e
	}
	s.busy = true
	s.operation = action
	s.lastCode = "RUNNING"
	if action == "coherence" {
		s.coherenceStatus = "RUNNING"
	}
	s.workers.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.workers.Done()
		duration := 65 * time.Second
		if action == "coherence" {
			duration = 85 * time.Second
		}
		ctx, cancel := context.WithTimeout(s.ctx, duration)
		defer cancel()
		var e error
		var inv *EnvironmentInventory
		var probe *ProxyObservation
		var coherence *coherenceReport
		var reloadedSettings *EnvironmentSettings
		coherenceSaved := false
		if action == "reload-settings" {
			loader := s.ops.readSettings
			if loader == nil {
				loader = readExistingEnvironmentSettings
			}
			var loaded EnvironmentSettings
			loaded, e = loader(ctx, s.root)
			if e == nil {
				e = validateEnvironmentSettings(loaded)
				if e == nil {
					reloadedSettings = &loaded
				}
			}
		}
		if action == "coherence" {
			if s.ops.coherence == nil {
				e = errors.New("COHERENCE_COLLECTOR_UNAVAILABLE")
			} else {
				var report coherenceReport
				report, e = s.ops.coherence(ctx)
				if e == nil && ctx.Err() != nil {
					e = errors.New("COHERENCE_COLLECTION_CANCELLED")
				}
				if e == nil {
					report, e = freezeEnvironmentCoherence(report)
					if e == nil {
						coherence = &report
						coherenceSaved = saveEnvironmentCoherenceGated(s.root, report, func(commit func() error) error {
							return s.commitCoherence(ctx, coherence, commit)
						}) == nil
					}
				}
			}
		}
		if action == "inventory" || action == "launch" {
			var i EnvironmentInventory
			i, e = s.ops.inventory(ctx)
			if e == nil {
				inv = &i
			}
		}
		if e == nil && (action == "probe" || action == "launch") {
			var p ProxyObservation
			p, e = s.ops.probe(ctx, cfg)
			if e == nil {
				probe = &p
			}
			if e == nil && action == "launch" && !p.Matched {
				e = errors.New("PROXY_HEALTH_NOT_ACCEPTED_NO_CLIENT_LAUNCH")
			}
		}
		if e == nil && action == "launch" {
			if ctx.Err() != nil {
				e = errors.New("WORKBENCH_OPERATION_CANCELLED")
			} else if inv == nil || !inv.Client.Installed || !inv.Client.Verified {
				e = errors.New("VERIFIED_OFFICIAL_CLIENT_REQUIRED")
			} else if inv.TimeZone != cfg.TimeZone {
				e = errors.New("TIME_ZONE_DIFFERENCE_REQUIRES_REVIEW_NO_SETTINGS_CHANGED")
			} else {
				e = s.ops.launch(ctx, inv.Client)
			}
		}
		code := safeEnvironmentCode(e)
		if e == nil {
			switch action {
			case "inventory":
				code = "INVENTORY_COMPLETED_NO_ACCOUNT_READ"
			case "coherence":
				code = "COHERENCE_CHECK_COMPLETED"
				if !coherenceSaved {
					code = "COHERENCE_RECORD_SAVE_FAILED"
				}
			case "probe":
				code = probe.Status
			case "launch":
				code = "OFFICIAL_ACTIVATION_REQUESTED_ACCOUNT_TEST_PENDING"
			}
		}
		s.mu.Lock()
		if action == "reload-settings" {
			if s.closing || s.ctx.Err() != nil || ctx.Err() != nil {
				// A stopped/cancelled read cannot replace cached settings or
				// make an existing configuration issue disappear.
				code = "SETTINGS_RELOAD_CANCELLED"
			} else if e != nil || reloadedSettings == nil {
				s.configurationIssue = "EXISTING_SETTINGS_UNREADABLE_RESTORE_OR_REVIEW_REQUIRED"
				code = s.configurationIssue
			} else {
				s.settings = reloadedSettings
				s.configurationIssue = ""
				s.probe = nil
				code = "SETTINGS_RELOADED_EXISTING_CIPHERTEXT"
			}
		}
		if action == "coherence" {
			if coherenceSaved {
				// A completed pointer commit precedes a later stop request. Keep
				// cache, durable history and final status in agreement.
				s.coherence, s.coherenceStatus = coherence, "COMPLETED"
				code = "COHERENCE_CHECK_COMPLETED"
			} else if ctx.Err() != nil || s.closing {
				s.coherenceStatus = "CANCELLED"
				code = "COHERENCE_COLLECTION_CANCELLED"
			} else if e != nil || coherence == nil {
				s.coherenceStatus = "FAILED"
			} else {
				s.coherence = coherence
				s.coherenceStatus = "COMPLETED_UNSAVED"
				if coherenceSaved {
					s.coherenceStatus = "COMPLETED"
				}
			}
		}
		if inv != nil {
			s.inventory = inv
		}
		if probe != nil {
			s.probe = probe
		}
		s.lastCode = code
		s.busy = false
		s.operation = ""
		if appendEnvironmentEvent(s.root, eventKind, code) != nil {
			s.lastCode = "ACTION_COMPLETED_AUDIT_REVIEW_REQUIRED"
		}
		s.mu.Unlock()
	}()
	return nil
}

// Serialize the short durable-pointer commit with stop admission. If stop wins,
// old history remains current; if commit wins, a subsequent stop cannot relabel
// that saved record as cancelled. Record-file preparation stays outside mu.
func (s *environmentServer) commitCoherence(ctx context.Context, report *coherenceReport, commit func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || s.ctx.Err() != nil || ctx.Err() != nil {
		return errors.New("COHERENCE_COLLECTION_CANCELLED")
	}
	if err := commit(); err != nil {
		return err
	}
	s.coherence, s.coherenceStatus = report, "COMPLETED"
	return nil
}

func reuseEnvironmentWorkbench(root string, noBrowser bool) (bool, error) {
	p := filepath.Join(root, "workbench-address.sealed")
	b, e := readSmall(p)
	if e != nil {
		return false, nil
	}
	b, e = platformOpen(b, root)
	if e != nil {
		return false, nil
	}
	var a workbenchAddress
	if json.Unmarshal(b, &a) != nil || !environmentProcessAlive(a.PID) {
		return false, nil
	}
	u, e := url.Parse(a.BaseURL)
	if e != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false, errors.New("ACTIVE_WORKBENCH_ADDRESS_INVALID")
	}
	// Parse independently; no ambient proxy and no redirects may be used for local reuse.
	addr := strings.TrimPrefix(a.BaseURL, "http://")
	if _, _, e = net.SplitHostPort(addr); e != nil {
		return false, errors.New("ACTIVE_WORKBENCH_ADDRESS_INVALID")
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("REDIRECT_NOT_ALLOWED") }}
	req, _ := http.NewRequest("GET", a.BaseURL+"/api/ping", nil)
	req.Header.Set("Authorization", "Bearer "+a.Token)
	resp, e := client.Do(req)
	if e != nil {
		return false, nil
	}
	defer resp.Body.Close()
	var v struct {
		Instance string `json:"instance"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&v) != nil || v.Instance != a.Instance {
		return false, nil
	}
	if !noBrowser {
		if e = openEnvironmentBrowser(a.BaseURL + "/#" + a.Token); e != nil {
			return false, e
		}
	}
	return true, nil
}
func serveEnvironment(root string, noBrowser bool, duration time.Duration) error {
	if active, e := reuseEnvironmentWorkbench(root, noBrowser); e != nil {
		return e
	} else if active {
		return nil
	}
	release, e := acquireEnvironmentLock(root, "workbench-active.lock")
	if e != nil {
		return e
	}
	defer release()
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return errors.New("LOOPBACK_WORKBENCH_LISTENER_UNAVAILABLE")
	}
	defer listener.Close()
	base := "http://" + listener.Addr().String()
	token := randomName() + randomName()
	s := newEnvironmentServer(root, base, token, environmentOperations{inventory: inventoryEnvironment, coherence: collectRealCoherenceReport, probe: probeEnvironmentProxy, launch: launchOfficialClient, reveal: revealEnvironmentDiagnostics})
	defer func() {
		s.markClosing()
		done := make(chan struct{})
		go func() { s.workers.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}()
	server := &http.Server{Handler: s, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, IdleTimeout: 20 * time.Second, MaxHeaderBytes: 8192}
	s.shutdown = func() {
		s.markClosing()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}
	a := workbenchAddress{PID: os.Getpid(), BaseURL: base, Token: token, Instance: s.instance}
	b, _ := json.Marshal(a)
	sealed, e := platformSeal(b, root)
	if e != nil {
		return e
	}
	if e = atomicReplace(filepath.Join(root, "workbench-address.sealed"), sealed); e != nil {
		return e
	}
	_ = appendEnvironmentEvent(root, "WORKBENCH", "STARTED_LOOPBACK_ONLY")
	if !noBrowser {
		go func() { time.Sleep(150 * time.Millisecond); _ = openEnvironmentBrowser(base + "/#" + token) }()
	}
	if e = s.startAction("inventory"); e != nil {
		s.mu.Lock()
		s.lastCode = safeEnvironmentCode(e)
		s.mu.Unlock()
	}
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				s.mu.Lock()
				installed := s.inventory != nil && s.inventory.Client.Installed && s.inventory.Client.Verified
				busy := s.busy
				s.mu.Unlock()
				if !installed && !busy {
					_ = s.startAction("inventory")
				}
			}
		}
	}()
	timer := time.AfterFunc(duration, s.shutdown)
	defer timer.Stop()
	e = server.Serve(listener)
	if e != nil && e != http.ErrServerClosed {
		return errors.New("WORKBENCH_SERVER_STOPPED")
	}
	_ = appendEnvironmentEvent(root, "WORKBENCH", "STOPPED_NETWORK_AND_CLIENT_UNCHANGED")
	return nil
}
