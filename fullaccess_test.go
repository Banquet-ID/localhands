package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func settingsRequest(a *agent, method, target string, body []byte, withToken bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	if withToken {
		req.Header.Set("X-Settings-Token", a.settingsToken)
	}
	rec := httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	return rec
}

// Full Akses can only be switched on from local Settings: every remote/API
// route must fail to enable it.
func TestFullAccessCannotBeEnabledViaAPI(t *testing.T) {
	a, _ := testAgent(t)
	payload := []byte(`{"minutes":30}`)

	// No API route exists for it (Bearer auth, remote caller).
	for _, target := range []string{"/api/full-access", "/api/settings/full-access"} {
		rec := request(a, http.MethodPost, target, payload, true)
		if a.fullAccessActive() {
			t.Fatalf("API request to %s enabled Full Akses (status %d)", target, rec.Code)
		}
	}
	// Settings route without the Settings token: rejected.
	rec := settingsRequest(a, http.MethodPost, "/api/settings/full-access", payload, false)
	if rec.Code != http.StatusUnauthorized || a.fullAccessActive() {
		t.Fatalf("no-token status=%d active=%v", rec.Code, a.fullAccessActive())
	}
	// Proxied request (Tailscale headers) even with token: rejected.
	req := httptest.NewRequest(http.MethodPost, "/api/settings/full-access", bytes.NewReader(payload))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Settings-Token", a.settingsToken)
	req.Header.Set("Tailscale-User-Login", "someone@example.com")
	rec2 := httptest.NewRecorder()
	a.routes().ServeHTTP(rec2, req)
	if rec2.Code != http.StatusForbidden || a.fullAccessActive() {
		t.Fatalf("proxied status=%d active=%v", rec2.Code, a.fullAccessActive())
	}
	// Smuggling fullAccess fields through a Settings PUT: ignored.
	put, _ := json.Marshal(map[string]any{
		"allowedRoots": []string{}, "allowedPrograms": []any{},
		"maxDownloadBytes": 25 * 1024 * 1024,
		"fullAccess":       true, "fullAccessSecondsRemaining": 3600,
	})
	rec = settingsRequest(a, http.MethodPut, "/api/settings", put, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("put status=%d body=%s", rec.Code, rec.Body.String())
	}
	if a.fullAccessActive() {
		t.Fatal("Settings PUT enabled Full Akses")
	}
	// Only 30/60 minutes, even from Settings.
	rec = settingsRequest(a, http.MethodPost, "/api/settings/full-access", []byte(`{"minutes":9999}`), true)
	if rec.Code != http.StatusBadRequest || a.fullAccessActive() {
		t.Fatalf("minutes=9999 status=%d active=%v", rec.Code, a.fullAccessActive())
	}
	// Legit Settings-local enable + stop.
	rec = settingsRequest(a, http.MethodPost, "/api/settings/full-access", payload, true)
	if rec.Code != http.StatusOK || !a.fullAccessActive() {
		t.Fatalf("enable status=%d body=%s", rec.Code, rec.Body.String())
	}
	if remaining := a.fullAccessRemaining(); remaining <= 29*60 || remaining > 30*60 {
		t.Fatalf("remaining=%d", remaining)
	}
	rec = settingsRequest(a, http.MethodPost, "/api/settings/full-access/stop", []byte(`{}`), true)
	if rec.Code != http.StatusOK || a.fullAccessActive() {
		t.Fatalf("stop status=%d active=%v", rec.Code, a.fullAccessActive())
	}
}

func TestFullAccessExpiryAndRestart(t *testing.T) {
	a, root := testAgent(t)
	outside := filepath.Join(t.TempDir(), "bebas.txt")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Off: outside folder rejected.
	if _, err := a.resolveAllowedPath(outside, true); err == nil {
		t.Fatal("outside path allowed while Full Akses off")
	}
	a.enableFullAccess(80 * time.Millisecond)
	if _, err := a.resolveAllowedPath(outside, true); err != nil {
		t.Fatalf("outside path rejected during Full Akses: %v", err)
	}
	// Sensitive paths stay blocked even while FULL.
	ssh := filepath.Join(root, ".ssh", "id_ed25519")
	if _, err := a.resolveAllowedPath(ssh, false); err == nil {
		t.Fatal("sensitive path allowed during Full Akses")
	}
	time.Sleep(160 * time.Millisecond)
	if a.fullAccessActive() {
		t.Fatal("Full Akses did not auto-expire")
	}
	if _, err := a.resolveAllowedPath(outside, true); err == nil {
		t.Fatal("outside path still allowed after expiry")
	}

	// Restart: a fresh agent on the same config dir starts with it off,
	// and nothing about Full Akses was persisted.
	a.enableFullAccess(time.Hour)
	restarted, err := newAgent(a.configDir)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.fullAccessActive() {
		t.Fatal("Full Akses survived restart")
	}
	data, err := os.ReadFile(filepath.Join(a.configDir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "full") {
		t.Fatalf("settings.json must not persist Full Akses: %s", data)
	}
}

func TestFullAccessProgramRunAndHealthAndAudit(t *testing.T) {
	a, root := testAgent(t)
	exe := fakeExe(t, root, "Bebas.exe", "#!/bin/sh\nexit 0\n")
	payload, _ := json.Marshal(map[string]any{"program": exe})

	// Off: unticked free path rejected (existing rule).
	rec := request(a, http.MethodPost, "/api/programs/run", payload, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("run while off status=%d", rec.Code)
	}
	a.enableFullAccess(time.Hour)
	defer a.disableFullAccess()

	// Health reports it.
	rec = request(a, http.MethodGet, "/api/health", nil, true)
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if health["fullAccess"] != true || health["name"] != "LocalHands" || health["version"] != version {
		t.Fatalf("health=%v", health)
	}
	// Program list still ticked-only during FULL.
	rec = request(a, http.MethodGet, "/api/programs", nil, true)
	if strings.Contains(rec.Body.String(), "Bebas") {
		t.Fatalf("program list leaked unticked program: %s", rec.Body.String())
	}
	// Run by absolute path works during FULL.
	rec = request(a, http.MethodPost, "/api/programs/run", payload, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("run during FULL status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Shell hosts stay blocked even during FULL.
	shell := fakeExe(t, root, "cmd.exe", "#!/bin/sh\nexit 0\n")
	payload, _ = json.Marshal(map[string]any{"program": shell})
	rec = request(a, http.MethodPost, "/api/programs/run", payload, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("shell host during FULL status=%d", rec.Code)
	}
	// Audit entries during FULL carry the FULL marker.
	audit, err := os.ReadFile(a.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(audit), `"mode":"FULL"`) {
		t.Fatalf("audit missing FULL marker:\n%s", audit)
	}
}

func TestFullAccessPermanentLocalOnlyPersistAndStop(t *testing.T) {
	a, root := testAgent(t)
	confirm := []byte(`{"confirm":true}`)

	// Remote/API routes cannot enable permanent mode.
	for _, target := range []string{"/api/full-access/permanent", "/api/settings/full-access/permanent"} {
		rec := request(a, http.MethodPost, target, confirm, true)
		if a.fullAccessPermanent() {
			t.Fatalf("API request to %s enabled permanent (status %d)", target, rec.Code)
		}
	}
	// No Settings token / proxied: rejected.
	rec := settingsRequest(a, http.MethodPost, "/api/settings/full-access/permanent", confirm, false)
	if rec.Code != http.StatusUnauthorized || a.fullAccessPermanent() {
		t.Fatalf("no-token status=%d permanent=%v", rec.Code, a.fullAccessPermanent())
	}
	req := httptest.NewRequest(http.MethodPost, "/api/settings/full-access/permanent", bytes.NewReader(confirm))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Settings-Token", a.settingsToken)
	req.Header.Set("Tailscale-User-Login", "someone@example.com")
	rec2 := httptest.NewRecorder()
	a.routes().ServeHTTP(rec2, req)
	if rec2.Code != http.StatusForbidden || a.fullAccessPermanent() {
		t.Fatalf("proxied status=%d permanent=%v", rec2.Code, a.fullAccessPermanent())
	}
	// PUT smuggling is ignored.
	put, _ := json.Marshal(map[string]any{
		"allowedRoots": []string{}, "allowedPrograms": []any{},
		"maxDownloadBytes": 25 * 1024 * 1024, "fullAccessPermanent": true,
	})
	rec = settingsRequest(a, http.MethodPut, "/api/settings", put, true)
	if rec.Code != http.StatusOK || a.fullAccessPermanent() {
		t.Fatalf("put smuggle status=%d permanent=%v", rec.Code, a.fullAccessPermanent())
	}
	// Explicit confirm required.
	rec = settingsRequest(a, http.MethodPost, "/api/settings/full-access/permanent", []byte(`{}`), true)
	if rec.Code != http.StatusBadRequest || a.fullAccessPermanent() {
		t.Fatalf("no-confirm status=%d permanent=%v", rec.Code, a.fullAccessPermanent())
	}
	// Legit local enable: active, health + audit marker, sensitive blocked.
	rec = settingsRequest(a, http.MethodPost, "/api/settings/full-access/permanent", confirm, true)
	if rec.Code != http.StatusOK || !a.fullAccessPermanent() || !a.fullAccessActive() {
		t.Fatalf("enable status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = request(a, http.MethodGet, "/api/health", nil, true)
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	if health["fullAccess"] != true || health["fullAccessPermanent"] != true || health["fullAccessMode"] != "permanent" {
		t.Fatalf("health=%v", health)
	}
	ssh := filepath.Join(root, ".ssh", "id_ed25519")
	if _, err := a.resolveAllowedPath(ssh, false); err == nil {
		t.Fatal("sensitive path allowed during FULL-PERMANEN")
	}
	shell := fakeExe(t, root, "cmd.exe", "#!/bin/sh\nexit 0\n")
	payload, _ := json.Marshal(map[string]any{"program": shell})
	rec = request(a, http.MethodPost, "/api/programs/run", payload, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("shell host during FULL-PERMANEN status=%d", rec.Code)
	}
	audit, err := os.ReadFile(a.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(audit), `"mode":"FULL-PERMANEN"`) {
		t.Fatalf("audit missing FULL-PERMANEN marker:\n%s", audit)
	}
	// Persists across restart (same config dir).
	restarted, err := newAgent(a.configDir)
	if err != nil {
		t.Fatal(err)
	}
	if !restarted.fullAccessPermanent() || !restarted.fullAccessActive() {
		t.Fatal("permanent mode did not survive restart")
	}
	// Stop clears it and persists off.
	rec = settingsRequest(restarted, http.MethodPost, "/api/settings/full-access/stop", []byte(`{}`), true)
	if rec.Code != http.StatusOK || restarted.fullAccessPermanent() || restarted.fullAccessActive() {
		t.Fatalf("stop status=%d body=%s", rec.Code, rec.Body.String())
	}
	again, err := newAgent(a.configDir)
	if err != nil {
		t.Fatal(err)
	}
	if again.fullAccessPermanent() {
		t.Fatal("permanent mode still on after stop+restart")
	}
}
