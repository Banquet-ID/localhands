package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func postShutdown(a *agent, body string, headers map[string]string, remoteAddr string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/settings/shutdown", bytes.NewReader([]byte(body)))
	req.RemoteAddr = remoteAddr
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	return rec
}

func waitHook(t *testing.T, ch chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("exit hook tidak terpicu")
	}
}

func TestShutdownTanpaTokenSettingsDitolak(t *testing.T) {
	a, _ := testAgent(t)
	called := make(chan struct{}, 1)
	a.shutdownHook = func() { called <- struct{}{} }
	rec := postShutdown(a, `{"confirm":true}`, nil, "127.0.0.1:12345")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	select {
	case <-called:
		t.Fatal("hook terpicu tanpa token Settings")
	case <-time.After(400 * time.Millisecond):
	}
}

func TestShutdownDenganAPIKeyDitolak(t *testing.T) {
	a, _ := testAgent(t)
	called := make(chan struct{}, 1)
	a.shutdownHook = func() { called <- struct{}{} }
	// API key jarak jauh (yang dipakai Muse lewat Tailscale) bukan token
	// Settings: harus ditolak walau request-nya dari loopback.
	rec := postShutdown(a, `{"confirm":true}`,
		map[string]string{"Authorization": "Bearer " + a.apiKey}, "127.0.0.1:12345")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("API key status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Token Settings pun ditolak bila datang lewat proxy/Tailscale.
	rec = postShutdown(a, `{"confirm":true}`,
		map[string]string{"X-Settings-Token": a.settingsToken, "Tailscale-User-Login": "pemilik@example.com"},
		"127.0.0.1:12345")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("tailscale status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Dan dari IP non-loopback.
	rec = postShutdown(a, `{"confirm":true}`,
		map[string]string{"X-Settings-Token": a.settingsToken}, "100.80.1.2:12345")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback status=%d body=%s", rec.Code, rec.Body.String())
	}
	select {
	case <-called:
		t.Fatal("hook terpicu oleh request yang harus ditolak")
	case <-time.After(400 * time.Millisecond):
	}
}

func TestShutdownTokenSettingsMemicuExitHook(t *testing.T) {
	a, _ := testAgent(t)
	called := make(chan struct{}, 1)
	a.shutdownHook = func() { called <- struct{}{} }
	autostartCalls := []bool{}
	a.autostartSetter = func(enabled bool) error {
		autostartCalls = append(autostartCalls, enabled)
		return nil
	}
	rec := postShutdown(a, `{"confirm":true,"disableAutostart":false}`,
		map[string]string{"X-Settings-Token": a.settingsToken}, "127.0.0.1:12345")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "LocalHands mati") {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	waitHook(t, called)
	if len(autostartCalls) != 0 {
		t.Fatalf("autostart disentuh padahal pilihan matikan sekarang saja: %v", autostartCalls)
	}
}

func TestShutdownAutostartOffMenghapusEntri(t *testing.T) {
	a, _ := testAgent(t)
	called := make(chan struct{}, 1)
	a.shutdownHook = func() { called <- struct{}{} }
	autostartCalls := []bool{}
	a.autostartSetter = func(enabled bool) error {
		autostartCalls = append(autostartCalls, enabled)
		return nil
	}
	rec := postShutdown(a, `{"confirm":true,"disableAutostart":true}`,
		map[string]string{"X-Settings-Token": a.settingsToken}, "127.0.0.1:12345")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	waitHook(t, called)
	if len(autostartCalls) != 1 || autostartCalls[0] != false {
		t.Fatalf("autostartSetter calls=%v, mau [false]", autostartCalls)
	}
}

func TestShutdownTanpaKonfirmasiDitolak(t *testing.T) {
	a, _ := testAgent(t)
	called := make(chan struct{}, 1)
	a.shutdownHook = func() { called <- struct{}{} }
	rec := postShutdown(a, `{"confirm":false}`,
		map[string]string{"X-Settings-Token": a.settingsToken}, "127.0.0.1:12345")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	select {
	case <-called:
		t.Fatal("hook terpicu tanpa konfirmasi")
	case <-time.After(400 * time.Millisecond):
	}
}

func TestPauseBedaDariOff(t *testing.T) {
	a, root := testAgent(t)
	called := make(chan struct{}, 1)
	a.shutdownHook = func() { called <- struct{}{} }
	a.mu.Lock()
	a.cfg.Paused = true
	a.mu.Unlock()
	// Pause: agent hidup, health menjawab, perintah lain ditolak 423,
	// dan proses tidak mati.
	rec := request(a, http.MethodGet, "/api/health", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("health saat pause status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = request(a, http.MethodGet, "/api/files/list?path="+root, nil, true)
	if rec.Code != http.StatusLocked {
		t.Fatalf("list saat pause status=%d body=%s", rec.Code, rec.Body.String())
	}
	select {
	case <-called:
		t.Fatal("pause mematikan proses, harusnya tidak")
	case <-time.After(300 * time.Millisecond):
	}
	// OFF tetap bisa dari Settings walau sedang pause.
	rec = postShutdown(a, `{"confirm":true}`,
		map[string]string{"X-Settings-Token": a.settingsToken}, "127.0.0.1:12345")
	if rec.Code != http.StatusOK {
		t.Fatalf("shutdown saat pause status=%d body=%s", rec.Code, rec.Body.String())
	}
	waitHook(t, called)
}
