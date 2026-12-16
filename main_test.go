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
)

func testAgent(t *testing.T) (*agent, string) {
	t.Helper()
	configDir := t.TempDir()
	root := t.TempDir()
	a, err := newAgent(configDir)
	if err != nil {
		t.Fatal(err)
	}
	a.cfg.AllowedRoots = []string{root}
	if err := a.saveSettingsLocked(); err != nil {
		t.Fatal(err)
	}
	return a, root
}

func request(a *agent, method, target string, body []byte, auth bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:12345"
	if auth {
		req.Header.Set("Authorization", "Bearer "+a.apiKey)
	}
	rec := httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	return rec
}

func TestAuthRequired(t *testing.T) {
	a, _ := testAgent(t)
	rec := request(a, http.MethodGet, "/api/health", nil, false)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = request(a, http.MethodGet, "/api/health", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestFileCoreLoop(t *testing.T) {
	a, root := testAgent(t)
	path := filepath.Join(root, "catatan.txt")
	if err := os.WriteFile(path, []byte("halo Bangboss"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := request(a, http.MethodGet, "/api/files/list?path="+root, nil, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "catatan.txt") {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = request(a, http.MethodGet, "/api/files/read?path="+path, nil, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "halo Bangboss") {
		t.Fatalf("read status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = request(a, http.MethodGet, "/api/files/download?path="+path, nil, true)
	if rec.Code != http.StatusOK || rec.Body.String() != "halo Bangboss" || rec.Header().Get("X-SHA256") == "" {
		t.Fatalf("download status=%d body=%s", rec.Code, rec.Body.String())
	}
	uploadPath := filepath.Join(root, "hasil.txt")
	rec = request(a, http.MethodPost, "/api/files/upload?path="+uploadPath, []byte("hasil kerja"), true)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = request(a, http.MethodPost, "/api/files/upload?path="+uploadPath, []byte("timpa diam-diam"), true)
	if rec.Code != http.StatusConflict {
		t.Fatalf("overwrite status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestPathGuardAndSensitive(t *testing.T) {
	a, root := testAgent(t)
	outside := filepath.Join(t.TempDir(), "rahasia.txt")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := request(a, http.MethodGet, "/api/files/download?path="+outside, nil, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("outside status=%d body=%s", rec.Code, rec.Body.String())
	}
	sshDir := filepath.Join(root, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(sshDir, "id_ed25519")
	if err := os.WriteFile(key, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec = request(a, http.MethodGet, "/api/files/download?path="+key, nil, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("sensitive status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSettingsRequiresLocalToken(t *testing.T) {
	a, root := testAgent(t)
	req := httptest.NewRequest(http.MethodGet, "/api/settings", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	payload, _ := json.Marshal(settingsResponse{
		AllowedRoots: []string{root}, MaxDownloadBytes: 25 * 1024 * 1024,
	})
	req = httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader(payload))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Settings-Token", a.settingsToken)
	rec = httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestPausedBlocksToolsButHealthWorks(t *testing.T) {
	a, root := testAgent(t)
	a.cfg.Paused = true
	rec := request(a, http.MethodGet, "/api/health", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("health status=%d", rec.Code)
	}
	rec = request(a, http.MethodGet, "/api/files/list?path="+root, nil, true)
	if rec.Code != http.StatusLocked {
		t.Fatalf("paused status=%d body=%s", rec.Code, rec.Body.String())
	}
}
