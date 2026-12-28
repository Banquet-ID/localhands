package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Kandidat pertama kosong/tidak ada: token di kandidat kedua, lalu
// ketiga, harus tetap ketemu (bug lapangan v0.2.11).
func TestMT5TokenCandidateFallback(t *testing.T) {
	dir := t.TempDir()
	paths := []string{
		filepath.Join(dir, "satu", mt5TokenFileName),
		filepath.Join(dir, "dua", mt5TokenFileName),
		filepath.Join(dir, "tiga", mt5TokenFileName),
	}
	a := &agent{mt5TokenPaths: paths}

	// Belum ada file di mana pun: path yang dilaporkan kandidat pertama.
	if a.mt5TokenInstalled() {
		t.Fatal("installed true padahal tidak ada file token")
	}
	if got := a.mt5TokenPathUsed(); got != paths[0] {
		t.Fatalf("path dicari = %q, mau kandidat pertama %q", got, paths[0])
	}

	// Kandidat pertama ada tapi kosong, kedua berisi: kedua yang dipakai.
	if err := os.MkdirAll(filepath.Dir(paths[0]), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths[0], []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(paths[1]), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths[1], []byte(mt5TestToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := a.readMT5Token(); got != mt5TestToken {
		t.Fatalf("token kandidat kedua tidak ketemu: %q", got)
	}
	if got := a.mt5TokenPathUsed(); got != paths[1] {
		t.Fatalf("path dipakai = %q, mau %q", got, paths[1])
	}

	// Kedua dikosongkan, ketiga berisi: ketiga yang dipakai.
	if err := os.WriteFile(paths[1], []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(paths[2]), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths[2], []byte(" "+mt5TestToken+" "), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := a.readMT5Token(); got != mt5TestToken {
		t.Fatalf("token kandidat ketiga tidak ketemu: %q", got)
	}
	if got := a.mt5TokenPathUsed(); got != paths[2] {
		t.Fatalf("path dipakai = %q, mau %q", got, paths[2])
	}
}

// Kandidat dari env: LOCALAPPDATA dan USERPROFILE ikut dicoba, dan
// duplikat (termasuk beda huruf besar/kecil) dibuang.
func TestMT5TokenCandidatesFromEnv(t *testing.T) {
	dir := t.TempDir()
	local := filepath.Join(dir, "Local")
	profile := filepath.Join(dir, "Profile")
	t.Setenv("LOCALAPPDATA", local)
	t.Setenv("USERPROFILE", profile)
	got := mt5TokenCandidates()
	wantLocal := filepath.Join(local, "LocalHands", mt5TokenFileName)
	wantProfile := filepath.Join(profile, "AppData", "Local", "LocalHands", mt5TokenFileName)
	found := map[string]bool{}
	for _, p := range got {
		if found[strings.ToLower(p)] {
			t.Fatalf("kandidat duplikat: %q dalam %v", p, got)
		}
		found[strings.ToLower(p)] = true
	}
	if !found[strings.ToLower(wantLocal)] || !found[strings.ToLower(wantProfile)] {
		t.Fatalf("kandidat env tidak lengkap: %v", got)
	}
}

// Health melaporkan mt5McpTokenPath (path saja) dan installed yang benar.
func TestMT5HealthReportsTokenPath(t *testing.T) {
	dir := t.TempDir()
	paths := []string{
		filepath.Join(dir, "satu", mt5TokenFileName),
		filepath.Join(dir, "dua", mt5TokenFileName),
	}
	a := &agent{
		cdp:           &cdpManager{},
		rate:          map[string][]time.Time{},
		mt5TokenPaths: paths,
	}
	if err := os.MkdirAll(filepath.Dir(paths[1]), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(paths[1], []byte(mt5TestToken), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	a.healthHandler(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health status = %d; body %s", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["mt5McpTokenInstalled"] != true {
		t.Fatalf("mt5McpTokenInstalled = %v, mau true; body %s", payload["mt5McpTokenInstalled"], rec.Body.String())
	}
	if payload["mt5McpTokenPath"] != paths[1] {
		t.Fatalf("mt5McpTokenPath = %v, mau %q", payload["mt5McpTokenPath"], paths[1])
	}
	if strings.Contains(rec.Body.String(), mt5TestToken) {
		t.Fatal("token bocor ke health")
	}
}

// v0.2.14: kandidat Downloads pemilik dan folder exe yang sedang jalan
// ikut dicoba setelah kandidat AppData (dugaan virtualisasi AppData:
// file ada di Explorer tapi tidak ketemu dari proses ini).
func TestMT5TokenCandidatesDownloadsAndExeDir(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "Profile")
	exeDir := filepath.Join(dir, "Downloads")
	t.Setenv("LOCALAPPDATA", filepath.Join(dir, "Local"))
	t.Setenv("USERPROFILE", profile)
	orig := mt5ExecutablePath
	mt5ExecutablePath = func() (string, error) {
		return filepath.Join(exeDir, "LocalHands-0.2.14.exe"), nil
	}
	t.Cleanup(func() { mt5ExecutablePath = orig })

	got := mt5TokenCandidates()
	wantDownloads := filepath.Join(profile, "Downloads", mt5TokenFileName)
	wantExeDir := filepath.Join(exeDir, mt5TokenFileName)
	// Urutan: kandidat AppData dulu, Downloads, terakhir folder exe.
	if len(got) < 2 || got[len(got)-2] != wantDownloads || got[len(got)-1] != wantExeDir {
		t.Fatalf("kandidat Downloads/exe-dir tidak di urutan akhir: %v", got)
	}

	// Token hanya ada di folder exe: tetap ketemu, path itu yang dipakai.
	if err := os.MkdirAll(exeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wantExeDir, []byte(mt5TestToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &agent{}
	if got := a.readMT5Token(); got != mt5TestToken {
		t.Fatalf("token folder exe tidak ketemu: %q", got)
	}
	if got := a.mt5TokenPathUsed(); got != wantExeDir {
		t.Fatalf("path dipakai = %q, mau %q", got, wantExeDir)
	}
	diag := a.mt5TokenDiag()
	if len(diag) != len(got) {
		t.Fatalf("diag %d entri, mau %d (satu per kandidat)", len(diag), len(got))
	}
	last := diag[len(diag)-1]
	if last.Path != wantExeDir || !last.Exists || last.TrimmedLength != len(mt5TestToken) {
		t.Fatalf("diag kandidat exe-dir salah: %+v", last)
	}
}
