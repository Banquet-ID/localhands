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

func cleanupTestAgent(t *testing.T) (*agent, string, time.Time) {
	t.Helper()
	root := t.TempDir()
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.Local)
	a := &agent{
		configDir:            filepath.Join(root, "config"),
		auditPath:            filepath.Join(root, "config", "audit.jsonl"),
		cleanupTempDir:       filepath.Join(root, "LocalAppData", "Temp"),
		cleanupARoot:         filepath.Join(root, "A"),
		cleanupQuarantineDir: filepath.Join(root, "LocalAppData", "LocalHands", "Quarantine"),
		cleanupExePath:       filepath.Join(root, "A", "Tools", "LocalHands-0.2.5.exe"),
		cleanupClock:         func() time.Time { return now },
		cfg: settings{
			AllowedRoots:    []string{filepath.Join(root, "A")},
			AllowedPrograms: []allowedProgram{},
		},
	}
	for _, dir := range []string{
		a.cleanupTempDir,
		filepath.Join(a.cleanupARoot, "_tmp"),
		filepath.Join(a.cleanupARoot, "tmp"),
		filepath.Join(a.cleanupARoot, "Tools"),
		a.configDir,
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return a, root, now
}

func writeAged(t *testing.T, path, content string, mod time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatal(err)
	}
}

func TestCleanupPreviewKeepsYoungAndSkipsSymlink(t *testing.T) {
	a, _, now := cleanupTestAgent(t)
	writeAged(t, filepath.Join(a.cleanupTempDir, "old.tmp"), "12345", now.Add(-48*time.Hour))
	writeAged(t, filepath.Join(a.cleanupTempDir, "young.tmp"), "123", now.Add(-time.Hour))
	target := filepath.Join(a.cleanupTempDir, "target.tmp")
	writeAged(t, target, "x", now.Add(-72*time.Hour))
	if err := os.Symlink(target, filepath.Join(a.cleanupTempDir, "link.tmp")); err != nil {
		t.Skipf("symlink tidak bisa dibuat: %v", err)
	}
	cat := a.cleanupCategoryPreview(cleanupTempUser)
	paths := map[string]bool{}
	for _, item := range cat.Items {
		paths[filepath.Base(item.Path)] = true
	}
	if !paths["old.tmp"] || !paths["target.tmp"] || paths["young.tmp"] || paths["link.tmp"] {
		t.Fatalf("preview items salah: %+v", cat.Items)
	}
	reasons := ""
	for _, skip := range cat.Skipped {
		reasons += filepath.Base(skip.Path) + ":" + skip.Reason + " "
	}
	if !strings.Contains(reasons, "young.tmp:masih muda") || !strings.Contains(reasons, "link.tmp:symlink") {
		t.Fatalf("alasan skip tidak lengkap: %s", reasons)
	}
}

func TestCleanupTmpARequiresDriveAAllowedAndAge(t *testing.T) {
	a, _, now := cleanupTestAgent(t)
	writeAged(t, filepath.Join(a.cleanupARoot, "_tmp", "old.txt"), "lama", now.Add(-8*24*time.Hour))
	writeAged(t, filepath.Join(a.cleanupARoot, "tmp", "young.txt"), "baru", now.Add(-24*time.Hour))
	cat := a.cleanupCategoryPreview(cleanupTmpA)
	if cat.Count != 1 || filepath.Base(cat.Items[0].Path) != "old.txt" {
		t.Fatalf("tmp-a preview salah: %+v", cat)
	}
	a.cfg.AllowedRoots = []string{}
	cat = a.cleanupCategoryPreview(cleanupTmpA)
	if cat.Available {
		t.Fatal("tmp-a harus tidak tersedia bila A: bukan folder izin")
	}
}

func TestCleanupAgentLamaKeepsRunningAndHighest(t *testing.T) {
	a, _, now := cleanupTestAgent(t)
	tools := filepath.Join(a.cleanupARoot, "Tools")
	for _, name := range []string{
		"LocalHands-0.2.5.exe", "LocalHands-0.2.4.exe", "LocalHands-0.2.2.exe",
		"KakamLaptopAgent-0.1.5.exe", "KakamLaptopAgent.exe", "ProgramLain.exe",
	} {
		writeAged(t, filepath.Join(tools, name), "exe", now.Add(-time.Hour))
	}
	cat := a.cleanupCategoryPreview(cleanupAgentLama)
	if cat.Count != 4 {
		t.Fatalf("agent lama harus 4 item, dapat %+v", cat.Items)
	}
	for _, item := range cat.Items {
		if strings.Contains(item.Path, "0.2.5") || strings.Contains(item.Path, "ProgramLain") {
			t.Fatalf("item yang harus dipertahankan ikut: %s", item.Path)
		}
	}
	// Running exe is not the highest: both must be kept.
	a.cleanupExePath = filepath.Join(tools, "LocalHands-0.2.4.exe")
	cat = a.cleanupCategoryPreview(cleanupAgentLama)
	if cat.Count != 3 {
		t.Fatalf("running + tertinggi harus dipertahankan, dapat %+v", cat.Items)
	}
}

func TestCleanupPathOutsideCategoriesRejected(t *testing.T) {
	a, root, _ := cleanupTestAgent(t)
	for _, tc := range []struct{ category, path string }{
		{cleanupTempUser, filepath.Join(root, "Downloads", "video.mp4")},
		{cleanupTempUser, filepath.Join(a.cleanupTempDir, "sub", "nested.tmp")},
		{cleanupTmpA, filepath.Join(a.cleanupARoot, "03. TEMPORARY", "x.txt")},
		{cleanupAgentLama, filepath.Join(a.cleanupARoot, "Tools", "ProgramLain.exe")},
		{"downloads", filepath.Join(root, "Downloads", "video.mp4")},
	} {
		if a.cleanupPathAllowed(tc.category, tc.path) {
			t.Fatalf("path di luar kategori diterima: %s %s", tc.category, tc.path)
		}
	}
	if _, err := validateCleanupCategories([]string{"downloads"}, true); err == nil {
		t.Fatal("kategori downloads harus ditolak")
	}
	if _, err := validateCleanupCategories(nil, true); err == nil {
		t.Fatal("kategori kosong untuk run harus ditolak")
	}
}

func TestCleanupRunQuarantineManifestRestore(t *testing.T) {
	a, _, now := cleanupTestAgent(t)
	old := filepath.Join(a.cleanupTempDir, "old.tmp")
	writeAged(t, old, "isi-temp", now.Add(-72*time.Hour))
	result, err := a.runCleanup([]string{cleanupTempUser})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Moved) != 1 {
		t.Fatalf("harus 1 item berpindah: %+v", result)
	}
	if _, err := os.Lstat(old); !os.IsNotExist(err) {
		t.Fatal("file asal harus sudah berpindah")
	}
	moved := result.Moved[0]
	data, err := os.ReadFile(moved.QuarantinePath)
	if err != nil || string(data) != "isi-temp" {
		t.Fatalf("isi karantina salah: %q %v", data, err)
	}
	manifestData, err := os.ReadFile(result.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest cleanupManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil || len(manifest.Entries) != 1 {
		t.Fatalf("manifest salah: %v %+v", err, manifest)
	}
	restored, err := a.restoreCleanup(result.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(restored.Restored) != 1 {
		t.Fatalf("restore harus 1 item: %+v", restored)
	}
	data, err = os.ReadFile(old)
	if err != nil || string(data) != "isi-temp" {
		t.Fatalf("file hasil restore salah: %q %v", data, err)
	}
}

func TestCleanupRestoreRefusesOverwrite(t *testing.T) {
	a, _, now := cleanupTestAgent(t)
	old := filepath.Join(a.cleanupTempDir, "old.tmp")
	writeAged(t, old, "asli", now.Add(-72*time.Hour))
	result, err := a.runCleanup([]string{cleanupTempUser})
	if err != nil {
		t.Fatal(err)
	}
	writeAged(t, old, "pengganti", now)
	restored, err := a.restoreCleanup(result.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(restored.Restored) != 0 || len(restored.Skipped) == 0 {
		t.Fatalf("restore harus menolak menimpa: %+v", restored)
	}
	data, _ := os.ReadFile(old)
	if string(data) != "pengganti" {
		t.Fatal("file pengganti tidak boleh tertimpa")
	}
	if _, err := os.Lstat(result.Moved[0].QuarantinePath); err != nil {
		t.Fatal("file karantina harus tetap ada setelah restore ditolak")
	}
}

func TestCleanupRunHandlerRequiresConfirm(t *testing.T) {
	a, _, _ := cleanupTestAgent(t)
	req := httptest.NewRequest(http.MethodPost, "/api/cleanup/run",
		strings.NewReader(`{"categories":["temp-user"],"confirm":false}`))
	rec := httptest.NewRecorder()
	a.cleanupRunHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tanpa confirm harus 400, dapat %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/cleanup/run",
		strings.NewReader(`{"categories":["downloads"],"confirm":true}`))
	rec = httptest.NewRecorder()
	a.cleanupRunHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("kategori liar harus 400, dapat %d", rec.Code)
	}
}
