package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestQuarantineMovesFileAndDirAndRestores(t *testing.T) {
	a, root, _ := cleanupTestAgent(t)
	file := filepath.Join(root, "A", "installer.exe")
	dir := filepath.Join(root, "A", "ADOBE 2025")
	writeAged(t, file, "exe", a.cleanupNow())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	result, err := a.runQuarantine([]string{file, dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Moved) != 2 || len(result.Skipped) != 0 {
		t.Fatalf("moved=%d skipped=%v", len(result.Moved), result.Skipped)
	}
	for _, p := range []string{file, dir} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("asal masih ada: %s", p)
		}
	}
	restored, err := a.restoreCleanup(result.ManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(restored.Restored) != 2 {
		t.Fatalf("restored=%d skipped=%v", len(restored.Restored), restored.Skipped)
	}
	if _, err := os.Lstat(file); err != nil {
		t.Fatal(err)
	}
}

func TestQuarantineRejectsUnsafePaths(t *testing.T) {
	a, root, _ := cleanupTestAgent(t)
	outside := filepath.Join(root, "outside.exe")
	writeAged(t, outside, "x", a.cleanupNow())
	sensitive := filepath.Join(root, "A", ".env")
	writeAged(t, sensitive, "x", a.cleanupNow())
	link := filepath.Join(root, "A", "link.exe")
	_ = os.Symlink(outside, link)
	result, err := a.runQuarantine([]string{
		outside, sensitive, link,
		filepath.Join(root, "A"), // allowed root itself
		filepath.VolumeName(root) + string(filepath.Separator),
		filepath.Join(root, "A", "tidak-ada.exe"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Moved) != 0 {
		t.Fatalf("seharusnya 0 dipindah, dapat %v", result.Moved)
	}
	if len(result.Skipped) != 6 {
		t.Fatalf("skipped=%d %v", len(result.Skipped), result.Skipped)
	}
	if _, err := os.Lstat(outside); err != nil {
		t.Fatal("file di luar izin ikut berpindah")
	}
}

func TestQuarantineHandlerRequiresConfirm(t *testing.T) {
	a, root, _ := cleanupTestAgent(t)
	file := filepath.Join(root, "A", "x.exe")
	writeAged(t, file, "x", a.cleanupNow())
	body, _ := json.Marshal(quarantineRequest{Paths: []string{file}})
	rec := httptest.NewRecorder()
	a.quarantineHandler(rec, httptest.NewRequest(http.MethodPost, "/api/quarantine", bytes.NewReader(body)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tanpa confirm harus 400, dapat %d", rec.Code)
	}
	if _, err := os.Lstat(file); err != nil {
		t.Fatal("file berpindah tanpa confirm")
	}
	body, _ = json.Marshal(quarantineRequest{Paths: []string{file}, Confirm: true})
	rec = httptest.NewRecorder()
	a.quarantineHandler(rec, httptest.NewRequest(http.MethodPost, "/api/quarantine", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("dengan confirm harus 200, dapat %d: %s", rec.Code, rec.Body.String())
	}
}
