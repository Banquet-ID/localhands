package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateBrowserUploadFile(t *testing.T) {
	a, root := testAgent(t)
	path := filepath.Join(root, "jadwal.xlsx")
	if err := os.WriteFile(path, []byte("xlsx"), 0o600); err != nil {
		t.Fatal(err)
	}

	resolved, selector, size, err := a.validateBrowserUploadFile(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if resolved == "" || selector != `input[type="file"]` || size != 4 {
		t.Fatalf("resolved=%q selector=%q size=%d", resolved, selector, size)
	}

	if _, _, _, err := a.validateBrowserUploadFile(filepath.Join(root, "tidak-ada.xlsx"), ""); err == nil {
		t.Fatal("file tidak ada harus ditolak")
	}
	if _, _, _, err := a.validateBrowserUploadFile(root, ""); err == nil {
		t.Fatal("folder harus ditolak")
	}
	if _, _, _, err := a.validateBrowserUploadFile("", ""); err == nil {
		t.Fatal("path kosong harus ditolak")
	}

	outside := filepath.Join(t.TempDir(), "luar.xlsx")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := a.validateBrowserUploadFile(outside, ""); err == nil {
		t.Fatal("path di luar folder izin harus ditolak")
	}

	sshDir := filepath.Join(root, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(sshDir, "id_ed25519")
	if err := os.WriteFile(key, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := a.validateBrowserUploadFile(key, ""); err == nil {
		t.Fatal("path sensitif harus ditolak")
	}
}

func TestBrowserUploadFileRouteValidation(t *testing.T) {
	a, root := testAgent(t)
	outside := filepath.Join(t.TempDir(), "luar.xlsx")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"targetId":"tab-1","path":` + strconvQuote(outside) + `}`)
	rec := request(a, http.MethodPost, "/api/browser/upload-file", body, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("outside status=%d body=%s", rec.Code, rec.Body.String())
	}
	// File valid tapi Chrome belum terhubung: error gateway, bukan sukses palsu.
	inside := filepath.Join(root, "jadwal.xlsx")
	if err := os.WriteFile(inside, []byte("xlsx"), 0o600); err != nil {
		t.Fatal(err)
	}
	body = []byte(`{"targetId":"tab-1","path":` + strconvQuote(inside) + `}`)
	rec = request(a, http.MethodPost, "/api/browser/upload-file", body, true)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "error") {
		t.Fatalf("no-chrome status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func strconvQuote(s string) string {
	return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"`
}
