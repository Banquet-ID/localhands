package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestValidateDesktopPoint(t *testing.T) {
	if err := validateDesktopPoint(0, 0, 1920, 1080); err != nil {
		t.Fatal(err)
	}
	if err := validateDesktopPoint(1919, 1079, 1920, 1080); err != nil {
		t.Fatal(err)
	}
	for _, point := range [][2]int{{-1, 0}, {0, -1}, {1920, 0}, {0, 1080}, {5000, 5000}} {
		if err := validateDesktopPoint(point[0], point[1], 1920, 1080); err == nil {
			t.Fatalf("koordinat %v harus ditolak", point)
		}
	}
	if err := validateDesktopPoint(0, 0, 0, 0); err == nil {
		t.Fatal("ukuran layar nol harus ditolak")
	}
}

func TestValidateDesktopButton(t *testing.T) {
	for input, want := range map[string]string{"": "left", "left": "left", "RIGHT": "right", " middle ": "middle"} {
		got, err := validateDesktopButton(input)
		if err != nil || got != want {
			t.Fatalf("button %q = %q, %v; mau %q", input, got, err, want)
		}
	}
	if _, err := validateDesktopButton("double"); err == nil {
		t.Fatal("button double harus ditolak")
	}
}

func TestParseDesktopKey(t *testing.T) {
	valid := map[string]string{
		"enter":             "enter",
		"ESC":               "esc",
		"alt+tab":           "alt+tab",
		"ctrl+shift+delete": "ctrl+shift+delete",
		"f5":                "f5",
		"control+end":       "ctrl+end",
	}
	for input, want := range valid {
		modifiers, key, err := parseDesktopKey(input)
		if err != nil {
			t.Fatalf("key %q ditolak: %v", input, err)
		}
		got := strings.Join(append(append([]string{}, modifiers...), key), "+")
		if got != want {
			t.Fatalf("key %q = %q, mau %q", input, got, want)
		}
	}
	for _, input := range []string{"", "a", "ctrl+s", "win+r", "ctrl+ctrl+tab", "alt", "ctrl+", "f13", "super+tab"} {
		if _, _, err := parseDesktopKey(input); err == nil {
			t.Fatalf("key %q harus ditolak", input)
		}
	}
}

func TestDesktopRoutesNeedFullAccess(t *testing.T) {
	a, _ := testAgent(t)
	cases := []struct {
		method, path string
		body         []byte
	}{
		{http.MethodGet, "/api/desktop/screenshot", nil},
		{http.MethodGet, "/api/desktop/windows", nil},
		{http.MethodPost, "/api/desktop/click", []byte(`{"x":10,"y":10}`)},
		{http.MethodPost, "/api/desktop/type", []byte(`{"text":"halo"}`)},
		{http.MethodPost, "/api/desktop/key", []byte(`{"key":"enter"}`)},
		{http.MethodPost, "/api/desktop/scroll", []byte(`{"x":10,"y":10,"deltaY":-120}`)},
	}
	for _, tc := range cases {
		rec := request(a, tc.method, tc.path, tc.body, true)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "Full Access") {
			t.Fatalf("%s %s tanpa Full Access status=%d body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestDesktopRoutesValidationWithFullAccess(t *testing.T) {
	a, _ := testAgent(t)
	a.enableFullAccess(time.Hour)
	// Validasi yang gagal sebelum menyentuh platform: 400 di semua OS.
	bad := []struct {
		path string
		body []byte
	}{
		{"/api/desktop/click", []byte(`{"x":10,"y":10,"button":"double"}`)},
		{"/api/desktop/type", []byte(`{"text":""}`)},
		{"/api/desktop/key", []byte(`{"key":"ctrl+s"}`)},
		{"/api/desktop/scroll", []byte(`{"x":10,"y":10,"deltaY":0}`)},
	}
	for _, tc := range bad {
		rec := request(a, http.MethodPost, tc.path, tc.body, true)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s body=%s status=%d mau 400 (%s)", tc.path, tc.body, rec.Code, rec.Body.String())
		}
	}
}
