package main

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Computer-use desktop (v0.2.17): tangan GUI LocalHands — screenshot layar
// utama, daftar window, klik koordinat, ketik teks, tombol khusus, scroll.
// Ini cadangan terakhir sesudah jalur terstruktur (file, program tercentang,
// browser CDP); klik visual tidak deterministik, jadi pemanggil wajib
// screenshot bukti sebelum dan sesudah aksi penting.
//
// Guard: semua endpoint desktop wajib Full Access aktif (sementara atau
// permanen, dinyalakan pemilik dari Settings lokal) dan tercatat di audit
// log. Isi teks yang diketik dan judul window TIDAK pernah masuk audit.
//
// Koordinat: piksel fisik layar utama. Implementasi Windows menyetel thread
// ke DPI per-monitor-aware sebelum membaca ukuran layar, mengambil
// screenshot, dan mengklik, jadi koordinat screenshot dan klik berada dalam
// satu sistem yang sama. Sample ini hanya layar utama; monitor kedua tidak
// ditangkap dan tidak bisa diklik. Layar terkunci/tidur = operasi gagal
// jujur, tidak ada bypass.

type desktopWindow struct {
	Title   string `json:"title"`
	Process string `json:"process"`
	X       int    `json:"x"`
	Y       int    `json:"y"`
	Width   int    `json:"width"`
	Height  int    `json:"height"`
	Active  bool   `json:"active"`
}

var errDesktopNeedsFullAccess = errors.New("computer-use desktop butuh Full Access aktif (nyalakan dari Settings lokal)")

// requireDesktopFullAccess menolak operasi desktop tanpa Full Access.
// Audit dicatat pemanggil supaya nama tool-nya tepat.
func (a *agent) requireDesktopFullAccess() error {
	if !a.fullAccessActive() {
		return errDesktopNeedsFullAccess
	}
	return nil
}

func validateDesktopPoint(x, y, width, height int) error {
	if width <= 0 || height <= 0 {
		return errors.New("ukuran layar tidak terbaca")
	}
	if x < 0 || y < 0 || x >= width || y >= height {
		return fmt.Errorf("koordinat (%d,%d) di luar layar utama %dx%d", x, y, width, height)
	}
	return nil
}

func validateDesktopButton(button string) (string, error) {
	button = strings.ToLower(strings.TrimSpace(button))
	if button == "" {
		button = "left"
	}
	switch button {
	case "left", "right", "middle":
		return button, nil
	}
	return "", fmt.Errorf("button tidak dikenal: %q (left/right/middle)", button)
}

// desktopKeyVK adalah whitelist tombol khusus beserta virtual-key code
// Windows-nya. Di luar daftar ini ditolak, termasuk huruf/angka polos
// (ketik huruf lewat /api/desktop/type).
var desktopKeyVK = map[string]uint16{
	"enter": 0x0D, "tab": 0x09, "esc": 0x1B, "escape": 0x1B,
	"space": 0x20, "backspace": 0x08, "delete": 0x2E, "del": 0x2E,
	"left": 0x25, "up": 0x26, "right": 0x27, "down": 0x28,
	"home": 0x24, "end": 0x23, "pageup": 0x21, "pagedown": 0x22,
	"f1": 0x70, "f2": 0x71, "f3": 0x72, "f4": 0x73, "f5": 0x74, "f6": 0x75,
	"f7": 0x76, "f8": 0x77, "f9": 0x78, "f10": 0x79, "f11": 0x7A, "f12": 0x7B,
}

var desktopModifierVK = map[string]uint16{
	"ctrl": 0x11, "control": 0x11, "alt": 0x12, "shift": 0x10,
}

// parseDesktopKey menerima "enter", "ctrl+s"? Tidak — tombol akhir wajib
// whitelist di atas, jadi "ctrl+enter", "alt+tab", "shift+delete" boleh,
// huruf polos tidak. Modifier boleh lebih dari satu, tanpa duplikat.
func parseDesktopKey(input string) (modifiers []string, key string, err error) {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(input)), "+")
	if len(parts) == 0 || len(parts) > 4 {
		return nil, "", fmt.Errorf("tombol tidak dikenal: %q", input)
	}
	seen := map[string]bool{}
	for _, part := range parts[:len(parts)-1] {
		part = strings.TrimSpace(part)
		if _, ok := desktopModifierVK[part]; !ok {
			return nil, "", fmt.Errorf("modifier tidak dikenal: %q (ctrl/alt/shift)", part)
		}
		if part == "control" {
			part = "ctrl"
		}
		if seen[part] {
			return nil, "", fmt.Errorf("modifier duplikat: %q", part)
		}
		seen[part] = true
		modifiers = append(modifiers, part)
	}
	key = strings.TrimSpace(parts[len(parts)-1])
	if _, ok := desktopKeyVK[key]; !ok {
		return nil, "", fmt.Errorf("tombol tidak di whitelist: %q", key)
	}
	if key == "escape" {
		key = "esc"
	}
	if key == "del" {
		key = "delete"
	}
	return modifiers, key, nil
}

const desktopTypeMaxRunes = 10000

func (a *agent) desktopScreenshotHandler(w http.ResponseWriter, r *http.Request) {
	if err := a.requireDesktopFullAccess(); err != nil {
		a.audit("desktop_screenshot", "", false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	imageData, width, height, err := desktopScreenshotPNG()
	if err != nil {
		a.audit("desktop_screenshot", "", false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	a.audit("desktop_screenshot", fmt.Sprintf("%dx%d (%d byte)", width, height, len(imageData)), true, nil)
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Length", strconv.Itoa(len(imageData)))
	w.Header().Set("X-Screen-Width", strconv.Itoa(width))
	w.Header().Set("X-Screen-Height", strconv.Itoa(height))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(imageData)
}

func (a *agent) desktopWindowsHandler(w http.ResponseWriter, r *http.Request) {
	if err := a.requireDesktopFullAccess(); err != nil {
		a.audit("desktop_windows", "", false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	windows, err := desktopListWindows()
	if err != nil {
		a.audit("desktop_windows", "", false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	if windows == nil {
		windows = []desktopWindow{}
	}
	// Audit hanya jumlah; judul window bisa berisi data pribadi.
	a.audit("desktop_windows", fmt.Sprintf("%d window", len(windows)), true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "windows": windows})
}

func (a *agent) desktopClickHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		X      int    `json:"x"`
		Y      int    `json:"y"`
		Button string `json:"button"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	detail := fmt.Sprintf("(%d,%d) %s", req.X, req.Y, req.Button)
	if err := a.requireDesktopFullAccess(); err != nil {
		a.audit("desktop_click", detail, false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	button, err := validateDesktopButton(req.Button)
	if err != nil {
		a.audit("desktop_click", detail, false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	width, height, err := desktopScreenSize()
	if err == nil {
		err = validateDesktopPoint(req.X, req.Y, width, height)
	}
	if err != nil {
		a.audit("desktop_click", detail, false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := desktopClick(req.X, req.Y, button); err != nil {
		a.audit("desktop_click", detail, false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	a.audit("desktop_click", fmt.Sprintf("(%d,%d) %s", req.X, req.Y, button), true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "x": req.X, "y": req.Y, "button": button})
}

func (a *agent) desktopTypeHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	length := utf8.RuneCountInString(req.Text)
	// Audit hanya panjang; isi teks bisa password/data pribadi.
	detail := fmt.Sprintf("%d karakter", length)
	if err := a.requireDesktopFullAccess(); err != nil {
		a.audit("desktop_type", detail, false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	if length == 0 || length > desktopTypeMaxRunes {
		err := fmt.Errorf("teks wajib 1-%d karakter", desktopTypeMaxRunes)
		a.audit("desktop_type", detail, false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := desktopTypeText(req.Text); err != nil {
		a.audit("desktop_type", detail, false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	a.audit("desktop_type", detail, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "length": length})
}

func (a *agent) desktopKeyHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key string `json:"key"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := a.requireDesktopFullAccess(); err != nil {
		a.audit("desktop_key", req.Key, false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	modifiers, key, err := parseDesktopKey(req.Key)
	if err != nil {
		a.audit("desktop_key", req.Key, false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	name := strings.Join(append(append([]string{}, modifiers...), key), "+")
	if err := desktopPressKey(modifiers, key); err != nil {
		a.audit("desktop_key", name, false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	a.audit("desktop_key", name, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "key": name})
}

func (a *agent) desktopScrollHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		X      int `json:"x"`
		Y      int `json:"y"`
		DeltaY int `json:"deltaY"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	detail := fmt.Sprintf("(%d,%d) deltaY=%d", req.X, req.Y, req.DeltaY)
	if err := a.requireDesktopFullAccess(); err != nil {
		a.audit("desktop_scroll", detail, false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	if req.DeltaY == 0 || req.DeltaY < -10000 || req.DeltaY > 10000 {
		err := errors.New("deltaY wajib -10000..10000 dan tidak nol (120 = satu takik roda mouse)")
		a.audit("desktop_scroll", detail, false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	width, height, err := desktopScreenSize()
	if err == nil {
		err = validateDesktopPoint(req.X, req.Y, width, height)
	}
	if err != nil {
		a.audit("desktop_scroll", detail, false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := desktopScroll(req.X, req.Y, req.DeltaY); err != nil {
		a.audit("desktop_scroll", detail, false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	a.audit("desktop_scroll", detail, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "x": req.X, "y": req.Y, "deltaY": req.DeltaY})
}
