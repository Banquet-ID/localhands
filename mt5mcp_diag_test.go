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
	"unicode/utf16"
)

func encodeUTF16(text string, littleEndian bool) []byte {
	var out []byte
	if littleEndian {
		out = append(out, 0xFF, 0xFE)
	} else {
		out = append(out, 0xFE, 0xFF)
	}
	for _, u := range utf16.Encode([]rune(text)) {
		if littleEndian {
			out = append(out, byte(u), byte(u>>8))
		} else {
			out = append(out, byte(u>>8), byte(u))
		}
	}
	return out
}

// File token yang disimpan Notepad sebagai UTF-16LE/BE ber-BOM atau
// UTF-8 ber-BOM harus tetap terbaca sebagai token yang sama, dan
// whitespace/karakter kontrol di tepi dibuang (v0.2.13).
func TestMT5TokenDecodeEncodings(t *testing.T) {
	cases := map[string][]byte{
		"utf16le-bom": encodeUTF16("  "+mt5TestToken+"\r\n", true),
		"utf16be-bom": encodeUTF16("\t"+mt5TestToken+"\n", false),
		"utf8-bom":    append([]byte{0xEF, 0xBB, 0xBF}, []byte(" "+mt5TestToken+"\n")...),
		"plain":       []byte("\x00\x01 " + mt5TestToken + " \x7f\n"),
	}
	for name, data := range cases {
		if got := decodeMT5Token(data); got != mt5TestToken {
			t.Fatalf("%s: decode = %q, mau %q", name, got, mt5TestToken)
		}
	}

	// Lewat file beneran: UTF-16LE yang dulu bikin installed=false.
	dir := t.TempDir()
	path := filepath.Join(dir, mt5TokenFileName)
	if err := os.WriteFile(path, encodeUTF16(mt5TestToken+"\r\n", true), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &agent{mt5TokenPaths: []string{path}}
	if !a.mt5TokenInstalled() {
		t.Fatal("token UTF-16LE tidak terdeteksi terpasang")
	}
	if got := a.readMT5Token(); got != mt5TestToken {
		t.Fatalf("readMT5Token UTF-16LE = %q, mau %q", got, mt5TestToken)
	}
}

// mt5McpTokenDiag melaporkan metadata per kandidat (exists, size,
// readError, trimmedLength) tanpa pernah membocorkan isi file.
func TestMT5TokenDiagNoLeak(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "ada", mt5TokenFileName)
	missing := filepath.Join(dir, "tidak-ada", mt5TokenFileName)
	if err := os.MkdirAll(filepath.Dir(present), 0o700); err != nil {
		t.Fatal(err)
	}
	content := encodeUTF16(mt5TestToken+"\r\n", true)
	if err := os.WriteFile(present, content, 0o600); err != nil {
		t.Fatal(err)
	}
	a := &agent{
		cdp:           &cdpManager{},
		rate:          map[string][]time.Time{},
		mt5TokenPaths: []string{missing, present},
	}

	diag := a.mt5TokenDiag()
	if len(diag) != 2 {
		t.Fatalf("diag len = %d, mau 2: %+v", len(diag), diag)
	}
	if diag[0].Path != missing || diag[0].Exists || diag[0].Size != 0 ||
		diag[0].ReadError == "" || diag[0].TrimmedLength != 0 {
		t.Fatalf("diag kandidat hilang salah: %+v", diag[0])
	}
	if diag[1].Path != present || !diag[1].Exists ||
		diag[1].Size != int64(len(content)) || diag[1].ReadError != "" ||
		diag[1].TrimmedLength != len(mt5TestToken) {
		t.Fatalf("diag kandidat ada salah: %+v", diag[1])
	}

	raw, err := json.Marshal(diag)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), mt5TestToken) {
		t.Fatalf("token bocor ke diag: %s", raw)
	}

	// Health membawa diag yang sama dan tetap tanpa token.
	rec := httptest.NewRecorder()
	a.healthHandler(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health status = %d; body %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), mt5TestToken) {
		t.Fatal("token bocor ke health")
	}
	var payload struct {
		Mt5McpTokenDiag []mt5TokenDiagEntry `json:"mt5McpTokenDiag"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Mt5McpTokenDiag) != 2 || !payload.Mt5McpTokenDiag[1].Exists {
		t.Fatalf("health mt5McpTokenDiag salah: %s", rec.Body.String())
	}
}
