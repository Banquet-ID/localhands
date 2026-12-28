package main

// Jembatan MCP MT5 (v0.2.11).
//
// MT5 build 6415 punya MCP server bawaan yang hanya mendengar di
// 127.0.0.1:22346 pada laptop yang sama, dengan bearer token yang diatur
// pemilik di MT5 Tools > Options > MCP. Kakam di cloud tidak bisa
// menjangkau alamat loopback itu, jadi LocalHands meneruskan request
// JSON-RPC dari endpoint terautentikasi POST /api/mt5-mcp ke server
// lokal tersebut.
//
// Token MT5 dibaca dari file lokal %LOCALAPPDATA%\LocalHands\
// mt5-mcp-token.txt. Sejak v0.2.12 pencarian mencoba beberapa kandidat
// path berurutan (lihat mt5TokenCandidates): di lapangan os.UserCacheDir
// proses LocalHands bisa menunjuk ke tempat lain dari %LOCALAPPDATA%
// yang dilihat Explorer, sehingga file yang sudah benar tidak ketemu.
// Token tidak pernah diekspos lewat API, tidak masuk log/audit, dan
// tidak masuk pesan error. Audit hanya mencatat method JSON-RPC dan
// nama tool (tools/call), bukan params/arguments.
//
// v0.2.13: file token yang disimpan Notepad sebagai UTF-16 (LE/BE,
// dengan BOM) atau UTF-8 dengan BOM kini di-decode sebelum di-trim,
// dan health/Settings membawa mt5McpTokenDiag (path, exists, size,
// readError, trimmedLength per kandidat) untuk diagnosis tanpa
// pernah mengeluarkan isi file.
//
// v0.2.14: diag di MSI bilang file token di AppData "cannot find the
// file specified" padahal Explorer menampilkannya ada — dugaan
// virtualisasi AppData untuk proses LocalHands. Kandidat ditambah
// folder Downloads pemilik dan folder exe LocalHands yang sedang
// jalan, dua tempat yang tidak ikut tervirtualisasi.
//
// Anti-SSRF: tujuan selalu alamat tetap di bawah ini, tidak pernah URL
// dari request, dan redirect dari server lokal tidak diikuti.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
)

const mt5MCPDefaultURL = "http://127.0.0.1:22346/mcp"
const mt5TokenFileName = "mt5-mcp-token.txt"

// mt5TokenCandidates mengembalikan kandidat path file token berurutan,
// tanpa duplikat (perbandingan tidak peka huruf besar/kecil karena path
// Windows begitu):
//
//	(a) os.UserCacheDir()\LocalHands\mt5-mcp-token.txt
//	(b) %LOCALAPPDATA%\LocalHands\mt5-mcp-token.txt dari env
//	(c) %USERPROFILE%\AppData\Local\LocalHands\mt5-mcp-token.txt
//	(d) %USERPROFILE%\Downloads\mt5-mcp-token.txt
//	(e) folder exe LocalHands yang sedang jalan\mt5-mcp-token.txt
//
// (a)-(c) menunjuk tempat yang sama di Windows normal, tapi env proses
// yang meluncurkan LocalHands bisa berbeda dari sesi Explorer pemilik,
// dan AppData proses ini diduga tervirtualisasi di MSI (diag v0.2.13:
// file ada di Explorer tapi "cannot find the file specified" dari
// proses ini), jadi (d) dan (e) ikut dicoba sebagai jalan keluar.
func mt5TokenCandidates() []string {
	var paths []string
	if cache, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cache) != "" {
		paths = append(paths, filepath.Join(cache, "LocalHands", mt5TokenFileName))
	}
	if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
		paths = append(paths, filepath.Join(local, "LocalHands", mt5TokenFileName))
	}
	if profile := strings.TrimSpace(os.Getenv("USERPROFILE")); profile != "" {
		paths = append(paths,
			filepath.Join(profile, "AppData", "Local", "LocalHands", mt5TokenFileName),
			filepath.Join(profile, "Downloads", mt5TokenFileName))
	}
	if exe, err := mt5ExecutablePath(); err == nil && strings.TrimSpace(exe) != "" {
		paths = append(paths, filepath.Join(filepath.Dir(exe), mt5TokenFileName))
	}
	seen := map[string]bool{}
	var out []string
	for _, path := range paths {
		key := strings.ToLower(path)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, path)
	}
	return out
}

// mt5ExecutablePath adalah os.Executable, diganti di test.
var mt5ExecutablePath = os.Executable

func (a *agent) mt5TokenFiles() []string {
	if len(a.mt5TokenPaths) > 0 {
		return a.mt5TokenPaths
	}
	if a.mt5TokenPath != "" {
		return []string{a.mt5TokenPath}
	}
	return mt5TokenCandidates()
}

// readMT5Token membaca token dari kandidat pertama yang isinya
// non-kosong. String kosong berarti token belum dipasang (semua file
// tidak ada, tidak terbaca, atau kosong).
func (a *agent) readMT5Token() string {
	token, _ := a.readMT5TokenWithPath()
	return token
}

func (a *agent) readMT5TokenWithPath() (string, string) {
	for _, path := range a.mt5TokenFiles() {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if token := decodeMT5Token(data); token != "" {
			return token, path
		}
	}
	return "", ""
}

// decodeMT5Token mengubah isi file token menjadi token bersih:
// BOM UTF-8 dibuang, UTF-16LE/BE ber-BOM (Notepad "Unicode")
// di-decode, lalu whitespace dan karakter kontrol di kedua tepi
// dibuang. Tanpa BOM isi dianggap UTF-8/ASCII apa adanya.
func decodeMT5Token(data []byte) string {
	var text string
	switch {
	case bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}):
		text = string(data[3:])
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
		text = decodeUTF16(data[2:], true)
	case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		text = decodeUTF16(data[2:], false)
	default:
		text = string(data)
	}
	return strings.TrimFunc(text, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
}

func decodeUTF16(data []byte, littleEndian bool) string {
	units := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 {
		if littleEndian {
			units = append(units, uint16(data[i])|uint16(data[i+1])<<8)
		} else {
			units = append(units, uint16(data[i])<<8|uint16(data[i+1]))
		}
	}
	return string(utf16.Decode(units))
}

// mt5TokenDiagEntry adalah diagnosis satu kandidat file token untuk
// health/Settings. Murni metadata: isi file tidak pernah ikut.
type mt5TokenDiagEntry struct {
	Path          string `json:"path"`
	Exists        bool   `json:"exists"`
	Size          int64  `json:"size"`
	ReadError     string `json:"readError,omitempty"`
	TrimmedLength int    `json:"trimmedLength"`
}

// mt5TokenDiag melaporkan keadaan tiap kandidat path token: ada
// atau tidak, ukuran file, error baca OS apa adanya (pesan error
// hanya memuat path, bukan isi), dan panjang token setelah
// decode+trim. Dipakai membedakan file tidak ada, tidak terbaca
// (izin), dan terbaca tapi kosong/encoding aneh.
func (a *agent) mt5TokenDiag() []mt5TokenDiagEntry {
	files := a.mt5TokenFiles()
	diag := make([]mt5TokenDiagEntry, 0, len(files))
	for _, path := range files {
		entry := mt5TokenDiagEntry{Path: path}
		if info, err := os.Stat(path); err == nil {
			entry.Exists = true
			entry.Size = info.Size()
		}
		data, err := os.ReadFile(path)
		if err != nil {
			entry.ReadError = err.Error()
		} else {
			entry.Exists = true
			entry.Size = int64(len(data))
			entry.TrimmedLength = len(decodeMT5Token(data))
		}
		diag = append(diag, entry)
	}
	return diag
}

// mt5TokenPathUsed mengembalikan path kandidat yang tokennya dipakai,
// atau kandidat pertama yang dicari bila token belum ketemu. Hanya
// path, tidak pernah isi token; untuk diagnosis health/Settings.
func (a *agent) mt5TokenPathUsed() string {
	if _, path := a.readMT5TokenWithPath(); path != "" {
		return path
	}
	if files := a.mt5TokenFiles(); len(files) > 0 {
		return files[0]
	}
	return ""
}

// mt5TokenInstalled hanya melaporkan ada/tidaknya token, tidak pernah
// isinya. Dipakai health dan chip status Settings.
func (a *agent) mt5TokenInstalled() bool {
	return a.readMT5Token() != ""
}

func (a *agent) mt5Endpoint() string {
	if a.mt5MCPURL != "" {
		return a.mt5MCPURL
	}
	return mt5MCPDefaultURL
}

func (a *agent) mt5Client() *http.Client {
	if a.mt5HTTPClient != nil {
		return a.mt5HTTPClient
	}
	return &http.Client{
		Timeout: 60 * time.Second,
		// Tujuan selalu loopback: jangan pernah lewat proxy sistem,
		// dan jangan ikuti redirect ke mana pun.
		Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// mt5AuditDetail mengambil hanya method JSON-RPC (dan nama tool untuk
// tools/call) dari body, disaring ke karakter aman. Params/arguments
// tidak pernah masuk audit.
func mt5AuditDetail(body []byte) string {
	var rpc struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &rpc); err != nil || rpc.Method == "" {
		return "invalid-json"
	}
	detail := sanitizeRPCName(rpc.Method)
	if rpc.Method == "tools/call" && rpc.Params.Name != "" {
		detail += " " + sanitizeRPCName(rpc.Params.Name)
	}
	return detail
}

func sanitizeRPCName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= 100 {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '/', r == '_', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('?')
		}
	}
	if b.Len() == 0 {
		return "?"
	}
	return b.String()
}

func (a *agent) mt5MCPHandler(w http.ResponseWriter, r *http.Request) {
	if !a.allowRate(r, "mt5-mcp", 60) {
		writeError(w, http.StatusTooManyRequests, errors.New("terlalu banyak request MCP MT5"))
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1024*1024))
	_ = r.Body.Close()
	if err != nil {
		a.audit("mt5_mcp", "invalid-json", false, errors.New("body tidak terbaca"))
		writeError(w, http.StatusBadRequest, errors.New("body request tidak terbaca"))
		return
	}
	detail := mt5AuditDetail(body)

	token := a.readMT5Token()
	if token == "" {
		a.audit("mt5_mcp", detail, false, errors.New("token MCP MT5 belum dipasang"))
		writeError(w, http.StatusServiceUnavailable,
			errors.New("Token MCP MT5 belum dipasang di laptop ini"))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.mt5Endpoint(), bytes.NewReader(body))
	if err != nil {
		a.audit("mt5_mcp", detail, false, errors.New("request MCP lokal gagal dibuat"))
		writeError(w, http.StatusBadGateway, errors.New("MCP MT5 lokal tidak terjangkau"))
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+token)
	// Header sesi MCP diteruskan bila pemanggil mengirimnya (hasil
	// initialize), supaya handshake streamable-HTTP tetap nyambung.
	for _, h := range []string{"Mcp-Session-Id", "MCP-Protocol-Version"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}

	resp, err := a.mt5Client().Do(req)
	if err != nil {
		// Detail error transport sengaja tidak diteruskan: pesan harus
		// jelas dan tidak boleh membawa apa pun selain status koneksi.
		a.audit("mt5_mcp", detail, false, errors.New("MT5 MCP tidak terjangkau"))
		writeError(w, http.StatusBadGateway, errors.New(
			"MT5 MCP tidak terjangkau di 127.0.0.1:22346 — pastikan MT5 jalan dan MCP server-nya aktif (Tools > Options > MCP)"))
		return
	}
	defer resp.Body.Close()

	for name, values := range resp.Header {
		switch strings.ToLower(name) {
		case "connection", "transfer-encoding", "content-length", "keep-alive":
			continue
		}
		for _, v := range values {
			w.Header().Add(name, v)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	_, copyErr := io.Copy(w, resp.Body)
	ok := resp.StatusCode < 400 && copyErr == nil
	var auditErr error
	if !ok {
		auditErr = errors.New("MT5 MCP menjawab status " + resp.Status)
	}
	a.audit("mt5_mcp", detail, ok, auditErr)
}
