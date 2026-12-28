package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const version = "0.2.17"
const appName = "LocalHands"
const appSlogan = "Your Muse Partner"

//go:embed settings.html
var settingsHTML []byte

type settings struct {
	AllowedRoots      []string         `json:"allowedRoots"`
	AllowedPrograms   []allowedProgram `json:"allowedPrograms"`
	Paused            bool             `json:"paused"`
	MaxDownloadBytes  int64            `json:"maxDownloadBytes"`
	ChromeUserDataDir string           `json:"chromeUserDataDir,omitempty"`
	// FullAccessPermanent (v0.2.4) is persisted only when the owner turns
	// it on from local Settings; omitempty keeps old installs unchanged.
	FullAccessPermanent bool `json:"fullAccessPermanent,omitempty"`
}

type settingsResponse struct {
	Version           string           `json:"version"`
	AllowedRoots      []string         `json:"allowedRoots"`
	AllowedPrograms   []allowedProgram `json:"allowedPrograms"`
	Paused            bool             `json:"paused"`
	MaxDownloadBytes  int64            `json:"maxDownloadBytes"`
	ChromeUserDataDir string           `json:"chromeUserDataDir,omitempty"`
	ChromeConnected   bool             `json:"chromeConnected"`
	// Full Akses is reported to Settings but never accepted from a PUT:
	// settingsPutHandler ignores these fields on purpose.
	FullAccess                 bool   `json:"fullAccess"`
	FullAccessSecondsRemaining int    `json:"fullAccessSecondsRemaining"`
	FullAccessPermanent        bool   `json:"fullAccessPermanent"`
	FullAccessMode             string `json:"fullAccessMode"`
	LocalAddr                  string `json:"localAddr,omitempty"`
	// Mt5McpTokenInstalled hanya ada/tidak, token tidak pernah dikirim.
	// Mt5McpTokenPath hanya path kandidat yang dipakai/dicari (v0.2.12).
	// Mt5McpTokenDiag metadata per kandidat, tanpa isi file (v0.2.13).
	Mt5McpTokenInstalled bool                `json:"mt5McpTokenInstalled"`
	Mt5McpTokenPath      string              `json:"mt5McpTokenPath,omitempty"`
	Mt5McpTokenDiag      []mt5TokenDiagEntry `json:"mt5McpTokenDiag,omitempty"`
	Autostart            bool                `json:"autostart"`
	AutostartPath        string              `json:"autostartPath,omitempty"`
}

type agent struct {
	mu                sync.RWMutex
	cfg               settings
	configDir         string
	settingsPath      string
	apiKeyPath        string
	auditPath         string
	apiKey            string
	settingsToken     string
	settingsTokenPath string
	runtimePath       string
	cdp               *cdpManager
	procMu            sync.Mutex
	processes         map[string]*managedProcess
	// Uninstall (v0.2.8): satu uninstall jalan dalam satu waktu.
	uninstallMu     sync.Mutex
	uninstallProcID string
	rateMu          sync.Mutex
	rate            map[string][]time.Time
	// Full Akses sementara: memory-only deadline, zero = off, never
	// persisted. Permanent mode lives in cfg.FullAccessPermanent.
	fullMu    sync.Mutex
	fullUntil time.Time
	// Cleanup location overrides, empty in production (tests only).
	cleanupTempDir       string
	cleanupDownloads     string
	cleanupQuarantineDir string
	cleanupExePath       string
	cleanupClock         func() time.Time
	// Jembatan MCP MT5 (v0.2.11): override hanya untuk tes; produksi
	// memakai %LOCALAPPDATA%\LocalHands\mt5-mcp-token.txt dan
	// http://127.0.0.1:22346/mcp (lihat mt5mcp.go).
	mt5TokenPath  string
	mt5TokenPaths []string
	mt5MCPURL     string
	mt5HTTPClient *http.Client
	// Tombol OFF (v0.2.6): shutdownHook diisi run() dengan server.Shutdown;
	// tes menginjeksi hook sendiri supaya proses tes tidak ikut mati.
	shutdownHook    func()
	shutdownOnce    sync.Once
	autostartSetter func(bool) error
}

func userHomeDir() (string, error) {
	return os.UserHomeDir()
}

func defaultConfigDir() (string, error) {
	for _, env := range []string{"LOCALHANDS_HOME", "KAKAM_AGENT_HOME"} {
		if override := strings.TrimSpace(os.Getenv(env)); override != "" {
			return override, nil
		}
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	// Rebrand v0.2.2 keeps the legacy config folder on purpose: folder
	// izin, ticked programs, and the DPAPI API key carry over untouched.
	return filepath.Join(base, "KakamLaptopAgent"), nil
}

func randomToken(bytesCount int) (string, error) {
	b := make([]byte, bytesCount)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func newAgent(configDir string) (*agent, error) {
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return nil, err
	}
	a := &agent{
		configDir:         configDir,
		settingsPath:      filepath.Join(configDir, "settings.json"),
		apiKeyPath:        filepath.Join(configDir, "api-key.protected"),
		auditPath:         filepath.Join(configDir, "audit.jsonl"),
		settingsTokenPath: filepath.Join(configDir, "settings-token.protected"),
		runtimePath:       filepath.Join(configDir, "runtime.json"),
		cdp:               &cdpManager{},
		rate:              make(map[string][]time.Time),
		processes:         make(map[string]*managedProcess),
		cfg: settings{
			AllowedRoots:     []string{},
			AllowedPrograms:  []allowedProgram{},
			MaxDownloadBytes: 25 * 1024 * 1024,
		},
	}
	if data, err := os.ReadFile(a.settingsPath); err == nil {
		if err := json.Unmarshal(data, &a.cfg); err != nil {
			return nil, fmt.Errorf("settings.json rusak: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if a.cfg.AllowedRoots == nil {
		a.cfg.AllowedRoots = []string{}
	}
	if a.cfg.AllowedPrograms == nil {
		a.cfg.AllowedPrograms = []allowedProgram{}
	}
	if a.cfg.MaxDownloadBytes <= 0 {
		a.cfg.MaxDownloadBytes = 25 * 1024 * 1024
	}
	if err := a.loadOrCreateAPIKey(); err != nil {
		return nil, err
	}
	if err := a.loadOrCreateSettingsToken(); err != nil {
		return nil, err
	}
	if err := a.saveSettingsLocked(); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *agent) loadOrCreateAPIKey() error {
	data, err := os.ReadFile(a.apiKeyPath)
	if err == nil {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil {
			return fmt.Errorf("file API key rusak: %w", err)
		}
		plain, err := unprotectSecret(decoded)
		if err != nil {
			return err
		}
		a.apiKey = string(plain)
		if len(a.apiKey) < 32 {
			return errors.New("API key tersimpan tidak valid")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	key, err := randomToken(32)
	if err != nil {
		return err
	}
	a.apiKey = key
	return a.saveAPIKeyLocked()
}

func (a *agent) loadOrCreateSettingsToken() error {
	data, err := os.ReadFile(a.settingsTokenPath)
	if err == nil {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil {
			return fmt.Errorf("file token Settings rusak: %w", err)
		}
		plain, err := unprotectSecret(decoded)
		if err != nil {
			return err
		}
		a.settingsToken = string(plain)
		if len(a.settingsToken) < 32 {
			return errors.New("token Settings tersimpan tidak valid")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	token, err := randomToken(32)
	if err != nil {
		return err
	}
	a.settingsToken = token
	protected, err := protectSecret([]byte(token))
	if err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString(protected)
	return atomicWriteFile(a.settingsTokenPath, []byte(encoded+"\n"), 0o600)
}

type runtimeInfo struct {
	Addr    string `json:"addr"`
	PID     int    `json:"pid"`
	Version string `json:"version"`
}

func writeRuntimeInfo(path, addr string) error {
	data, err := json.Marshal(runtimeInfo{Addr: addr, PID: os.Getpid(), Version: version})
	if err != nil {
		return err
	}
	return atomicWriteFile(path, append(data, '\n'), 0o600)
}

// localAddr reports the loopback address from runtime.json so Settings can
// show the port (needed for tailscale serve) without a console window.
func (a *agent) localAddr() string {
	data, err := os.ReadFile(a.runtimePath)
	if err != nil {
		return ""
	}
	var info runtimeInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return ""
	}
	return info.Addr
}

// writeStartupErrorLog records a fatal startup error in the config folder.
// The Windows build has no console window, so this log (plus a message box
// pointing at it) is how startup failures stay diagnosable.
func writeStartupErrorLog(configDir string, runErr error) string {
	if configDir == "" {
		if dir, err := defaultConfigDir(); err == nil {
			configDir = dir
		}
	}
	if configDir == "" {
		return ""
	}
	_ = os.MkdirAll(configDir, 0o700)
	path := filepath.Join(configDir, "agent-error.log")
	line := fmt.Sprintf("%s LocalHands %s gagal jalan: %v\n",
		time.Now().Format(time.RFC3339), version, runErr)
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_, _ = f.WriteString(line)
		_ = f.Close()
		return path
	}
	return ""
}

func openExistingSettings(configDir string) error {
	a, err := newAgent(configDir)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(a.runtimePath)
	if err != nil {
		return err
	}
	var info runtimeInfo
	if err := json.Unmarshal(data, &info); err != nil {
		return err
	}
	if info.Addr == "" {
		return errors.New("alamat agent yang sedang jalan tidak ditemukan")
	}
	return openPath(fmt.Sprintf("http://%s/settings?token=%s", info.Addr, a.settingsToken))
}

func (a *agent) saveAPIKeyLocked() error {
	protected, err := protectSecret([]byte(a.apiKey))
	if err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString(protected)
	return atomicWriteFile(a.apiKeyPath, []byte(encoded+"\n"), 0o600)
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func (a *agent) saveSettingsLocked() error {
	data, err := json.MarshalIndent(a.cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return atomicWriteFile(a.settingsPath, data, 0o600)
}

func (a *agent) snapshotSettings() settings {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := a.cfg
	out.AllowedRoots = append([]string{}, a.cfg.AllowedRoots...)
	out.AllowedPrograms = append([]allowedProgram{}, a.cfg.AllowedPrograms...)
	return out
}

func (a *agent) audit(tool, detail string, ok bool, err error) {
	entry := map[string]any{
		"time":   time.Now().Format(time.RFC3339),
		"tool":   tool,
		"detail": truncate(detail, 500),
		"ok":     ok,
	}
	if mode := a.fullAccessAuditMode(); mode != "" {
		entry["mode"] = mode
	}
	if err != nil {
		entry["error"] = truncate(err.Error(), 500)
	}
	data, marshalErr := json.Marshal(entry)
	if marshalErr != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if info, statErr := os.Stat(a.auditPath); statErr == nil && info.Size() > 5*1024*1024 {
		_ = os.Rename(a.auditPath, a.auditPath+".1")
	}
	f, openErr := os.OpenFile(a.auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if openErr != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(data, '\n'))
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
}

func decodeJSON(r *http.Request, value any) error {
	defer r.Body.Close()
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1024*1024))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (a *agent) allowRate(r *http.Request, bucket string, limit int) bool {
	now := time.Now()
	key := bucket + "|" + clientIP(r)
	a.rateMu.Lock()
	defer a.rateMu.Unlock()
	cutoff := now.Add(-time.Minute)
	kept := a.rate[key][:0]
	for _, t := range a.rate[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= limit {
		a.rate[key] = kept
		return false
	}
	a.rate[key] = append(kept, now)
	return true
}

func constantTimeEqual(a, b string) bool {
	ah := sha256.Sum256([]byte(a))
	bh := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ah[:], bh[:]) == 1
}

func (a *agent) requireAPI(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.allowRate(r, "api", 240) {
			writeError(w, http.StatusTooManyRequests, errors.New("terlalu banyak request"))
			return
		}
		auth := r.Header.Get("Authorization")
		token := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		a.mu.RLock()
		valid := auth != "" && strings.HasPrefix(auth, "Bearer ") && constantTimeEqual(token, a.apiKey)
		paused := a.cfg.Paused
		a.mu.RUnlock()
		if !valid {
			if !a.allowRate(r, "auth-fail", 30) {
				writeError(w, http.StatusTooManyRequests, errors.New("terlalu banyak auth gagal"))
				return
			}
			writeError(w, http.StatusUnauthorized, errors.New("API key tidak valid"))
			return
		}
		if paused && r.URL.Path != "/api/health" {
			writeError(w, http.StatusLocked, errors.New("agent sedang di-pause dari Settings"))
			return
		}
		next(w, r)
	}
}

func (a *agent) requireSettings(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := net.ParseIP(clientIP(r))
		if ip == nil || !ip.IsLoopback() || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Tailscale-User-Login") != "" {
			writeError(w, http.StatusForbidden, errors.New("Settings hanya dari laptop ini"))
			return
		}
		token := r.Header.Get("X-Settings-Token")
		if !constantTimeEqual(token, a.settingsToken) {
			writeError(w, http.StatusUnauthorized, errors.New("token Settings tidak valid; buka URL Settings terbaru dari jendela agent"))
			return
		}
		next(w, r)
	}
}

var sensitiveSegments = map[string]bool{
	".ssh": true, ".aws": true, ".gnupg": true, ".azure": true,
	".kube": true, ".docker": true, "kakam laptop agent": true,
	"kakamlaptopagent": true, "localhands": true,
}

var sensitiveNames = map[string]bool{
	".env": true, "id_rsa": true, "id_ed25519": true, "credentials": true,
	"login data": true, "cookies": true, "web data": true,
	"local state": true, "devtoolsactiveport": true,
}

func isSensitivePath(path string) bool {
	parts := strings.FieldsFunc(filepath.ToSlash(path), func(r rune) bool { return r == '/' })
	for _, part := range parts {
		lower := strings.ToLower(part)
		if sensitiveSegments[lower] || sensitiveNames[lower] {
			return true
		}
		if strings.HasPrefix(lower, ".env.") || strings.HasSuffix(lower, ".pem") ||
			strings.HasSuffix(lower, ".key") || strings.HasSuffix(lower, ".pfx") ||
			strings.HasSuffix(lower, ".p12") {
			return true
		}
	}
	lower := strings.ToLower(filepath.ToSlash(path))
	return strings.Contains(lower, "/google/chrome/user data/") ||
		strings.Contains(lower, "/microsoft/edge/user data/")
}

func canonicalPath(path string) (string, error) {
	abs, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	}
	parent := filepath.Dir(abs)
	if parent == abs {
		return abs, nil
	}
	resolvedParent, err := canonicalPath(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolvedParent, filepath.Base(abs)), nil
}

func pathWithin(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func (a *agent) resolveAllowedPath(input string, mustExist bool) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", errors.New("path kosong")
	}
	candidate, err := canonicalPath(input)
	if err != nil {
		return "", err
	}
	// Sensitive paths stay blocked even during Full Akses.
	if isSensitivePath(candidate) {
		return "", errors.New("path sensitif diblokir")
	}
	if a.fullAccessActive() {
		if mustExist {
			if _, err := os.Stat(candidate); err != nil {
				return "", err
			}
		}
		return candidate, nil
	}
	cfg := a.snapshotSettings()
	if len(cfg.AllowedRoots) == 0 {
		return "", errors.New("belum ada folder izin. Tambahkan folder di Settings agent")
	}
	allowed := false
	for _, root := range cfg.AllowedRoots {
		canonicalRoot, err := canonicalPath(root)
		if err != nil {
			continue
		}
		if pathWithin(canonicalRoot, candidate) {
			allowed = true
			break
		}
	}
	if !allowed {
		return "", errors.New("path di luar folder izin Settings")
	}
	if mustExist {
		if _, err := os.Stat(candidate); err != nil {
			return "", err
		}
	}
	return candidate, nil
}

func validateRoots(roots []string) ([]string, error) {
	seen := make(map[string]bool)
	out := make([]string, 0, len(roots))
	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		canonical, err := canonicalPath(root)
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(canonical)
		if err != nil {
			return nil, fmt.Errorf("folder tidak ditemukan: %s", root)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("bukan folder: %s", root)
		}
		if isSensitivePath(canonical) {
			return nil, fmt.Errorf("folder sensitif tidak boleh dijadikan root: %s", root)
		}
		key := strings.ToLower(canonical)
		if !seen[key] {
			seen[key] = true
			out = append(out, canonical)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (a *agent) healthHandler(w http.ResponseWriter, r *http.Request) {
	cfg := a.snapshotSettings()
	remaining := a.fullAccessRemaining()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                         true,
		"name":                       appName,
		"slogan":                     appSlogan,
		"version":                    version,
		"paused":                     cfg.Paused,
		"allowedRoots":               len(cfg.AllowedRoots),
		"allowedPrograms":            len(cfg.AllowedPrograms),
		"chromeConnected":            a.cdp.connected(),
		"fullAccess":                 a.fullAccessActive(),
		"fullAccessSecondsRemaining": remaining,
		"fullAccessPermanent":        a.fullAccessPermanent(),
		"fullAccessMode":             a.fullAccessModeName(),
		"mt5McpTokenInstalled":       a.mt5TokenInstalled(),
		"mt5McpTokenPath":            a.mt5TokenPathUsed(),
		"mt5McpTokenDiag":            a.mt5TokenDiag(),
	})
}

type fileEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Type    string `json:"type"`
	Size    int64  `json:"size,omitempty"`
	ModTime string `json:"modTime"`
}

func (a *agent) fileListHandler(w http.ResponseWriter, r *http.Request) {
	path, err := a.resolveAllowedPath(r.URL.Query().Get("path"), true)
	if err != nil {
		a.audit("file_list", r.URL.Query().Get("path"), false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		a.audit("file_list", path, false, err)
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	out := make([]fileEntry, 0, len(entries))
	for _, entry := range entries {
		if len(out) >= 1000 {
			break
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}
		kind := "file"
		if entry.IsDir() {
			kind = "directory"
		}
		out = append(out, fileEntry{
			Name: entry.Name(), Path: filepath.Join(path, entry.Name()),
			Type: kind, Size: info.Size(), ModTime: info.ModTime().Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	a.audit("file_list", path, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": path, "entries": out})
}

func (a *agent) fileReadHandler(w http.ResponseWriter, r *http.Request) {
	path, err := a.resolveAllowedPath(r.URL.Query().Get("path"), true)
	if err != nil {
		a.audit("file_read", r.URL.Query().Get("path"), false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		if err == nil {
			err = errors.New("path adalah folder")
		}
		a.audit("file_read", path, false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if info.Size() > 1024*1024 {
		err = errors.New("file teks lebih dari 1 MB; gunakan download")
		a.audit("file_read", path, false, err)
		writeError(w, http.StatusRequestEntityTooLarge, err)
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		a.audit("file_read", path, false, err)
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if !utf8.Valid(data) {
		err = errors.New("file bukan teks UTF-8; gunakan download")
		a.audit("file_read", path, false, err)
		writeError(w, http.StatusUnsupportedMediaType, err)
		return
	}
	a.audit("file_read", path, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": path, "content": string(data)})
}

func (a *agent) fileDownloadHandler(w http.ResponseWriter, r *http.Request) {
	path, err := a.resolveAllowedPath(r.URL.Query().Get("path"), true)
	if err != nil {
		a.audit("file_download", r.URL.Query().Get("path"), false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		if err == nil {
			err = errors.New("path adalah folder")
		}
		a.audit("file_download", path, false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	cfg := a.snapshotSettings()
	if info.Size() > cfg.MaxDownloadBytes {
		err = fmt.Errorf("file %d byte melebihi batas download %d byte di Settings", info.Size(), cfg.MaxDownloadBytes)
		a.audit("file_download", path, false, err)
		writeError(w, http.StatusRequestEntityTooLarge, err)
		return
	}
	f, err := os.Open(path)
	if err != nil {
		a.audit("file_download", path, false, err)
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		a.audit("file_download", path, false, err)
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		a.audit("file_download", path, false, err)
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	contentType := mime.TypeByExtension(filepath.Ext(path))
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(filepath.Base(path)))
	w.Header().Set("X-SHA256", hex.EncodeToString(hash.Sum(nil)))
	w.Header().Set("Cache-Control", "no-store")
	a.audit("file_download", fmt.Sprintf("%s (%d byte)", path, info.Size()), true, nil)
	_, _ = io.Copy(w, f)
}

func (a *agent) fileUploadHandler(w http.ResponseWriter, r *http.Request) {
	path, err := a.resolveAllowedPath(r.URL.Query().Get("path"), false)
	if err != nil {
		a.audit("file_upload", r.URL.Query().Get("path"), false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	overwrite := r.URL.Query().Get("overwrite") == "true"
	if info, err := os.Stat(path); err == nil {
		if info.IsDir() {
			err = errors.New("target upload adalah folder")
			a.audit("file_upload", path, false, err)
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if !overwrite {
			err = errors.New("file sudah ada; overwrite tidak diizinkan diam-diam")
			a.audit("file_upload", path, false, err)
			writeError(w, http.StatusConflict, err)
			return
		}
	}
	parent := filepath.Dir(path)
	parentInfo, err := os.Stat(parent)
	if err != nil || !parentInfo.IsDir() {
		if err == nil {
			err = errors.New("folder tujuan tidak ditemukan")
		}
		a.audit("file_upload", path, false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	cfg := a.snapshotSettings()
	data, err := io.ReadAll(io.LimitReader(r.Body, cfg.MaxDownloadBytes+1))
	if err != nil {
		a.audit("file_upload", path, false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if int64(len(data)) > cfg.MaxDownloadBytes {
		err = errors.New("upload melebihi batas ukuran Settings")
		a.audit("file_upload", path, false, err)
		writeError(w, http.StatusRequestEntityTooLarge, err)
		return
	}
	if err := atomicWriteFile(path, data, 0o600); err != nil {
		a.audit("file_upload", path, false, err)
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	sum := sha256.Sum256(data)
	a.audit("file_upload", fmt.Sprintf("%s (%d byte)", path, len(data)), true, nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "path": path, "size": len(data), "sha256": hex.EncodeToString(sum[:]),
	})
}

var dangerousOpenExtensions = map[string]bool{
	".exe": true, ".bat": true, ".cmd": true, ".ps1": true, ".msi": true,
	".scr": true, ".lnk": true, ".url": true, ".reg": true, ".com": true,
	".vbs": true, ".js": true, ".jse": true, ".wsf": true, ".hta": true,
}

func (a *agent) openHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	path, err := a.resolveAllowedPath(req.Path, true)
	if err != nil {
		a.audit("open_path", req.Path, false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	if dangerousOpenExtensions[strings.ToLower(filepath.Ext(path))] {
		err = errors.New("file executable/script tidak boleh dibuka oleh agent")
		a.audit("open_path", path, false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	if err := openPath(path); err != nil {
		a.audit("open_path", path, false, err)
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	a.audit("open_path", path, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": path})
}

func (a *agent) browserStatusHandler(w http.ResponseWriter, r *http.Request) {
	cfg := a.snapshotSettings()
	_, activeErr := readDevToolsActivePort(cfg.ChromeUserDataDir)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "connected": a.cdp.connected(),
		"remoteDebuggingFileFound": activeErr == nil,
		"instruction":              "Aktifkan chrome://inspect/#remote-debugging lalu hubungkan dari Settings dan klik Allow di Chrome",
	})
}

func (a *agent) browserConnectHandler(w http.ResponseWriter, r *http.Request) {
	cfg := a.snapshotSettings()
	if err := a.cdp.connect(cfg.ChromeUserDataDir); err != nil {
		a.audit("browser_connect", "Chrome harian", false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	a.audit("browser_connect", "Chrome harian", true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "connected": true})
}

func (a *agent) browserDisconnectHandler(w http.ResponseWriter, r *http.Request) {
	a.cdp.disconnect()
	a.audit("browser_disconnect", "Chrome harian", true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "connected": false})
}

func (a *agent) browserTabsHandler(w http.ResponseWriter, r *http.Request) {
	targets, err := a.cdp.targets()
	if err != nil {
		a.audit("browser_tabs", "", false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	a.audit("browser_tabs", fmt.Sprintf("%d tab", len(targets)), true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tabs": targets})
}

func validateBrowserURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", errors.New("URL browser harus http/https yang valid")
	}
	return parsed.String(), nil
}

func (a *agent) browserOpenHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL string `json:"url"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	targetURL, err := validateBrowserURL(req.URL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if !a.cdp.connected() {
		cfg := a.snapshotSettings()
		if err := a.cdp.connect(cfg.ChromeUserDataDir); err != nil {
			a.audit("browser_open", targetURL, false, err)
			writeError(w, http.StatusBadGateway, err)
			return
		}
	}
	raw, err := a.cdp.call("", "Target.createTarget", map[string]any{"url": targetURL})
	if err != nil {
		a.audit("browser_open", targetURL, false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	var decoded struct {
		TargetID string `json:"targetId"`
	}
	_ = json.Unmarshal(raw, &decoded)
	a.audit("browser_open", targetURL, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "targetId": decoded.TargetID, "url": targetURL})
}

func (a *agent) browserCloseTabHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetID string `json:"targetId"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.TargetID) == "" {
		if err == nil {
			err = errors.New("targetId kosong")
		}
		writeError(w, http.StatusBadRequest, err)
		return
	}
	raw, err := a.cdp.call("", "Target.closeTarget", map[string]any{"targetId": req.TargetID})
	if err != nil {
		a.audit("browser_close_tab", req.TargetID, false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	var decoded struct {
		Success bool `json:"success"`
	}
	_ = json.Unmarshal(raw, &decoded)
	if !decoded.Success {
		err = errors.New("Chrome menolak menutup tab")
		a.audit("browser_close_tab", req.TargetID, false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	a.audit("browser_close_tab", req.TargetID, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "targetId": req.TargetID})
}

func (a *agent) withBrowserSession(targetID string, fn func(sessionID string) error) error {
	sessionID, err := a.cdp.attach(targetID)
	if err != nil {
		return err
	}
	defer a.cdp.detach(sessionID)
	if _, err := a.cdp.call(sessionID, "Page.enable", nil); err != nil {
		return err
	}
	if _, err := a.cdp.call(sessionID, "Runtime.enable", nil); err != nil {
		return err
	}
	return fn(sessionID)
}

func (a *agent) browserNavigateHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetID string `json:"targetId"`
		URL      string `json:"url"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	targetURL, err := validateBrowserURL(req.URL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	err = a.withBrowserSession(req.TargetID, func(sessionID string) error {
		_, err := a.cdp.call(sessionID, "Page.navigate", map[string]any{"url": targetURL})
		return err
	})
	if err != nil {
		a.audit("browser_navigate", targetURL, false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	a.audit("browser_navigate", targetURL, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "url": targetURL})
}

func (a *agent) evaluate(sessionID, expression string) (json.RawMessage, error) {
	raw, err := a.cdp.call(sessionID, "Runtime.evaluate", map[string]any{
		"expression": expression, "returnByValue": true, "awaitPromise": true,
	})
	if err != nil {
		return nil, err
	}
	var decoded struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text string `json:"text"`
		} `json:"exceptionDetails,omitempty"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, err
	}
	if decoded.ExceptionDetails != nil {
		return nil, errors.New(decoded.ExceptionDetails.Text)
	}
	return decoded.Result.Value, nil
}

func (a *agent) browserClickHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetID string `json:"targetId"`
		Selector string `json:"selector"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Selector) == "" {
		if err == nil {
			err = errors.New("selector kosong")
		}
		writeError(w, http.StatusBadRequest, err)
		return
	}
	selectorJSON, _ := json.Marshal(req.Selector)
	err := a.withBrowserSession(req.TargetID, func(sessionID string) error {
		expr := fmt.Sprintf(`(() => { const el = document.querySelector(%s); if (!el) return null; el.scrollIntoView({block:'center', inline:'center'}); const r = el.getBoundingClientRect(); return {x:r.left+r.width/2, y:r.top+r.height/2}; })()`, selectorJSON)
		raw, err := a.evaluate(sessionID, expr)
		if err != nil {
			return err
		}
		if string(raw) == "null" || len(raw) == 0 {
			return fmt.Errorf("elemen tidak ditemukan: %s", req.Selector)
		}
		var point struct{ X, Y float64 }
		if err := json.Unmarshal(raw, &point); err != nil {
			return err
		}
		for _, eventType := range []string{"mousePressed", "mouseReleased"} {
			if _, err := a.cdp.call(sessionID, "Input.dispatchMouseEvent", map[string]any{
				"type": eventType, "x": point.X, "y": point.Y, "button": "left", "clickCount": 1,
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		a.audit("browser_click", req.Selector, false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	a.audit("browser_click", req.Selector, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "selector": req.Selector})
}

func (a *agent) browserClickTextHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetID string `json:"targetId"`
		Text     string `json:"text"`
		Exact    bool   `json:"exact"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Text) == "" {
		if err == nil {
			err = errors.New("teks kosong")
		}
		writeError(w, http.StatusBadRequest, err)
		return
	}
	textJSON, _ := json.Marshal(strings.TrimSpace(req.Text))
	exactJSON, _ := json.Marshal(req.Exact)
	var matched json.RawMessage
	err := a.withBrowserSession(req.TargetID, func(sessionID string) error {
		expr := fmt.Sprintf(`(() => {
			const wanted = %s.toLowerCase().replace(/\s+/g, ' ').trim();
			const exact = %s;
			const norm = s => (s || '').toLowerCase().replace(/\s+/g, ' ').trim();
			const visible = el => {
				const r = el.getBoundingClientRect();
				const st = getComputedStyle(el);
				return r.width > 0 && r.height > 0 && st.display !== 'none' && st.visibility !== 'hidden';
			};
			const candidates = [...document.querySelectorAll('a,button,[role="button"],li,span,div')]
				.filter(visible)
				.map(el => {
					const label = norm(el.innerText || el.textContent);
					const r = el.getBoundingClientRect();
					return {el, label, exact: label === wanted, contains: label.includes(wanted),
						interactive: ['A','BUTTON'].includes(el.tagName) || el.getAttribute('role') === 'button',
						area: r.width * r.height};
				})
				.filter(x => exact ? x.exact : x.contains)
				.sort((a,b) => Number(b.exact)-Number(a.exact) || Number(b.interactive)-Number(a.interactive) || a.area-b.area);
			if (!candidates.length) return null;
			const chosen = candidates[0];
			chosen.el.scrollIntoView({block:'center', inline:'center'});
			const r = chosen.el.getBoundingClientRect();
			return {x:r.left+r.width/2, y:r.top+r.height/2, text:(chosen.el.innerText || chosen.el.textContent || '').replace(/\s+/g,' ').trim(),
				tag:chosen.el.tagName.toLowerCase(), href:chosen.el.href || ''};
		})()`, textJSON, exactJSON)
		raw, err := a.evaluate(sessionID, expr)
		if err != nil {
			return err
		}
		if string(raw) == "null" || len(raw) == 0 {
			return fmt.Errorf("teks tidak ditemukan: %s", req.Text)
		}
		var point struct {
			X, Y float64
		}
		if err := json.Unmarshal(raw, &point); err != nil {
			return err
		}
		matched = raw
		for _, eventType := range []string{"mousePressed", "mouseReleased"} {
			if _, err := a.cdp.call(sessionID, "Input.dispatchMouseEvent", map[string]any{
				"type": eventType, "x": point.X, "y": point.Y, "button": "left", "clickCount": 1,
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		a.audit("browser_click_text", req.Text, false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	a.audit("browser_click_text", req.Text, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "matched": matched})
}

func (a *agent) browserSnapshotHandler(w http.ResponseWriter, r *http.Request) {
	targetID := r.URL.Query().Get("targetId")
	var snapshot json.RawMessage
	err := a.withBrowserSession(targetID, func(sessionID string) error {
		expr := `(() => {
			const norm = s => (s || '').replace(/\s+/g, ' ').trim();
			const visible = el => {
				const r = el.getBoundingClientRect();
				const st = getComputedStyle(el);
				return r.width > 0 && r.height > 0 && st.display !== 'none' && st.visibility !== 'hidden';
			};
			const controls = [...document.querySelectorAll('a,button,[role="button"],input,select,textarea')]
				.filter(visible).slice(0, 300).map(el => ({
					tag: el.tagName.toLowerCase(),
					text: norm(el.innerText || el.value || el.getAttribute('aria-label') || el.placeholder || ''),
					href: el.href || ''
				})).filter(x => x.text || x.href);
			return {title: document.title, url: location.href,
				text: norm(document.body ? document.body.innerText : '').slice(0, 20000), controls};
		})()`
		raw, err := a.evaluate(sessionID, expr)
		if err != nil {
			return err
		}
		snapshot = raw
		return nil
	})
	if err != nil {
		a.audit("browser_snapshot", targetID, false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	a.audit("browser_snapshot", targetID, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "snapshot": snapshot})
}

func (a *agent) browserTypeHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetID string `json:"targetId"`
		Selector string `json:"selector"`
		Text     string `json:"text"`
		Submit   bool   `json:"submit"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.Selector) == "" {
		if err == nil {
			err = errors.New("selector kosong")
		}
		writeError(w, http.StatusBadRequest, err)
		return
	}
	selectorJSON, _ := json.Marshal(req.Selector)
	err := a.withBrowserSession(req.TargetID, func(sessionID string) error {
		expr := fmt.Sprintf(`(() => { const el = document.querySelector(%s); if (!el) return false; el.focus(); if ('value' in el) { el.value=''; el.dispatchEvent(new Event('input',{bubbles:true})); } return true; })()`, selectorJSON)
		raw, err := a.evaluate(sessionID, expr)
		if err != nil {
			return err
		}
		if string(raw) != "true" {
			return fmt.Errorf("elemen tidak ditemukan: %s", req.Selector)
		}
		if _, err := a.cdp.call(sessionID, "Input.insertText", map[string]any{"text": req.Text}); err != nil {
			return err
		}
		if req.Submit {
			for _, eventType := range []string{"keyDown", "keyUp"} {
				if _, err := a.cdp.call(sessionID, "Input.dispatchKeyEvent", map[string]any{
					"type": eventType, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13,
				}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		a.audit("browser_type", req.Selector, false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	a.audit("browser_type", req.Selector, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "selector": req.Selector})
}

// validateBrowserUploadFile resolves the file Muse wants to attach to a
// page's file input. The same guard as every other file operation applies:
// sensitive paths stay blocked even during Full Akses, and without Full
// Akses the file must live inside a Settings allowed root.
func (a *agent) validateBrowserUploadFile(inputPath, selector string) (resolved, cleanSelector string, size int64, err error) {
	cleanSelector = strings.TrimSpace(selector)
	if cleanSelector == "" {
		cleanSelector = `input[type="file"]`
	}
	resolved, err = a.resolveAllowedPath(inputPath, true)
	if err != nil {
		return "", cleanSelector, 0, err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", cleanSelector, 0, err
	}
	if !info.Mode().IsRegular() {
		return "", cleanSelector, 0, errors.New("path bukan file reguler")
	}
	return resolved, cleanSelector, info.Size(), nil
}

// browserUploadFileHandler attaches a local file to a page's
// input[type=file] through the already-connected CDP session
// (DOM.setFileInputFiles), so importing a file into a web form needs no
// Windows file picker and no new Chrome Allow dialog. It exposes no
// arbitrary JavaScript: the selector only locates the file input.
func (a *agent) browserUploadFileHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetID string `json:"targetId"`
		Selector string `json:"selector"`
		Path     string `json:"path"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	path, selector, size, err := a.validateBrowserUploadFile(req.Path, req.Selector)
	if err != nil {
		a.audit("browser_upload_file", req.Path, false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	err = a.withBrowserSession(req.TargetID, func(sessionID string) error {
		if _, err := a.cdp.call(sessionID, "DOM.enable", nil); err != nil {
			return err
		}
		raw, err := a.cdp.call(sessionID, "DOM.getDocument", map[string]any{"depth": 1})
		if err != nil {
			return err
		}
		var doc struct {
			Root struct {
				NodeID int64 `json:"nodeId"`
			} `json:"root"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		raw, err = a.cdp.call(sessionID, "DOM.querySelector", map[string]any{
			"nodeId": doc.Root.NodeID, "selector": selector,
		})
		if err != nil {
			return err
		}
		var found struct {
			NodeID int64 `json:"nodeId"`
		}
		if err := json.Unmarshal(raw, &found); err != nil {
			return err
		}
		if found.NodeID == 0 {
			return fmt.Errorf("elemen tidak ditemukan: %s", selector)
		}
		if _, err := a.cdp.call(sessionID, "DOM.setFileInputFiles", map[string]any{
			"files": []string{path}, "nodeId": found.NodeID,
		}); err != nil {
			return err
		}
		selectorJSON, _ := json.Marshal(selector)
		expr := fmt.Sprintf(`(() => { const el = document.querySelector(%s); return el && el.files ? el.files.length : 0; })()`, selectorJSON)
		raw, err = a.evaluate(sessionID, expr)
		if err != nil {
			return err
		}
		if string(raw) != "1" {
			return errors.New("file tidak terpasang di input halaman")
		}
		return nil
	})
	if err != nil {
		a.audit("browser_upload_file", path, false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	a.audit("browser_upload_file", path, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "selector": selector, "path": path, "size": size})
}

func (a *agent) browserScreenshotHandler(w http.ResponseWriter, r *http.Request) {
	targetID := r.URL.Query().Get("targetId")
	var imageData []byte
	err := a.withBrowserSession(targetID, func(sessionID string) error {
		if _, err := a.cdp.call(sessionID, "Page.bringToFront", nil); err != nil {
			return err
		}
		raw, err := a.cdp.call(sessionID, "Page.captureScreenshot", map[string]any{
			"format": "png", "fromSurface": true,
		})
		if err != nil {
			return err
		}
		var decoded struct {
			Data string `json:"data"`
		}
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return err
		}
		imageData, err = base64.StdEncoding.DecodeString(decoded.Data)
		return err
	})
	if err != nil {
		a.audit("browser_screenshot", targetID, false, err)
		writeError(w, http.StatusBadGateway, err)
		return
	}
	a.audit("browser_screenshot", targetID, true, nil)
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Length", strconv.Itoa(len(imageData)))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(imageData)
}

func (a *agent) settingsPageHandler(w http.ResponseWriter, r *http.Request) {
	ip := net.ParseIP(clientIP(r))
	if ip == nil || !ip.IsLoopback() || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Tailscale-User-Login") != "" {
		http.Error(w, "Settings hanya dari laptop ini", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:")
	_, _ = w.Write(settingsHTML)
}

func (a *agent) settingsGetHandler(w http.ResponseWriter, r *http.Request) {
	cfg := a.snapshotSettings()
	autostart, autostartPath, _ := autostartStatus()
	programs := cfg.AllowedPrograms
	if programs == nil {
		programs = []allowedProgram{}
	}
	writeJSON(w, http.StatusOK, settingsResponse{
		Version: version, AllowedRoots: cfg.AllowedRoots, AllowedPrograms: programs, Paused: cfg.Paused,
		MaxDownloadBytes: cfg.MaxDownloadBytes, ChromeUserDataDir: cfg.ChromeUserDataDir,
		ChromeConnected: a.cdp.connected(), LocalAddr: a.localAddr(), Autostart: autostart, AutostartPath: autostartPath,
		FullAccess: a.fullAccessActive(), FullAccessSecondsRemaining: a.fullAccessRemaining(), FullAccessPermanent: a.fullAccessPermanent(), FullAccessMode: a.fullAccessModeName(),
		Mt5McpTokenInstalled: a.mt5TokenInstalled(), Mt5McpTokenPath: a.mt5TokenPathUsed(), Mt5McpTokenDiag: a.mt5TokenDiag(),
	})
}

func (a *agent) settingsPutHandler(w http.ResponseWriter, r *http.Request) {
	var req settingsResponse
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	roots, err := validateRoots(req.AllowedRoots)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	programs, err := validatePrograms(req.AllowedPrograms)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if req.MaxDownloadBytes < 1024*1024 || req.MaxDownloadBytes > 1024*1024*1024 {
		writeError(w, http.StatusBadRequest, errors.New("batas download harus 1 MB sampai 1 GB"))
		return
	}
	currentAutostart, _, _ := autostartStatus()
	if req.Autostart != currentAutostart {
		if err := setAutostart(req.Autostart); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	a.mu.Lock()
	a.cfg.AllowedRoots = roots
	a.cfg.AllowedPrograms = programs
	a.cfg.Paused = req.Paused
	a.cfg.MaxDownloadBytes = req.MaxDownloadBytes
	a.cfg.ChromeUserDataDir = strings.TrimSpace(req.ChromeUserDataDir)
	err = a.saveSettingsLocked()
	a.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	a.audit("settings_update", fmt.Sprintf("%d folder izin, %d program izin, paused=%v, autostart=%v", len(roots), len(programs), req.Paused, req.Autostart), true, nil)
	a.settingsGetHandler(w, r)
}

func (a *agent) settingsAPIKeyHandler(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	key := a.apiKey
	a.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "apiKey": key})
}

func (a *agent) settingsRotateAPIKeyHandler(w http.ResponseWriter, r *http.Request) {
	key, err := randomToken(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	a.mu.Lock()
	old := a.apiKey
	a.apiKey = key
	err = a.saveAPIKeyLocked()
	if err != nil {
		a.apiKey = old
	}
	a.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	a.audit("api_key_rotate", "Settings lokal", true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "apiKey": key})
}

func (a *agent) settingsAuditHandler(w http.ResponseWriter, r *http.Request) {
	data, err := os.ReadFile(a.auditPath)
	if errors.Is(err, os.ErrNotExist) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entries": []any{}})
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) > 100 {
		lines = lines[len(lines)-100:]
	}
	entries := make([]json.RawMessage, 0, len(lines))
	for _, line := range lines {
		if json.Valid([]byte(line)) {
			entries = append(entries, json.RawMessage(line))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entries": entries})
}

func (a *agent) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /settings", a.settingsPageHandler)
	mux.HandleFunc("GET /api/settings", a.requireSettings(a.settingsGetHandler))
	mux.HandleFunc("PUT /api/settings", a.requireSettings(a.settingsPutHandler))
	mux.HandleFunc("GET /api/settings/api-key", a.requireSettings(a.settingsAPIKeyHandler))
	mux.HandleFunc("POST /api/settings/api-key/rotate", a.requireSettings(a.settingsRotateAPIKeyHandler))
	mux.HandleFunc("GET /api/settings/audit", a.requireSettings(a.settingsAuditHandler))
	mux.HandleFunc("GET /api/settings/programs/discovered", a.requireSettings(a.discoveredProgramsHandler))
	mux.HandleFunc("POST /api/settings/programs/browse", a.requireSettings(a.browseProgramHandler))
	mux.HandleFunc("POST /api/settings/full-access", a.requireSettings(a.settingsFullAccessHandler))
	mux.HandleFunc("POST /api/settings/full-access/permanent", a.requireSettings(a.settingsFullAccessPermanentHandler))
	mux.HandleFunc("POST /api/settings/full-access/stop", a.requireSettings(a.settingsFullAccessStopHandler))
	mux.HandleFunc("POST /api/settings/cleanup/preview", a.requireSettings(a.cleanupPreviewHandler))
	mux.HandleFunc("POST /api/settings/cleanup/run", a.requireSettings(a.cleanupRunHandler))
	mux.HandleFunc("POST /api/settings/cleanup/restore", a.requireSettings(a.cleanupRestoreHandler))
	mux.HandleFunc("POST /api/settings/shutdown", a.requireSettings(a.settingsShutdownHandler))
	mux.HandleFunc("POST /api/settings/chrome/connect", a.requireSettings(a.browserConnectHandler))
	mux.HandleFunc("POST /api/settings/chrome/disconnect", a.requireSettings(a.browserDisconnectHandler))

	mux.HandleFunc("GET /api/health", a.requireAPI(a.healthHandler))
	mux.HandleFunc("GET /api/files/list", a.requireAPI(a.fileListHandler))
	mux.HandleFunc("GET /api/files/read", a.requireAPI(a.fileReadHandler))
	mux.HandleFunc("GET /api/files/download", a.requireAPI(a.fileDownloadHandler))
	mux.HandleFunc("POST /api/files/upload", a.requireAPI(a.fileUploadHandler))
	mux.HandleFunc("POST /api/open", a.requireAPI(a.openHandler))
	mux.HandleFunc("GET /api/cleanup/preview", a.requireAPI(a.cleanupPreviewHandler))
	mux.HandleFunc("POST /api/cleanup/preview", a.requireAPI(a.cleanupPreviewHandler))
	mux.HandleFunc("POST /api/cleanup/run", a.requireAPI(a.cleanupRunHandler))
	mux.HandleFunc("POST /api/cleanup/restore", a.requireAPI(a.cleanupRestoreHandler))
	mux.HandleFunc("POST /api/quarantine", a.requireAPI(a.quarantineHandler))
	mux.HandleFunc("GET /api/programs", a.requireAPI(a.programListHandler))
	mux.HandleFunc("GET /api/programs/installed", a.requireAPI(a.installedAppsHandler))
	mux.HandleFunc("GET /api/programs/winget-list", a.requireAPI(a.wingetListHandler))
	mux.HandleFunc("POST /api/programs/uninstall", a.requireAPI(a.uninstallHandler))
	mux.HandleFunc("POST /api/programs/run", a.requireAPI(a.programRunHandler))
	mux.HandleFunc("GET /api/programs/status", a.requireAPI(a.programStatusHandler))
	mux.HandleFunc("POST /api/programs/stop", a.requireAPI(a.programStopHandler))
	mux.HandleFunc("GET /api/browser/status", a.requireAPI(a.browserStatusHandler))
	mux.HandleFunc("POST /api/browser/connect", a.requireAPI(a.browserConnectHandler))
	mux.HandleFunc("POST /api/browser/disconnect", a.requireAPI(a.browserDisconnectHandler))
	mux.HandleFunc("GET /api/browser/tabs", a.requireAPI(a.browserTabsHandler))
	mux.HandleFunc("POST /api/browser/open", a.requireAPI(a.browserOpenHandler))
	mux.HandleFunc("POST /api/browser/navigate", a.requireAPI(a.browserNavigateHandler))
	mux.HandleFunc("POST /api/browser/close-tab", a.requireAPI(a.browserCloseTabHandler))
	mux.HandleFunc("POST /api/browser/click", a.requireAPI(a.browserClickHandler))
	mux.HandleFunc("POST /api/browser/click-text", a.requireAPI(a.browserClickTextHandler))
	mux.HandleFunc("GET /api/browser/snapshot", a.requireAPI(a.browserSnapshotHandler))
	mux.HandleFunc("POST /api/browser/type", a.requireAPI(a.browserTypeHandler))
	mux.HandleFunc("POST /api/browser/upload-file", a.requireAPI(a.browserUploadFileHandler))
	mux.HandleFunc("GET /api/browser/screenshot", a.requireAPI(a.browserScreenshotHandler))
	mux.HandleFunc("GET /api/desktop/screenshot", a.requireAPI(a.desktopScreenshotHandler))
	mux.HandleFunc("GET /api/desktop/windows", a.requireAPI(a.desktopWindowsHandler))
	mux.HandleFunc("POST /api/desktop/click", a.requireAPI(a.desktopClickHandler))
	mux.HandleFunc("POST /api/desktop/type", a.requireAPI(a.desktopTypeHandler))
	mux.HandleFunc("POST /api/desktop/key", a.requireAPI(a.desktopKeyHandler))
	mux.HandleFunc("POST /api/desktop/scroll", a.requireAPI(a.desktopScrollHandler))
	mux.HandleFunc("POST /api/mt5-mcp", a.requireAPI(a.mt5MCPHandler))
	return mux
}

func run(background bool) error {
	configDir, err := defaultConfigDir()
	if err != nil {
		return err
	}
	alreadyRunning, releaseInstance, err := acquireSingleInstance()
	if err != nil {
		return err
	}
	if alreadyRunning {
		if background {
			return nil
		}
		return openExistingSettings(configDir)
	}
	defer releaseInstance()
	agent, err := newAgent(configDir)
	if err != nil {
		return err
	}
	port := strings.TrimSpace(os.Getenv("KAKAM_AGENT_PORT"))
	candidates := []string{port}
	if port == "" {
		candidates = []string{"8765", "18765", "28765", "0"}
	}
	var listener net.Listener
	var lastErr error
	for _, candidate := range candidates {
		listener, lastErr = net.Listen("tcp", net.JoinHostPort("127.0.0.1", candidate))
		if lastErr == nil {
			break
		}
	}
	if listener == nil {
		return fmt.Errorf("tidak ada port lokal yang bisa dipakai: %w", lastErr)
	}
	addr := listener.Addr().String()
	if err := writeRuntimeInfo(agent.runtimePath, addr); err != nil {
		return err
	}
	// v0.2.7: selaraskan Tailscale Serve ke port aktual di background.
	// Port agent bisa pindah (8765 kepakai app lain -> 18765 dst) dan
	// Serve yang statis adalah penyebab 502/404 berulang; kegagalan
	// sync hanya masuk audit log, agent tetap jalan.
	startTailscaleSync(listener.Addr(), agent.audit)
	server := &http.Server{
		Addr:              addr,
		Handler:           agent.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	// Tombol OFF: shutdown server membuat Serve kembali, run() selesai,
	// defer releaseInstance melepas single-instance lock, proses exit.
	agent.shutdownHook = func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}
	settingsURL := fmt.Sprintf("http://%s/settings?token=%s", addr, agent.settingsToken)
	// The Windows build is a GUI-subsystem binary: no console window ever.
	// Foreground start (double-click) opens Settings once for setup; the
	// agent then keeps running hidden in the background. Autostart uses
	// --background and opens nothing. Double-clicking the exe again while
	// it runs reopens Settings (single-instance path above).
	if !background {
		go func() {
			time.Sleep(500 * time.Millisecond)
			if err := openPath(settingsURL); err != nil {
				agent.audit("settings_open", "Settings lokal", false, err)
			}
		}()
	}
	err = server.Serve(listener)
	_ = os.Remove(agent.runtimePath)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func main() {
	background := false
	for _, arg := range os.Args[1:] {
		switch arg {
		case "--background":
			background = true
		case "--install-autostart":
			if err := setAutostart(true); err != nil {
				fmt.Println("Autostart gagal diaktifkan:", err)
				os.Exit(1)
			}
			fmt.Println("Autostart LocalHands aktif.")
			return
		case "--remove-autostart":
			if err := setAutostart(false); err != nil {
				fmt.Println("Autostart gagal dimatikan:", err)
				os.Exit(1)
			}
			fmt.Println("Autostart LocalHands mati.")
			return
		case "--autostart-status":
			enabled, path, err := autostartStatus()
			if err != nil {
				fmt.Println("Status autostart gagal dibaca:", err)
				os.Exit(1)
			}
			fmt.Printf("Autostart aktif: %v\nPath: %s\n", enabled, path)
			return
		}
	}
	if err := run(background); err != nil {
		logPath := writeStartupErrorLog("", err)
		notifyStartupError(err, logPath)
		os.Exit(1)
	}
}
