package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Uninstall fitur (v0.2.8): Muse bisa melihat aplikasi terpasang dari
// registry Uninstall dan menjalankan uninstaller-nya tanpa shell.
// Command tidak pernah diterima dari client: client hanya menyebut id
// (hasil scan server) atau wingetId, server lookup ulang dari scan segar.

type installedApp struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Publisher string `json:"publisher,omitempty"`
	Quiet     bool   `json:"quiet"`
	Source    string `json:"source"`

	// Raw uninstall strings tidak pernah keluar lewat API.
	uninstallString      string `json:"-"`
	quietUninstallString string `json:"-"`
}

func installedAppID(source, keyPath, name string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(source + "|" + keyPath + "|" + name)))
	return hex.EncodeToString(sum[:])[:16]
}

// scanInstalledAppsFn diisi implementasi platform (registry di Windows,
// kosong di platform lain); tes menginjeksi daftar sendiri.
var scanInstalledAppsFn = scanInstalledApps

func sortedInstalledApps(apps []installedApp) []installedApp {
	out := append([]installedApp(nil), apps...)
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func (a *agent) installedAppsHandler(w http.ResponseWriter, r *http.Request) {
	apps := sortedInstalledApps(scanInstalledAppsFn())
	if apps == nil {
		apps = []installedApp{}
	}
	a.audit("installed_list", fmt.Sprintf("%d aplikasi terpasang", len(apps)), true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "apps": apps})
}

// parseWindowsCommandLine memecah command line ala CommandLineToArgvW:
// kutip mengelompokkan, backslash sebelum kutip adalah escape.
func parseWindowsCommandLine(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inQuotes := false
	hasToken := false
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		switch {
		case c == '\\':
			// Hitung rentetan backslash; hanya yang tepat sebelum kutip
			// yang bersifat escape (2n -> n literal, 2n+1 -> n + kutip literal).
			j := i
			for j < len(runes) && runes[j] == '\\' {
				j++
			}
			n := j - i
			if j < len(runes) && runes[j] == '"' {
				cur.WriteString(strings.Repeat("\\", n/2))
				if n%2 == 1 {
					cur.WriteRune('"')
				} else {
					inQuotes = !inQuotes
				}
				hasToken = true
				i = j
			} else {
				cur.WriteString(strings.Repeat("\\", n))
				hasToken = true
				i = j - 1
			}
		case c == '"':
			inQuotes = !inQuotes
			hasToken = true
		case (c == ' ' || c == '\t') && !inQuotes:
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
		default:
			cur.WriteRune(c)
			hasToken = true
		}
	}
	if inQuotes {
		return nil, errors.New("kutip tidak tertutup di uninstall string")
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args, nil
}

// splitUninstallString memisahkan exe + argumen dari UninstallString.
// Path tanpa kutip yang mengandung spasi (C:\Program Files\...) ditangani
// dengan memotong di ".exe" pertama.
func splitUninstallString(s string) (string, []string, error) {
	s = strings.TrimSpace(os.ExpandEnv(strings.TrimSpace(s)))
	if s == "" {
		return "", nil, errors.New("uninstall string kosong")
	}
	if !strings.HasPrefix(s, `"`) {
		if idx := strings.Index(strings.ToLower(s), ".exe"); idx >= 0 {
			exe := strings.TrimSpace(s[:idx+4])
			rest := strings.TrimSpace(s[idx+4:])
			if rest == "" {
				return exe, nil, nil
			}
			args, err := parseWindowsCommandLine(rest)
			return exe, args, err
		}
	}
	parts, err := parseWindowsCommandLine(s)
	if err != nil {
		return "", nil, err
	}
	if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
		return "", nil, errors.New("uninstall string tidak punya exe")
	}
	return parts[0], parts[1:], nil
}

var (
	guidPattern = regexp.MustCompile(`\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}`)
	innoPattern = regexp.MustCompile(`^unins\d{3}\.exe$`)
	// Id winget biasa (Spotify.Spotify) plus id persis dari winget list
	// untuk aplikasi Store/ARP: MSIX\Microsoft.GetHelp_..._x64__8wekyb3d8bbwe
	// atau ARP\{GUID}. Tetap tanpa spasi/kutip/karakter shell/awalan dash;
	// argumen selalu array exec tanpa shell.
	wingetIDRe   = regexp.MustCompile(`^(?:[A-Za-z0-9][A-Za-z0-9._-]{2,79}|(?:MSIX|ARP)\\[A-Za-z0-9._\\{}-]{1,120})$`)
	blockedNames = []string{"localhands", "kakam laptop", "kakamlaptopagent", "tailscale"}
)

func hasArgFold(args []string, want string) bool {
	for _, arg := range args {
		if strings.EqualFold(arg, want) {
			return true
		}
	}
	return false
}

func appendMissing(args []string, flags ...string) []string {
	out := append([]string(nil), args...)
	for _, flag := range flags {
		if !hasArgFold(out, flag) {
			out = append(out, flag)
		}
	}
	return out
}

// uninstallPlan menentukan exe + argumen + mode (quiet|silent|gui) dari
// satu entri registry. Logika murni, tidak menyentuh filesystem.
func uninstallPlan(app installedApp) (exe string, args []string, mode string, err error) {
	if strings.TrimSpace(app.quietUninstallString) != "" {
		exe, args, err = splitUninstallString(app.quietUninstallString)
		return exe, args, "quiet", err
	}
	exe, args, err = splitUninstallString(app.uninstallString)
	if err != nil {
		return "", nil, "", err
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(exe, `\`, "/")))
	switch {
	case base == "msiexec.exe":
		guid := guidPattern.FindString(strings.Join(args, " "))
		if guid == "" {
			return exe, args, "gui", nil
		}
		return exe, []string{"/x", guid, "/qn", "/norestart"}, "silent", nil
	case innoPattern.MatchString(base):
		return exe, appendMissing(args, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"), "silent", nil
	case hasArgFold(args, "/uninstall"):
		// WiX Burn bundle (.NET runtime, VC++ redist, dll).
		return exe, appendMissing(args, "/quiet", "/norestart"), "silent", nil
	case strings.HasPrefix(base, "uninstall") || base == "uninst.exe":
		// NSIS uninstaller.
		return exe, appendMissing(args, "/S"), "silent", nil
	default:
		return exe, args, "gui", nil
	}
}

// uninstallBlocked menolak mencopot LocalHands sendiri dan Tailscale,
// jalur yang dipakai Muse untuk sampai ke laptop ini.
func uninstallBlocked(app installedApp, exe string) bool {
	haystack := strings.ToLower(app.Name + "|" + exe)
	for _, blocked := range blockedNames {
		if strings.Contains(haystack, blocked) {
			return true
		}
	}
	return false
}

// lookPathFn diinjeksi tes supaya resolve nama telanjang deterministik.
var lookPathFn = exec.LookPath

var windowsAbsPathRe = regexp.MustCompile(`^[A-Za-z]:[\\/]|^\\\\`)

// resolveUninstallerExe menutup UninstallString berbentuk nama exe telanjang
// (mis. "MsiExec.exe /X{GUID}" punya Amazon Corretto): nama tanpa path
// absolut di-resolve lewat PATH. Path absolut dikembalikan apa adanya;
// nama yang tidak ketemu di PATH adalah error (handler membalas 422).
func resolveUninstallerExe(exe string) (string, error) {
	if filepath.IsAbs(exe) || windowsAbsPathRe.MatchString(exe) {
		return exe, nil
	}
	resolved, err := lookPathFn(exe)
	if err != nil {
		return "", fmt.Errorf("file uninstaller tidak ditemukan: %s", exe)
	}
	return resolved, nil
}

func findWinget() (string, error) {
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		candidate := filepath.Join(local, "Microsoft", "WindowsApps", "winget.exe")
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	return "", errors.New("winget.exe tidak ditemukan di WindowsApps pengguna")
}

type wingetApp struct {
	Name    string `json:"name"`
	ID      string `json:"id"`
	Version string `json:"version,omitempty"`
	Source  string `json:"source,omitempty"`
}

// parseWingetList mem-parse tabel `winget list`. Posisi kolom diambil dari
// baris header (Name/Id/Version/[Available]/Source) lalu baris data dipotong
// per posisi rune, jadi nama ber-spasi dan id Store 12 karakter tetap utuh.
// ok=false kalau header tidak ditemukan; pemanggil mengembalikan raw lines.
func parseWingetList(output string) (apps []wingetApp, ok bool) {
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	headerIdx := -1
	var colID, colVersion, colAvailable, colSource int
	for i, line := range lines {
		idAt := strings.Index(line, "Id")
		versionAt := strings.Index(line, "Version")
		sourceAt := strings.Index(line, "Source")
		if strings.HasPrefix(strings.TrimSpace(line), "Name") && idAt > 0 && versionAt > idAt && sourceAt > versionAt {
			headerIdx = i
			// Posisi kolom dalam rune, bukan byte.
			colID = len([]rune(line[:idAt]))
			colVersion = len([]rune(line[:versionAt]))
			colSource = len([]rune(line[:sourceAt]))
			colAvailable = -1
			if availableAt := strings.Index(line, "Available"); availableAt > versionAt && availableAt < sourceAt {
				colAvailable = len([]rune(line[:availableAt]))
			}
			break
		}
	}
	if headerIdx < 0 {
		return nil, false
	}
	slice := func(runes []rune, from, to int) string {
		if from >= len(runes) {
			return ""
		}
		if to < 0 || to > len(runes) {
			to = len(runes)
		}
		return strings.TrimSpace(string(runes[from:to]))
	}
	for _, line := range lines[headerIdx+1:] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.Trim(trimmed, "-") == "" {
			continue
		}
		runes := []rune(line)
		versionEnd := colSource
		if colAvailable >= 0 {
			versionEnd = colAvailable
		}
		app := wingetApp{
			Name:    slice(runes, 0, colID),
			ID:      slice(runes, colID, colVersion),
			Version: slice(runes, colVersion, versionEnd),
			Source:  slice(runes, colSource, -1),
		}
		if app.Name == "" && app.ID == "" {
			continue
		}
		apps = append(apps, app)
	}
	if apps == nil {
		apps = []wingetApp{}
	}
	return apps, true
}

// wingetListFn diinjeksi tes; implementasi asli menjalankan winget.exe.
var wingetListFn = runWingetList

func runWingetList(ctx context.Context) (string, error) {
	winget, err := findWinget()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, winget, "list",
		"--accept-source-agreements", "--disable-interactivity")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return stdout.String(), fmt.Errorf("winget list gagal: %v: %s", err, detail)
		}
		return stdout.String(), fmt.Errorf("winget list gagal: %w", err)
	}
	return stdout.String(), nil
}

// wingetListHandler membalas daftar aplikasi versi winget supaya Muse tahu
// winget id persis aplikasi Store sebelum uninstall --winget-id.
func (a *agent) wingetListHandler(w http.ResponseWriter, r *http.Request) {
	if !a.allowRate(r, "winget-list", 10) {
		writeError(w, http.StatusTooManyRequests, errors.New("terlalu banyak winget list"))
		return
	}
	output, err := wingetListFn(r.Context())
	if err != nil && strings.TrimSpace(output) == "" {
		a.audit("winget_list", "", false, err)
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	apps, ok := parseWingetList(output)
	if !ok {
		raw := []string{}
		for _, line := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
			if strings.TrimSpace(line) != "" {
				raw = append(raw, line)
			}
		}
		a.audit("winget_list", fmt.Sprintf("parsing gagal, %d baris mentah", len(raw)), err == nil, err)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "apps": []wingetApp{}, "raw": raw})
		return
	}
	a.audit("winget_list", fmt.Sprintf("%d aplikasi winget", len(apps)), err == nil, err)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "apps": apps})
}

func (a *agent) uninstallHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID       string `json:"id"`
		WingetID string `json:"wingetId"`
		Confirm  bool   `json:"confirm"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if !req.Confirm {
		err := errors.New("confirm eksplisit wajib untuk uninstall")
		a.audit("uninstall", strings.TrimSpace(req.ID+" "+req.WingetID), false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	id := strings.TrimSpace(req.ID)
	wingetID := strings.TrimSpace(req.WingetID)
	if (id == "") == (wingetID == "") {
		writeError(w, http.StatusBadRequest, errors.New("sebut tepat satu dari id atau wingetId"))
		return
	}
	if !a.allowRate(r, "uninstall", 10) {
		writeError(w, http.StatusTooManyRequests, errors.New("terlalu banyak uninstall"))
		return
	}

	var (
		exe, name, mode, programID string
		args                       []string
		app                        *installedApp
	)
	if wingetID != "" {
		if !wingetIDRe.MatchString(wingetID) {
			err := fmt.Errorf("wingetId tidak valid: %q", wingetID)
			a.audit("uninstall", wingetID, false, err)
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if uninstallBlocked(installedApp{Name: wingetID}, wingetID) {
			err := fmt.Errorf("uninstall %s diblokir (LocalHands/Tailscale)", wingetID)
			a.audit("uninstall", wingetID, false, err)
			writeError(w, http.StatusForbidden, err)
			return
		}
		var err error
		exe, err = findWinget()
		if err != nil {
			a.audit("uninstall", wingetID, false, err)
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		args = []string{"uninstall", "--id", wingetID, "--exact", "--silent",
			"--accept-source-agreements", "--disable-interactivity"}
		name = "winget uninstall " + wingetID
		mode = "silent"
		programID = "winget:" + wingetID
	} else {
		var found *installedApp
		for _, candidate := range scanInstalledAppsFn() {
			if candidate.ID == id {
				c := candidate
				found = &c
				break
			}
		}
		if found == nil {
			err := fmt.Errorf("aplikasi id %s tidak ditemukan; ambil daftar segar dari /api/programs/installed", id)
			a.audit("uninstall", id, false, err)
			writeError(w, http.StatusNotFound, err)
			return
		}
		app = found
		var err error
		exe, args, mode, err = uninstallPlan(*found)
		if err != nil {
			a.audit("uninstall", found.Name, false, err)
			writeError(w, http.StatusUnprocessableEntity, err)
			return
		}
		if uninstallBlocked(*found, exe) {
			err := fmt.Errorf("uninstall %s diblokir (LocalHands/Tailscale)", found.Name)
			a.audit("uninstall", found.Name, false, err)
			writeError(w, http.StatusForbidden, err)
			return
		}
		name = "Uninstall " + found.Name
		programID = found.ID
	}

	if blockedProgramNames[strings.ToLower(filepath.Base(strings.ReplaceAll(exe, `\`, "/")))] {
		err := fmt.Errorf("uninstaller shell/script host ditolak: %s", filepath.Base(exe))
		a.audit("uninstall", name, false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	// Nama exe telanjang (mis. MsiExec.exe) di-resolve lewat PATH dulu;
	// tanpa ini os.Stat relatif selalu gagal 422.
	resolvedExe, err := resolveUninstallerExe(exe)
	if err != nil {
		a.audit("uninstall", name, false, err)
		writeError(w, http.StatusUnprocessableEntity, err)
		return
	}
	exe = resolvedExe
	if blockedProgramNames[strings.ToLower(filepath.Base(strings.ReplaceAll(exe, `\`, "/")))] {
		err := fmt.Errorf("uninstaller shell/script host ditolak: %s", filepath.Base(exe))
		a.audit("uninstall", name, false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	if !strings.EqualFold(filepath.Ext(exe), ".exe") {
		err := fmt.Errorf("uninstaller bukan .exe: %s", exe)
		a.audit("uninstall", name, false, err)
		writeError(w, http.StatusUnprocessableEntity, err)
		return
	}
	if info, err := os.Stat(exe); err != nil || info.IsDir() {
		if err == nil {
			err = errors.New("uninstaller adalah folder")
		}
		err = fmt.Errorf("file uninstaller tidak ditemukan: %s", exe)
		a.audit("uninstall", name, false, err)
		writeError(w, http.StatusUnprocessableEntity, err)
		return
	}

	// Satu uninstall dalam satu waktu.
	a.uninstallMu.Lock()
	defer a.uninstallMu.Unlock()
	if a.uninstallProcID != "" {
		a.procMu.Lock()
		prev := a.processes[a.uninstallProcID]
		a.procMu.Unlock()
		if prev != nil && prev.status().State == "running" {
			err := fmt.Errorf("uninstall lain masih jalan: %s (id=%s)", prev.Name, prev.ID)
			a.audit("uninstall", name, false, err)
			writeError(w, http.StatusConflict, err)
			return
		}
	}
	proc, err := a.startManagedProcess(name, programID, exe, args, filepath.Dir(exe))
	if err != nil {
		a.audit("uninstall", name, false, err)
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	a.uninstallProcID = proc.ID
	a.audit("uninstall_start",
		fmt.Sprintf("%s id=%s mode=%s pid=%d process=%s", name, programID, mode, proc.PID, proc.ID),
		true, nil)
	resp := map[string]any{"ok": true, "mode": mode, "process": proc.status()}
	if app != nil {
		resp["app"] = *app
	} else {
		resp["wingetId"] = wingetID
	}
	writeJSON(w, http.StatusOK, resp)
}
