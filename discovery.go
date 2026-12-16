package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

// discoveredProgram is one program found by the local scan. Scan results
// exist only in local Settings: the API program list exposes ticked
// programs only. Group is "utama" for real apps or "helper" for
// uninstallers/updaters/helpers (shown separately, never hidden). Risky
// marks interpreters/installers that need an extra confirmation to tick.
type discoveredProgram struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Source  string `json:"source"`
	Group   string `json:"group"`
	Risky   bool   `json:"risky"`
	Allowed bool   `json:"allowed"`
}

// Source labels shown in Settings.
const (
	sourceRegistry     = "Registry"
	sourceStartMenu    = "Start Menu"
	sourceDesktop      = "Desktop"
	sourceTaskbar      = "Taskbar"
	sourceAppPaths     = "App Paths"
	sourceProgramFiles = "Program Files"
	sourceAppData      = "AppData"
	sourceWindowsApps  = "WindowsApps"
	sourcePath         = "PATH"
	sourceRunning      = "Sedang berjalan"
	sourceManual       = "Manual"
)

var sourcePriority = map[string]int{
	sourceRunning: 0, sourceDesktop: 1, sourceTaskbar: 2, sourceStartMenu: 3,
	sourceAppPaths: 4, sourceRegistry: 5, sourceProgramFiles: 6,
	sourceAppData: 7, sourceWindowsApps: 8, sourcePath: 9, sourceManual: 10,
}

// Interpreters and installers: ticking one effectively allows running
// arbitrary scripts/installers, so Settings asks for extra confirmation.
// Shell hosts stay blocked entirely in validateProgram.
// baseName splits on both separators so Windows paths classify the same
// in Linux tests as on the laptop.
func baseName(path string) string {
	if idx := strings.LastIndexAny(path, `/\`); idx >= 0 {
		return path[idx+1:]
	}
	return path
}

func isRiskyProgramPath(path string) bool {
	base := strings.ToLower(baseName(path))
	switch base {
	case "node.exe", "msiexec.exe", "java.exe", "javaw.exe", "perl.exe",
		"ruby.exe", "php.exe", "deno.exe", "bun.exe", "git.exe":
		return true
	}
	for _, prefix := range []string{"python", "py.exe", "pip"} {
		if strings.HasPrefix(base, prefix) {
			return true
		}
	}
	return false
}

// isHelperProgramPath marks clear uninstallers/updaters/helpers. Since
// v0.2.2 these are NOT dropped from the scan (the owner complained apps
// went missing); they are grouped separately as "Lainnya/Helper".
func isHelperProgramPath(path string) bool {
	base := strings.ToLower(baseName(path))
	for _, marker := range []string{
		"unins", "uninstall", "setup", "installer", "crashpad",
		"crashhandler", "crashreport", "updater", "update.exe",
		"helper", "elevate", "service.exe", "svc.exe", "daemon",
		"notification", "tray.exe", "backgroundtask",
	} {
		if strings.Contains(base, marker) {
			return true
		}
	}
	return false
}

// normalizeDiscovered validates raw scan candidates (existing .exe, guard
// sensitive paths, no shell hosts), dedupes by path keeping the cleanest
// name and best source, classifies helper/risky, makes names unique and
// registrable, and sorts main apps first, helpers last.
func normalizeDiscovered(candidates []discoveredProgram) []discoveredProgram {
	byPath := make(map[string]discoveredProgram)
	for _, candidate := range candidates {
		program, err := validateProgram(allowedProgram{Name: candidate.Name, Path: candidate.Path})
		if err != nil {
			continue
		}
		group := "utama"
		if isHelperProgramPath(program.Path) {
			group = "helper"
		}
		entry := discoveredProgram{
			Name: program.Name, Path: program.Path, Source: candidate.Source,
			Group: group, Risky: isRiskyProgramPath(program.Path),
		}
		key := strings.ToLower(program.Path)
		existing, seen := byPath[key]
		if !seen || betterDiscovered(entry, existing) {
			byPath[key] = entry
		}
	}
	out := make([]discoveredProgram, 0, len(byPath))
	for _, entry := range byPath {
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Group != out[j].Group {
			return out[i].Group == "utama"
		}
		ni, nj := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if ni != nj {
			return ni < nj
		}
		return strings.ToLower(out[i].Path) < strings.ToLower(out[j].Path)
	})
	// Same display name for different exes: disambiguate so ticking both
	// still passes the unique-name rule when saved.
	used := make(map[string]bool)
	for i := range out {
		key := strings.ToLower(out[i].Name)
		if !used[key] {
			used[key] = true
			continue
		}
		stem := sanitizeProgramName(strings.TrimSuffix(filepath.Base(out[i].Path), filepath.Ext(out[i].Path)))
		candidate := sanitizeProgramName(out[i].Name + " " + stem)
		for n := 2; used[strings.ToLower(candidate)]; n++ {
			candidate = sanitizeProgramName(fmt.Sprintf("%s %s %d", out[i].Name, stem, n))
		}
		out[i].Name = candidate
		used[strings.ToLower(candidate)] = true
	}
	if len(out) > 1500 {
		out = out[:1500]
	}
	return out
}

// betterDiscovered prefers a main app over a helper view of the same exe,
// then the shorter cleaner name, then the better source.
func betterDiscovered(a, b discoveredProgram) bool {
	if a.Group != b.Group {
		return a.Group == "utama"
	}
	if len(a.Name) != len(b.Name) {
		return len(a.Name) < len(b.Name)
	}
	pa, oka := sourcePriority[a.Source]
	pb, okb := sourcePriority[b.Source]
	if oka && okb {
		return pa < pb
	}
	return oka
}

// scanShortcutDirs reads .lnk targets from shortcut folders (Start Menu,
// Desktop, taskbar pinned). Cross-platform so it is unit-testable.
func scanShortcutDirs(dirs []string, source string) []discoveredProgram {
	var out []discoveredProgram
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		_ = filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			// Bounded: shortcut folders only, max depth 3, max 600 hits.
			if rel, relErr := filepath.Rel(dir, path); relErr == nil &&
				strings.Count(rel, string(filepath.Separator)) > 3 {
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if len(out) >= 600 {
				return filepath.SkipAll
			}
			if entry.IsDir() || !strings.EqualFold(filepath.Ext(path), ".lnk") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			target, err := parseShortcutTarget(data)
			if err != nil || !strings.EqualFold(filepath.Ext(target), ".exe") {
				return nil
			}
			name := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
			out = append(out, discoveredProgram{
				Name: name, Path: os.ExpandEnv(target), Source: source,
			})
			return nil
		})
	}
	return out
}

type exeCandidate struct {
	path string
	size int64
}

// pickMainExes ranks exes inside one app folder: name similar to the
// folder first, helpers last, then largest. Returns at most limit.
func pickMainExes(folderName string, exes []exeCandidate, limit int) []exeCandidate {
	folderKey := strings.ToLower(strings.ReplaceAll(folderName, " ", ""))
	score := func(c exeCandidate) int {
		base := strings.ToLower(strings.TrimSuffix(filepath.Base(c.path), filepath.Ext(c.path)))
		baseKey := strings.ReplaceAll(base, " ", "")
		s := 0
		if baseKey == folderKey {
			s += 100
		} else if strings.Contains(folderKey, baseKey) || strings.Contains(baseKey, folderKey) {
			s += 60
		}
		if isHelperProgramPath(c.path) {
			s -= 80
		}
		if isRiskyProgramPath(c.path) {
			s -= 10
		}
		return s
	}
	sort.Slice(exes, func(i, j int) bool {
		si, sj := score(exes[i]), score(exes[j])
		if si != sj {
			return si > sj
		}
		return exes[i].size > exes[j].size
	})
	if len(exes) > limit {
		exes = exes[:limit]
	}
	return exes
}

// scanExeFolders does a bounded executable scan: for each root, exes at
// level 1 and inside level-1/level-2 app folders, keeping the main exe(s)
// per top folder. It never crawls the whole disk and stops at deadline.
func scanExeFolders(roots []string, source string, deadline time.Time) []discoveredProgram {
	var out []discoveredProgram
	for _, root := range roots {
		if root == "" || time.Now().After(deadline) {
			continue
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if time.Now().After(deadline) || len(out) > 1200 {
				return out
			}
			full := filepath.Join(root, entry.Name())
			if !entry.IsDir() {
				if strings.EqualFold(filepath.Ext(entry.Name()), ".exe") {
					name := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
					out = append(out, discoveredProgram{Name: name, Path: full, Source: source})
				}
				continue
			}
			var exes []exeCandidate
			collect := func(dir string) {
				items, err := os.ReadDir(dir)
				if err != nil {
					return
				}
				for _, item := range items {
					if item.IsDir() || !strings.EqualFold(filepath.Ext(item.Name()), ".exe") {
						continue
					}
					size := int64(0)
					if info, err := item.Info(); err == nil {
						size = info.Size()
					}
					exes = append(exes, exeCandidate{path: filepath.Join(dir, item.Name()), size: size})
				}
			}
			collect(full)
			if sub, err := os.ReadDir(full); err == nil {
				for _, item := range sub {
					if item.IsDir() {
						collect(filepath.Join(full, item.Name()))
					}
				}
			}
			for _, picked := range pickMainExes(entry.Name(), exes, 3) {
				out = append(out, discoveredProgram{
					Name: entry.Name(), Path: picked.path, Source: source,
				})
			}
		}
	}
	return out
}

// scanPathExecutables lists .exe files on PATH (CLI tools), bounded.
func scanPathExecutables(pathEnv string) []discoveredProgram {
	var out []discoveredProgram
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" || len(out) > 300 {
			continue
		}
		// Windows system folders hold hundreds of OS tools and would
		// drown real apps; they stay reachable via Tambah manual/Browse.
		lowerDir := strings.ToLower(filepath.ToSlash(dir))
		if strings.HasSuffix(lowerDir, "/windows/system32") ||
			strings.HasSuffix(lowerDir, "/windows/syswow64") ||
			strings.HasSuffix(lowerDir, "/windows") {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".exe") {
				continue
			}
			name := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
			out = append(out, discoveredProgram{
				Name: name, Path: filepath.Join(dir, entry.Name()), Source: sourcePath,
			})
		}
	}
	return out
}

// scanWindowsAppsAliases lists app execution alias .exe files in
// %LOCALAPPDATA%\Microsoft\WindowsApps (readable, unlike the protected
// Program Files\WindowsApps store folder).
func scanWindowsAppsAliases(dir string) []discoveredProgram {
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []discoveredProgram
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".exe") {
			continue
		}
		name := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		out = append(out, discoveredProgram{
			Name: name, Path: filepath.Join(dir, entry.Name()), Source: sourceWindowsApps,
		})
	}
	return out
}

// browseProgramHandler opens the native .exe file picker on the laptop
// (Settings-local only) and returns the chosen path for the manual form.
func (a *agent) browseProgramHandler(w http.ResponseWriter, r *http.Request) {
	path, err := pickExeFile()
	if err != nil {
		a.audit("settings_program_browse", "Settings lokal", false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	a.audit("settings_program_browse", path, true, nil)
	name := sanitizeProgramName(strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": name, "path": path})
}

// discoveredProgramsHandler serves the local scan to Settings only
// (requireSettings: loopback + Settings token). Ticked state is marked so
// the owner sees what is already allowed; nothing here reaches the API.
func (a *agent) discoveredProgramsHandler(w http.ResponseWriter, r *http.Request) {
	found, err := discoverInstalledPrograms()
	if err != nil {
		a.audit("settings_program_scan", "Settings lokal", false, err)
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	cfg := a.snapshotSettings()
	allowedPaths := make(map[string]bool)
	for _, program := range cfg.AllowedPrograms {
		allowedPaths[strings.ToLower(program.Path)] = true
	}
	for i := range found {
		found[i].Allowed = allowedPaths[strings.ToLower(found[i].Path)]
	}
	if found == nil {
		found = []discoveredProgram{}
	}
	a.audit("settings_program_scan", fmt.Sprintf("%d program terpasang ditemukan", len(found)), true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "programs": found})
}

// parseShortcutTarget extracts the target path from a Windows .lnk file
// (Shell Link binary format, LinkInfo LocalBasePath + CommonPathSuffix).
// It reads bytes only; nothing is executed.
func parseShortcutTarget(data []byte) (string, error) {
	if len(data) < 76 {
		return "", errors.New("file shortcut terlalu pendek")
	}
	if binary.LittleEndian.Uint32(data[0:4]) != 0x4C {
		return "", errors.New("bukan file shortcut Windows")
	}
	flags := binary.LittleEndian.Uint32(data[20:24])
	const (
		hasLinkTargetIDList = 0x1
		hasLinkInfo         = 0x2
	)
	offset := 76
	if flags&hasLinkTargetIDList != 0 {
		if offset+2 > len(data) {
			return "", errors.New("shortcut rusak (IDList)")
		}
		offset += 2 + int(binary.LittleEndian.Uint16(data[offset:offset+2]))
	}
	if flags&hasLinkInfo == 0 {
		return "", errors.New("shortcut tanpa LinkInfo")
	}
	if offset+28 > len(data) {
		return "", errors.New("shortcut rusak (LinkInfo)")
	}
	linkInfo := data[offset:]
	infoSize := int(binary.LittleEndian.Uint32(linkInfo[0:4]))
	headerSize := int(binary.LittleEndian.Uint32(linkInfo[4:8]))
	if infoSize < 28 || offset+infoSize > len(data) {
		return "", errors.New("shortcut rusak (ukuran LinkInfo)")
	}
	linkInfo = linkInfo[:infoSize]
	localBaseOffset := int(binary.LittleEndian.Uint32(linkInfo[16:20]))
	suffixOffset := int(binary.LittleEndian.Uint32(linkInfo[24:28]))
	var base string
	if headerSize >= 0x24 && len(linkInfo) >= 36 {
		if unicodeOffset := int(binary.LittleEndian.Uint32(linkInfo[28:32])); unicodeOffset > 0 {
			base = readUTF16Z(linkInfo, unicodeOffset)
		}
	}
	if base == "" && localBaseOffset > 0 {
		base = readANSIZ(linkInfo, localBaseOffset)
	}
	if base == "" {
		return "", errors.New("shortcut tanpa target lokal")
	}
	suffix := ""
	if suffixOffset > 0 {
		suffix = readANSIZ(linkInfo, suffixOffset)
	}
	if suffix != "" && !strings.HasSuffix(strings.ToLower(base), strings.ToLower(suffix)) {
		base = strings.TrimSuffix(base, `\`) + `\` + strings.TrimPrefix(suffix, `\`)
	}
	return base, nil
}

func readANSIZ(data []byte, offset int) string {
	if offset < 0 || offset >= len(data) {
		return ""
	}
	end := offset
	for end < len(data) && data[end] != 0 {
		end++
	}
	return string(data[offset:end])
}

func readUTF16Z(data []byte, offset int) string {
	if offset < 0 || offset+1 >= len(data) {
		return ""
	}
	var units []uint16
	for i := offset; i+1 < len(data); i += 2 {
		unit := binary.LittleEndian.Uint16(data[i : i+2])
		if unit == 0 {
			break
		}
		units = append(units, unit)
	}
	return string(utf16.Decode(units))
}

// extractExePath pulls an .exe path out of registry values such as
// DisplayIcon ("C:\App\app.exe,0") or UninstallString ('"C:\App\unins.exe" /S').
func extractExePath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.HasPrefix(value, `"`) {
		if end := strings.Index(value[1:], `"`); end >= 0 {
			value = value[1 : 1+end]
		}
	} else if idx := strings.Index(strings.ToLower(value), ".exe"); idx >= 0 {
		value = value[:idx+4]
	}
	// DisplayIcon index suffix: app.exe,0
	if idx := strings.Index(strings.ToLower(value), ".exe,"); idx >= 0 {
		value = value[:idx+4]
	}
	return strings.TrimSpace(value)
}
