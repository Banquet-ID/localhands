package main

// Delete-ke-karantina manual (v0.2.14): owner-approved free-form paths,
// moved (never permanently deleted) into the same quarantine + manifest
// as cleanup, category "manual", so cleanup-restore works unchanged.
// Guards: explicit confirm, path must resolve inside allowed roots (or
// Full Access), sensitive paths blocked, drive roots / allowed roots /
// system folders / config+quarantine / running exe refused, symlinks
// skipped, cross-volume copy-verify-remove via moveToQuarantine.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const cleanupManual = "manual"

func (a *agent) quarantinePathAllowed(path string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || clean == "." {
		return "", errors.New("path kosong")
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("symlink/reparse point dilewati")
	}
	resolved, err := a.resolveAllowedPath(clean, true)
	if err != nil {
		return "", err
	}
	if err := a.quarantineForbidden(resolved); err != nil {
		return "", err
	}
	return resolved, nil
}

// quarantineForbidden refuses roots and system locations even under
// Full Access Permanent.
func (a *agent) quarantineForbidden(resolved string) error {
	if filepath.Dir(resolved) == resolved {
		return errors.New("root drive tidak boleh dikarantina")
	}
	for _, root := range a.cleanupAllowedRoots() {
		if canonical, err := canonicalPath(root); err == nil && samePath(canonical, resolved) {
			return errors.New("folder izin itu sendiri tidak boleh dikarantina")
		}
	}
	base := strings.ToLower(filepath.Base(resolved))
	parent := strings.ToLower(filepath.Base(filepath.Dir(resolved)))
	// C:\Windows, C:\Program Files, C:\Users, F:\System Volume Information…
	if parent == "" || filepath.Dir(filepath.Dir(resolved)) == filepath.Dir(resolved) {
		switch base {
		case "windows", "program files", "program files (x86)", "programdata",
			"users", "system volume information", "$recycle.bin", "recovery",
			"perflogs", "documents and settings":
			return errors.New("folder sistem tidak boleh dikarantina")
		}
	}
	if a.configDir != "" {
		if canonical, err := canonicalPath(a.configDir); err == nil && pathWithin(canonical, resolved) {
			return errors.New("folder config LocalHands tidak boleh dikarantina")
		}
	}
	if q := a.cleanupQuarantineBase(); q != "" {
		if canonical, err := canonicalPath(q); err == nil && pathWithin(canonical, resolved) {
			return errors.New("folder karantina tidak boleh dikarantina")
		}
	}
	if exe := a.cleanupRunningExe(); exe != "" && samePath(exe, resolved) {
		return errors.New("exe LocalHands yang sedang berjalan tidak boleh dikarantina")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" && samePath(home, resolved) {
		return errors.New("folder home pengguna tidak boleh dikarantina")
	}
	return nil
}

// cleanupManualPathAllowed revalidates a manifest entry on restore:
// original must still be inside allowed roots / Full Access and not a
// forbidden location. Existence is not required (it was moved away).
func (a *agent) cleanupManualPathAllowed(path string) bool {
	resolved, err := a.resolveAllowedPath(path, false)
	if err != nil {
		return false
	}
	return a.quarantineForbidden(resolved) == nil
}

func (a *agent) runQuarantine(paths []string) (cleanupRunResult, error) {
	if len(paths) == 0 {
		return cleanupRunResult{}, errors.New("minimal satu path wajib disebut")
	}
	stamp := a.cleanupNow().Format("20060102-150405")
	quarantineDir := filepath.Join(a.cleanupQuarantineBase(), stamp)
	for suffix := 2; ; suffix++ {
		if _, err := os.Lstat(quarantineDir); errors.Is(err, os.ErrNotExist) {
			break
		}
		quarantineDir = filepath.Join(a.cleanupQuarantineBase(), fmt.Sprintf("%s-%d", stamp, suffix))
	}
	if err := os.MkdirAll(quarantineDir, 0o700); err != nil {
		return cleanupRunResult{}, err
	}
	manifest := cleanupManifest{
		Version: 1, CreatedAt: a.cleanupNow().Format(time.RFC3339),
		QuarantineDir: quarantineDir,
		Entries:       []cleanupManifestEntry{}, Skipped: []cleanupSkipped{},
	}
	manifestPath := filepath.Join(quarantineDir, "manifest.json")
	saveManifest := func() error {
		data, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			return err
		}
		return atomicWriteFile(manifestPath, append(data, '\n'), 0o600)
	}
	if err := saveManifest(); err != nil {
		return cleanupRunResult{}, err
	}
	result := cleanupRunResult{
		OK: true, QuarantineDir: quarantineDir, ManifestPath: manifestPath,
		Moved: []cleanupManifestEntry{}, Skipped: []cleanupSkipped{},
	}
	skip := func(path, reason string) {
		s := cleanupSkipped{Path: path, Reason: reason}
		manifest.Skipped = append(manifest.Skipped, s)
		result.Skipped = append(result.Skipped, s)
	}
	seen := map[string]bool{}
	for _, raw := range paths {
		resolved, err := a.quarantinePathAllowed(raw)
		if err != nil {
			skip(raw, "ditolak/dilewati: "+err.Error())
			continue
		}
		key := strings.ToLower(resolved)
		if seen[key] {
			skip(raw, "path dobel, dilewati")
			continue
		}
		seen[key] = true
		info, err := os.Lstat(resolved)
		if err != nil {
			skip(raw, "tidak bisa diperiksa: "+err.Error())
			continue
		}
		size, _, err := cleanupItemStats(resolved, info)
		if err != nil {
			skip(raw, "dilewati: "+err.Error())
			continue
		}
		dst := filepath.Join(quarantineDir, cleanupManual, filepath.Base(resolved))
		for suffix := 2; ; suffix++ {
			if _, err := os.Lstat(dst); errors.Is(err, os.ErrNotExist) {
				break
			}
			ext := filepath.Ext(resolved)
			base := strings.TrimSuffix(filepath.Base(resolved), ext)
			dst = filepath.Join(quarantineDir, cleanupManual, fmt.Sprintf("%s-%d%s", base, suffix, ext))
		}
		if err := moveToQuarantine(resolved, dst); err != nil {
			skip(raw, "dilewati: "+err.Error())
			continue
		}
		entry := cleanupManifestEntry{
			Category: cleanupManual, OriginalPath: resolved, QuarantinePath: dst,
			Size: size, IsDir: info.IsDir(),
			MovedAt: a.cleanupNow().Format(time.RFC3339),
		}
		manifest.Entries = append(manifest.Entries, entry)
		result.Moved = append(result.Moved, entry)
		result.TotalBytes += size
		if err := saveManifest(); err != nil {
			return result, fmt.Errorf("item berpindah tapi manifest gagal disimpan: %w", err)
		}
	}
	if err := saveManifest(); err != nil {
		return result, err
	}
	return result, nil
}

type quarantineRequest struct {
	Paths   []string `json:"paths"`
	Confirm bool     `json:"confirm"`
}

func (a *agent) quarantineHandler(w http.ResponseWriter, r *http.Request) {
	var req quarantineRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if !req.Confirm {
		err := errors.New("confirm eksplisit wajib untuk karantina manual")
		a.audit("quarantine", strings.Join(req.Paths, ","), false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	result, err := a.runQuarantine(req.Paths)
	if err != nil {
		a.audit("quarantine", strings.Join(req.Paths, ","), false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	a.audit("quarantine", fmt.Sprintf("%d dipindah ke %s (%d byte), %d dilewati: %s",
		len(result.Moved), result.QuarantineDir, result.TotalBytes, len(result.Skipped),
		strings.Join(req.Paths, ",")), true, nil)
	writeJSON(w, http.StatusOK, result)
}
