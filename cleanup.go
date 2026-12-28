package main

// Bersih-bersih aman (v0.2.5): only predefined categories, preview first,
// execution moves items to a quarantine folder with a manifest (never a
// permanent delete), and restore refuses to overwrite. No free-form path
// is accepted from the API: callers name categories, the agent derives
// every path itself. Documents/Recycle Bin/Windows Temp/Chrome cache/
// registry/uninstall are deliberately not categories; Downloads is only
// scanned for old LocalHands exe names (v0.2.10), nothing else there.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	cleanupTempUser  = "temp-user"
	cleanupTmpA      = "tmp-a"
	cleanupAgentLama = "agent-lama"
)

var cleanupLabels = map[string]string{
	cleanupTempUser:  "Temp pengguna (umur > 24 jam)",
	cleanupTmpA:      "Folder tmp di folder izin (umur > 7 hari)",
	cleanupAgentLama: "Exe LocalHands versi lama",
}

type cleanupItem struct {
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	AgeSeconds int64  `json:"ageSeconds"`
	ModTime    string `json:"modTime"`
	IsDir      bool   `json:"isDir"`
}

type cleanupSkipped struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type cleanupCategory struct {
	ID         string           `json:"id"`
	Label      string           `json:"label"`
	Available  bool             `json:"available"`
	Reason     string           `json:"reason,omitempty"`
	Count      int              `json:"count"`
	TotalBytes int64            `json:"totalBytes"`
	Items      []cleanupItem    `json:"items"`
	Skipped    []cleanupSkipped `json:"skipped"`
}

type cleanupPreview struct {
	OK          bool              `json:"ok"`
	GeneratedAt string            `json:"generatedAt"`
	Categories  []cleanupCategory `json:"categories"`
}

type cleanupManifestEntry struct {
	Category       string `json:"category"`
	OriginalPath   string `json:"originalPath"`
	QuarantinePath string `json:"quarantinePath"`
	Size           int64  `json:"size"`
	IsDir          bool   `json:"isDir"`
	MovedAt        string `json:"movedAt"`
	RestoredAt     string `json:"restoredAt,omitempty"`
}

type cleanupManifest struct {
	Version       int                    `json:"version"`
	CreatedAt     string                 `json:"createdAt"`
	QuarantineDir string                 `json:"quarantineDir"`
	Entries       []cleanupManifestEntry `json:"entries"`
	Skipped       []cleanupSkipped       `json:"skipped"`
}

type cleanupRunResult struct {
	OK            bool                   `json:"ok"`
	QuarantineDir string                 `json:"quarantineDir"`
	ManifestPath  string                 `json:"manifestPath"`
	Moved         []cleanupManifestEntry `json:"moved"`
	Skipped       []cleanupSkipped       `json:"skipped"`
	TotalBytes    int64                  `json:"totalBytes"`
}

type cleanupRestoreResult struct {
	OK           bool                   `json:"ok"`
	ManifestPath string                 `json:"manifestPath"`
	Restored     []cleanupManifestEntry `json:"restored"`
	Skipped      []cleanupSkipped       `json:"skipped"`
}

// --- locations (overridable in tests via agent fields) ---

func (a *agent) cleanupNow() time.Time {
	if a.cleanupClock != nil {
		return a.cleanupClock()
	}
	return time.Now()
}

func (a *agent) cleanupTempRoot() string {
	if a.cleanupTempDir != "" {
		return a.cleanupTempDir
	}
	if base := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); base != "" {
		return filepath.Join(base, "Temp")
	}
	return ""
}

func (a *agent) cleanupDownloadsDir() string {
	if a.cleanupDownloads != "" {
		return a.cleanupDownloads
	}
	if home := strings.TrimSpace(os.Getenv("USERPROFILE")); home != "" {
		return filepath.Join(home, "Downloads")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "Downloads")
	}
	return ""
}

// cleanupAllowedRoots returns the Settings allowed roots, cleaned and
// de-duplicated. Cleanup categories derive their folders from these, so
// they follow whatever machine the agent runs on (v0.2.10: no more
// hard-coded A: drive from the office laptop).
func (a *agent) cleanupAllowedRoots() []string {
	var roots []string
	for _, root := range a.snapshotSettings().AllowedRoots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		clean := filepath.Clean(root)
		dup := false
		for _, existing := range roots {
			if samePath(existing, clean) {
				dup = true
				break
			}
		}
		if !dup {
			roots = append(roots, clean)
		}
	}
	return roots
}

// cleanupTmpRoots lists _tmp/tmp folders at the root of every allowed
// root. With existingOnly, folders that do not exist (or are symlinks)
// are left out; path revalidation uses the full potential list so a
// restore still works after the tmp folder itself was removed.
func (a *agent) cleanupTmpRoots(existingOnly bool) []string {
	var roots []string
	for _, allowed := range a.cleanupAllowedRoots() {
		for _, name := range []string{"_tmp", "tmp"} {
			dir := filepath.Join(allowed, name)
			if existingOnly {
				info, err := os.Lstat(dir)
				if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
					continue
				}
			}
			roots = append(roots, dir)
		}
	}
	return roots
}

// cleanupAgentExeDirs lists where old LocalHands exes are looked for:
// the user's Downloads, the running exe's folder, every allowed root,
// and a Tools subfolder of each allowed root (A:\Tools on the office
// laptop keeps working through that last rule).
func (a *agent) cleanupAgentExeDirs() []string {
	var dirs []string
	add := func(dir string) {
		if strings.TrimSpace(dir) == "" {
			return
		}
		clean := filepath.Clean(dir)
		for _, existing := range dirs {
			if samePath(existing, clean) {
				return
			}
		}
		dirs = append(dirs, clean)
	}
	add(a.cleanupDownloadsDir())
	if running := a.cleanupRunningExe(); running != "" {
		add(filepath.Dir(running))
	}
	for _, allowed := range a.cleanupAllowedRoots() {
		add(allowed)
		add(filepath.Join(allowed, "Tools"))
	}
	return dirs
}

func (a *agent) cleanupQuarantineBase() string {
	if a.cleanupQuarantineDir != "" {
		return a.cleanupQuarantineDir
	}
	if base := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); base != "" {
		return filepath.Join(base, "LocalHands", "Quarantine")
	}
	if cache, err := os.UserCacheDir(); err == nil {
		return filepath.Join(cache, "LocalHands", "Quarantine")
	}
	return filepath.Join(a.configDir, "Quarantine")
}

func (a *agent) cleanupRunningExe() string {
	if a.cleanupExePath != "" {
		return a.cleanupExePath
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return exe
}

func samePath(x, y string) bool {
	return strings.EqualFold(filepath.Clean(x), filepath.Clean(y))
}

// validateCleanupCategories rejects unknown/duplicate/empty selections.
// A category name is the only input; paths are never taken from callers.
func validateCleanupCategories(input []string, requireExplicit bool) ([]string, error) {
	if len(input) == 0 {
		if requireExplicit {
			return nil, errors.New("kategori wajib disebut eksplisit")
		}
		return []string{cleanupTempUser, cleanupTmpA, cleanupAgentLama}, nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(input))
	for _, id := range input {
		id = strings.TrimSpace(id)
		if _, ok := cleanupLabels[id]; !ok {
			return nil, fmt.Errorf("kategori tidak dikenal: %s", id)
		}
		if seen[id] {
			return nil, fmt.Errorf("kategori dobel: %s", id)
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, nil
}

// --- preview ---

func (a *agent) cleanupPreviewFor(categories []string) cleanupPreview {
	preview := cleanupPreview{
		OK:          true,
		GeneratedAt: a.cleanupNow().Format(time.RFC3339),
		Categories:  []cleanupCategory{},
	}
	for _, id := range categories {
		preview.Categories = append(preview.Categories, a.cleanupCategoryPreview(id))
	}
	return preview
}

func newCleanupCategory(id string) cleanupCategory {
	return cleanupCategory{
		ID: id, Label: cleanupLabels[id], Available: true,
		Items: []cleanupItem{}, Skipped: []cleanupSkipped{},
	}
}

func (a *agent) cleanupCategoryPreview(id string) cleanupCategory {
	switch id {
	case cleanupTempUser:
		root := a.cleanupTempRoot()
		if root == "" {
			cat := newCleanupCategory(id)
			cat.Available = false
			cat.Reason = "LOCALAPPDATA tidak ditemukan"
			return cat
		}
		return a.scanCleanupRoots(id, []string{root}, 24*time.Hour)
	case cleanupTmpA:
		roots := a.cleanupTmpRoots(true)
		if len(roots) == 0 {
			cat := newCleanupCategory(id)
			cat.Available = false
			cat.Reason = "Tidak ada folder _tmp/tmp di folder izin"
			return cat
		}
		cat := a.scanCleanupRoots(id, roots, 7*24*time.Hour)
		cat.Label = "Folder tmp di folder izin (umur > 7 hari): " + strings.Join(roots, ", ")
		return cat
	case cleanupAgentLama:
		return a.scanOldAgentExes()
	}
	cat := newCleanupCategory(id)
	cat.Available = false
	cat.Reason = "kategori tidak dikenal"
	return cat
}

// scanCleanupRoots lists top-level items of each predefined root and keeps
// only items whose newest content is older than minAge. Symlinks/reparse
// points are skipped, never followed. File contents are never read.
func (a *agent) scanCleanupRoots(id string, roots []string, minAge time.Duration) cleanupCategory {
	cat := newCleanupCategory(id)
	now := a.cleanupNow()
	anyRoot := false
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			cat.Skipped = append(cat.Skipped, cleanupSkipped{Path: root, Reason: "folder tidak bisa dibaca: " + err.Error()})
			continue
		}
		anyRoot = true
		for _, entry := range entries {
			path := filepath.Join(root, entry.Name())
			info, err := os.Lstat(path)
			if err != nil {
				cat.Skipped = append(cat.Skipped, cleanupSkipped{Path: path, Reason: "tidak bisa diperiksa"})
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				cat.Skipped = append(cat.Skipped, cleanupSkipped{Path: path, Reason: "symlink/reparse point dilewati"})
				continue
			}
			size, newest, scanErr := cleanupItemStats(path, info)
			if scanErr != nil {
				cat.Skipped = append(cat.Skipped, cleanupSkipped{Path: path, Reason: scanErr.Error()})
				continue
			}
			age := now.Sub(newest)
			if age <= minAge {
				cat.Skipped = append(cat.Skipped, cleanupSkipped{Path: path, Reason: "masih muda, dipertahankan"})
				continue
			}
			cat.Items = append(cat.Items, cleanupItem{
				Path: path, Size: size, AgeSeconds: int64(age.Seconds()),
				ModTime: newest.Format(time.RFC3339), IsDir: info.IsDir(),
			})
		}
	}
	if !anyRoot {
		cat.Available = false
		cat.Reason = "folder kategori tidak ditemukan"
	}
	sortCleanupCategory(&cat)
	return cat
}

// cleanupItemStats returns total size and newest modtime without reading
// file contents. Any symlink inside a directory rejects the whole item.
func cleanupItemStats(path string, info os.FileInfo) (int64, time.Time, error) {
	if !info.IsDir() {
		return info.Size(), info.ModTime(), nil
	}
	var total int64
	newest := info.ModTime()
	err := filepath.WalkDir(path, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("berisi symlink/reparse point, dilewati")
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
		if fi.Mode().IsRegular() {
			total += fi.Size()
		}
		return nil
	})
	if err != nil {
		return 0, newest, err
	}
	return total, newest, nil
}

var agentExePattern = regexp.MustCompile(`(?i)^(LocalHands|KakamLaptopAgent)(?:-(\d+)\.(\d+)\.(\d+))?\.exe$`)

func parseAgentExeVersion(name string) ([]int, bool) {
	match := agentExePattern.FindStringSubmatch(name)
	if match == nil {
		return nil, false
	}
	if match[2] == "" {
		return []int{0, 0, 0}, true // unversioned legacy exe counts as oldest
	}
	version := make([]int, 3)
	for i := 0; i < 3; i++ {
		version[i], _ = strconv.Atoi(match[2+i])
	}
	return version, true
}

func compareVersions(x, y []int) int {
	for i := 0; i < 3; i++ {
		if x[i] != y[i] {
			if x[i] < y[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// scanOldAgentExes keeps the running exe and the highest version present;
// every other LocalHands/KakamLaptopAgent exe in Downloads, the running
// exe's folder, allowed roots, and their Tools subfolders is a candidate.
func (a *agent) scanOldAgentExes() cleanupCategory {
	cat := newCleanupCategory(cleanupAgentLama)
	type candidate struct {
		item    cleanupItem
		version []int
	}
	var candidates []candidate
	var highest []int
	running := a.cleanupRunningExe()
	seen := map[string]bool{}
	readable := 0
	for _, dir := range a.cleanupAgentExeDirs() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		readable++
		for _, entry := range entries {
			version, ok := parseAgentExeVersion(entry.Name())
			if !ok {
				continue
			}
			path := filepath.Join(dir, entry.Name())
			key := strings.ToLower(filepath.Clean(path))
			if seen[key] {
				continue
			}
			seen[key] = true
			info, err := os.Lstat(path)
			if err != nil || info.IsDir() {
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				cat.Skipped = append(cat.Skipped, cleanupSkipped{Path: path, Reason: "symlink/reparse point dilewati"})
				continue
			}
			if highest == nil || compareVersions(version, highest) > 0 {
				highest = version
			}
			candidates = append(candidates, candidate{
				version: version,
				item: cleanupItem{
					Path: path, Size: info.Size(),
					AgeSeconds: int64(a.cleanupNow().Sub(info.ModTime()).Seconds()),
					ModTime:    info.ModTime().Format(time.RFC3339),
				},
			})
		}
	}
	if readable == 0 {
		cat.Available = false
		cat.Reason = "Folder Downloads/folder agent/folder izin tidak bisa dibaca"
		return cat
	}
	if len(candidates) == 0 {
		cat.Available = false
		cat.Reason = "Tidak ada exe LocalHands di Downloads, folder agent, atau folder izin"
		sortCleanupCategory(&cat)
		return cat
	}
	for _, c := range candidates {
		switch {
		case running != "" && samePath(c.item.Path, running):
			cat.Skipped = append(cat.Skipped, cleanupSkipped{Path: c.item.Path, Reason: "exe yang sedang berjalan, dipertahankan"})
		case highest != nil && compareVersions(c.version, highest) == 0:
			cat.Skipped = append(cat.Skipped, cleanupSkipped{Path: c.item.Path, Reason: "versi tertinggi, dipertahankan sebagai cadangan"})
		default:
			cat.Items = append(cat.Items, c.item)
		}
	}
	sortCleanupCategory(&cat)
	return cat
}

func sortCleanupCategory(cat *cleanupCategory) {
	sort.Slice(cat.Items, func(i, j int) bool { return cat.Items[i].Path < cat.Items[j].Path })
	sort.Slice(cat.Skipped, func(i, j int) bool { return cat.Skipped[i].Path < cat.Skipped[j].Path })
	cat.Count = len(cat.Items)
	cat.TotalBytes = 0
	for _, item := range cat.Items {
		cat.TotalBytes += item.Size
	}
}

// cleanupPathAllowed revalidates a path against the predefined categories
// right before moving/restoring, so a tampered manifest or a race cannot
// pull in Downloads or any other free-form path.
func (a *agent) cleanupPathAllowed(category, path string) bool {
	clean := filepath.Clean(path)
	switch category {
	case cleanupManual:
		return a.cleanupManualPathAllowed(clean)
	case cleanupTempUser:
		root := a.cleanupTempRoot()
		return root != "" && samePath(filepath.Dir(clean), root)
	case cleanupTmpA:
		for _, root := range a.cleanupTmpRoots(false) {
			if samePath(filepath.Dir(clean), root) {
				return true
			}
		}
		return false
	case cleanupAgentLama:
		if _, ok := parseAgentExeVersion(filepath.Base(clean)); !ok {
			return false
		}
		for _, dir := range a.cleanupAgentExeDirs() {
			if samePath(filepath.Dir(clean), dir) {
				return true
			}
		}
		return false
	}
	return false
}

// --- move to quarantine ---

// moveToQuarantine renames when possible; cross-volume it copies, verifies
// sizes, and only then removes the original. On failure the partial copy
// is removed and the original is left intact.
func moveToQuarantine(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	if _, err := os.Lstat(dst); err == nil {
		return errors.New("tujuan karantina sudah ada")
	}
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	// Cross-volume or locked: copy + verify, then remove original.
	if err := copyCleanupTree(src, dst); err != nil {
		_ = os.RemoveAll(dst)
		return err
	}
	srcInfo, err := os.Lstat(src)
	if err != nil {
		_ = os.RemoveAll(dst)
		return err
	}
	srcSize, _, err := cleanupItemStats(src, srcInfo)
	if err != nil {
		_ = os.RemoveAll(dst)
		return err
	}
	dstInfo, err := os.Lstat(dst)
	if err != nil {
		_ = os.RemoveAll(dst)
		return err
	}
	dstSize, _, err := cleanupItemStats(dst, dstInfo)
	if err != nil || dstSize != srcSize {
		_ = os.RemoveAll(dst)
		return fmt.Errorf("verifikasi ukuran karantina gagal (%d != %d)", dstSize, srcSize)
	}
	if err := os.RemoveAll(src); err != nil {
		if !srcInfo.IsDir() {
			_ = os.RemoveAll(dst) // single file: original stays intact
		}
		return fmt.Errorf("sudah tersalin ke karantina tapi asal tidak bisa dihapus: %w", err)
	}
	return nil
}

func copyCleanupTree(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("symlink/reparse point dilewati")
	}
	if !info.IsDir() {
		return copyCleanupFile(src, dst, info)
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := copyCleanupTree(filepath.Join(src, entry.Name()), filepath.Join(dst, entry.Name())); err != nil {
			return err
		}
	}
	_ = os.Chtimes(dst, info.ModTime(), info.ModTime())
	return nil
}

func copyCleanupFile(src, dst string, info os.FileInfo) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	written, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if written != info.Size() {
		return fmt.Errorf("ukuran salinan tidak cocok untuk %s", src)
	}
	_ = os.Chtimes(dst, info.ModTime(), info.ModTime())
	return nil
}

func (a *agent) runCleanup(categories []string) (cleanupRunResult, error) {
	preview := a.cleanupPreviewFor(categories)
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
	for _, cat := range preview.Categories {
		manifest.Skipped = append(manifest.Skipped, cat.Skipped...)
		result.Skipped = append(result.Skipped, cat.Skipped...)
		if !cat.Available {
			skip := cleanupSkipped{Path: cat.ID, Reason: cat.Reason}
			manifest.Skipped = append(manifest.Skipped, skip)
			result.Skipped = append(result.Skipped, skip)
			continue
		}
		for _, item := range cat.Items {
			if !a.cleanupPathAllowed(cat.ID, item.Path) {
				skip := cleanupSkipped{Path: item.Path, Reason: "di luar kategori predefined, ditolak"}
				manifest.Skipped = append(manifest.Skipped, skip)
				result.Skipped = append(result.Skipped, skip)
				continue
			}
			dst := filepath.Join(quarantineDir, cat.ID, filepath.Base(item.Path))
			for suffix := 2; ; suffix++ {
				if _, err := os.Lstat(dst); errors.Is(err, os.ErrNotExist) {
					break
				}
				ext := filepath.Ext(item.Path)
				base := strings.TrimSuffix(filepath.Base(item.Path), ext)
				dst = filepath.Join(quarantineDir, cat.ID, fmt.Sprintf("%s-%d%s", base, suffix, ext))
			}
			if err := moveToQuarantine(item.Path, dst); err != nil {
				skip := cleanupSkipped{Path: item.Path, Reason: "dilewati: " + err.Error()}
				manifest.Skipped = append(manifest.Skipped, skip)
				result.Skipped = append(result.Skipped, skip)
				continue
			}
			entry := cleanupManifestEntry{
				Category: cat.ID, OriginalPath: item.Path, QuarantinePath: dst,
				Size: item.Size, IsDir: item.IsDir,
				MovedAt: a.cleanupNow().Format(time.RFC3339),
			}
			manifest.Entries = append(manifest.Entries, entry)
			result.Moved = append(result.Moved, entry)
			result.TotalBytes += item.Size
			if err := saveManifest(); err != nil {
				return result, fmt.Errorf("item berpindah tapi manifest gagal disimpan: %w", err)
			}
		}
	}
	if err := saveManifest(); err != nil {
		return result, err
	}
	return result, nil
}

// --- restore ---

func (a *agent) restoreCleanup(manifestPath string) (cleanupRestoreResult, error) {
	base := a.cleanupQuarantineBase()
	cleanManifest := filepath.Clean(strings.TrimSpace(manifestPath))
	if cleanManifest == "" || filepath.Base(cleanManifest) != "manifest.json" ||
		!pathWithin(base, cleanManifest) || samePath(filepath.Dir(cleanManifest), base) {
		return cleanupRestoreResult{}, errors.New("manifest harus berada di folder karantina LocalHands")
	}
	data, err := os.ReadFile(cleanManifest)
	if err != nil {
		return cleanupRestoreResult{}, err
	}
	var manifest cleanupManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return cleanupRestoreResult{}, fmt.Errorf("manifest rusak: %w", err)
	}
	quarantineDir := filepath.Dir(cleanManifest)
	result := cleanupRestoreResult{
		OK: true, ManifestPath: cleanManifest,
		Restored: []cleanupManifestEntry{}, Skipped: []cleanupSkipped{},
	}
	changed := false
	for i := range manifest.Entries {
		entry := &manifest.Entries[i]
		skip := func(reason string) {
			result.Skipped = append(result.Skipped, cleanupSkipped{Path: entry.OriginalPath, Reason: reason})
		}
		if entry.RestoredAt != "" {
			skip("sudah pernah di-restore")
			continue
		}
		if !a.cleanupPathAllowed(entry.Category, entry.OriginalPath) {
			skip("path asal di luar kategori predefined, ditolak")
			continue
		}
		if !pathWithin(quarantineDir, filepath.Clean(entry.QuarantinePath)) {
			skip("path karantina di luar folder manifest, ditolak")
			continue
		}
		if _, err := os.Lstat(entry.QuarantinePath); err != nil {
			skip("file karantina tidak ditemukan")
			continue
		}
		if _, err := os.Lstat(entry.OriginalPath); err == nil {
			skip("tujuan sudah ada, restore menolak menimpa")
			continue
		}
		if err := os.MkdirAll(filepath.Dir(entry.OriginalPath), 0o700); err != nil {
			skip("folder tujuan tidak bisa dibuat: " + err.Error())
			continue
		}
		if err := moveToQuarantine(entry.QuarantinePath, entry.OriginalPath); err != nil {
			skip("gagal restore: " + err.Error())
			continue
		}
		entry.RestoredAt = a.cleanupNow().Format(time.RFC3339)
		changed = true
		result.Restored = append(result.Restored, *entry)
	}
	if changed {
		out, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			return result, err
		}
		if err := atomicWriteFile(cleanManifest, append(out, '\n'), 0o600); err != nil {
			return result, fmt.Errorf("restore jalan tapi manifest gagal diperbarui: %w", err)
		}
	}
	return result, nil
}

// --- HTTP handlers (API auth for helper, Settings auth for UI) ---

type cleanupPreviewRequest struct {
	Categories []string `json:"categories"`
}

type cleanupRunRequest struct {
	Categories []string `json:"categories"`
	Confirm    bool     `json:"confirm"`
}

type cleanupRestoreRequest struct {
	ManifestPath string `json:"manifestPath"`
}

func (a *agent) cleanupPreviewHandler(w http.ResponseWriter, r *http.Request) {
	categories := []string(nil)
	if r.Method == http.MethodPost && r.ContentLength != 0 {
		var req cleanupPreviewRequest
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		categories = req.Categories
	} else if query := r.URL.Query().Get("categories"); query != "" {
		categories = strings.Split(query, ",")
	}
	validated, err := validateCleanupCategories(categories, false)
	if err != nil {
		a.audit("cleanup_preview", strings.Join(categories, ","), false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	preview := a.cleanupPreviewFor(validated)
	total := 0
	for _, cat := range preview.Categories {
		total += cat.Count
	}
	a.audit("cleanup_preview", fmt.Sprintf("%s: %d item", strings.Join(validated, ","), total), true, nil)
	writeJSON(w, http.StatusOK, preview)
}

func (a *agent) cleanupRunHandler(w http.ResponseWriter, r *http.Request) {
	var req cleanupRunRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if !req.Confirm {
		err := errors.New("confirm eksplisit wajib untuk menjalankan bersih-bersih")
		a.audit("cleanup_run", strings.Join(req.Categories, ","), false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	validated, err := validateCleanupCategories(req.Categories, true)
	if err != nil {
		a.audit("cleanup_run", strings.Join(req.Categories, ","), false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	result, err := a.runCleanup(validated)
	if err != nil {
		a.audit("cleanup_run", strings.Join(validated, ","), false, err)
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	a.audit("cleanup_run", fmt.Sprintf("%s: %d dipindah ke %s (%d byte), %d dilewati",
		strings.Join(validated, ","), len(result.Moved), result.QuarantineDir, result.TotalBytes, len(result.Skipped)), true, nil)
	writeJSON(w, http.StatusOK, result)
}

func (a *agent) cleanupRestoreHandler(w http.ResponseWriter, r *http.Request) {
	var req cleanupRestoreRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	result, err := a.restoreCleanup(req.ManifestPath)
	if err != nil {
		a.audit("cleanup_restore", req.ManifestPath, false, err)
		writeError(w, http.StatusBadRequest, err)
		return
	}
	a.audit("cleanup_restore", fmt.Sprintf("%s: %d di-restore, %d dilewati",
		req.ManifestPath, len(result.Restored), len(result.Skipped)), true, nil)
	writeJSON(w, http.StatusOK, result)
}
