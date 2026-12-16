package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func touchExe(t *testing.T, path string, size int) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, size), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNormalizeDiscoveredDedupeHelperRiskyShell(t *testing.T) {
	dir := t.TempDir()
	app := touchExe(t, filepath.Join(dir, "MyApp", "MyApp.exe"), 100)
	unins := touchExe(t, filepath.Join(dir, "MyApp", "unins000.exe"), 50)
	python := touchExe(t, filepath.Join(dir, "Python312", "python.exe"), 80)
	node := touchExe(t, filepath.Join(dir, "nodejs", "node.exe"), 80)
	cmd := touchExe(t, filepath.Join(dir, "cmd.exe"), 10)
	gone := filepath.Join(dir, "TidakAda.exe")

	found := normalizeDiscovered([]discoveredProgram{
		{Name: "MyApp", Path: app, Source: sourceDesktop},
		{Name: "MyApp versi panjang sekali", Path: app, Source: sourceRegistry},
		{Name: "MyApp Uninstall", Path: unins, Source: sourceRegistry},
		{Name: "Python", Path: python, Source: sourcePath},
		{Name: "Node", Path: node, Source: sourceAppPaths},
		{Name: "cmd", Path: cmd, Source: sourcePath},        // shell host: dropped
		{Name: "Hilang", Path: gone, Source: sourceDesktop}, // missing file: dropped
	})
	byPath := map[string]discoveredProgram{}
	for _, p := range found {
		byPath[strings.ToLower(p.Path)] = p
	}
	if len(found) != 4 {
		t.Fatalf("found=%d %+v", len(found), found)
	}
	if got := byPath[strings.ToLower(app)]; got.Name != "MyApp" || got.Group != "utama" || got.Source != sourceDesktop {
		t.Fatalf("dedupe app: %+v", got)
	}
	if got := byPath[strings.ToLower(unins)]; got.Group != "helper" {
		t.Fatalf("helper must be grouped, not dropped: %+v", got)
	}
	if !byPath[strings.ToLower(python)].Risky || !byPath[strings.ToLower(node)].Risky {
		t.Fatalf("python/node must be risky: %+v", found)
	}
	// Main apps sort before helpers.
	if found[len(found)-1].Group != "helper" {
		t.Fatalf("helper must sort last: %+v", found)
	}
}

func TestNormalizeDiscoveredUniqueNames(t *testing.T) {
	dir := t.TempDir()
	a := touchExe(t, filepath.Join(dir, "Satu", "Editor.exe"), 10)
	b := touchExe(t, filepath.Join(dir, "Dua", "Editor.exe"), 10)
	found := normalizeDiscovered([]discoveredProgram{
		{Name: "Editor", Path: a, Source: sourceDesktop},
		{Name: "Editor", Path: b, Source: sourceStartMenu},
	})
	if len(found) != 2 || strings.EqualFold(found[0].Name, found[1].Name) {
		t.Fatalf("names must be unique: %+v", found)
	}
	// Both must be registrable together.
	if _, err := validatePrograms([]allowedProgram{
		{Name: found[0].Name, Path: found[0].Path},
		{Name: found[1].Name, Path: found[1].Path},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestScanExeFoldersBoundedHeuristic(t *testing.T) {
	root := t.TempDir()
	// App folder: main exe matches folder name, helper + small exe beside it,
	// plus a level-2 subfolder exe. Only top 3, main first.
	touchExe(t, filepath.Join(root, "Blender", "blender.exe"), 5000)
	touchExe(t, filepath.Join(root, "Blender", "blender-launcher.exe"), 100)
	touchExe(t, filepath.Join(root, "Blender", "uninstall.exe"), 9000)
	touchExe(t, filepath.Join(root, "Blender", "bin", "helper-tool.exe"), 200)
	touchExe(t, filepath.Join(root, "Portable.exe"), 300)
	// Level 3 must not be reached.
	touchExe(t, filepath.Join(root, "Dalam", "a", "b", "tersembunyi.exe"), 300)

	found := scanExeFolders([]string{root}, sourceProgramFiles, time.Now().Add(time.Minute))
	var paths []string
	for _, p := range found {
		paths = append(paths, p.Path)
		if p.Source != sourceProgramFiles {
			t.Fatalf("source=%q", p.Source)
		}
	}
	joined := strings.Join(paths, "\n")
	if !strings.Contains(joined, "blender.exe") || !strings.Contains(joined, "Portable.exe") {
		t.Fatalf("main exes missing:\n%s", joined)
	}
	if strings.Contains(joined, "tersembunyi.exe") {
		t.Fatalf("level-3 exe must not be scanned:\n%s", joined)
	}
	// Expired deadline: nothing scanned.
	if got := scanExeFolders([]string{root}, sourceProgramFiles, time.Now().Add(-time.Second)); len(got) != 0 {
		t.Fatalf("deadline ignored: %+v", got)
	}
}

func TestScanPathAndWindowsAppsAliases(t *testing.T) {
	dir := t.TempDir()
	touchExe(t, filepath.Join(dir, "git.exe"), 10)
	touchExe(t, filepath.Join(dir, "bukan.txt"), 10)
	found := scanPathExecutables(dir)
	if len(found) != 1 || found[0].Source != sourcePath || found[0].Name != "git" {
		t.Fatalf("path scan: %+v", found)
	}
	// Windows system folders on PATH are skipped.
	sysDir := filepath.Join(dir, "Windows", "System32")
	touchExe(t, filepath.Join(sysDir, "notepad.exe"), 10)
	if got := scanPathExecutables(sysDir); len(got) != 0 {
		t.Fatalf("System32 must be skipped: %+v", got)
	}

	aliasDir := t.TempDir()
	touchExe(t, filepath.Join(aliasDir, "wt.exe"), 0)
	aliases := scanWindowsAppsAliases(aliasDir)
	if len(aliases) != 1 || aliases[0].Source != sourceWindowsApps {
		t.Fatalf("aliases: %+v", aliases)
	}
}

func TestRiskyAndHelperClassification(t *testing.T) {
	risky := []string{`C:\Python312\python.exe`, `C:\Python312\pythonw.exe`,
		`C:\Program Files\nodejs\node.exe`, `C:\Windows\System32\msiexec.exe`,
		`C:\Java\bin\javaw.exe`}
	for _, path := range risky {
		if !isRiskyProgramPath(path) {
			t.Errorf("%s must be risky", path)
		}
	}
	if isRiskyProgramPath(`C:\Program Files\Blender\blender.exe`) {
		t.Error("blender must not be risky")
	}
	helpers := []string{`C:\App\unins000.exe`, `C:\App\crashpad_handler.exe`,
		`C:\App\AppUpdater.exe`, `C:\App\setup.exe`}
	for _, path := range helpers {
		if !isHelperProgramPath(path) {
			t.Errorf("%s must be helper", path)
		}
	}
	if isHelperProgramPath(`C:\Program Files\Blender\blender.exe`) {
		t.Error("blender must not be helper")
	}
}
