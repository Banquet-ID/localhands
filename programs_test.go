package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeExe(t *testing.T, dir, name, script string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func registerProgram(t *testing.T, a *agent, name, path string) allowedProgram {
	t.Helper()
	programs, err := validatePrograms([]allowedProgram{{Name: name, Path: path}})
	if err != nil {
		t.Fatal(err)
	}
	a.cfg.AllowedPrograms = programs
	if err := a.saveSettingsLocked(); err != nil {
		t.Fatal(err)
	}
	return programs[0]
}

func TestRunOutsideAllowlistRejected(t *testing.T) {
	a, root := testAgent(t)
	exe := fakeExe(t, root, "UnrealEditor.exe", "#!/bin/sh\nexit 0\n")
	// Empty allowlist: nothing runs, by name or by free path.
	for _, ref := range []string{"Unreal Editor", exe} {
		payload, _ := json.Marshal(map[string]any{"program": ref})
		rec := request(a, http.MethodPost, "/api/programs/run", payload, true)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("ref=%q status=%d body=%s", ref, rec.Code, rec.Body.String())
		}
	}
	// Registered under one name: a different name and the raw path still fail.
	registerProgram(t, a, "Unreal Editor", exe)
	for _, ref := range []string{"Program Lain", exe} {
		payload, _ := json.Marshal(map[string]any{"program": ref})
		rec := request(a, http.MethodPost, "/api/programs/run", payload, true)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("ref=%q status=%d body=%s", ref, rec.Code, rec.Body.String())
		}
	}
}

func TestDangerousAndOutsideArgsRejected(t *testing.T) {
	a, root := testAgent(t)
	exe := fakeExe(t, root, "UnrealEditor.exe", "#!/bin/sh\nexit 0\n")
	registerProgram(t, a, "Unreal Editor", exe)
	outside := filepath.Join(t.TempDir(), "Proyek.uproject")
	badArgs := [][]string{
		{"-log; rm -rf /"},
		{"$(whoami)"},
		{"-ExecCmds=quit && calc"},
		{"proyek-relatif.uproject"},
		{outside},                               // path outside allowed roots
		{"-OutputDir=" + filepath.Dir(outside)}, // flag path outside roots
		{"-FlagDenganNilai=halo dunia"},         // space in simple flag value
		{"--bukan-flag-sederhana!"},
	}
	for _, args := range badArgs {
		if _, err := a.validateProgramArgs(args); err == nil {
			t.Fatalf("args %v harus ditolak", args)
		}
		payload, _ := json.Marshal(map[string]any{"program": "Unreal Editor", "args": args})
		rec := request(a, http.MethodPost, "/api/programs/run", payload, true)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("args %v status=%d body=%s", args, rec.Code, rec.Body.String())
		}
	}
	good := []string{filepath.Join(root, "Proyek.uproject"), "-log", "-ResX=1920", "-OutputDir=" + filepath.Join(root, "Render")}
	validated, err := a.validateProgramArgs(good)
	if err != nil {
		t.Fatalf("args bagus ditolak: %v", err)
	}
	if len(validated) != len(good) {
		t.Fatalf("validated=%v", validated)
	}
}

func TestValidateProgramsGuards(t *testing.T) {
	_, root := testAgent(t)
	notExe := fakeExe(t, root, "program.bat", "echo hi")
	cmdExe := fakeExe(t, root, "cmd.exe", "x")
	sshDir := filepath.Join(root, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sensitiveExe := fakeExe(t, sshDir, "tool.exe", "x")
	goodExe := fakeExe(t, root, "UnrealEditor.exe", "x")
	cases := []allowedProgram{
		{Name: "Batch", Path: notExe},
		{Name: "Shell", Path: cmdExe},
		{Name: "Sensitif", Path: sensitiveExe},
		{Name: "Hilang", Path: filepath.Join(root, "tidak-ada.exe")},
		{Name: "Relatif", Path: "UnrealEditor.exe"},
	}
	for _, entry := range cases {
		if _, err := validatePrograms([]allowedProgram{entry}); err == nil {
			t.Fatalf("entry %+v harus ditolak", entry)
		}
	}
	if _, err := validatePrograms([]allowedProgram{
		{Name: "Unreal Editor", Path: goodExe},
		{Name: "unreal editor", Path: fakeExe(t, root, "Lain.exe", "x")},
	}); err == nil {
		t.Fatal("nama dobel harus ditolak")
	}
}

func TestProgramRunStatusStopLifecycle(t *testing.T) {
	a, root := testAgent(t)
	exe := fakeExe(t, root, "Sleeper.exe", "#!/bin/sh\necho jalan\nsleep 30\n")
	registerProgram(t, a, "Sleeper", exe)

	payload, _ := json.Marshal(map[string]any{"program": "Sleeper", "args": []string{"-log"}})
	rec := request(a, http.MethodPost, "/api/programs/run", payload, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("run status=%d body=%s", rec.Code, rec.Body.String())
	}
	var runResp struct {
		Process processStatus `json:"process"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &runResp); err != nil {
		t.Fatal(err)
	}
	if runResp.Process.PID <= 0 || runResp.Process.State != "running" {
		t.Fatalf("process=%+v", runResp.Process)
	}

	rec = request(a, http.MethodGet, "/api/programs/status?id="+runResp.Process.ID, nil, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"state":"running"`) {
		t.Fatalf("status status=%d body=%s", rec.Code, rec.Body.String())
	}

	stopPayload, _ := json.Marshal(map[string]any{"id": runResp.Process.ID})
	rec = request(a, http.MethodPost, "/api/programs/stop", stopPayload, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"state":"stopped"`) {
		t.Fatalf("stop status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Stopping a process the agent did not start is refused.
	unknown, _ := json.Marshal(map[string]any{"id": "bukan-proses-agent"})
	rec = request(a, http.MethodPost, "/api/programs/stop", unknown, true)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("stop unknown status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestProgramExitCodeRecorded(t *testing.T) {
	a, root := testAgent(t)
	exe := fakeExe(t, root, "Keluar.exe", "#!/bin/sh\nexit 3\n")
	program := registerProgram(t, a, "Keluar", exe)
	proc, err := a.startProgram(program.ID, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-proc.done:
	case <-time.After(10 * time.Second):
		t.Fatal("proses tidak selesai")
	}
	status := proc.status()
	if status.State != "finished" || status.ExitCode == nil || *status.ExitCode != 3 {
		t.Fatalf("status=%+v", status)
	}
}

func TestProgramListOnlyTickedAndScanIsSettingsOnly(t *testing.T) {
	a, root := testAgent(t)
	exe := fakeExe(t, root, "UnrealEditor.exe", "x")
	registerProgram(t, a, "Unreal Editor", exe)

	rec := request(a, http.MethodGet, "/api/programs", nil, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Unreal Editor") {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	// The installed-program scan is Settings-local: API key alone is not enough.
	rec = request(a, http.MethodGet, "/api/settings/programs/discovered", nil, true)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("scan with API key status=%d body=%s", rec.Code, rec.Body.String())
	}
	req := httptest.NewRequest(http.MethodGet, "/api/settings/programs/discovered", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Settings-Token", a.settingsToken)
	rec2 := httptest.NewRecorder()
	a.routes().ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK {
		t.Fatalf("scan with Settings token status=%d body=%s", rec2.Code, rec2.Body.String())
	}
}

func TestSettingsPutTickedProgramsValidated(t *testing.T) {
	a, root := testAgent(t)
	exe := fakeExe(t, root, "UnrealEditor.exe", "x")
	put := func(programs []allowedProgram) *httptest.ResponseRecorder {
		payload, _ := json.Marshal(settingsResponse{
			AllowedRoots: []string{root}, AllowedPrograms: programs,
			MaxDownloadBytes: 25 * 1024 * 1024,
		})
		req := httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader(payload))
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set("X-Settings-Token", a.settingsToken)
		rec := httptest.NewRecorder()
		a.routes().ServeHTTP(rec, req)
		return rec
	}
	rec := put([]allowedProgram{{Name: "Unreal Editor", Path: exe}})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Unreal Editor") {
		t.Fatalf("put ticked status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(a.snapshotSettings().AllowedPrograms) != 1 {
		t.Fatal("program tick tidak tersimpan")
	}
	// Unticking everything empties the allowlist again.
	rec = put([]allowedProgram{})
	if rec.Code != http.StatusOK || len(a.snapshotSettings().AllowedPrograms) != 0 {
		t.Fatalf("put empty status=%d body=%s", rec.Code, rec.Body.String())
	}
	// A ticked shell host is rejected at save time.
	cmdExe := fakeExe(t, root, "powershell.exe", "x")
	rec = put([]allowedProgram{{Name: "PowerShell", Path: cmdExe}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("put shell status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestNormalizeDiscovered(t *testing.T) {
	_, root := testAgent(t)
	unreal := fakeExe(t, root, "UnrealEditor.exe", "x")
	launcher := fakeExe(t, root, "EpicGamesLauncher.exe", "x")
	uninstaller := fakeExe(t, root, "unins000.exe", "x")
	got := normalizeDiscovered([]discoveredProgram{
		{Name: "Unreal Engine 5.4.4", Path: unreal, Source: "registry"},
		{Name: "Unreal Editor", Path: unreal, Source: "start-menu"},
		{Name: "Epic Games Launcher", Path: launcher, Source: "registry"},
		{Name: "Epic Games Launcher", Path: fakeExe(t, root, "LauncherLain.exe", "x"), Source: "start-menu"},
		{Name: "Junk", Path: uninstaller, Source: "registry"},
		{Name: "Hilang", Path: filepath.Join(root, "tidak-ada.exe"), Source: "registry"},
		{Name: "Microsoft Visual C++ (x64)", Path: fakeExe(t, root, "vcredist.exe", "x"), Source: "registry"},
	})
	// v0.2.2: helpers are grouped separately, not dropped (owner
	// complaint: apps went missing). 4 main apps + 1 helper.
	if len(got) != 5 {
		t.Fatalf("got=%+v", got)
	}
	// Main apps sorted by name first, deduped by path keeping the
	// shorter name; helper last.
	if got[0].Name != "Epic Games Launcher" || got[3].Name != "Unreal Editor" {
		t.Fatalf("urutan/nama salah: %+v", got)
	}
	if last := got[len(got)-1]; last.Name != "Junk" || last.Group != "helper" {
		t.Fatalf("helper harus terakhir dan berkelompok helper: %+v", last)
	}
	names := make(map[string]bool)
	for _, entry := range got {
		if names[strings.ToLower(entry.Name)] {
			t.Fatalf("nama dobel: %+v", got)
		}
		names[strings.ToLower(entry.Name)] = true
		if strings.ContainsAny(entry.Name, "+()") {
			t.Fatalf("nama belum bersih: %q", entry.Name)
		}
	}
}

func buildShortcut(base, suffix string) []byte {
	data := make([]byte, 76)
	binary.LittleEndian.PutUint32(data[0:4], 0x4C)
	binary.LittleEndian.PutUint32(data[20:24], 0x2) // HasLinkInfo
	infoSize := 28 + len(base) + 1 + len(suffix) + 1
	info := make([]byte, infoSize)
	binary.LittleEndian.PutUint32(info[0:4], uint32(infoSize))
	binary.LittleEndian.PutUint32(info[4:8], 28)
	binary.LittleEndian.PutUint32(info[8:12], 1)
	binary.LittleEndian.PutUint32(info[16:20], 28)
	binary.LittleEndian.PutUint32(info[24:28], uint32(28+len(base)+1))
	copy(info[28:], base)
	copy(info[28+len(base)+1:], suffix)
	return append(data, info...)
}

func TestParseShortcutTarget(t *testing.T) {
	target := `C:\Program Files\Epic Games\UE_5.4\Engine\Binaries\Win64\UnrealEditor.exe`
	got, err := parseShortcutTarget(buildShortcut(target, ""))
	if err != nil || got != target {
		t.Fatalf("got=%q err=%v", got, err)
	}
	got, err = parseShortcutTarget(buildShortcut(`C:\App`, "app.exe"))
	if err != nil || got != `C:\App\app.exe` {
		t.Fatalf("suffix got=%q err=%v", got, err)
	}
	if _, err := parseShortcutTarget([]byte("bukan shortcut")); err == nil {
		t.Fatal("data rusak harus ditolak")
	}
}

func TestExtractExePath(t *testing.T) {
	cases := map[string]string{
		`C:\App\app.exe,0`:              `C:\App\app.exe`,
		`"C:\App\unins000.exe" /SILENT`: `C:\App\unins000.exe`,
		`C:\App\app.exe /flag`:          `C:\App\app.exe`,
		"":                              "",
	}
	for in, want := range cases {
		if got := extractExePath(in); got != want {
			t.Fatalf("extractExePath(%q)=%q want %q", in, got, want)
		}
	}
}
