package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSplitUninstallStringQuoted(t *testing.T) {
	exe, args, err := splitUninstallString(`"C:\Program Files\Contoh App\unins000.exe" /SILENT`)
	if err != nil {
		t.Fatal(err)
	}
	if exe != `C:\Program Files\Contoh App\unins000.exe` {
		t.Fatalf("exe=%q", exe)
	}
	if len(args) != 1 || args[0] != "/SILENT" {
		t.Fatalf("args=%v", args)
	}
	// Tanpa kutip tapi path mengandung spasi.
	exe, args, err = splitUninstallString(`C:\Program Files\Contoh\uninstall.exe /S`)
	if err != nil {
		t.Fatal(err)
	}
	if exe != `C:\Program Files\Contoh\uninstall.exe` || len(args) != 1 || args[0] != "/S" {
		t.Fatalf("exe=%q args=%v", exe, args)
	}
	// Argumen berkutip dengan spasi tetap satu token.
	_, args, err = splitUninstallString(`"C:\App\setup.exe" /log "C:\Log Saya\a.log"`)
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 2 || args[1] != `C:\Log Saya\a.log` {
		t.Fatalf("args=%v", args)
	}
}

func TestUninstallPlanPatterns(t *testing.T) {
	guid := "{12345678-1234-1234-1234-1234567890AB}"
	cases := []struct {
		name string
		app  installedApp
		mode string
		want []string
	}{
		{
			name: "quiet string menang",
			app: installedApp{Name: "X",
				uninstallString:      `"C:\App\uninstall.exe"`,
				quietUninstallString: `"C:\App\uninstall.exe" /quiet`},
			mode: "quiet", want: []string{"/quiet"},
		},
		{
			name: "msiexec guid",
			app: installedApp{Name: "X",
				uninstallString: `MsiExec.exe /I` + guid},
			mode: "silent", want: []string{"/x", guid, "/qn", "/norestart"},
		},
		{
			name: "wix burn",
			app: installedApp{Name: "X",
				uninstallString: `"C:\ProgramData\Package Cache\` + guid + `\setup.exe" /uninstall`},
			mode: "silent", want: []string{"/uninstall", "/quiet", "/norestart"},
		},
		{
			name: "nsis",
			app: installedApp{Name: "X",
				uninstallString: `"C:\Program Files\X\Uninstall X.exe"`},
			mode: "silent", want: []string{"/S"},
		},
		{
			name: "inno",
			app: installedApp{Name: "X",
				uninstallString: `"C:\Program Files\X\unins000.exe"`},
			mode: "silent", want: []string{"/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"},
		},
		{
			name: "tidak dikenal gui",
			app: installedApp{Name: "X",
				uninstallString: `"C:\Program Files\X\remove-tool.exe" --bye`},
			mode: "gui", want: []string{"--bye"},
		},
	}
	for _, tc := range cases {
		_, args, mode, err := uninstallPlan(tc.app)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if mode != tc.mode {
			t.Fatalf("%s: mode=%s mau %s", tc.name, mode, tc.mode)
		}
		if strings.Join(args, " ") != strings.Join(tc.want, " ") {
			t.Fatalf("%s: args=%v mau %v", tc.name, args, tc.want)
		}
	}
}

func TestUninstallBlocklist(t *testing.T) {
	for _, app := range []installedApp{
		{Name: "LocalHands", uninstallString: `"C:\LocalHands\LocalHands-0.2.8.exe"`},
		{Name: "Tailscale", uninstallString: `"C:\Program Files\Tailscale\tailscale-setup.exe" /uninstall`},
		{Name: "Aplikasi Lain", uninstallString: `"C:\Tools\LocalHands\setup.exe" /uninstall`},
	} {
		exe, _, _, err := uninstallPlan(app)
		if err != nil {
			t.Fatal(err)
		}
		if !uninstallBlocked(app, exe) {
			t.Fatalf("%s harus diblokir", app.Name)
		}
	}
	app := installedApp{Name: "Spotify", uninstallString: `"C:\Spotify\uninstall.exe"`}
	exe, _, _, _ := uninstallPlan(app)
	if uninstallBlocked(app, exe) {
		t.Fatal("Spotify tidak boleh ikut terblokir")
	}
}

func withFakeInstalled(t *testing.T, apps []installedApp) {
	t.Helper()
	orig := scanInstalledAppsFn
	scanInstalledAppsFn = func() []installedApp { return apps }
	t.Cleanup(func() { scanInstalledAppsFn = orig })
}

func TestUninstallConfirmWajibDanIDTidakDikenal(t *testing.T) {
	a, _ := testAgent(t)
	withFakeInstalled(t, nil)
	// Tanpa confirm: 400.
	payload, _ := json.Marshal(map[string]any{"id": "abc"})
	rec := request(a, http.MethodPost, "/api/programs/uninstall", payload, true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tanpa confirm status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Confirm tapi id tidak dikenal: 404.
	payload, _ = json.Marshal(map[string]any{"id": "tidak-ada", "confirm": true})
	rec = request(a, http.MethodPost, "/api/programs/uninstall", payload, true)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("id asing status=%d body=%s", rec.Code, rec.Body.String())
	}
	// id + wingetId sekaligus: 400.
	payload, _ = json.Marshal(map[string]any{"id": "x", "wingetId": "Spotify.Spotify", "confirm": true})
	rec = request(a, http.MethodPost, "/api/programs/uninstall", payload, true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("dobel status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestUninstallWingetIDInvalid(t *testing.T) {
	a, _ := testAgent(t)
	for _, bad := range []string{"a", "Spotify Spotify", "Spotify;rm", "../Spotify", "-Spotify", "Spotify|calc",
		`MSIX\Microsoft.GetHelp spasi`, `MSIX\Microsoft.GetHelp;rm`, `MSIX\Microsoft.GetHelp|calc`,
		`MSIX\Microsoft.GetHelp"`, "MSIX\\Microsoft.GetHelp$x", "MSIX\\Microsoft.GetHelp`x", `-MSIX\Microsoft.GetHelp`} {
		if wingetIDRe.MatchString(bad) {
			t.Fatalf("wingetId buruk lolos regex: %q", bad)
		}
		a.rate = map[string][]time.Time{}
		payload, _ := json.Marshal(map[string]any{"wingetId": bad, "confirm": true})
		rec := request(a, http.MethodPost, "/api/programs/uninstall", payload, true)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("wingetId %q status=%d body=%s", bad, rec.Code, rec.Body.String())
		}
	}
	a.rate = map[string][]time.Time{}
	// Id MSIX persis dari winget list asli MSI harus diterima validasi
	// (handler lanjut ke pencarian winget.exe, jadi bukan 400).
	for _, good := range []string{
		`MSIX\Microsoft.GetHelp_10.2409.42652.0_x64__8wekyb3d8bbwe`,
		`ARP\{24559D0F-481C-F3BE-8DD0-D908923A38F8}`,
		"Spotify.Spotify",
	} {
		if !wingetIDRe.MatchString(good) {
			t.Fatalf("wingetId sah ditolak regex: %q", good)
		}
		payload, _ := json.Marshal(map[string]any{"wingetId": good, "confirm": true})
		rec := request(a, http.MethodPost, "/api/programs/uninstall", payload, true)
		if rec.Code == http.StatusBadRequest {
			t.Fatalf("wingetId sah %q ditolak handler 400: %s", good, rec.Body.String())
		}
	}
	// Tailscale lewat winget juga diblokir.
	payload, _ := json.Marshal(map[string]any{"wingetId": "Tailscale.Tailscale", "confirm": true})
	rec := request(a, http.MethodPost, "/api/programs/uninstall", payload, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("tailscale winget status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestInstalledListTidakExposeUninstallString(t *testing.T) {
	a, root := testAgent(t)
	exe := fakeExe(t, root, "uninstall.exe", "#!/bin/sh\nexit 0\n")
	app := installedApp{
		ID: "abc123", Name: "Contoh", Version: "1.0", Publisher: "PT Contoh",
		Quiet: true, Source: "hklm",
		uninstallString: `"` + exe + `"`,
	}
	withFakeInstalled(t, []installedApp{app})
	rec := request(a, http.MethodGet, "/api/programs/installed", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), exe) || strings.Contains(rec.Body.String(), "uninstallString") {
		t.Fatalf("raw uninstall string bocor: %s", rec.Body.String())
	}
	// Uninstall beneran jalan sebagai managed process (fake exe di Linux).
	payload, _ := json.Marshal(map[string]any{"id": "abc123", "confirm": true})
	rec = request(a, http.MethodPost, "/api/programs/uninstall", payload, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("uninstall status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Mode    string        `json:"mode"`
		Process processStatus `json:"process"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Mode != "silent" || resp.Process.ID == "" {
		t.Fatalf("resp=%+v", resp)
	}
	// Audit mencatat uninstall_start.
	audit, err := os.ReadFile(filepath.Join(a.configDir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(audit), "uninstall_start") {
		t.Fatalf("audit tidak mencatat uninstall_start:\n%s", audit)
	}
}

func withFakeLookPath(t *testing.T, fn func(string) (string, error)) {
	t.Helper()
	orig := lookPathFn
	lookPathFn = fn
	t.Cleanup(func() { lookPathFn = orig })
}

// Regresi v0.2.8: UninstallString Amazon Corretto berbentuk nama telanjang
// "MsiExec.exe /X{GUID}" dulu kena os.Stat relatif dan selalu 422.
func TestUninstallNamaExeTelanjangDiResolve(t *testing.T) {
	a, root := testAgent(t)
	msiexec := fakeExe(t, root, "MsiExec.exe", "#!/bin/sh\nexit 0\n")
	withFakeLookPath(t, func(name string) (string, error) {
		if name == "MsiExec.exe" {
			return msiexec, nil
		}
		return "", os.ErrNotExist
	})
	guid := "{12345678-1234-1234-1234-1234567890AB}"
	app := installedApp{
		ID: "corretto", Name: "Amazon Corretto JDK 17", Source: "hklm",
		uninstallString: "MsiExec.exe /X" + guid,
	}
	withFakeInstalled(t, []installedApp{app})
	payload, _ := json.Marshal(map[string]any{"id": "corretto", "confirm": true})
	rec := request(a, http.MethodPost, "/api/programs/uninstall", payload, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("uninstall msiexec telanjang status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"mode":"silent"`) {
		t.Fatalf("mode harus silent: %s", rec.Body.String())
	}
}

func TestUninstallNamaExeTidakDitemukan422(t *testing.T) {
	a, _ := testAgent(t)
	withFakeLookPath(t, func(string) (string, error) { return "", os.ErrNotExist })
	app := installedApp{
		ID: "hilang", Name: "Aplikasi Hilang", Source: "hklm",
		uninstallString: "TidakAdaDiPath.exe /uninstall",
	}
	withFakeInstalled(t, []installedApp{app})
	payload, _ := json.Marshal(map[string]any{"id": "hilang", "confirm": true})
	rec := request(a, http.MethodPost, "/api/programs/uninstall", payload, true)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("nama tidak ditemukan status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "TidakAdaDiPath.exe") {
		t.Fatalf("pesan error harus menyebut exe: %s", rec.Body.String())
	}
	// Shell host telanjang tetap ditolak sebelum resolve.
	app = installedApp{
		ID: "shell", Name: "Jahat", Source: "hklm",
		uninstallString: "cmd.exe /c echo halo",
	}
	withFakeInstalled(t, []installedApp{app})
	payload, _ = json.Marshal(map[string]any{"id": "shell", "confirm": true})
	rec = request(a, http.MethodPost, "/api/programs/uninstall", payload, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("shell host telanjang status=%d body=%s", rec.Code, rec.Body.String())
	}
}

const contohWingetList = "Name                          Id                                Version           Available Source\n" +
	"-----------------------------------------------------------------------------------------------\n" +
	"Get Help                      9PKDZBMV1H3T                      10.2409.42652.0             msstore\n" +
	"Microsoft Outlook             Microsoft.Outlook                 1.2026.1207.200             msstore\n" +
	"Spotify Music                 SpotifyAB.SpotifyMusic            1.313.2972.0      1.314.0   msstore\n" +
	"Desktop Sticker Editor        9NBLGGH5R558                      1.0.0.0                     msstore\n" +
	"Amazon Corretto JDK 17        Amazon.Corretto.17.JDK            17.0.21.1                   winget\n"

func TestParseWingetList(t *testing.T) {
	apps, ok := parseWingetList(contohWingetList)
	if !ok {
		t.Fatal("parsing contoh winget list gagal")
	}
	if len(apps) != 5 {
		t.Fatalf("apps=%+v", apps)
	}
	want := map[string]wingetApp{
		"9PKDZBMV1H3T":           {Name: "Get Help", ID: "9PKDZBMV1H3T", Version: "10.2409.42652.0", Source: "msstore"},
		"Microsoft.Outlook":      {Name: "Microsoft Outlook", ID: "Microsoft.Outlook", Version: "1.2026.1207.200", Source: "msstore"},
		"SpotifyAB.SpotifyMusic": {Name: "Spotify Music", ID: "SpotifyAB.SpotifyMusic", Version: "1.313.2972.0", Source: "msstore"},
		"9NBLGGH5R558":           {Name: "Desktop Sticker Editor", ID: "9NBLGGH5R558", Version: "1.0.0.0", Source: "msstore"},
		"Amazon.Corretto.17.JDK": {Name: "Amazon Corretto JDK 17", ID: "Amazon.Corretto.17.JDK", Version: "17.0.21.1", Source: "winget"},
	}
	for _, app := range apps {
		w, ada := want[app.ID]
		if !ada || app != w {
			t.Fatalf("app=%+v mau %+v", app, w)
		}
	}
	if _, ok := parseWingetList("output aneh tanpa header\nbaris kedua\n"); ok {
		t.Fatal("output tanpa header harus ok=false")
	}
}

func TestWingetListHandler(t *testing.T) {
	a, _ := testAgent(t)
	orig := wingetListFn
	t.Cleanup(func() { wingetListFn = orig })
	wingetListFn = func(ctx context.Context) (string, error) { return contohWingetList, nil }
	rec := request(a, http.MethodGet, "/api/programs/winget-list", nil, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("winget-list status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "9PKDZBMV1H3T") {
		t.Fatalf("id Store tidak ada di balasan: %s", rec.Body.String())
	}
	// Parsing gagal: raw lines dikembalikan, bukan error.
	wingetListFn = func(ctx context.Context) (string, error) { return "baris aneh\n", nil }
	rec = request(a, http.MethodGet, "/api/programs/winget-list", nil, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "baris aneh") {
		t.Fatalf("raw fallback status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Audit mencatat winget_list.
	audit, err := os.ReadFile(filepath.Join(a.configDir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(audit), "winget_list") {
		t.Fatalf("audit tidak mencatat winget_list:\n%s", audit)
	}
}
