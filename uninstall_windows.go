//go:build windows

package main

import "strings"

// scanInstalledApps membaca registry Uninstall keys (HKLM, WOW6432Node,
// HKCU). Entri SystemComponent=1, entri update (ParentKeyName), dan
// entri tanpa UninstallString dikeluarkan: komponen Windows memang
// tidak terdaftar di sini dan tidak bisa dicopot lewat jalur ini.
func scanInstalledApps() []installedApp {
	roots := []struct {
		hive   uintptr
		hiveID string
		path   string
		source string
	}{
		{hkeyLocalMachine, "HKLM", `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "hklm"},
		{hkeyLocalMachine, "HKLM", `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, "hklm-wow6432"},
		{hkeyCurrentUser, "HKCU", `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "hkcu"},
	}
	var out []installedApp
	for _, root := range roots {
		handle, ok := regOpenKey(root.hive, root.path)
		if !ok {
			continue
		}
		for _, subkey := range regEnumSubkeys(handle) {
			entry, ok := regOpenKey(handle, subkey)
			if !ok {
				continue
			}
			app := installedApp{
				Name:                 strings.TrimSpace(regReadString(entry, "DisplayName")),
				Version:              strings.TrimSpace(regReadString(entry, "DisplayVersion")),
				Publisher:            strings.TrimSpace(regReadString(entry, "Publisher")),
				Source:               root.source,
				uninstallString:      strings.TrimSpace(regReadString(entry, "UninstallString")),
				quietUninstallString: strings.TrimSpace(regReadString(entry, "QuietUninstallString")),
			}
			systemComponent := regReadDWORD(entry, "SystemComponent") == 1
			parentKey := regReadString(entry, "ParentKeyName") != ""
			procRegCloseKey.Call(entry)
			if systemComponent || parentKey || app.Name == "" || app.uninstallString == "" {
				continue
			}
			app.ID = installedAppID(root.source, root.hiveID+`\`+root.path+`\`+subkey, app.Name)
			if _, _, mode, err := uninstallPlan(app); err == nil && mode != "gui" {
				app.Quiet = true
			}
			out = append(out, app)
		}
		procRegCloseKey.Call(handle)
	}
	return out
}
