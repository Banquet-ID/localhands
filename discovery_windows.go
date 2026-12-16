//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	procRegOpenKeyExW              = advapi32.NewProc("RegOpenKeyExW")
	procRegEnumKeyExW              = advapi32.NewProc("RegEnumKeyExW")
	comdlg32                       = syscall.NewLazyDLL("comdlg32.dll")
	procGetOpenFileNameW           = comdlg32.NewProc("GetOpenFileNameW")
	procCreateToolhelp32Snapshot   = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW            = kernel32.NewProc("Process32FirstW")
	procProcess32NextW             = kernel32.NewProc("Process32NextW")
	procOpenProcess                = kernel32.NewProc("OpenProcess")
	procQueryFullProcessImageNameW = kernel32.NewProc("QueryFullProcessImageNameW")
)

const (
	hkeyLocalMachine = uintptr(0x80000002)
	keyRead          = 0x20019
	regExpandSZ      = 2
	regDWORD         = 4
)

// discoverInstalledPrograms scans locally only, from every source where a
// real app can hide (owner complaint: many apps were missing from the old
// registry+Start Menu scan):
//   - registry Uninstall (HKLM, WOW6432Node, HKCU)
//   - Start Menu shortcuts (all users + current user)
//   - Desktop shortcuts (user, public, OneDrive)
//   - taskbar pinned shortcuts
//   - App Paths registry (HKLM + HKCU)
//   - bounded exe scan: Program Files, Program Files (x86),
//     %LOCALAPPDATA%\Programs (level 1-2, main-exe heuristic, deadline)
//   - WindowsApps app-execution aliases
//   - PATH executables (Windows system folders skipped)
//   - currently running processes
//
// normalizeDiscovered validates, dedupes, classifies helper/risky, and
// sorts. Nothing from this scan leaves the laptop; the API only ever
// sees ticked programs.
func discoverInstalledPrograms() ([]discoveredProgram, error) {
	var candidates []discoveredProgram
	candidates = append(candidates, scanUninstallRegistry()...)
	candidates = append(candidates, scanShortcutDirs(startMenuDirs(), sourceStartMenu)...)
	candidates = append(candidates, scanShortcutDirs(desktopDirs(), sourceDesktop)...)
	candidates = append(candidates, scanShortcutDirs(taskbarDirs(), sourceTaskbar)...)
	candidates = append(candidates, scanAppPathsRegistry()...)
	deadline := time.Now().Add(10 * time.Second)
	candidates = append(candidates, scanExeFolders(programFilesDirs(), sourceProgramFiles, deadline)...)
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		candidates = append(candidates, scanExeFolders(
			[]string{filepath.Join(local, "Programs")}, sourceAppData, deadline)...)
		candidates = append(candidates, scanWindowsAppsAliases(
			filepath.Join(local, "Microsoft", "WindowsApps"))...)
	}
	candidates = append(candidates, scanPathExecutables(os.Getenv("PATH"))...)
	candidates = append(candidates, scanRunningProcesses()...)
	return normalizeDiscovered(candidates), nil
}

func startMenuDirs() []string {
	var dirs []string
	if programData := os.Getenv("ProgramData"); programData != "" {
		dirs = append(dirs, filepath.Join(programData, "Microsoft", "Windows", "Start Menu", "Programs"))
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		dirs = append(dirs, filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs"))
	}
	return dirs
}

func desktopDirs() []string {
	var dirs []string
	if home, err := userHomeDir(); err == nil && home != "" {
		dirs = append(dirs, filepath.Join(home, "Desktop"))
	}
	if public := os.Getenv("PUBLIC"); public != "" {
		dirs = append(dirs, filepath.Join(public, "Desktop"))
	}
	if oneDrive := os.Getenv("OneDrive"); oneDrive != "" {
		dirs = append(dirs, filepath.Join(oneDrive, "Desktop"))
	}
	return dirs
}

func taskbarDirs() []string {
	if appData := os.Getenv("APPDATA"); appData != "" {
		return []string{filepath.Join(appData, "Microsoft", "Internet Explorer",
			"Quick Launch", "User Pinned", "TaskBar")}
	}
	return nil
}

func programFilesDirs() []string {
	var dirs []string
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		if dir := os.Getenv(env); dir != "" {
			dirs = append(dirs, dir)
		}
	}
	return dirs
}

func scanUninstallRegistry() []discoveredProgram {
	roots := []struct {
		hive uintptr
		path string
	}{
		{hkeyLocalMachine, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`},
		{hkeyLocalMachine, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
		{hkeyCurrentUser, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`},
	}
	var out []discoveredProgram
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
			if regReadDWORD(entry, "SystemComponent") == 1 || regReadString(entry, "ParentKeyName") != "" {
				procRegCloseKey.Call(entry)
				continue // system component or update entry, not an app
			}
			name := strings.TrimSpace(regReadString(entry, "DisplayName"))
			icon := extractExePath(regReadString(entry, "DisplayIcon"))
			location := strings.TrimSpace(regReadString(entry, "InstallLocation"))
			procRegCloseKey.Call(entry)
			if name == "" {
				continue
			}
			if icon != "" {
				out = append(out, discoveredProgram{
					Name: name, Path: os.ExpandEnv(icon), Source: sourceRegistry,
				})
				continue
			}
			// No icon exe: offer top-level exes of the install folder.
			if location != "" {
				dir := os.ExpandEnv(strings.Trim(location, `"`))
				if entries, err := os.ReadDir(dir); err == nil {
					for _, item := range entries {
						if !item.IsDir() && strings.EqualFold(filepath.Ext(item.Name()), ".exe") {
							out = append(out, discoveredProgram{
								Name: name, Path: filepath.Join(dir, item.Name()), Source: sourceRegistry,
							})
						}
					}
				}
			}
		}
		procRegCloseKey.Call(handle)
	}
	return out
}

// scanAppPathsRegistry reads App Paths: each subkey is an exe name whose
// default value is the full exe path (how Windows resolves "chrome.exe").
func scanAppPathsRegistry() []discoveredProgram {
	roots := []struct {
		hive uintptr
		path string
	}{
		{hkeyLocalMachine, `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths`},
		{hkeyCurrentUser, `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths`},
	}
	var out []discoveredProgram
	for _, root := range roots {
		handle, ok := regOpenKey(root.hive, root.path)
		if !ok {
			continue
		}
		for _, subkey := range regEnumSubkeys(handle) {
			if !strings.EqualFold(filepath.Ext(subkey), ".exe") {
				continue
			}
			entry, ok := regOpenKey(handle, subkey)
			if !ok {
				continue
			}
			path := extractExePath(regReadString(entry, ""))
			if path == "" {
				if dir := strings.TrimSpace(regReadString(entry, "Path")); dir != "" {
					path = filepath.Join(os.ExpandEnv(strings.Trim(dir, `"`)), subkey)
				}
			}
			procRegCloseKey.Call(entry)
			if path == "" {
				continue
			}
			name := strings.TrimSuffix(subkey, filepath.Ext(subkey))
			out = append(out, discoveredProgram{
				Name: name, Path: os.ExpandEnv(path), Source: sourceAppPaths,
			})
		}
		procRegCloseKey.Call(handle)
	}
	return out
}

type processEntry32W struct {
	dwSize              uint32
	cntUsage            uint32
	th32ProcessID       uint32
	th32DefaultHeapID   uintptr
	th32ModuleID        uint32
	cntThreads          uint32
	th32ParentProcessID uint32
	pcPriClassBase      int32
	dwFlags             uint32
	szExeFile           [260]uint16
}

// scanRunningProcesses lists exes of processes running right now, so an
// app the owner already has open can be ticked even if every other
// source missed it. Read-only: nothing is touched or stopped.
func scanRunningProcesses() []discoveredProgram {
	const th32csSnapProcess = 0x00000002
	snapshot, _, _ := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if snapshot == 0 || snapshot == ^uintptr(0) {
		return nil
	}
	defer procCloseHandle.Call(snapshot)
	var out []discoveredProgram
	entry := processEntry32W{dwSize: uint32(unsafe.Sizeof(processEntry32W{}))}
	r1, _, _ := procProcess32FirstW.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
	for r1 != 0 && len(out) < 400 {
		if int(entry.th32ProcessID) != os.Getpid() && entry.th32ProcessID > 4 {
			if path := processImagePath(entry.th32ProcessID); path != "" &&
				strings.EqualFold(filepath.Ext(path), ".exe") {
				name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
				out = append(out, discoveredProgram{
					Name: name, Path: path, Source: sourceRunning,
				})
			}
		}
		entry.dwSize = uint32(unsafe.Sizeof(processEntry32W{}))
		r1, _, _ = procProcess32NextW.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
	}
	return out
}

func processImagePath(pid uint32) string {
	const processQueryLimitedInformation = 0x1000
	handle, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if handle == 0 {
		return ""
	}
	defer procCloseHandle.Call(handle)
	buf := make([]uint16, 32768)
	size := uint32(len(buf))
	r1, _, _ := procQueryFullProcessImageNameW.Call(
		handle, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r1 == 0 || size == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

type openFileNameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        uintptr
	dwReserved        uint32
	flagsEx           uint32
}

// pickExeFile opens the native Windows file picker for the manual-add
// form in local Settings. It only returns the chosen path.
func pickExeFile() (string, error) {
	filter, err := syscall.UTF16FromString("Program (*.exe)\x00*.exe\x00Semua file (*.*)\x00*.*\x00")
	if err != nil {
		return "", err
	}
	title, err := syscall.UTF16PtrFromString("Pilih program (.exe) untuk LocalHands")
	if err != nil {
		return "", err
	}
	buf := make([]uint16, 32768)
	const (
		ofnHideReadOnly  = 0x00000004
		ofnNoChangeDir   = 0x00000008
		ofnPathMustExist = 0x00000800
		ofnFileMustExist = 0x00001000
	)
	ofn := openFileNameW{
		lStructSize:  uint32(unsafe.Sizeof(openFileNameW{})),
		lpstrFilter:  &filter[0],
		nFilterIndex: 1,
		lpstrFile:    &buf[0],
		nMaxFile:     uint32(len(buf)),
		lpstrTitle:   title,
		flags:        ofnHideReadOnly | ofnNoChangeDir | ofnPathMustExist | ofnFileMustExist,
	}
	r1, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if r1 == 0 {
		return "", errors.New("pemilihan file dibatalkan")
	}
	path := syscall.UTF16ToString(buf)
	if !strings.EqualFold(filepath.Ext(path), ".exe") {
		return "", errors.New("file yang dipilih harus .exe")
	}
	return path, nil
}

func regOpenKey(parent uintptr, path string) (uintptr, bool) {
	subkey, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, false
	}
	var handle uintptr
	r1, _, _ := procRegOpenKeyExW.Call(
		parent,
		uintptr(unsafe.Pointer(subkey)),
		0,
		uintptr(keyRead),
		uintptr(unsafe.Pointer(&handle)),
	)
	if r1 != errorSuccess {
		return 0, false
	}
	return handle, true
}

func regEnumSubkeys(handle uintptr) []string {
	var names []string
	for index := uint32(0); ; index++ {
		buf := make([]uint16, 512)
		size := uint32(len(buf))
		r1, _, _ := procRegEnumKeyExW.Call(
			handle,
			uintptr(index),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, 0, 0, 0,
		)
		if r1 != errorSuccess {
			break
		}
		names = append(names, syscall.UTF16ToString(buf[:size]))
	}
	return names
}

func regReadString(handle uintptr, valueName string) string {
	name, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return ""
	}
	var valueType uint32
	var size uint32
	r1, _, _ := procRegQueryValueExW.Call(
		handle,
		uintptr(unsafe.Pointer(name)),
		0,
		uintptr(unsafe.Pointer(&valueType)),
		0,
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 != errorSuccess || size == 0 || (valueType != regSZ && valueType != regExpandSZ) {
		return ""
	}
	buf := make([]uint16, (size+1)/2)
	r1, _, _ = procRegQueryValueExW.Call(
		handle,
		uintptr(unsafe.Pointer(name)),
		0,
		uintptr(unsafe.Pointer(&valueType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 != errorSuccess {
		return ""
	}
	return strings.TrimSpace(syscall.UTF16ToString(buf))
}

func regReadDWORD(handle uintptr, valueName string) uint32 {
	name, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return 0
	}
	var valueType uint32
	var value uint32
	size := uint32(4)
	r1, _, _ := procRegQueryValueExW.Call(
		handle,
		uintptr(unsafe.Pointer(name)),
		0,
		uintptr(unsafe.Pointer(&valueType)),
		uintptr(unsafe.Pointer(&value)),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 != errorSuccess || valueType != regDWORD {
		return 0
	}
	return value
}
