//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

// configureHiddenCommand keeps helper CLIs (tailscale.exe) from flashing
// a console window on the owner's desktop.
func configureHiddenCommand(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
}

type dataBlob struct {
	cbData uint32
	pbData *byte
}

var (
	crypt32                = syscall.NewLazyDLL("crypt32.dll")
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	shell32                = syscall.NewLazyDLL("shell32.dll")
	procCryptProtectData   = crypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = crypt32.NewProc("CryptUnprotectData")
	procLocalFree          = kernel32.NewProc("LocalFree")
	procShellExecuteW      = shell32.NewProc("ShellExecuteW")
	advapi32               = syscall.NewLazyDLL("advapi32.dll")
	user32                 = syscall.NewLazyDLL("user32.dll")
	procRegCreateKeyExW    = advapi32.NewProc("RegCreateKeyExW")
	procRegSetValueExW     = advapi32.NewProc("RegSetValueExW")
	procRegQueryValueExW   = advapi32.NewProc("RegQueryValueExW")
	procRegDeleteValueW    = advapi32.NewProc("RegDeleteValueW")
	procRegCloseKey        = advapi32.NewProc("RegCloseKey")
	procCreateMutexW       = kernel32.NewProc("CreateMutexW")
	procCloseHandle        = kernel32.NewProc("CloseHandle")
	procMessageBoxW        = user32.NewProc("MessageBoxW")
)

func protectSecret(plain []byte) ([]byte, error) {
	return cryptData(plain, true)
}

func unprotectSecret(protected []byte) ([]byte, error) {
	return cryptData(protected, false)
}

func cryptData(input []byte, protect bool) ([]byte, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("secret kosong")
	}
	in := dataBlob{cbData: uint32(len(input)), pbData: &input[0]}
	var out dataBlob
	var r1 uintptr
	var err error
	if protect {
		r1, _, err = procCryptProtectData.Call(
			uintptr(unsafe.Pointer(&in)), 0, 0, 0, 0, 0,
			uintptr(unsafe.Pointer(&out)),
		)
	} else {
		r1, _, err = procCryptUnprotectData.Call(
			uintptr(unsafe.Pointer(&in)), 0, 0, 0, 0, 0,
			uintptr(unsafe.Pointer(&out)),
		)
	}
	if r1 == 0 {
		return nil, fmt.Errorf("DPAPI gagal: %w", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	result := make([]byte, out.cbData)
	copy(result, unsafe.Slice(out.pbData, out.cbData))
	return result, nil
}

func openPath(path string) error {
	verb, err := syscall.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	file, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	r1, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(file)),
		0, 0, 1, // SW_SHOWNORMAL
	)
	if r1 <= 32 {
		return fmt.Errorf("ShellExecute gagal (%d): %v", r1, callErr)
	}
	return nil
}

func defaultChromeUserDataDir() string {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		home, _ := userHomeDir()
		local = filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(local, "Google", "Chrome", "User Data")
}

const (
	hkeyCurrentUser    = uintptr(0x80000001)
	keySetValue        = 0x0002
	keyQueryValue      = 0x0001
	regSZ              = 1
	errorSuccess       = 0
	errorFileNotFound  = 2
	errorAlreadyExists = 183
)

func autostartCommand() (string, string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", "", err
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		return "", "", err
	}
	return exe, `"` + exe + `" --background`, nil
}

func openRunKey(access uint32) (uintptr, error) {
	subkey, err := syscall.UTF16PtrFromString(`Software\Microsoft\Windows\CurrentVersion\Run`)
	if err != nil {
		return 0, err
	}
	var handle uintptr
	r1, _, _ := procRegCreateKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(subkey)),
		0, 0, 0,
		uintptr(access),
		0,
		uintptr(unsafe.Pointer(&handle)),
		0,
	)
	if r1 != errorSuccess {
		return 0, fmt.Errorf("registry Run gagal dibuka (kode %d)", r1)
	}
	return handle, nil
}

func autostartStatus() (bool, string, error) {
	exe, expected, err := autostartCommand()
	if err != nil {
		return false, "", err
	}
	handle, err := openRunKey(keyQueryValue)
	if err != nil {
		return false, exe, err
	}
	defer procRegCloseKey.Call(handle)
	name, err := syscall.UTF16PtrFromString("KakamLaptopAgent") // legacy value name kept: enabling overwrites the old entry instead of duplicating autostart
	if err != nil {
		return false, exe, err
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
	if r1 == errorFileNotFound {
		return false, exe, nil
	}
	if r1 != errorSuccess || size == 0 {
		return false, exe, fmt.Errorf("status autostart gagal dibaca (kode %d)", r1)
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
		return false, exe, fmt.Errorf("status autostart gagal dibaca (kode %d)", r1)
	}
	actual := syscall.UTF16ToString(buf)
	return strings.EqualFold(strings.TrimSpace(actual), expected), exe, nil
}

func setAutostart(enabled bool) error {
	_, command, err := autostartCommand()
	if err != nil {
		return err
	}
	handle, err := openRunKey(keySetValue)
	if err != nil {
		return err
	}
	defer procRegCloseKey.Call(handle)
	name, err := syscall.UTF16PtrFromString("KakamLaptopAgent") // legacy value name kept: enabling overwrites the old entry instead of duplicating autostart
	if err != nil {
		return err
	}
	if !enabled {
		r1, _, _ := procRegDeleteValueW.Call(handle, uintptr(unsafe.Pointer(name)))
		if r1 != errorSuccess && r1 != errorFileNotFound {
			return fmt.Errorf("autostart gagal dimatikan (kode %d)", r1)
		}
		return nil
	}
	value, err := syscall.UTF16FromString(command)
	if err != nil {
		return err
	}
	r1, _, _ := procRegSetValueExW.Call(
		handle,
		uintptr(unsafe.Pointer(name)),
		0,
		regSZ,
		uintptr(unsafe.Pointer(&value[0])),
		uintptr(len(value)*2),
	)
	if r1 != errorSuccess {
		return fmt.Errorf("autostart gagal diaktifkan (kode %d)", r1)
	}
	return nil
}

func acquireSingleInstance() (bool, func(), error) {
	name, err := syscall.UTF16PtrFromString(`Local\KakamLaptopAgent`)
	if err != nil {
		return false, func() {}, err
	}
	handle, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(name)))
	if handle == 0 {
		return false, func() {}, fmt.Errorf("single-instance mutex gagal: %v", callErr)
	}
	release := func() { procCloseHandle.Call(handle) }
	if errno, ok := callErr.(syscall.Errno); ok && uintptr(errno) == errorAlreadyExists {
		return true, release, nil
	}
	return false, release, nil
}

// notifyStartupError shows a message box because the GUI-subsystem build
// has no console to print to. The full error is in the local log file.
func notifyStartupError(runErr error, logPath string) {
	text := "LocalHands gagal jalan:\n\n" + runErr.Error()
	if logPath != "" {
		text += "\n\nDetail tersimpan di:\n" + logPath
	}
	text += "\n\nScreenshot pesan ini ke Kakam. Jangan kirim API key/token."
	title, err1 := syscall.UTF16PtrFromString("LocalHands")
	body, err2 := syscall.UTF16PtrFromString(text)
	if err1 != nil || err2 != nil {
		return
	}
	const mbIconError = 0x10
	procMessageBoxW.Call(0, uintptr(unsafe.Pointer(body)), uintptr(unsafe.Pointer(title)), mbIconError)
}
