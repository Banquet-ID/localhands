//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
)

func configureHiddenCommand(cmd *exec.Cmd) {}

func protectSecret(plain []byte) ([]byte, error) {
	out := make([]byte, len(plain))
	copy(out, plain)
	return out, nil
}

func unprotectSecret(protected []byte) ([]byte, error) {
	out := make([]byte, len(protected))
	copy(out, protected)
	return out, nil
}

func openPath(path string) error {
	if runtime.GOOS == "darwin" {
		return exec.Command("open", path).Start()
	}
	return exec.Command("xdg-open", path).Start()
}

func defaultChromeUserDataDir() string {
	home, _ := userHomeDir()
	if runtime.GOOS == "darwin" {
		return home + "/Library/Application Support/Google/Chrome"
	}
	return home + "/.config/google-chrome"
}

func autostartStatus() (bool, string, error) {
	exe, _ := os.Executable()
	return false, exe, nil
}

func setAutostart(enabled bool) error {
	if enabled {
		return errors.New("autostart hanya tersedia di Windows")
	}
	return nil
}

func acquireSingleInstance() (bool, func(), error) {
	return false, func() {}, nil
}

func notifyStartupError(runErr error, logPath string) {
	fmt.Printf("LocalHands gagal jalan: %v (log: %s)\n", runErr, logPath)
}
