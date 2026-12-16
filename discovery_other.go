//go:build !windows

package main

import "errors"

// Installed-program discovery reads the Windows registry, shortcuts, and
// process list; on other platforms (development/tests) there is nothing
// to scan and no native file picker.
func discoverInstalledPrograms() ([]discoveredProgram, error) {
	return []discoveredProgram{}, nil
}

func pickExeFile() (string, error) {
	return "", errors.New("Browse file hanya tersedia di Windows; isi path .exe manual")
}
