//go:build !windows

package main

// Daftar aplikasi terpasang dibaca dari registry Windows; di platform
// lain (development/tes) tidak ada yang dipindai.
func scanInstalledApps() []installedApp {
	return []installedApp{}
}
