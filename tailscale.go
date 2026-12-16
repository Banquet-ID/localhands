package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Tailscale Serve auto-sync (v0.2.7).
//
// Root cause of the recurring 502/404: the agent binds the first free
// port out of 8765/18765/28765/<random>, but `tailscale serve` keeps
// proxying to whatever port was configured last time. Every time the
// agent lands on a different port (e.g. another app grabbed 8765), the
// Serve target is stale and the owner had to run
// `tailscale serve --bg <port>` by hand.
//
// Fix: right after the listener is up, the agent re-points Serve at its
// actual port itself. Safety rules:
//   - Fixed argument list only: `serve --bg <port>`, port is the numeric
//     listener port, never user input. No shell is involved.
//   - Runs in a goroutine with a timeout, so startup is never blocked.
//   - Any failure (Tailscale missing, not logged in, Serve error) is
//     only written to the audit log; the agent keeps running and the
//     manual command remains a working fallback.
//   - Opt out with LOCALHANDS_TAILSCALE_SYNC=off (also 0/false/no).
//   - Config, API key, and folder/program permissions are untouched.

const tailscaleSyncEnv = "LOCALHANDS_TAILSCALE_SYNC"
const tailscaleSyncTimeout = 15 * time.Second

// tailscaleSyncEnabled reports whether auto-sync is allowed. Default on;
// only an explicit off value disables it.
func tailscaleSyncEnabled(getenv func(string) string) bool {
	switch strings.ToLower(strings.TrimSpace(getenv(tailscaleSyncEnv))) {
	case "off", "0", "false", "no":
		return false
	}
	return true
}

// listenerPort extracts the numeric TCP port from a listener address.
func listenerPort(addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errors.New("alamat listener kosong")
	}
	if tcp, ok := addr.(*net.TCPAddr); ok {
		if tcp.Port < 1 || tcp.Port > 65535 {
			return 0, fmt.Errorf("port listener tidak valid: %d", tcp.Port)
		}
		return tcp.Port, nil
	}
	_, portText, err := net.SplitHostPort(addr.String())
	if err != nil {
		return 0, fmt.Errorf("alamat listener tidak terbaca: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("port listener tidak valid: %q", portText)
	}
	return port, nil
}

// tailscaleServeArgs builds the fixed argument list. The port is the
// only variable part and must be a plain number.
func tailscaleServeArgs(port int) ([]string, error) {
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("port tidak valid: %d", port)
	}
	return []string{"serve", "--bg", strconv.Itoa(port)}, nil
}

// tailscaleCandidatePaths lists common Windows install locations, used
// when tailscale.exe is not on PATH (the GUI-subsystem agent may start
// with a PATH that lacks the Tailscale folder).
func tailscaleCandidatePaths(getenv func(string) string) []string {
	var dirs []string
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
		if base := strings.TrimSpace(getenv(env)); base != "" {
			dirs = append(dirs, filepath.Join(base, "Tailscale"))
		}
	}
	if drive := strings.TrimSpace(getenv("SystemDrive")); drive != "" {
		dirs = append(dirs, filepath.Join(drive+`\`, "Program Files", "Tailscale"))
	}
	seen := map[string]bool{}
	var paths []string
	for _, dir := range dirs {
		path := filepath.Join(dir, "tailscale.exe")
		key := strings.ToLower(path)
		if !seen[key] {
			seen[key] = true
			paths = append(paths, path)
		}
	}
	return paths
}

// findTailscaleExe locates the Tailscale CLI via PATH first, then the
// common install locations.
func findTailscaleExe(lookPath func(string) (string, error), stat func(string) (os.FileInfo, error), getenv func(string) string) (string, error) {
	for _, name := range []string{"tailscale.exe", "tailscale"} {
		if path, err := lookPath(name); err == nil && path != "" {
			return path, nil
		}
	}
	for _, path := range tailscaleCandidatePaths(getenv) {
		if info, err := stat(path); err == nil && !info.IsDir() {
			return path, nil
		}
	}
	return "", errors.New("tailscale.exe tidak ditemukan di PATH maupun folder instalasi umum")
}

type tailscaleRunner func(ctx context.Context, exe string, args []string) ([]byte, error)

func runTailscaleCommand(ctx context.Context, exe string, args []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, exe, args...)
	configureHiddenCommand(cmd)
	return cmd.CombinedOutput()
}

// syncTailscaleServe re-points Tailscale Serve at the agent's actual
// port. It never returns an error to the caller: every outcome lands in
// the audit log and the agent keeps running regardless.
func syncTailscaleServe(port int, audit func(tool, detail string, ok bool, err error)) {
	syncTailscaleServeWith(port, audit, os.Getenv, exec.LookPath, os.Stat, runTailscaleCommand)
}

func syncTailscaleServeWith(
	port int,
	audit func(tool, detail string, ok bool, err error),
	getenv func(string) string,
	lookPath func(string) (string, error),
	stat func(string) (os.FileInfo, error),
	run tailscaleRunner,
) {
	detail := fmt.Sprintf("tailscale serve --bg %d", port)
	if !tailscaleSyncEnabled(getenv) {
		audit("tailscale_sync", detail+" (dilewati, "+tailscaleSyncEnv+"=off)", true, nil)
		return
	}
	args, err := tailscaleServeArgs(port)
	if err != nil {
		audit("tailscale_sync", detail, false, err)
		return
	}
	exe, err := findTailscaleExe(lookPath, stat, getenv)
	if err != nil {
		audit("tailscale_sync", detail, false, err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), tailscaleSyncTimeout)
	defer cancel()
	output, err := run(ctx, exe, args)
	if err != nil {
		summary := strings.TrimSpace(string(output))
		if len(summary) > 300 {
			summary = summary[:300]
		}
		if summary != "" {
			err = fmt.Errorf("%w: %s", err, summary)
		}
		audit("tailscale_sync", detail, false, err)
		return
	}
	audit("tailscale_sync", detail, true, nil)
}

// startTailscaleSync kicks off the sync in the background so a slow or
// hung Tailscale CLI can never delay agent startup.
func startTailscaleSync(addr net.Addr, audit func(tool, detail string, ok bool, err error)) {
	port, err := listenerPort(addr)
	if err != nil {
		audit("tailscale_sync", "port listener", false, err)
		return
	}
	go syncTailscaleServe(port, audit)
}
