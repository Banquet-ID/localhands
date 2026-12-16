package main

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Full Akses sementara (v0.2.2): the owner can open a time-boxed window
// (30 minutes or 1 hour) from local Settings only. While it is active the
// API may use any non-sensitive folder and run any non-shell-host .exe by
// absolute path. It is memory-only: never written to settings.json, so a
// restart always starts with Full Akses off, and it auto-expires.
// There is deliberately NO API (Bearer) route that can enable it; the only
// switches live behind requireSettings (loopback + Settings token).

func (a *agent) enableFullAccess(duration time.Duration) time.Time {
	until := time.Now().Add(duration)
	a.fullMu.Lock()
	a.fullUntil = until
	a.fullMu.Unlock()
	return until
}

func (a *agent) disableFullAccess() {
	a.fullMu.Lock()
	a.fullUntil = time.Time{}
	a.fullMu.Unlock()
}

// fullAccessRemaining returns seconds left, 0 when off/expired. Expiry is
// lazy and absolute: after the deadline every check sees it as off.
func (a *agent) fullAccessRemaining() int {
	a.fullMu.Lock()
	defer a.fullMu.Unlock()
	if a.fullUntil.IsZero() {
		return 0
	}
	remaining := time.Until(a.fullUntil)
	if remaining <= 0 {
		a.fullUntil = time.Time{}
		return 0
	}
	return int(remaining.Seconds()) + 1
}

func (a *agent) fullAccessActive() bool {
	return a.fullAccessRemaining() > 0
}

func (a *agent) fullAccessStatus() map[string]any {
	remaining := a.fullAccessRemaining()
	return map[string]any{
		"ok": true, "fullAccess": remaining > 0,
		"fullAccessSecondsRemaining": remaining,
	}
}

// settingsFullAccessHandler is Settings-local only (requireSettings).
// Only 30 or 60 minutes are accepted; anything else is rejected so the
// window can never become open-ended.
func (a *agent) settingsFullAccessHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Minutes int `json:"minutes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if req.Minutes != 30 && req.Minutes != 60 {
		writeError(w, http.StatusBadRequest, errors.New("Full Akses hanya 30 atau 60 menit"))
		return
	}
	until := a.enableFullAccess(time.Duration(req.Minutes) * time.Minute)
	a.audit("settings_full_access_on", fmt.Sprintf("FULL %d menit sampai %s", req.Minutes, until.Format(time.RFC3339)), true, nil)
	writeJSON(w, http.StatusOK, a.fullAccessStatus())
}

func (a *agent) settingsFullAccessStopHandler(w http.ResponseWriter, r *http.Request) {
	wasActive := a.fullAccessActive()
	a.disableFullAccess()
	a.audit("settings_full_access_off", fmt.Sprintf("FULL dimatikan manual (sebelumnya aktif=%v)", wasActive), true, nil)
	writeJSON(w, http.StatusOK, a.fullAccessStatus())
}
