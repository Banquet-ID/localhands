package main

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Full Akses (v0.2.2 sementara, v0.2.4 permanen): the owner can open
// folder+program access from local Settings only, either time-boxed
// (30 minutes or 1 hour, memory-only, auto-expires) or permanent
// (persisted in settings.json, survives restart, until manually turned
// off in Settings). While active the API may use any non-sensitive
// folder and run any non-shell-host .exe by absolute path.
// There is deliberately NO API (Bearer) route that can enable either
// mode; the only switches live behind requireSettings (loopback +
// Settings token). Default is off; old installs are unchanged until
// the owner turns permanent mode on himself.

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

// fullAccessRemaining returns seconds left on the temporary window,
// 0 when off/expired (permanent mode reports 0 here; see
// fullAccessPermanent). Expiry is lazy and absolute.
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

func (a *agent) fullAccessPermanent() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.cfg.FullAccessPermanent
}

func (a *agent) fullAccessActive() bool {
	return a.fullAccessPermanent() || a.fullAccessRemaining() > 0
}

// fullAccessAuditMode is the audit marker: FULL-PERMANEN, FULL, or "".
func (a *agent) fullAccessAuditMode() string {
	if a.fullAccessPermanent() {
		return "FULL-PERMANEN"
	}
	if a.fullAccessRemaining() > 0 {
		return "FULL"
	}
	return ""
}

// fullAccessModeName is the health/Settings status word.
func (a *agent) fullAccessModeName() string {
	if a.fullAccessPermanent() {
		return "permanent"
	}
	if a.fullAccessRemaining() > 0 {
		return "temporary"
	}
	return "off"
}

func (a *agent) setFullAccessPermanent(on bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	old := a.cfg.FullAccessPermanent
	a.cfg.FullAccessPermanent = on
	if err := a.saveSettingsLocked(); err != nil {
		a.cfg.FullAccessPermanent = old
		return err
	}
	return nil
}

func (a *agent) fullAccessStatus() map[string]any {
	return map[string]any{
		"ok": true, "fullAccess": a.fullAccessActive(),
		"fullAccessSecondsRemaining": a.fullAccessRemaining(),
		"fullAccessPermanent":        a.fullAccessPermanent(),
		"fullAccessMode":             a.fullAccessModeName(),
	}
}

// settingsFullAccessHandler is Settings-local only (requireSettings).
// Only 30 or 60 minutes are accepted for the temporary window.
func (a *agent) settingsFullAccessHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Minutes int `json:"minutes"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if req.Minutes != 30 && req.Minutes != 60 {
		writeError(w, http.StatusBadRequest, errors.New("Full Akses sementara hanya 30 atau 60 menit"))
		return
	}
	until := a.enableFullAccess(time.Duration(req.Minutes) * time.Minute)
	a.audit("settings_full_access_on", fmt.Sprintf("FULL %d menit sampai %s", req.Minutes, until.Format(time.RFC3339)), true, nil)
	writeJSON(w, http.StatusOK, a.fullAccessStatus())
}

// settingsFullAccessPermanentHandler turns permanent mode on. It
// requires an explicit confirm flag (the Settings UI asks twice with
// a clear warning first) and is Settings-local only.
func (a *agent) settingsFullAccessPermanentHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, errors.New("Full Akses Permanen butuh konfirmasi eksplisit"))
		return
	}
	if err := a.setFullAccessPermanent(true); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	a.disableFullAccess() // permanent supersedes the temporary window
	a.audit("settings_full_access_permanent_on", "FULL-PERMANEN dinyalakan dari Settings lokal", true, nil)
	writeJSON(w, http.StatusOK, a.fullAccessStatus())
}

// Stop turns BOTH modes off and persists permanent=off.
func (a *agent) settingsFullAccessStopHandler(w http.ResponseWriter, r *http.Request) {
	wasActive := a.fullAccessActive()
	wasPermanent := a.fullAccessPermanent()
	a.disableFullAccess()
	if wasPermanent {
		if err := a.setFullAccessPermanent(false); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	a.audit("settings_full_access_off", fmt.Sprintf("FULL dimatikan manual (sebelumnya aktif=%v permanen=%v)", wasActive, wasPermanent), true, nil)
	writeJSON(w, http.StatusOK, a.fullAccessStatus())
}
