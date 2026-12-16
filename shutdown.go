package main

import (
	"errors"
	"net/http"
	"os"
	"time"
)

// Tombol OFF (v0.2.6): mematikan proses LocalHands beneran, bukan cuma
// menutup tab Settings. Endpoint ini HANYA terdaftar di bawah
// requireSettings (loopback + token Settings lokal). Ia sengaja TIDAK
// didaftarkan di bawah requireAPI, jadi API key jarak jauh/Tailscale
// tidak bisa memanggilnya — Muse tidak bisa mematikan agent dari jauh.

type shutdownRequest struct {
	Confirm          bool `json:"confirm"`
	DisableAutostart bool `json:"disableAutostart"`
}

func (a *agent) settingsShutdownHandler(w http.ResponseWriter, r *http.Request) {
	var req shutdownRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	if !req.Confirm {
		writeError(w, http.StatusBadRequest, errors.New("konfirmasi mematikan LocalHands belum diberikan"))
		return
	}
	if req.DisableAutostart {
		setter := a.autostartSetter
		if setter == nil {
			setter = setAutostart
		}
		if err := setter(false); err != nil {
			a.audit("shutdown", "Settings lokal, autostart off gagal", false, err)
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}
	detail := "Settings lokal, matikan sekarang saja (autostart tetap)"
	if req.DisableAutostart {
		detail = "Settings lokal, matikan + autostart off"
	}
	a.audit("shutdown", detail, true, nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"message":      "LocalHands mati. Jalankan exe-nya lagi untuk menyalakan.",
		"autostartOff": req.DisableAutostart,
	})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	// Respons harus sampai ke browser dulu; shutdown server dari dalam
	// handler akan menunggu handler ini selesai, jadi jalankan sesudahnya.
	go func() {
		time.Sleep(200 * time.Millisecond)
		a.performShutdown()
	}()
}

// performShutdown menghentikan program yang dijalankan agent, melepas
// runtime info, lalu memicu exit hook. Di produksi hook-nya adalah
// server.Shutdown sehingga run() kembali, single-instance lock lepas
// (defer releaseInstance), dan proses exit bersih — hilang dari Task
// Manager. Config/API key/folder izin/tick/Full Akses tidak disentuh.
func (a *agent) performShutdown() {
	a.shutdownOnce.Do(func() {
		a.stopManagedProcesses()
		if a.runtimePath != "" {
			_ = os.Remove(a.runtimePath)
		}
		if a.shutdownHook != nil {
			a.shutdownHook()
		}
	})
}

func (a *agent) stopManagedProcesses() {
	a.procMu.Lock()
	procs := make([]*managedProcess, 0, len(a.processes))
	for _, proc := range a.processes {
		procs = append(procs, proc)
	}
	a.procMu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for _, proc := range procs {
		proc.mu.Lock()
		finished := proc.finished
		if !finished {
			proc.stopped = true
		}
		proc.mu.Unlock()
		if finished || proc.cmd == nil || proc.cmd.Process == nil {
			continue
		}
		_ = proc.cmd.Process.Kill()
		remaining := time.Until(deadline)
		if remaining <= 0 {
			continue
		}
		select {
		case <-proc.done:
		case <-time.After(remaining):
		}
	}
}
