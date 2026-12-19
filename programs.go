package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// allowedProgram is one owner-registered program. Only programs in this
// list, added by the owner in local Settings, can be run through the API.
// An empty list means no program can be run at all.
type allowedProgram struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path"`
}

// Shell interpreters and script hosts are never runnable, even if the owner
// registers them by mistake. There is no shell anywhere in this feature.
var blockedProgramNames = map[string]bool{
	"cmd.exe": true, "powershell.exe": true, "pwsh.exe": true,
	"wscript.exe": true, "cscript.exe": true, "mshta.exe": true,
	"rundll32.exe": true, "regsvr32.exe": true, "conhost.exe": true,
	"bash.exe": true, "sh.exe": true, "wsl.exe": true,
}

var programNameInvalidChars = regexp.MustCompile(`[^A-Za-z0-9 _.\-]+`)
var programNameSpaces = regexp.MustCompile(`\s+`)

// sanitizeProgramName makes registry/shortcut display names (which contain
// characters like +, parentheses, or trademark marks) safe to register.
func sanitizeProgramName(name string) string {
	name = programNameInvalidChars.ReplaceAllString(strings.TrimSpace(name), " ")
	name = programNameSpaces.ReplaceAllString(name, " ")
	name = strings.Trim(name, " .-_")
	if len(name) > 64 {
		name = strings.TrimSpace(name[:64])
	}
	return name
}

// validateProgram checks one owner-supplied program entry and returns it in
// canonical form with a stable ID derived from name+path.
func validateProgram(in allowedProgram) (allowedProgram, error) {
	name := sanitizeProgramName(in.Name)
	if name == "" {
		return allowedProgram{}, fmt.Errorf("nama program tidak valid: %q", in.Name)
	}
	rawPath := strings.TrimSpace(in.Path)
	if rawPath == "" || !filepath.IsAbs(rawPath) {
		return allowedProgram{}, fmt.Errorf("path program %s harus absolut, contoh C:\\Program Files\\...\\UnrealEditor.exe", name)
	}
	if !strings.EqualFold(filepath.Ext(rawPath), ".exe") {
		return allowedProgram{}, fmt.Errorf("program %s harus file .exe: %s", name, rawPath)
	}
	if blockedProgramNames[strings.ToLower(filepath.Base(rawPath))] {
		return allowedProgram{}, fmt.Errorf("program shell/script host tidak boleh didaftarkan: %s", filepath.Base(rawPath))
	}
	canonical, err := canonicalPath(rawPath)
	if err != nil {
		return allowedProgram{}, err
	}
	if isSensitivePath(canonical) {
		return allowedProgram{}, fmt.Errorf("path program sensitif diblokir: %s", rawPath)
	}
	info, err := os.Stat(canonical)
	if err != nil {
		return allowedProgram{}, fmt.Errorf("file program tidak ditemukan: %s", rawPath)
	}
	if info.IsDir() {
		return allowedProgram{}, fmt.Errorf("path program adalah folder: %s", rawPath)
	}
	sum := sha256.Sum256([]byte(strings.ToLower(name) + "|" + strings.ToLower(canonical)))
	return allowedProgram{
		ID:   hex.EncodeToString(sum[:])[:12],
		Name: name,
		Path: canonical,
	}, nil
}

// validatePrograms validates the whole owner list: unique names, unique paths.
func validatePrograms(in []allowedProgram) ([]allowedProgram, error) {
	out := make([]allowedProgram, 0, len(in))
	names := make(map[string]bool)
	paths := make(map[string]bool)
	for _, entry := range in {
		program, err := validateProgram(entry)
		if err != nil {
			return nil, err
		}
		nameKey := strings.ToLower(program.Name)
		pathKey := strings.ToLower(program.Path)
		if names[nameKey] {
			return nil, fmt.Errorf("nama program dobel: %s", program.Name)
		}
		if paths[pathKey] {
			return nil, fmt.Errorf("path program dobel: %s", program.Path)
		}
		names[nameKey] = true
		paths[pathKey] = true
		out = append(out, program)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

// findProgram resolves a run request to an allowlisted program by ID or by
// exact name (case-insensitive). A free path from the request never matches
// unless the owner registered exactly that name, which cannot contain a
// path separator, so paths are rejected here by construction.
func findProgram(programs []allowedProgram, ref string) (allowedProgram, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return allowedProgram{}, errors.New("program kosong; sebut nama/id dari daftar program izin")
	}
	for _, program := range programs {
		if program.ID == ref || strings.EqualFold(program.Name, ref) {
			return program, nil
		}
	}
	return allowedProgram{}, fmt.Errorf("program %q tidak ada di daftar izin Settings; agent hanya menjalankan program yang didaftarkan pemilik", ref)
}

// Characters that have no business in an argument when there is no shell.
// Rejecting them keeps arguments unambiguous on Windows command lines too.
const dangerousArgChars = ";&|<>`$\"'\n\r^%!*?"

var flagPattern = regexp.MustCompile(`^-{1,2}[A-Za-z0-9][A-Za-z0-9_\-]*(=.*)?$`)
var simpleFlagValue = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.,:+\-]*$`)

// validateProgramArgs limits arguments to simple flags and paths inside the
// owner's allowed roots. Path arguments are rewritten to canonical form.
func (a *agent) validateProgramArgs(args []string) ([]string, error) {
	if len(args) > 32 {
		return nil, errors.New("argumen terlalu banyak (maks 32)")
	}
	out := make([]string, 0, len(args))
	for _, arg := range args {
		if arg == "" || len(arg) > 1024 {
			return nil, errors.New("argumen kosong atau terlalu panjang (maks 1024)")
		}
		if strings.ContainsAny(arg, dangerousArgChars) {
			return nil, fmt.Errorf("argumen mengandung karakter berbahaya: %q", arg)
		}
		if strings.HasPrefix(arg, "-") {
			validated, err := a.validateFlagArg(arg)
			if err != nil {
				return nil, err
			}
			out = append(out, validated)
			continue
		}
		// Anything that is not a flag must be an absolute path inside an
		// allowed root (for example an Unreal .uproject file).
		if !filepath.IsAbs(arg) {
			return nil, fmt.Errorf("argumen bukan flag harus path absolut di dalam folder izin: %q", arg)
		}
		resolved, err := a.resolveAllowedPath(arg, false)
		if err != nil {
			return nil, err
		}
		out = append(out, resolved)
	}
	return out, nil
}

func (a *agent) validateFlagArg(arg string) (string, error) {
	if !flagPattern.MatchString(arg) {
		return "", fmt.Errorf("flag tidak sederhana/tidak valid: %q", arg)
	}
	name, value, hasValue := strings.Cut(arg, "=")
	if !hasValue {
		return arg, nil
	}
	if value == "" {
		return "", fmt.Errorf("flag tanpa nilai: %q", arg)
	}
	// A value that looks like a path must live inside an allowed root.
	if strings.ContainsAny(value, `/\`) || (len(value) >= 2 && value[1] == ':') {
		if !filepath.IsAbs(value) {
			return "", fmt.Errorf("nilai flag berupa path harus absolut di dalam folder izin: %q", arg)
		}
		resolved, err := a.resolveAllowedPath(value, false)
		if err != nil {
			return "", err
		}
		return name + "=" + resolved, nil
	}
	if !simpleFlagValue.MatchString(value) {
		return "", fmt.Errorf("nilai flag tidak sederhana: %q", arg)
	}
	return arg, nil
}

// managedProcess is a process this agent started. Only these can be stopped
// through the API; the agent never touches processes it did not start.
type managedProcess struct {
	ID        string
	ProgramID string
	Name      string
	PID       int
	StartedAt time.Time

	mu       sync.Mutex
	finished bool
	exitCode *int
	stopped  bool
	cmd      *exec.Cmd
	done     chan struct{}
}

type processStatus struct {
	ID        string `json:"id"`
	ProgramID string `json:"programId"`
	Name      string `json:"name"`
	PID       int    `json:"pid"`
	State     string `json:"state"` // running | finished | stopped
	StartedAt string `json:"startedAt"`
	ExitCode  *int   `json:"exitCode,omitempty"`
}

func (p *managedProcess) status() processStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	state := "running"
	if p.finished {
		state = "finished"
		if p.stopped {
			state = "stopped"
		}
	}
	return processStatus{
		ID: p.ID, ProgramID: p.ProgramID, Name: p.Name, PID: p.PID,
		State: state, StartedAt: p.StartedAt.Format(time.RFC3339),
		ExitCode: p.exitCode,
	}
}

// cappedWriter keeps at most limit bytes of process output on disk.
type cappedWriter struct {
	mu        sync.Mutex
	file      *os.File
	remaining int64
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.remaining <= 0 {
		return len(p), nil
	}
	chunk := p
	if int64(len(chunk)) > w.remaining {
		chunk = chunk[:w.remaining]
	}
	if _, err := w.file.Write(chunk); err != nil {
		return len(p), nil // output logging must never kill the program
	}
	w.remaining -= int64(len(chunk))
	return len(p), nil
}

func (a *agent) programListHandler(w http.ResponseWriter, r *http.Request) {
	cfg := a.snapshotSettings()
	programs := cfg.AllowedPrograms
	if programs == nil {
		programs = []allowedProgram{}
	}
	a.audit("program_list", fmt.Sprintf("%d program izin", len(programs)), true, nil)
	// Even during Full Akses this list stays ticked-only; the scan result
	// never leaves local Settings.
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "programs": programs, "fullAccess": a.fullAccessActive(),
	})
}

func (a *agent) programRunHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Program          string   `json:"program"`
		Args             []string `json:"args"`
		WorkingDirectory string   `json:"workingDirectory"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if !a.allowRate(r, "program-run", 30) {
		writeError(w, http.StatusTooManyRequests, errors.New("terlalu banyak program dijalankan"))
		return
	}
	proc, err := a.startProgram(req.Program, req.Args, req.WorkingDirectory)
	if err != nil {
		a.audit("program_run", req.Program, false, err)
		writeError(w, http.StatusForbidden, err)
		return
	}
	a.audit("program_run", fmt.Sprintf("%s pid=%d id=%s", proc.Name, proc.PID, proc.ID), true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "process": proc.status()})
}

// startProgram is the single gate for running anything: allowlist lookup,
// re-validation of the registered file, argument validation, no shell,
// no elevation (the child inherits the agent user's normal token).
func (a *agent) startProgram(ref string, args []string, workingDirectory string) (*managedProcess, error) {
	cfg := a.snapshotSettings()
	program, err := findProgram(cfg.AllowedPrograms, ref)
	if err != nil {
		// Full Akses sementara (Settings-local, time-boxed): any .exe may
		// run by absolute path. validateProgram below still rejects shell
		// hosts and sensitive paths, and args still pass validation
		// (resolveAllowedPath opens folders only while FULL is active).
		if !a.fullAccessActive() || !filepath.IsAbs(strings.TrimSpace(ref)) {
			return nil, err
		}
		base := filepath.Base(strings.TrimSpace(ref))
		program = allowedProgram{
			Name: sanitizeProgramName(strings.TrimSuffix(base, filepath.Ext(base))),
			Path: strings.TrimSpace(ref),
		}
	}
	// Re-validate at run time: the file must still be the registered .exe,
	// not swapped for a shell host or a sensitive path after registration.
	current, err := validateProgram(program)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(current.Path, program.Path) {
		return nil, fmt.Errorf("path program %s berubah sejak didaftarkan; daftarkan ulang di Settings", program.Name)
	}
	validatedArgs, err := a.validateProgramArgs(args)
	if err != nil {
		return nil, err
	}
	workDir := filepath.Dir(program.Path)
	if strings.TrimSpace(workingDirectory) != "" {
		resolved, err := a.resolveAllowedPath(workingDirectory, true)
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.IsDir() {
			if err == nil {
				err = errors.New("workingDirectory bukan folder")
			}
			return nil, err
		}
		workDir = resolved
	}
	return a.startManagedProcess(program.Name, program.ID, program.Path, validatedArgs, workDir)
}

// startManagedProcess menjalankan exe tanpa shell sebagai managed process:
// tercatat di program-status, exit code terekam, bisa dihentikan lewat
// program-stop. Dipakai program-run dan uninstall (v0.2.8).
func (a *agent) startManagedProcess(name, programID, exePath string, args []string, workDir string) (*managedProcess, error) {
	id, err := randomToken(9)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exePath, args...)
	// If the program spawns children that keep stdout open after the parent
	// exits or is stopped, Wait must not block on them forever.
	cmd.WaitDelay = 2 * time.Second
	cmd.Dir = workDir
	cmd.Stdin = nil
	var logFile *os.File
	if f, err := os.OpenFile(filepath.Join(a.configDir, "process-"+id+".log"),
		os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600); err == nil {
		logFile = f
		writer := &cappedWriter{file: f, remaining: 5 * 1024 * 1024}
		cmd.Stdout = writer
		cmd.Stderr = writer
	}
	if err := cmd.Start(); err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		return nil, fmt.Errorf("program %s gagal dijalankan: %w", name, err)
	}
	proc := &managedProcess{
		ID: id, ProgramID: programID, Name: name,
		PID: cmd.Process.Pid, StartedAt: time.Now(), cmd: cmd,
		done: make(chan struct{}),
	}
	a.procMu.Lock()
	if a.processes == nil {
		a.processes = make(map[string]*managedProcess)
	}
	a.processes[id] = proc
	a.procMu.Unlock()
	go func() {
		waitErr := cmd.Wait()
		proc.mu.Lock()
		proc.finished = true
		code := 0
		if cmd.ProcessState != nil {
			code = cmd.ProcessState.ExitCode()
		} else if waitErr != nil {
			code = -1
		}
		proc.exitCode = &code
		proc.mu.Unlock()
		if logFile != nil {
			_ = logFile.Close()
		}
		close(proc.done)
	}()
	return proc, nil
}

func (a *agent) programStatusHandler(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	a.procMu.Lock()
	defer a.procMu.Unlock()
	if id != "" {
		proc, ok := a.processes[id]
		if !ok {
			writeError(w, http.StatusNotFound, errors.New("proses tidak dikenal agent ini"))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "process": proc.status()})
		return
	}
	statuses := make([]processStatus, 0, len(a.processes))
	for _, proc := range a.processes {
		statuses = append(statuses, proc.status())
	}
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].StartedAt < statuses[j].StartedAt })
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "processes": statuses})
}

func (a *agent) programStopHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeJSON(r, &req); err != nil || strings.TrimSpace(req.ID) == "" {
		if err == nil {
			err = errors.New("id proses kosong")
		}
		writeError(w, http.StatusBadRequest, err)
		return
	}
	a.procMu.Lock()
	proc, ok := a.processes[strings.TrimSpace(req.ID)]
	a.procMu.Unlock()
	if !ok {
		err := errors.New("proses tidak dikenal agent ini; hanya proses yang dijalankan agent yang bisa dihentikan")
		a.audit("program_stop", req.ID, false, err)
		writeError(w, http.StatusNotFound, err)
		return
	}
	proc.mu.Lock()
	alreadyFinished := proc.finished
	if !alreadyFinished {
		proc.stopped = true
	}
	proc.mu.Unlock()
	if !alreadyFinished {
		if err := proc.cmd.Process.Kill(); err != nil {
			a.audit("program_stop", fmt.Sprintf("%s pid=%d", proc.Name, proc.PID), false, err)
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		select {
		case <-proc.done:
		case <-time.After(10 * time.Second):
		}
	}
	a.audit("program_stop", fmt.Sprintf("%s pid=%d id=%s", proc.Name, proc.PID, proc.ID), true, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "process": proc.status()})
}
