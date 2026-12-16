package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTailscaleServeArgs(t *testing.T) {
	args, err := tailscaleServeArgs(18765)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(args, " ") != "serve --bg 18765" {
		t.Fatalf("args = %v", args)
	}
	for _, bad := range []int{0, -1, 65536} {
		if _, err := tailscaleServeArgs(bad); err == nil {
			t.Fatalf("port %d harus ditolak", bad)
		}
	}
}

func TestListenerPort(t *testing.T) {
	port, err := listenerPort(&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8765})
	if err != nil || port != 8765 {
		t.Fatalf("port=%d err=%v", port, err)
	}
	// Port bebas (candidate "0") harus terbaca sebagai port aktual.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port, err = listenerPort(listener.Addr())
	if err != nil || port < 1 || port > 65535 {
		t.Fatalf("port bebas=%d err=%v", port, err)
	}
	if _, err := listenerPort(nil); err == nil {
		t.Fatal("addr nil harus error")
	}
	if _, err := listenerPort(&net.TCPAddr{Port: 0}); err == nil {
		t.Fatal("port 0 harus error")
	}
}

func TestTailscaleSyncOptOut(t *testing.T) {
	for _, value := range []string{"off", "OFF", "0", "false", "no", " off "} {
		getenv := func(string) string { return value }
		if tailscaleSyncEnabled(getenv) {
			t.Fatalf("%q harus mematikan sync", value)
		}
	}
	for _, value := range []string{"", "on", "1", "true", "yes"} {
		getenv := func(string) string { return value }
		if !tailscaleSyncEnabled(getenv) {
			t.Fatalf("%q harus membiarkan sync nyala", value)
		}
	}
}

func TestFindTailscaleExe(t *testing.T) {
	getenv := func(key string) string {
		switch key {
		case "ProgramFiles":
			return `C:\Program Files`
		case "SystemDrive":
			return "C:"
		}
		return ""
	}
	// PATH menang.
	exe, err := findTailscaleExe(
		func(name string) (string, error) { return `D:\Tools\tailscale.exe`, nil },
		os.Stat, getenv,
	)
	if err != nil || exe != `D:\Tools\tailscale.exe` {
		t.Fatalf("exe=%q err=%v", exe, err)
	}
	// PATH kosong -> lokasi instalasi umum.
	want := filepath.Join(`C:\Program Files`, "Tailscale", "tailscale.exe")
	exe, err = findTailscaleExe(
		func(string) (string, error) { return "", errors.New("not found") },
		func(path string) (os.FileInfo, error) {
			if path == want {
				return fakeFileInfo{}, nil
			}
			return nil, os.ErrNotExist
		},
		getenv,
	)
	if err != nil || exe != want {
		t.Fatalf("exe=%q err=%v, mau %q", exe, err, want)
	}
	// Tidak ada di mana-mana -> error jujur, bukan tebakan path.
	if _, err = findTailscaleExe(
		func(string) (string, error) { return "", errors.New("not found") },
		func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		getenv,
	); err == nil {
		t.Fatal("harus error bila tailscale.exe tidak ditemukan")
	}
}

type fakeFileInfo struct{}

func (fakeFileInfo) Name() string       { return "tailscale.exe" }
func (fakeFileInfo) Size() int64        { return 1 }
func (fakeFileInfo) Mode() os.FileMode  { return 0o755 }
func (fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (fakeFileInfo) IsDir() bool        { return false }
func (fakeFileInfo) Sys() any           { return nil }

type auditRecord struct {
	tool   string
	detail string
	ok     bool
	err    error
}

func TestSyncTailscaleServeRunsFixedCommand(t *testing.T) {
	var records []auditRecord
	audit := func(tool, detail string, ok bool, err error) {
		records = append(records, auditRecord{tool, detail, ok, err})
	}
	var gotExe string
	var gotArgs []string
	run := func(ctx context.Context, exe string, args []string) ([]byte, error) {
		gotExe, gotArgs = exe, args
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			t.Error("command harus punya timeout")
		}
		return []byte("ok"), nil
	}
	syncTailscaleServeWith(28765, audit,
		func(string) string { return "" },
		func(string) (string, error) { return `C:\Program Files\Tailscale\tailscale.exe`, nil },
		os.Stat, run,
	)
	if gotExe == "" || strings.Join(gotArgs, " ") != "serve --bg 28765" {
		t.Fatalf("exe=%q args=%v", gotExe, gotArgs)
	}
	if len(records) != 1 || !records[0].ok || records[0].tool != "tailscale_sync" {
		t.Fatalf("audit=%+v", records)
	}
}

func TestSyncTailscaleServeOptOutSkipsCommand(t *testing.T) {
	ran := false
	var records []auditRecord
	syncTailscaleServeWith(8765,
		func(tool, detail string, ok bool, err error) {
			records = append(records, auditRecord{tool, detail, ok, err})
		},
		func(string) string { return "off" },
		func(string) (string, error) { return "tailscale.exe", nil },
		os.Stat,
		func(context.Context, string, []string) ([]byte, error) {
			ran = true
			return nil, nil
		},
	)
	if ran {
		t.Fatal("opt-out tidak boleh menjalankan command")
	}
	if len(records) != 1 || !records[0].ok || !strings.Contains(records[0].detail, "dilewati") {
		t.Fatalf("audit=%+v", records)
	}
}

func TestSyncTailscaleServeFailureOnlyAudits(t *testing.T) {
	var records []auditRecord
	syncTailscaleServeWith(8765,
		func(tool, detail string, ok bool, err error) {
			records = append(records, auditRecord{tool, detail, ok, err})
		},
		func(string) string { return "" },
		func(string) (string, error) { return "tailscale.exe", nil },
		os.Stat,
		func(context.Context, string, []string) ([]byte, error) {
			return []byte("not logged in"), errors.New("exit status 1")
		},
	)
	if len(records) != 1 || records[0].ok || records[0].err == nil ||
		!strings.Contains(records[0].err.Error(), "not logged in") {
		t.Fatalf("audit=%+v", records)
	}
}
