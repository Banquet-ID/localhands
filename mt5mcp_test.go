package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const mt5TestToken = "token-rahasia-mt5-12345"

func newMT5TestAgent(t *testing.T) *agent {
	t.Helper()
	dir := t.TempDir()
	return &agent{
		auditPath:    filepath.Join(dir, "audit.jsonl"),
		rate:         map[string][]time.Time{},
		mt5TokenPath: filepath.Join(dir, "mt5-mcp-token.txt"),
	}
}

func (a *agent) writeMT5Token(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(a.mt5TokenPath, []byte("  "+mt5TestToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (a *agent) auditContents(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(a.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func mt5Request(body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/api/mt5-mcp", strings.NewReader(body))
	req.RemoteAddr = "100.64.0.2:12345"
	return req
}

func TestMT5MCPTokenMissing503(t *testing.T) {
	a := newMT5TestAgent(t)
	rec := httptest.NewRecorder()
	a.mt5MCPHandler(rec, mt5Request(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, mau 503; body %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "Token MCP MT5 belum dipasang di laptop ini") {
		t.Fatalf("pesan 503 tidak jelas: %s", rec.Body.String())
	}
	if a.mt5TokenInstalled() {
		t.Fatal("mt5TokenInstalled true padahal file token tidak ada")
	}
	// File kosong juga harus 503.
	if err := os.WriteFile(a.mt5TokenPath, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	a.mt5MCPHandler(rec, mt5Request(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("token kosong: status = %d, mau 503", rec.Code)
	}
}

func TestMT5MCPForwardsAndAuditHidesToken(t *testing.T) {
	var gotAuth, gotAccept, gotContentType, gotSession string
	var gotBody []byte
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotAccept = r.Header.Get("Accept")
		gotContentType = r.Header.Get("Content-Type")
		gotSession = r.Header.Get("Mcp-Session-Id")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Mcp-Session-Id", "sesi-abc")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"ok\":true}}\n\n"))
	}))
	defer upstream.Close()

	a := newMT5TestAgent(t)
	a.writeMT5Token(t)
	a.mt5MCPURL = upstream.URL
	if !a.mt5TokenInstalled() {
		t.Fatal("mt5TokenInstalled false padahal token terpasang")
	}

	body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_account","arguments":{"secret":"jangan-masuk-audit"}}}`
	req := mt5Request(body)
	req.Header.Set("Mcp-Session-Id", "sesi-abc")
	rec := httptest.NewRecorder()
	a.mt5MCPHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, mau 200; body %s", rec.Code, rec.Body.String())
	}
	if gotAuth != "Bearer "+mt5TestToken {
		t.Fatalf("Authorization upstream salah: %q", gotAuth)
	}
	if gotAccept != "application/json, text/event-stream" || gotContentType != "application/json" {
		t.Fatalf("header upstream salah: Accept=%q Content-Type=%q", gotAccept, gotContentType)
	}
	if gotSession != "sesi-abc" {
		t.Fatalf("Mcp-Session-Id tidak diteruskan: %q", gotSession)
	}
	if string(gotBody) != body {
		t.Fatalf("body tidak diteruskan apa adanya: %s", gotBody)
	}
	if !strings.Contains(rec.Body.String(), `"result":{"ok":true}`) {
		t.Fatalf("response SSE tidak diteruskan: %s", rec.Body.String())
	}
	if rec.Header().Get("Mcp-Session-Id") != "sesi-abc" {
		t.Fatal("Mcp-Session-Id response tidak diteruskan balik")
	}
	if strings.Contains(rec.Body.String(), mt5TestToken) {
		t.Fatal("token bocor ke response")
	}
	audit := a.auditContents(t)
	if strings.Contains(audit, mt5TestToken) || strings.Contains(audit, "jangan-masuk-audit") {
		t.Fatalf("token/arguments bocor ke audit: %s", audit)
	}
	if !strings.Contains(audit, "tools/call get_account") {
		t.Fatalf("audit tidak mencatat method+tool: %s", audit)
	}
}

func TestMT5MCPConnectionRefused502(t *testing.T) {
	a := newMT5TestAgent(t)
	a.writeMT5Token(t)
	a.mt5MCPURL = "http://127.0.0.1:1/mcp"
	rec := httptest.NewRecorder()
	a.mt5MCPHandler(rec, mt5Request(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, mau 502; body %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "MT5 MCP tidak terjangkau") {
		t.Fatalf("pesan 502 tidak jelas: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), mt5TestToken) {
		t.Fatal("token bocor ke pesan error")
	}
	if audit := a.auditContents(t); strings.Contains(audit, mt5TestToken) {
		t.Fatalf("token bocor ke audit: %s", audit)
	}
}

func TestMT5AuditDetailSanitized(t *testing.T) {
	if got := mt5AuditDetail([]byte(`{"method":"tools/list"}`)); got != "tools/list" {
		t.Fatalf("detail = %q", got)
	}
	if got := mt5AuditDetail([]byte(`bukan json`)); got != "invalid-json" {
		t.Fatalf("detail invalid = %q", got)
	}
	got := mt5AuditDetail([]byte(`{"method":"tools/call","params":{"name":"x\"; rm -rf","arguments":{"a":"b"}}}`))
	if strings.ContainsAny(got, `";`) || strings.Contains(got, `"a"`) {
		t.Fatalf("detail tidak disaring: %q", got)
	}
}
