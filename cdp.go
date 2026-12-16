package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type cdpManager struct {
	mu      sync.Mutex
	conn    net.Conn
	reader  *bufio.Reader
	nextID  int64
	pending map[int64]chan cdpResponse
	closed  bool
}

type cdpResponse struct {
	ID        int64           `json:"id"`
	SessionID string          `json:"sessionId,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func (m *cdpManager) connected() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.conn != nil && !m.closed
}

func (m *cdpManager) disconnect() {
	m.mu.Lock()
	conn := m.conn
	m.conn = nil
	m.reader = nil
	m.closed = true
	pending := m.pending
	m.pending = make(map[int64]chan cdpResponse)
	m.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	for _, ch := range pending {
		select {
		case ch <- cdpResponse{Error: &struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}{Code: -32000, Message: "koneksi Chrome diputuskan"}}:
		default:
		}
	}
}

func (m *cdpManager) connect(chromeUserDataDir string) error {
	if m.connected() {
		return nil
	}
	wsURL, err := readDevToolsActivePort(chromeUserDataDir)
	if err != nil {
		return err
	}
	conn, reader, err := dialWebSocket(wsURL, 45*time.Second)
	if err != nil {
		return fmt.Errorf("gagal menghubungi Chrome harian: %w. Pastikan chrome://inspect/#remote-debugging aktif lalu klik Allow pada dialog Chrome", err)
	}
	m.mu.Lock()
	m.conn = conn
	m.reader = reader
	m.pending = make(map[int64]chan cdpResponse)
	m.closed = false
	m.mu.Unlock()
	go m.readLoop(conn, reader)
	// Prove the browser socket works without opening another websocket.
	if _, err := m.call("", "Browser.getVersion", nil); err != nil {
		m.disconnect()
		return err
	}
	return nil
}

func readDevToolsActivePort(chromeUserDataDir string) (string, error) {
	if strings.TrimSpace(chromeUserDataDir) == "" {
		chromeUserDataDir = defaultChromeUserDataDir()
	}
	path := filepath.Join(chromeUserDataDir, "DevToolsActivePort")
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("DevToolsActivePort tidak ditemukan. Buka chrome://inspect/#remote-debugging di Chrome harian dan aktifkan remote debugging")
	}
	lines := strings.Fields(string(data))
	if len(lines) < 2 {
		return "", fmt.Errorf("DevToolsActivePort tidak valid")
	}
	port, err := strconv.Atoi(lines[0])
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("port DevToolsActivePort tidak valid")
	}
	wsPath := lines[1]
	if !strings.HasPrefix(wsPath, "/devtools/browser/") {
		return "", fmt.Errorf("path browser DevToolsActivePort tidak valid")
	}
	return fmt.Sprintf("ws://127.0.0.1:%d%s", port, wsPath), nil
}

func (m *cdpManager) call(sessionID, method string, params any) (json.RawMessage, error) {
	m.mu.Lock()
	if m.conn == nil || m.closed {
		m.mu.Unlock()
		return nil, errors.New("Chrome harian belum terhubung. Tekan Hubungkan Chrome harian di Settings lalu klik Allow di Chrome")
	}
	m.nextID++
	id := m.nextID
	ch := make(chan cdpResponse, 1)
	if m.pending == nil {
		m.pending = make(map[int64]chan cdpResponse)
	}
	m.pending[id] = ch
	conn := m.conn
	m.mu.Unlock()

	payload := map[string]any{"id": id, "method": method}
	if sessionID != "" {
		payload["sessionId"] = sessionID
	}
	if params != nil {
		payload["params"] = params
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if err := writeWSFrame(conn, 0x1, data); err != nil {
		m.disconnect()
		return nil, err
	}
	select {
	case resp := <-ch:
		if resp.Error != nil {
			return nil, fmt.Errorf("CDP %s gagal: %s", method, resp.Error.Message)
		}
		return resp.Result, nil
	case <-time.After(30 * time.Second):
		m.mu.Lock()
		delete(m.pending, id)
		m.mu.Unlock()
		return nil, fmt.Errorf("CDP %s timeout", method)
	}
}

func (m *cdpManager) readLoop(conn net.Conn, reader *bufio.Reader) {
	for {
		opcode, payload, err := readWSFrame(reader)
		if err != nil {
			m.disconnect()
			return
		}
		switch opcode {
		case 0x1, 0x2:
			var resp cdpResponse
			if err := json.Unmarshal(payload, &resp); err != nil || resp.ID == 0 {
				continue
			}
			m.mu.Lock()
			ch := m.pending[resp.ID]
			delete(m.pending, resp.ID)
			m.mu.Unlock()
			if ch != nil {
				ch <- resp
			}
		case 0x8:
			m.disconnect()
			return
		case 0x9:
			_ = writeWSFrame(conn, 0xA, payload)
		}
	}
}

func dialWebSocket(rawURL string, timeout time.Duration) (net.Conn, *bufio.Reader, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, err
	}
	if u.Scheme != "ws" {
		return nil, nil, fmt.Errorf("skema websocket tidak didukung: %s", u.Scheme)
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host += ":80"
	}
	dialer := net.Dialer{Timeout: 10 * time.Second}
	conn, err := dialer.Dial("tcp", host)
	if err != nil {
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", path, u.Host, key)
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	reader := bufio.NewReader(conn)
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	headers := make(map[string]string)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if idx := strings.Index(line, ":"); idx >= 0 {
			headers[strings.ToLower(strings.TrimSpace(line[:idx]))] = strings.TrimSpace(line[idx+1:])
		}
	}
	if !strings.Contains(statusLine, " 101 ") {
		_ = conn.Close()
		if strings.Contains(statusLine, " 403 ") {
			return nil, nil, errors.New("Chrome menolak koneksi remote debugging (Allow tidak diklik atau ditolak)")
		}
		return nil, nil, fmt.Errorf("handshake websocket gagal: %s", strings.TrimSpace(statusLine))
	}
	expected := websocketAccept(key)
	if headers["sec-websocket-accept"] != expected {
		_ = conn.Close()
		return nil, nil, errors.New("handshake websocket tidak valid")
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, reader, nil
}

func websocketAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

var wsWriteMu sync.Mutex

func writeWSFrame(conn net.Conn, opcode byte, payload []byte) error {
	wsWriteMu.Lock()
	defer wsWriteMu.Unlock()
	var header bytes.Buffer
	header.WriteByte(0x80 | opcode)
	maskKey := make([]byte, 4)
	if _, err := rand.Read(maskKey); err != nil {
		return err
	}
	length := len(payload)
	switch {
	case length < 126:
		header.WriteByte(0x80 | byte(length))
	case length <= 65535:
		header.WriteByte(0x80 | 126)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(length))
		header.Write(b[:])
	default:
		header.WriteByte(0x80 | 127)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(length))
		header.Write(b[:])
	}
	header.Write(maskKey)
	masked := make([]byte, length)
	for i, b := range payload {
		masked[i] = b ^ maskKey[i%4]
	}
	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	defer conn.SetWriteDeadline(time.Time{})
	if _, err := conn.Write(header.Bytes()); err != nil {
		return err
	}
	if _, err := conn.Write(masked); err != nil {
		return err
	}
	return nil
}

func readWSFrame(reader *bufio.Reader) (byte, []byte, error) {
	var message []byte
	var messageOpcode byte
	for {
		first, err := reader.ReadByte()
		if err != nil {
			return 0, nil, err
		}
		second, err := reader.ReadByte()
		if err != nil {
			return 0, nil, err
		}
		fin := first&0x80 != 0
		opcode := first & 0x0f
		masked := second&0x80 != 0
		length := uint64(second & 0x7f)
		if length == 126 {
			var b [2]byte
			if _, err := io.ReadFull(reader, b[:]); err != nil {
				return 0, nil, err
			}
			length = uint64(binary.BigEndian.Uint16(b[:]))
		} else if length == 127 {
			var b [8]byte
			if _, err := io.ReadFull(reader, b[:]); err != nil {
				return 0, nil, err
			}
			length = binary.BigEndian.Uint64(b[:])
		}
		if length > 64*1024*1024 {
			return 0, nil, errors.New("frame websocket terlalu besar")
		}
		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(reader, maskKey[:]); err != nil {
				return 0, nil, err
			}
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(reader, payload); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
		if opcode == 0x9 || opcode == 0xA || opcode == 0x8 {
			return opcode, payload, nil
		}
		if opcode != 0 {
			messageOpcode = opcode
		}
		message = append(message, payload...)
		if fin {
			return messageOpcode, message, nil
		}
	}
}

type cdpTarget struct {
	TargetID string `json:"targetId"`
	Type     string `json:"type"`
	Title    string `json:"title"`
	URL      string `json:"url"`
	Attached bool   `json:"attached"`
}

func (m *cdpManager) targets() ([]cdpTarget, error) {
	raw, err := m.call("", "Target.getTargets", nil)
	if err != nil {
		return nil, err
	}
	var decoded struct {
		TargetInfos []cdpTarget `json:"targetInfos"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, err
	}
	out := make([]cdpTarget, 0, len(decoded.TargetInfos))
	for _, target := range decoded.TargetInfos {
		if target.Type == "page" {
			out = append(out, target)
		}
	}
	return out, nil
}

func (m *cdpManager) attach(targetID string) (string, error) {
	if targetID == "" {
		targets, err := m.targets()
		if err != nil {
			return "", err
		}
		if len(targets) == 0 {
			return "", errors.New("tidak ada tab Chrome")
		}
		targetID = targets[0].TargetID
	}
	raw, err := m.call("", "Target.attachToTarget", map[string]any{
		"targetId": targetID,
		"flatten":  true,
	})
	if err != nil {
		return "", err
	}
	var decoded struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return "", err
	}
	if decoded.SessionID == "" {
		return "", errors.New("Chrome tidak memberi sessionId")
	}
	return decoded.SessionID, nil
}

func (m *cdpManager) detach(sessionID string) {
	if sessionID != "" {
		_, _ = m.call("", "Target.detachFromTarget", map[string]any{"sessionId": sessionID})
	}
}
