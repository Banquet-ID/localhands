//go:build windows

package main

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/png"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

// Implementasi computer-use desktop Windows murni syscall user32/gdi32,
// tanpa dependency baru. Semua operasi mengunci goroutine ke thread OS dan
// menyetel DPI awareness per-monitor V2 di thread itu, supaya ukuran layar,
// screenshot, daftar window, dan klik memakai piksel fisik yang sama
// (koordinat screenshot = koordinat klik). Hanya layar utama.

var (
	gdi32 = syscall.NewLazyDLL("gdi32.dll")

	procSetThreadDpiAwarenessContext = user32.NewProc("SetThreadDpiAwarenessContext")
	procGetSystemMetrics             = user32.NewProc("GetSystemMetrics")
	procGetDC                        = user32.NewProc("GetDC")
	procReleaseDC                    = user32.NewProc("ReleaseDC")
	procSetCursorPos                 = user32.NewProc("SetCursorPos")
	procSendInput                    = user32.NewProc("SendInput")
	procEnumWindows                  = user32.NewProc("EnumWindows")
	procIsWindowVisible              = user32.NewProc("IsWindowVisible")
	procGetWindowTextW               = user32.NewProc("GetWindowTextW")
	procGetWindowRect                = user32.NewProc("GetWindowRect")
	procGetForegroundWindow          = user32.NewProc("GetForegroundWindow")
	procGetWindowThreadProcessID     = user32.NewProc("GetWindowThreadProcessId")
	procOpenInputDesktop             = user32.NewProc("OpenInputDesktop")
	procCloseDesktop                 = user32.NewProc("CloseDesktop")

	procCreateCompatibleDC     = gdi32.NewProc("CreateCompatibleDC")
	procCreateCompatibleBitmap = gdi32.NewProc("CreateCompatibleBitmap")
	procSelectObject           = gdi32.NewProc("SelectObject")
	procBitBlt                 = gdi32.NewProc("BitBlt")
	procGetDIBits              = gdi32.NewProc("GetDIBits")
	procDeleteObject           = gdi32.NewProc("DeleteObject")
	procDeleteDC               = gdi32.NewProc("DeleteDC")
)

const (
	smCXScreen = 0
	smCYScreen = 1

	// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)-4.
	dpiPerMonitorAwareV2 = ^uintptr(3)

	srcCopy    = 0x00CC0020
	captureBlt = 0x40000000

	inputMouse    = 0
	inputKeyboard = 1

	mouseEventLeftDown   = 0x0002
	mouseEventLeftUp     = 0x0004
	mouseEventRightDown  = 0x0008
	mouseEventRightUp    = 0x0010
	mouseEventMiddleDown = 0x0020
	mouseEventMiddleUp   = 0x0040
	mouseEventWheel      = 0x0800

	keyEventExtendedKey = 0x0001
	keyEventKeyUp       = 0x0002
	keyEventUnicode     = 0x0004

	desktopGenericRead = 0x80000000
)

// mouseInput mirrors INPUT with a MOUSEINPUT union member (40 byte di x64).
type mouseInput struct {
	typ       uint32
	_         uint32
	dx        int32
	dy        int32
	mouseData uint32
	flags     uint32
	time      uint32
	_         uint32
	extraInfo uintptr
}

// keyInput mirrors INPUT with a KEYBDINPUT union member, dipad ke ukuran
// INPUT penuh (40 byte di x64).
type keyInput struct {
	typ       uint32
	_         uint32
	vk        uint16
	scan      uint16
	flags     uint32
	time      uint32
	_         uint32
	extraInfo uintptr
	_         [8]byte
}

// withDesktopThread mengunci thread, menyetel DPI awareness, dan memastikan
// desktop input bisa dibuka. Saat layar terkunci OpenInputDesktop gagal —
// operasi berhenti jujur, tidak ada bypass layar kunci.
func withDesktopThread(fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// Hasil diabaikan: Windows lama tanpa API ini tetap jalan dengan DPI
	// awareness proses apa adanya.
	_, _, _ = procSetThreadDpiAwarenessContext.Call(dpiPerMonitorAwareV2)
	desk, _, err := procOpenInputDesktop.Call(0, 0, desktopGenericRead)
	if desk == 0 {
		return fmt.Errorf("desktop tidak bisa dibuka (layar terkunci?): %w", err)
	}
	defer procCloseDesktop.Call(desk)
	return fn()
}

func desktopScreenSize() (int, int, error) {
	var width, height int
	err := withDesktopThread(func() error {
		w, _, _ := procGetSystemMetrics.Call(smCXScreen)
		h, _, _ := procGetSystemMetrics.Call(smCYScreen)
		width, height = int(w), int(h)
		if width <= 0 || height <= 0 {
			return errors.New("ukuran layar utama tidak terbaca")
		}
		return nil
	})
	return width, height, err
}

type bitmapInfoHeader struct {
	size          uint32
	width         int32
	height        int32
	planes        uint16
	bitCount      uint16
	compression   uint32
	sizeImage     uint32
	xPelsPerMeter int32
	yPelsPerMeter int32
	clrUsed       uint32
	clrImportant  uint32
}

func desktopScreenshotPNG() ([]byte, int, int, error) {
	var pngData []byte
	var width, height int
	err := withDesktopThread(func() error {
		w, _, _ := procGetSystemMetrics.Call(smCXScreen)
		h, _, _ := procGetSystemMetrics.Call(smCYScreen)
		width, height = int(w), int(h)
		if width <= 0 || height <= 0 {
			return errors.New("ukuran layar utama tidak terbaca")
		}
		screenDC, _, err := procGetDC.Call(0)
		if screenDC == 0 {
			return fmt.Errorf("GetDC gagal: %w", err)
		}
		defer procReleaseDC.Call(0, screenDC)
		memDC, _, err := procCreateCompatibleDC.Call(screenDC)
		if memDC == 0 {
			return fmt.Errorf("CreateCompatibleDC gagal: %w", err)
		}
		defer procDeleteDC.Call(memDC)
		bitmap, _, err := procCreateCompatibleBitmap.Call(screenDC, uintptr(width), uintptr(height))
		if bitmap == 0 {
			return fmt.Errorf("CreateCompatibleBitmap gagal: %w", err)
		}
		defer procDeleteObject.Call(bitmap)
		old, _, _ := procSelectObject.Call(memDC, bitmap)
		defer procSelectObject.Call(memDC, old)
		ok, _, err := procBitBlt.Call(memDC, 0, 0, uintptr(width), uintptr(height), screenDC, 0, 0, srcCopy|captureBlt)
		if ok == 0 {
			return fmt.Errorf("BitBlt gagal (layar terkunci/tidur?): %w", err)
		}
		header := bitmapInfoHeader{
			size:     uint32(unsafe.Sizeof(bitmapInfoHeader{})),
			width:    int32(width),
			height:   -int32(height), // top-down
			planes:   1,
			bitCount: 32,
		}
		pixels := make([]byte, width*height*4)
		lines, _, err := procGetDIBits.Call(memDC, bitmap, 0, uintptr(height),
			uintptr(unsafe.Pointer(&pixels[0])), uintptr(unsafe.Pointer(&header)), 0)
		if lines == 0 {
			return fmt.Errorf("GetDIBits gagal: %w", err)
		}
		img := image.NewRGBA(image.Rect(0, 0, width, height))
		for i := 0; i < width*height; i++ {
			b, g, r := pixels[i*4], pixels[i*4+1], pixels[i*4+2]
			img.Pix[i*4], img.Pix[i*4+1], img.Pix[i*4+2], img.Pix[i*4+3] = r, g, b, 0xFF
		}
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			return err
		}
		pngData = buf.Bytes()
		return nil
	})
	return pngData, width, height, err
}

type winRect struct {
	left, top, right, bottom int32
}

func desktopListWindows() ([]desktopWindow, error) {
	var windows []desktopWindow
	err := withDesktopThread(func() error {
		foreground, _, _ := procGetForegroundWindow.Call()
		callback := syscall.NewCallback(func(hwnd, _ uintptr) uintptr {
			if len(windows) >= 200 {
				return 0
			}
			visible, _, _ := procIsWindowVisible.Call(hwnd)
			if visible == 0 {
				return 1
			}
			titleBuf := make([]uint16, 512)
			n, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&titleBuf[0])), uintptr(len(titleBuf)))
			if n == 0 {
				return 1
			}
			title := strings.TrimSpace(syscall.UTF16ToString(titleBuf[:n]))
			if title == "" {
				return 1
			}
			var rect winRect
			ok, _, _ := procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&rect)))
			if ok == 0 {
				return 1
			}
			win := desktopWindow{
				Title:   title,
				X:       int(rect.left),
				Y:       int(rect.top),
				Width:   int(rect.right - rect.left),
				Height:  int(rect.bottom - rect.top),
				Active:  hwnd == foreground,
				Process: windowProcessName(hwnd),
			}
			if win.Width > 0 && win.Height > 0 {
				windows = append(windows, win)
			}
			return 1
		})
		procEnumWindows.Call(callback, 0)
		sort.SliceStable(windows, func(i, j int) bool {
			if windows[i].Active != windows[j].Active {
				return windows[i].Active
			}
			return windows[i].Title < windows[j].Title
		})
		return nil
	})
	return windows, err
}

func windowProcessName(hwnd uintptr) string {
	var pid uint32
	procGetWindowThreadProcessID.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == 0 {
		return ""
	}
	handle, _, _ := procOpenProcess.Call(0x1000, // PROCESS_QUERY_LIMITED_INFORMATION
		0, uintptr(pid))
	if handle == 0 {
		return ""
	}
	defer procCloseHandle.Call(handle)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	ok, _, _ := procQueryFullProcessImageNameW.Call(handle, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if ok == 0 || size == 0 {
		return ""
	}
	return filepath.Base(syscall.UTF16ToString(buf[:size]))
}

func sendMouseInputs(inputs []mouseInput) error {
	if len(inputs) == 0 {
		return nil
	}
	sent, _, err := procSendInput.Call(uintptr(len(inputs)),
		uintptr(unsafe.Pointer(&inputs[0])), unsafe.Sizeof(inputs[0]))
	if sent != uintptr(len(inputs)) {
		return fmt.Errorf("SendInput mouse gagal (%d/%d terkirim): %w", sent, len(inputs), err)
	}
	return nil
}

func sendKeyInputs(inputs []keyInput) error {
	if len(inputs) == 0 {
		return nil
	}
	sent, _, err := procSendInput.Call(uintptr(len(inputs)),
		uintptr(unsafe.Pointer(&inputs[0])), unsafe.Sizeof(inputs[0]))
	if sent != uintptr(len(inputs)) {
		return fmt.Errorf("SendInput keyboard gagal (%d/%d terkirim): %w", sent, len(inputs), err)
	}
	return nil
}

func moveCursor(x, y int) error {
	ok, _, err := procSetCursorPos.Call(uintptr(x), uintptr(y))
	if ok == 0 {
		return fmt.Errorf("SetCursorPos gagal: %w", err)
	}
	return nil
}

func desktopClick(x, y int, button string) error {
	var down, up uint32
	switch button {
	case "right":
		down, up = mouseEventRightDown, mouseEventRightUp
	case "middle":
		down, up = mouseEventMiddleDown, mouseEventMiddleUp
	default:
		down, up = mouseEventLeftDown, mouseEventLeftUp
	}
	return withDesktopThread(func() error {
		if err := moveCursor(x, y); err != nil {
			return err
		}
		return sendMouseInputs([]mouseInput{
			{typ: inputMouse, flags: down},
			{typ: inputMouse, flags: up},
		})
	})
}

func desktopScroll(x, y, deltaY int) error {
	return withDesktopThread(func() error {
		if err := moveCursor(x, y); err != nil {
			return err
		}
		return sendMouseInputs([]mouseInput{
			{typ: inputMouse, flags: mouseEventWheel, mouseData: uint32(int32(deltaY))},
		})
	})
}

func desktopTypeText(text string) error {
	var inputs []keyInput
	for _, r := range text {
		if r == '\n' {
			inputs = append(inputs,
				keyInput{typ: inputKeyboard, vk: desktopKeyVK["enter"]},
				keyInput{typ: inputKeyboard, vk: desktopKeyVK["enter"], flags: keyEventKeyUp})
			continue
		}
		if r == '\r' {
			continue
		}
		units := []uint16{uint16(r)}
		if r > 0xFFFF {
			r -= 0x10000
			units = []uint16{uint16(0xD800 + (r >> 10)), uint16(0xDC00 + (r & 0x3FF))}
		}
		for _, unit := range units {
			inputs = append(inputs,
				keyInput{typ: inputKeyboard, scan: unit, flags: keyEventUnicode},
				keyInput{typ: inputKeyboard, scan: unit, flags: keyEventUnicode | keyEventKeyUp})
		}
	}
	return withDesktopThread(func() error {
		// Kirim per batch supaya teks panjang tidak jadi satu SendInput raksasa.
		const batch = 256
		for start := 0; start < len(inputs); start += batch {
			end := start + batch
			if end > len(inputs) {
				end = len(inputs)
			}
			if err := sendKeyInputs(inputs[start:end]); err != nil {
				return err
			}
		}
		return nil
	})
}

var desktopExtendedKeys = map[string]bool{
	"left": true, "up": true, "right": true, "down": true,
	"home": true, "end": true, "pageup": true, "pagedown": true, "delete": true,
}

func desktopPressKey(modifiers []string, key string) error {
	var inputs []keyInput
	for _, modifier := range modifiers {
		inputs = append(inputs, keyInput{typ: inputKeyboard, vk: desktopModifierVK[modifier]})
	}
	flags := uint32(0)
	if desktopExtendedKeys[key] {
		flags = keyEventExtendedKey
	}
	inputs = append(inputs,
		keyInput{typ: inputKeyboard, vk: desktopKeyVK[key], flags: flags},
		keyInput{typ: inputKeyboard, vk: desktopKeyVK[key], flags: flags | keyEventKeyUp})
	for i := len(modifiers) - 1; i >= 0; i-- {
		inputs = append(inputs, keyInput{typ: inputKeyboard, vk: desktopModifierVK[modifiers[i]], flags: keyEventKeyUp})
	}
	return withDesktopThread(func() error {
		return sendKeyInputs(inputs)
	})
}
