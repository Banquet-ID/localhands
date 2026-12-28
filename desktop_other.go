//go:build !windows

package main

import "errors"

// Computer-use desktop hanya Windows; platform lain gagal jujur.
var errDesktopUnsupported = errors.New("computer-use desktop hanya tersedia di Windows")

func desktopScreenSize() (int, int, error)                 { return 0, 0, errDesktopUnsupported }
func desktopScreenshotPNG() ([]byte, int, int, error)      { return nil, 0, 0, errDesktopUnsupported }
func desktopListWindows() ([]desktopWindow, error)         { return nil, errDesktopUnsupported }
func desktopClick(x, y int, button string) error           { return errDesktopUnsupported }
func desktopScroll(x, y, deltaY int) error                 { return errDesktopUnsupported }
func desktopTypeText(text string) error                    { return errDesktopUnsupported }
func desktopPressKey(modifiers []string, key string) error { return errDesktopUnsupported }
