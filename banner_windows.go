//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procGetStdHandle   = kernel32.NewProc("GetStdHandle")
	procGetConsoleMode = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode = kernel32.NewProc("SetConsoleMode")
)

// enableANSI turns on virtual-terminal processing for the attached console and
// reports whether stdout is a console at all. Without the flag Windows prints
// the banner's escape codes as literal text.
func enableANSI() bool {
	const (
		handleStdOutput   = ^uintptr(10) // -11, the STD_OUTPUT_HANDLE pseudo-handle
		enableVirtualTerm = 0x0004
	)
	h, _, _ := procGetStdHandle.Call(handleStdOutput)
	if h == 0 || h == ^uintptr(0) {
		return false
	}
	var mode uint32
	if r, _, _ := procGetConsoleMode.Call(h, uintptr(unsafe.Pointer(&mode))); r == 0 {
		return false
	}
	procSetConsoleMode.Call(h, uintptr(mode|enableVirtualTerm))
	return true
}
