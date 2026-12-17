//go:build !windows

package main

import "os"

// enableANSI reports whether stdout is a character device, which is the cheap
// portable stand-in for "a human is watching this".
func enableANSI() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
