package main

import (
	"os"

	"ravager/dashboard"
)

// ravagerVersion is the toolkit release shown in the startup banner and the
// dashboard footer.
const ravagerVersion = "3.2.0"

// printBanner draws the terminal header on startup: the coloured panther mark
// on the left, the write-up on the right. It stays out of the way when stdout
// is not a terminal — a unit under systemd gets plain logs, not box drawing on
// every restart. RAVAGER_BANNER=1 forces it, RAVAGER_NO_BANNER=1 suppresses it.
func printBanner() {
	if os.Getenv("RAVAGER_NO_BANNER") != "" {
		return
	}
	if !enableANSI() && os.Getenv("RAVAGER_BANNER") == "" {
		return
	}
	dashboard.PrintHeader(os.Stdout, ravagerVersion)
}
