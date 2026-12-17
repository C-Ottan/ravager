package main

import (
	"fmt"
	"os"
	"strings"
)

// ravagerVersion is the toolkit release shown in the startup banner and the
// dashboard footer.
const ravagerVersion = "3.2.0"

// The wordmark is the same slashed block lettering as the poster art. Colour is
// 256-colour ANSI rather than truecolor so it renders in Windows Terminal,
// iTerm, and a stock xterm without printing escape garbage.
const (
	ansiReset = "\x1b[0m"
	ansiBlood = "\x1b[38;5;160m"
	ansiClaw  = "\x1b[38;5;196m"
	ansiSteel = "\x1b[90m"
)

var ravagerWordmark = []string{
	"██████╗  █████╗ ██╗   ██╗ █████╗  ██████╗ ███████╗██████╗",
	"██╔══██╗██╔══██╗██║   ██║██╔══██╗██╔════╝ ██╔════╝██╔══██╗",
	"██████╔╝███████║██║   ██║███████║██║  ███╗█████╗  ██████╔╝",
	"██╔══██╗██╔══██║╚██╗ ██╔╝██╔══██║██║   ██║██╔══╝  ██╔══██╗",
	"██║  ██║██║  ██║ ╚████╔╝ ██║  ██║╚██████╔╝███████╗██║  ██║",
	"╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝",
}

// printBanner draws the wordmark on startup. It stays out of the way when
// stdout is not a terminal — a unit under systemd gets plain logs, not six
// lines of box drawing on every restart. RAVAGER_BANNER=1 forces it,
// RAVAGER_NO_BANNER=1 suppresses it.
func printBanner() {
	if os.Getenv("RAVAGER_NO_BANNER") != "" {
		return
	}
	if !enableANSI() && os.Getenv("RAVAGER_BANNER") == "" {
		return
	}

	var b strings.Builder
	b.WriteString("\n")
	for _, line := range ravagerWordmark {
		b.WriteString("  " + ansiBlood + line + ansiReset + "\n")
	}
	b.WriteString("  " + ansiClaw + "\\\\\\  \\\\\\  \\\\\\" + ansiReset +
		"   " + ansiSteel + "adversary-in-the-middle framework" + ansiReset + "\n")
	b.WriteString("  " + ansiSteel + "v" + ravagerVersion + ansiReset + "\n\n")
	fmt.Print(b.String())
}
