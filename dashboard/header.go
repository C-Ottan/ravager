// ── dashboard/header.go ──────────────────────────────────────
package dashboard

import (
	"fmt"
	"io"
	"strings"
)

// ravagerLogo is the panther mark downsampled to half-block cells so the animal
// reads clearly at 48 columns wide. Each row is coloured by the header gradient
// when the writer is a terminal.
var ravagerLogo = []string{
	"                      ▀▄▄  ▀▄▄▄ ▄",
	"                         ▄▀▀█▀▄▀█",
	"          ▄          ▄▀▄   ▄▀ ▄▄█",
	"       ▄▄▀██        █▀ █  ▄▄███▀███  ▄",
	"     ▄▄▀█▄ ▀▄▄█    ▄█▄ ▀▄    █▀▀█",
	"     ▀█▄  ▄▄  ▀█ ▄▀██▄      ▄█▄",
	"    ▄  ▀     ▄  ▄▄ ██▀      ███▀ ▄       ▄▄",
	"     ██      ▀▄█▀██▄   █▄▄  ▀█▀  ██   █▄█▀█ ▄▄",
	"      ▀  ▀▄   ██ ▀▀   ▀▀███▄ ▄▄█  ▄  █▀   ▀ ██",
	"          █   ▀▀        ▀██▀▀██▀ ███▄▄▄     █ ▀",
	"           ▀▄            ▄▄▄▄     ▀ ██▀      █▀",
	"     ▄█▀▀█   ▀▀   █   ▀▄▀▀▀ ▀ █▄   ▀▀   ▀ ▀  ▄▀",
	"   ▄█▀ ▄          █     ██▀█▀▀   █   ▄▀     ▀▀",
	"  ▄▀            █▀      ▄         ▀▀",
	"  █  █        ▄█ ██    ▄     ▀▄",
	"  █  █▄    ▄▄▀█████          ▄▄▀▄",
	"   █  ▀██▀▀  █ ██▀▄     ▄    ▀██▄█▄",
	"    ▀ ▄     ▄█ ▄█▀▀ ▄  ▀▄      ▀ █▀",
	"           █ █ ▀▀ ▄       ▀▀      ▄",
	"          █    ▄ ▀         ▄▀   ▄▀",
	"         ▄█                ▀▄   ▀▄▄▄▄▄",
	" ▄▄▄▄▄▄▄▄███▄▄▄ ▄▄▄▄▄  ▄▄  ▄▄█   █▄█▀██ ▄▄▄▄▄▄▄▄",
}

// logoGradient runs deep blood at the top through claw red to ember amber at
// the base, so the mark reads as one animal rather than a flat block.
var logoGradient = []string{
	"[38;5;160m",
	"[38;5;196m",
	"[38;5;202m",
	"[38;5;208m",
}

func logoRowColor(row, rows int) string {
	if rows <= 1 {
		return logoGradient[0]
	}
	i := row * (len(logoGradient) - 1) / (rows - 1)
	if i < 0 {
		i = 0
	}
	if i >= len(logoGradient) {
		i = len(logoGradient) - 1
	}
	return logoGradient[i]
}

// visibleLen counts printable runes, skipping ANSI escape sequences.
func visibleLen(s string) int {
	n := 0
	inEsc := false
	for _, r := range s {
		if inEsc {
			if r == 'm' {
				inEsc = false
			}
			continue
		}
		if r == 0x1b {
			inEsc = true
			continue
		}
		n++
	}
	return n
}

// PrintHeader draws the two-pane terminal header: the coloured logo on the
// left, the write-up on the right. When the writer is not a terminal it falls
// back to a single plain line so piped output and logs stay readable.
func PrintHeader(w io.Writer, version string) {
	t := newTerm(w)
	if !t.color {
		line := "RAVAGER - adversary-in-the-middle framework"
		if version != "" {
			line += " v" + version
		}
		fmt.Fprintln(w, line)
		return
	}

	left := make([]string, len(ravagerLogo))
	for i, l := range ravagerLogo {
		left[i] = logoRowColor(i, len(ravagerLogo)) + l + ansiReset
	}

	right := []string{
		ansiRed + ansiBold + "RAVAGER" + ansiReset,
		ansiGray + "adversary-in-the-middle framework" + ansiReset,
		"",
		ansiWhite + "reverse proxy  ·  TLS terminator" + ansiReset,
		ansiWhite + "lure gate  ·  admin console" + ansiReset,
		"",
		ansiGray + "one static binary · no runtime" + ansiReset,
	}
	if version != "" {
		right = append(right, ansiYellow+"v"+version+ansiReset)
	}

	// Centre the write-up against the logo so the two panes sit level.
	if pad := (len(left) - len(right)) / 2; pad > 0 {
		for i := 0; i < pad; i++ {
			right = append([]string{""}, right...)
		}
	}
	for len(right) < len(left) {
		right = append(right, "")
	}

	leftW := 0
	for _, l := range ravagerLogo {
		if n := visibleLen(l); n > leftW {
			leftW = n
		}
	}
	const gap = "    "
	for i := range left {
		padN := leftW - visibleLen(ravagerLogo[i])
		if padN < 0 {
			padN = 0
		}
		fmt.Fprintf(w, "  %s%s%s%s\n", left[i], strings.Repeat(" ", padN), gap, right[i])
	}
	fmt.Fprintln(w)
}

