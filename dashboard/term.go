// ── dashboard/term.go ────────────────────────────────────────
package dashboard

import (
	"fmt"
	"io"
	"os"
	"time"
)

// 256-colour ANSI so the wizard renders the same in Windows Terminal, iTerm and
// a stock xterm. Everything is dropped when the writer is not a terminal, so
// piped output and tests stay plain text.
const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiRed    = "\x1b[38;5;196m"
	ansiBlood  = "\x1b[38;5;160m"
	ansiGreen  = "\x1b[38;5;46m"
	ansiYellow = "\x1b[38;5;220m"
	ansiCyan   = "\x1b[38;5;51m"
	ansiGray   = "\x1b[38;5;245m"
	ansiWhite  = "\x1b[38;5;255m"
)

type term struct {
	w     io.Writer
	color bool
	anim  bool
}

func newTerm(w io.Writer) *term {
	tty := isTTY(w)
	plain := os.Getenv("RAVAGER_PLAIN") != "" || os.Getenv("NO_COLOR") != ""
	return &term{w: w, color: tty && !plain, anim: tty && !plain}
}

func isTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func (t *term) paint(code, s string) string {
	if !t.color {
		return s
	}
	return code + s + ansiReset
}

func (t *term) printf(format string, a ...any) { fmt.Fprintf(t.w, format, a...) }

func (t *term) sleep(d time.Duration) {
	if t.anim {
		time.Sleep(d)
	}
}

// spin runs fn behind an animated spinner while it blocks. When the output is
// not a terminal the label is printed once and fn runs inline.
func (t *term) spin(label string, fn func() error) error {
	if !t.anim {
		fmt.Fprintf(t.w, "  %s\n", label)
		return fn()
	}
	frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	done := make(chan error, 1)
	go func() { done <- fn() }()

	tick := time.NewTicker(80 * time.Millisecond)
	defer tick.Stop()
	i := 0
	for {
		select {
		case err := <-done:
			fmt.Fprint(t.w, "\r\x1b[2K")
			return err
		case <-tick.C:
			fmt.Fprintf(t.w, "\r  %s %s", t.paint(ansiCyan, frames[i%len(frames)]), t.paint(ansiGray, label))
			i++
		}
	}
}

// okLine prints a completed step: a green tick and a dim note.
func (t *term) okLine(msg string) {
	fmt.Fprintf(t.w, "  %s %s\n", t.paint(ansiGreen, "✓"), t.paint(ansiGray, msg))
}

// warnLine prints a non-fatal warning in amber.
func (t *term) warnLine(msg string) {
	fmt.Fprintf(t.w, "  %s %s\n", t.paint(ansiYellow, "!"), t.paint(ansiYellow, msg))
}

// reveal prints a line and pauses briefly so the summary lands line by line
// instead of all at once. No pause when not a terminal.
func (t *term) reveal(line string, d time.Duration) {
	fmt.Fprintln(t.w, line)
	t.sleep(d)
}
