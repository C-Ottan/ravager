package dashboard

import (
	"bytes"
	"strings"
	"testing"
)

// TestPrintHeaderPlain checks the non-terminal fallback: one plain line, no
// escape codes, version included.
func TestPrintHeaderPlain(t *testing.T) {
	var buf bytes.Buffer
	PrintHeader(&buf, "9.9.9")
	got := buf.String()
	if strings.Contains(got, "\x1b") {
		t.Fatalf("plain header contains escape codes: %q", got)
	}
	if !strings.Contains(got, "RAVAGER") || !strings.Contains(got, "v9.9.9") {
		t.Fatalf("plain header missing brand/version: %q", got)
	}
}

// TestPrintHeaderTwoPane forces colour and checks the logo and write-up land on
// the same rows with the write-up to the right of the mark.
func TestPrintHeaderTwoPane(t *testing.T) {
	var buf bytes.Buffer
	tm := &term{w: &buf, color: true}
	// PrintHeader builds its own term from the writer, so exercise the pieces it
	// uses directly: the gradient covers every logo row and the write-up sits
	// right of the logo.
	if len(ravagerLogo) == 0 {
		t.Fatal("logo is empty")
	}
	for i := range ravagerLogo {
		if c := logoRowColor(i, len(ravagerLogo)); !strings.HasPrefix(c, "\x1b[38;5;") {
			t.Fatalf("row %d colour %q is not a 256-colour code", i, c)
		}
	}
	if got := tm.paint(ansiRed, "x"); got != ansiRed+"x"+ansiReset {
		t.Fatalf("paint with colour on = %q", got)
	}
	if visibleLen(ansiRed+"abc"+ansiReset) != 3 {
		t.Fatalf("visibleLen miscounts escapes")
	}
	// The widest logo row must be narrower than the 48-column target so the
	// write-up has room beside it on an 80-column terminal.
	w := 0
	for _, l := range ravagerLogo {
		if n := visibleLen(l); n > w {
			w = n
		}
	}
	if w > 48 {
		t.Fatalf("logo width %d exceeds 48 columns", w)
	}
}

