package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The installer is bash: a syntax error stops it dead before it does anything,
// and a Windows checkout can hide one because bash is not on PATH. Parse it
// with bash -n when bash is available so a broken script never ships.
func TestInstallScriptParses(t *testing.T) {
	// Prefer a real bash: on Windows "bash" on PATH is the WSL stub, which
	// fails when no distro is installed.
	bash := ""
	for _, cand := range []string{
		`C:\Program Files\Git\bin\bash.exe`,
		`C:\Program Files\Git\usr\bin\bash.exe`,
		`/bin/bash`,
		`/usr/bin/bash`,
	} {
		if _, statErr := os.Stat(cand); statErr == nil {
			bash = cand
			break
		}
	}
	if bash == "" {
		if found, lookErr := exec.LookPath("bash"); lookErr == nil {
			bash = found
		}
	}
	if bash == "" {
		t.Skip("bash not available")
	}
	script, err := filepath.Abs("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bash, "-n", script).CombinedOutput()
	if err != nil {
		t.Fatalf("install.sh does not parse: %v\n%s", err, out)
	}
}
