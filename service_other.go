//go:build !windows

package main

// runAsService is a no-op outside Windows; systemd drives the process with
// signals instead of the SCM.
func runAsService(serve func(stop <-chan struct{}) error) bool { return false }
