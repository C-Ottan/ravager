//go:build windows

package main

import (
	"log"
	"os"

	"golang.org/x/sys/windows/svc"
)

// ravagerService bridges the SCM control protocol to the same serve loop the
// console build uses. Without this the exe runs but never reports SERVICE_RUNNING,
// and the SCM kills it after the start timeout with "did not respond in a timely
// fashion".
type ravagerService struct {
	serve func(stop <-chan struct{}) error
}

func (s *ravagerService) Execute(_ []string, r <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}

	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- s.serve(stop) }()

	status <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case err := <-done:
			if err != nil {
				log.Printf("RAVAGER: server exited: %v", err)
			}
			status <- svc.Status{State: svc.StopPending}
			return false, 0
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				close(stop)
				<-done
				return false, 0
			}
		}
	}
}

// runAsService runs serve under the SCM when the process was started as a
// service. It returns false when running from a console so main can take the
// normal signal-driven path.
func runAsService(serve func(stop <-chan struct{}) error) bool {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		return false
	}
	if err := svc.Run("RAVAGER", &ravagerService{serve: serve}); err != nil {
		log.Printf("RAVAGER: service run: %v", err)
		os.Exit(1)
	}
	return true
}
