//go:build !windows

package control

import (
	"errors"
	"net"
	"time"
)

var errUnsupported = errors.New("канал управления есть только в Windows-сборке")

func dial(string, time.Duration) (pipeConn, error) { return nil, errUnsupported }

func dialService(string, time.Duration) (pipeConn, error) { return nil, errUnsupported }

func dialOwn(string, time.Duration) (pipeConn, error) { return nil, errUnsupported }

// ListenOptions — параметры канала (см. pipe_windows.go).
type ListenOptions struct {
	Name        string
	ServiceMode bool
}

func Listen() (net.Listener, error) { return nil, errUnsupported }

func ListenWithOptions(ListenOptions) (net.Listener, error) { return nil, errUnsupported }

func serviceInstalled() bool { return false }
