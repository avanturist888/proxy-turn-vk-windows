//go:build !windows

package backend

import (
	"context"
	"errors"
)

func programFilesDir() string { return "" }

func launchHidden(string, []string) (olcrtcProcess, error) {
	return nil, errors.ErrUnsupported
}

func runHiddenCommand(context.Context, string, []string) error {
	return errors.ErrUnsupported
}
