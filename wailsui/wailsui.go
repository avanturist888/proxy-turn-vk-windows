// Package wailsui — окно Wails как реализация backend.UI.
package wailsui

import (
	"context"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// Runtime передаёт вызовы backend в Wails.
type Runtime struct{}

func (Runtime) EventsEmit(ctx context.Context, name string, data ...interface{}) {
	runtime.EventsEmit(ctx, name, data...)
}
func (Runtime) WindowShow(ctx context.Context)       { runtime.WindowShow(ctx) }
func (Runtime) WindowHide(ctx context.Context)       { runtime.WindowHide(ctx) }
func (Runtime) WindowUnminimise(ctx context.Context) { runtime.WindowUnminimise(ctx) }
func (Runtime) Quit(ctx context.Context)             { runtime.Quit(ctx) }
