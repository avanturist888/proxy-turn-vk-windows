//go:build windows

// wdtt-svc — служба Windows WDTT: туннель без окна и без запросов UAC.
//
// Один исполняемый файл в двух ролях. Супервизор (его запускает диспетчер
// служб) держит дочерний процесс — рабочую версию службы, перезапускает её
// после сбоя и переключает версии с автоматическим откатом. Рабочий процесс
// (--worker) владеет туннелем и отвечает на канале управления.
//
// Ключи --worker, --slot, --restore, --profile, --data-dir и --pipe — договор
// супервизора с любой версией рабочего процесса: установленный супервизор
// запускает и более новые версии.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"sync/atomic"

	"golang.org/x/sys/windows/svc"

	"wdtt-desktop/backend"
	"wdtt-desktop/control"
	"wdtt-desktop/service"
	"wdtt-desktop/updater"
)

type options struct {
	console, selfTest, worker, version bool

	dataDir, pipe, migrateFrom string

	slot, profile string
	restore       bool
}

func parseFlags(args []string, out io.Writer) (options, error) {
	var o options
	fs := flag.NewFlagSet("wdtt-svc", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.BoolVar(&o.console, "console", false, "работать в консоли, без диспетчера служб (Ctrl+C — остановить)")
	fs.BoolVar(&o.selfTest, "self-test-only", false, "проверить каталог, настройки и канал управления и выйти; туннель не поднимается")
	fs.StringVar(&o.dataDir, "data-dir", "", "каталог данных вместо %ProgramData%\\WDTT")
	fs.StringVar(&o.pipe, "pipe", "", "имя канала управления")
	fs.StringVar(&o.migrateFrom, "migrate-from", "", "перенести настройки из папки (%APPDATA%\\wdtt) и выйти")
	fs.BoolVar(&o.version, "version", false, "показать версию")
	fs.BoolVar(&o.worker, "worker", false, "рабочий процесс (запускает супервизор)")
	fs.StringVar(&o.slot, "slot", updater.BuiltinVersion, "версия рабочего процесса (задаёт супервизор)")
	fs.BoolVar(&o.restore, "restore", false, "восстановить туннель (задаёт супервизор)")
	fs.StringVar(&o.profile, "profile", "", "профиль для --restore")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("лишние аргументы: %q", fs.Args())
	}
	return o, nil
}

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	o, err := parseFlags(args, os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if o.version {
		fmt.Println(backend.AppVersion())
		return 0
	}
	layout, err := service.ResolveLayout(o.dataDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if o.pipe != "" {
		if err := os.Setenv("WDTT_PIPE", o.pipe); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	isService, err := svc.IsWindowsService()
	if err != nil {
		fmt.Fprintln(os.Stderr, "диспетчер служб:", err)
		return 1
	}

	switch {
	case o.migrateFrom != "":
		return report(migrate(layout, o.migrateFrom))
	case o.selfTest:
		return report(selfTest(layout))
	case o.worker:
		return runWorker(layout, o)
	case isService:
		return runService(layout)
	case o.console:
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		log.SetOutput(os.Stderr)
		if err := supervise(ctx, layout, &atomic.Bool{}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	fmt.Fprintln(os.Stderr, "wdtt-svc запускает диспетчер служб Windows (установка — scripts\\install-svc.ps1).\nДля пробного запуска: wdtt-svc --console --data-dir <папка> --pipe \\\\.\\pipe\\<имя>")
	return 2
}

// runService — работа под диспетчером служб.
func runService(layout service.Layout) int {
	var fast atomic.Bool
	h := &service.Handler{
		OnShutdown: func() { fast.Store(true) },
		Run: func(ctx context.Context) error {
			// Каталог готовится до лога: лог лежит в нём.
			if err := layout.Secure(); err != nil {
				return err
			}
			if f, err := service.OpenLog(layout.LogFile()); err == nil {
				defer f.Close()
				log.SetOutput(f)
			}
			return supervise(ctx, layout, &fast)
		},
	}
	if err := svc.Run(control.ServiceName, h); err != nil {
		return 1
	}
	return 0
}

// report печатает итог разовой команды одной строкой JSON.
func report(result any, err error) int {
	out := map[string]any{"ok": err == nil}
	if result != nil {
		out["result"] = result
	}
	if err != nil {
		out["error"] = err.Error()
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	if err != nil {
		return 1
	}
	return 0
}

func migrate(layout service.Layout, from string) (any, error) {
	if err := layout.Secure(); err != nil {
		return nil, err
	}
	res, err := backend.MigrateUserData(layout, from)
	return res, err
}
