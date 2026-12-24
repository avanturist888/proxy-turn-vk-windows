package backend

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"
)

// InstallCrashLog дублирует трейс фатальной ошибки Go (panic, fatal error)
// в <config>/wdtt/logs/crash.log. У GUI-сборки нет консоли, а Windows Error
// Reporting выход рантайма Go не ловит, поэтому без этого падение не
// оставляет никаких следов.
func InstallCrashLog() {
	dir := filepath.Join(configDir(), "logs")
	_ = os.MkdirAll(dir, 0755)
	f, err := os.OpenFile(filepath.Join(dir, "crash.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	fmt.Fprintf(f, "\n=== запуск %s, pid %d ===\n", time.Now().Format("2006-01-02 15:04:05"), os.Getpid())
	_ = debug.SetCrashOutput(f, debug.CrashOptions{})
	f.Close() // SetCrashOutput держит собственный дубликат дескриптора
}

// startupLogMaxSize — при большем размере прежний startup.log уходит в
// startup.log.old, и файл начинается заново.
const startupLogMaxSize = 256 << 10

// InstallStartupLog направляет стандартный логгер в <config>/wdtt/logs/startup.log.
// До первого подключения и после отключения лога сессии нет, а stderr
// GUI-сборки никуда не ведёт — сбои запуска и завершения терялись. На время
// сессии логгер переключается на её файл и потом возвращается сюда
// (Orchestrator.prevLogWriter).
func InstallStartupLog() {
	f, err := openStartupLog(filepath.Join(configDir(), "logs"))
	if err != nil {
		return
	}
	// Файл первым: запись в stderr у GUI-сборки завершается ошибкой.
	log.SetOutput(io.MultiWriter(f, os.Stderr))
}

func openStartupLog(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "startup.log")
	if fi, err := os.Stat(path); err == nil && fi.Size() > startupLogMaxSize {
		_ = os.Rename(path, path+".old")
	}
	return os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
}
