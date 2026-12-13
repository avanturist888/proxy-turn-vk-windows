// Package control — канал управления запущенным WDTT из консоли (wdtt.exe в
// папке cli). Приложение слушает именованный канал, консольная утилита шлёт
// одну JSON-строку запроса и читает одну JSON-строку ответа.
package control

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PipeName — имя канала; WDTT_PIPE переопределяет его (тесты, отладка).
func PipeName() string {
	if v := os.Getenv("WDTT_PIPE"); v != "" {
		return v
	}
	return `\\.\pipe\wdtt-control`
}

// Команды.
const (
	CmdStatus    = "status"
	CmdSwitch    = "switch"    // Profile: куда; пусто — на следующий профиль
	CmdReconnect = "reconnect" // переподключиться к текущему профилю
	CmdStart     = "start"     // Profile: к какому; пусто — к последнему
	CmdSelect    = "select"    // Profile: выбрать сервер для следующего подключения, не подключаясь
	CmdStop      = "stop"
	CmdShow      = "show" // показать окно
	CmdQuit      = "quit" // выйти из приложения
	// CmdRestoreDNS — вернуть DNS адаптеров, оставленный аварийно завершённым
	// процессом; приложение выполняет только при отключённом туннеле.
	CmdRestoreDNS = "restore-dns"
	// CmdUpdate — проверить или установить обновление приложения.
	CmdUpdate = "update"
)

type Request struct {
	Cmd        string `json:"cmd"`
	Profile    string `json:"profile,omitempty"`
	Prerelease bool   `json:"prerelease,omitempty"`
	CheckOnly  bool   `json:"checkOnly,omitempty"`
}

type UpdateResult struct {
	Available      bool   `json:"available"`
	CurrentVersion string `json:"currentVersion,omitempty"`
	LatestVersion  string `json:"latestVersion,omitempty"`
	Prerelease     bool   `json:"prerelease,omitempty"`
	Staged         bool   `json:"staged,omitempty"`
	Applying       bool   `json:"applying,omitempty"`
	URL            string `json:"url,omitempty"`
}

type Response struct {
	OK      bool          `json:"ok"`
	Error   string        `json:"error,omitempty"`
	Message string        `json:"message,omitempty"`
	Status  *Status       `json:"status,omitempty"`
	Update  *UpdateResult `json:"update,omitempty"`
}

// Состояния туннеля в Status.State.
const (
	StateDisconnected = "disconnected"
	StateConnecting   = "connecting"
	StateConnected    = "connected"
	StateStalled      = "stalled" // туннель поднят, но живых воркеров нет
	StateReconnecting = "reconnecting"
)

type Status struct {
	State    string        `json:"state"`
	Profile  string        `json:"profile,omitempty"`
	Peer     string        `json:"peer,omitempty"`
	Workers  int32         `json:"workers"`
	RxBytes  int64         `json:"rx"`
	TxBytes  int64         `json:"tx"`
	UpSince  string        `json:"upSince,omitempty"` // RFC3339, когда туннель поднялся
	LogFile  string        `json:"logFile,omitempty"`
	Version  string        `json:"version,omitempty"`
	PID      int           `json:"pid"`
	Profiles []ProfileInfo `json:"profiles,omitempty"`
}

type ProfileInfo struct {
	Name string `json:"name"`
	Peer string `json:"peer"`
}

// Handler обрабатывает запрос в приложении.
type Handler func(Request) Response

// Serve обслуживает соединения слушателя до его закрытия.
func Serve(l net.Listener, h Handler) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go serveConn(c, h)
	}
}

func serveConn(c net.Conn, h Handler) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	var req Request
	var resp Response
	if err := json.Unmarshal(line, &req); err != nil {
		resp = Response{Error: "неверный запрос: " + err.Error()}
	} else {
		if req.Cmd == CmdUpdate {
			_ = c.SetDeadline(time.Now().Add(6 * time.Minute))
		}
		resp = safeHandle(h, req)
	}
	b, _ := json.Marshal(resp)
	_, _ = c.Write(append(b, '\n'))
}

func safeHandle(h Handler, req Request) (resp Response) {
	defer func() {
		if r := recover(); r != nil {
			resp = Response{Error: fmt.Sprintf("внутренняя ошибка: %v", r)}
		}
	}()
	return h(req)
}

// ErrNotRunning — канала нет: приложение не запущено.
var ErrNotRunning = errors.New("приложение WDTT не запущено")

// Call отправляет запрос запущенному приложению. errors.Is(err,
// ErrNotRunning) — канала нет, приложение не запущено; другая ошибка —
// приложение есть, но не ответило как надо (зависло, занято, сбой ответа).
func Call(req Request, timeout time.Duration) (Response, error) {
	c, err := dial(PipeName(), 2*time.Second)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Response{}, fmt.Errorf("%w: %v", ErrNotRunning, err)
		}
		return Response{}, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	b, _ := json.Marshal(req)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return Response{}, err
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return Response{}, err
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return Response{}, fmt.Errorf("неверный ответ: %w", err)
	}
	return resp, nil
}

// WriteFileAtomic пишет файл через собственный временный файл в той же
// папке и rename: читатель не увидит файл, записанный наполовину, а
// одновременные записи не делят один временный файл.
func WriteFileAtomic(path string, data []byte) error {
	base := filepath.Base(path)
	f, err := os.CreateTemp(filepath.Dir(path), strings.TrimSuffix(base, filepath.Ext(base))+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// ConfigDir — %APPDATA%\wdtt, общий для приложения и консольной утилиты.
func ConfigDir() string {
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.Getenv("HOME")
	}
	return filepath.Join(base, "wdtt")
}

// PendingConnectPath — файл-просьба «подключиться при запуске»: консольная
// утилита пишет в него имя профиля (пусто — последний), запускает приложение,
// приложение при старте подключается и удаляет файл.
func PendingConnectPath() string { return filepath.Join(ConfigDir(), "pending_connect") }

// TaskName — задача планировщика, которая запускает приложение с правами
// администратора без запроса UAC (создаёт scripts/install.ps1).
const TaskName = "WDTT"
