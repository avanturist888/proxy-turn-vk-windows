// wdtt — консольное управление запущенным WDTT (собирается в cli\wdtt.exe).
//
// Нужна на случай, когда окно недоступно или связь пропала: переключиться на
// другой сервер, переподключиться, посмотреть лог. Работает без прав
// администратора: говорит с приложением через именованный канал, а если оно
// не запущено — запускает его задачей планировщика (см. scripts/install.ps1).
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"wdtt-desktop/control"
	"wdtt-desktop/updater"
	"wg-turn-client/core"
)

// cliVersion is set via -ldflags "-X main.cliVersion=..." during release builds.
var cliVersion = "dev"

const usage = `WDTT — управление туннелем из консоли

  wdtt                  состояние (то же, что status)
  wdtt status           подключено ли, к какому серверу, сколько воркеров
  wdtt servers          список серверов
  wdtt switch [сервер]  переключиться на другой сервер (без имени — на следующий)
  wdtt reconnect        переподключиться к текущему серверу
  wdtt start [сервер]   подключиться (запустит приложение, если оно закрыто)
  wdtt select <сервер>  выбрать сервер для следующего подключения, не подключаясь
  wdtt stop             отключить туннель
  wdtt check            проверить связь: туннель, сервер, интернет
  wdtt logs [N]         последние N строк лога сессии (по умолчанию 40)
  wdtt show             показать окно
  wdtt quit             отключить туннель и закрыть приложение
  wdtt restart          перезапустить приложение (если зависло) и подключиться
  wdtt update [--check] [--prerelease]
                        проверить или установить обновление с GitHub Releases
                        (SHA-256 проверка; без лишнего UAC, если WDTT запущен)
  wdtt update apply [--force]
                        то же через службу: новая версия должна поднять туннель
                        за 30 секунд, иначе служба вернёт прежнюю (--force —
                        повторить версию, которая уже не прошла проверку)
  wdtt update status    состояние обновления службы
  wdtt svc status       работает ли служба WDTT и какой версии
  wdtt restore-dns [--backup-only]
                        вернуть DNS адаптеров, если приложение завершилось аварийно
                        и оставило 127.0.0.1 (нужны права администратора;
                        --backup-only восстанавливает только по сохранённой копии)

  wdtt failover status  чем держится связь: сервер, носитель, последний переход
  wdtt failover set [--entries a,b | --entries none] [--fallback on|off]
                        запасные серверы по порядку и резервный носитель без VK
                        (только со службой)
  wdtt config status    какой подписанный конфиг принят
  wdtt config apply <файл>
                        проверить подпись и применить конфиг (только со службой)

Сервер можно назвать именем профиля или адресом (203.0.113.10).

Если связи нет:  wdtt check  →  wdtt switch  →  wdtt logs
`

func main() {
	args := os.Args[1:]
	cmd := "status"
	if len(args) > 0 {
		cmd = strings.ToLower(args[0])
		args = args[1:]
	}
	arg := strings.Join(args, " ")
	var code int
	switch cmd {
	case "status", "st":
		code = cmdStatus()
	case "servers", "list", "ls":
		code = cmdServers()
	case "switch", "sw":
		code = cmdConnect(control.CmdSwitch, arg)
	case "reconnect", "rc":
		code = cmdConnect(control.CmdReconnect, "")
	case "start", "connect", "up":
		code = cmdConnect(control.CmdStart, arg)
	case "select", "sel":
		code = cmdSelect(arg)
	case "stop", "down", "disconnect":
		code = cmdSimple(control.CmdStop)
	case "show":
		code = cmdSimple(control.CmdShow)
	case "check":
		code = cmdCheck()
	case "logs", "log":
		code = cmdLogs(arg)
	case "quit", "exit":
		code = cmdQuit()
	case "restart":
		code = cmdRestart(arg)
	case "update", "upd":
		code = cmdUpdate(args)
	case "svc", "service":
		code = cmdSvc(args)
	case "failover":
		code = cmdFailover(args)
	case "config":
		code = cmdConfig(args)
	case "restore-dns":
		code = cmdRestoreDNS(args)
	case "help", "-h", "--help", "/?":
		fmt.Print(usage)
	default:
		fmt.Printf("Неизвестная команда «%s».\n\n%s", cmd, usage)
		code = 2
	}
	os.Exit(code)
}

func call(req control.Request, timeout time.Duration) (control.Response, bool) {
	resp, err := control.Call(req, timeout)
	if err != nil {
		return resp, false
	}
	return resp, true
}

func cmdStatus() int {
	resp, up := call(control.Request{Cmd: control.CmdStatus}, 10*time.Second)
	if !up {
		if svcExpected() {
			fmt.Println(serviceDownHint)
			return 1
		}
		fmt.Println("Приложение WDTT не запущено (или не отвечает).")
		fmt.Println("Запустить и подключиться:  wdtt start")
		return 1
	}
	if resp.Status == nil {
		fmt.Println("Ошибка:", resp.Error)
		return 1
	}
	printStatus(resp.Status)
	if resp.Status.State != control.StateConnected {
		return 1
	}
	return 0
}

var stateRu = map[string]string{
	control.StateDisconnected: "отключено",
	control.StateConnecting:   "подключается…",
	control.StateConnected:    "подключено",
	control.StateStalled:      "туннель поднят, но живых воркеров нет",
	control.StateReconnecting: "ждёт переподключения",
}

func printStatus(st *control.Status) {
	if st == nil {
		return
	}
	fmt.Printf("Состояние: %s\n", stateRu[st.State])
	if st.Profile != "" {
		srv := st.Profile
		if st.Peer != "" && st.Peer != st.Profile {
			srv += " (" + st.Peer + ")"
		}
		fmt.Printf("Сервер:    %s\n", srv)
	}
	if st.Carrier == control.CarrierOlcRTC {
		fmt.Printf("Носитель:  %s\n", carrierRu[st.Carrier])
	} else if st.State == control.StateConnected || st.State == control.StateStalled {
		fmt.Printf("Воркеры:   %d\n", st.Workers)
		fmt.Printf("Трафик:    ↓ %s  ↑ %s\n", human(st.RxBytes), human(st.TxBytes))
	}
	if t, err := time.Parse(time.RFC3339, st.UpSince); err == nil {
		fmt.Printf("Работает:  %s (с %s)\n", time.Since(t).Round(time.Second), t.Format("02.01 15:04"))
	}
	if st.Version != "" {
		fmt.Printf("Версия:    %s\n", st.Version)
	}
}

func human(b int64) string {
	const k = 1024
	switch {
	case b >= k*k*k:
		return fmt.Sprintf("%.1f ГБ", float64(b)/(k*k*k))
	case b >= k*k:
		return fmt.Sprintf("%.1f МБ", float64(b)/(k*k))
	case b >= k:
		return fmt.Sprintf("%.1f КБ", float64(b)/k)
	}
	return fmt.Sprintf("%d Б", b)
}

// cmdServers читает профили с диска — работает и без запущенного приложения.
// Серверы службы на диске недоступны, их называет она сама.
func cmdServers() int {
	current := ""
	profiles := readProfiles()
	if resp, up := call(control.Request{Cmd: control.CmdStatus}, 5*time.Second); up && resp.Status != nil {
		current = resp.Status.Profile
		if viaService() {
			profiles = resp.Status.Profiles
			if current == "" {
				current = serviceSelected()
			}
		}
	} else if svcExpected() {
		fmt.Println(serviceDownHint)
		return 1
	}
	if current == "" {
		current = selectedProfile() // отключено или приложение закрыто
	}
	if len(profiles) == 0 {
		fmt.Println("Серверов нет: добавьте сервер в окне приложения.")
		return 1
	}
	for _, p := range profiles {
		mark := "  "
		if p.Name == current {
			mark = "* "
		}
		if p.Peer != "" && p.Peer != p.Name {
			fmt.Printf("%s%s  (%s)\n", mark, p.Name, p.Peer)
		} else {
			fmt.Printf("%s%s\n", mark, p.Name)
		}
	}
	if current != "" {
		fmt.Println("\n* — текущий")
	}
	return 0
}

func readProfiles() []control.ProfileInfo {
	dir := filepath.Join(control.ConfigDir(), "profiles")
	entries, _ := os.ReadDir(dir)
	var out []control.ProfileInfo
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		info := control.ProfileInfo{Name: strings.TrimSuffix(name, ".json")}
		if b, err := os.ReadFile(filepath.Join(dir, name)); err == nil {
			if i := strings.Index(string(b), `"peer"`); i >= 0 {
				rest := string(b[i+len(`"peer"`):])
				if q1 := strings.Index(rest, `"`); q1 >= 0 {
					if q2 := strings.Index(rest[q1+1:], `"`); q2 >= 0 {
						info.Peer = rest[q1+1 : q1+1+q2]
					}
				}
			}
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func cmdSimple(cmd string) int {
	resp, up := call(control.Request{Cmd: cmd}, 30*time.Second)
	if !up {
		fmt.Println("Приложение WDTT не запущено.")
		return 1
	}
	return report(resp)
}

func report(resp control.Response) int {
	if !resp.OK {
		fmt.Println("Ошибка:", resp.Error)
		return 1
	}
	if resp.Message != "" {
		fmt.Println(resp.Message)
	}
	return 0
}

// cmdConnect — switch / reconnect / start. Если приложение не запущено,
// запускает его с просьбой подключиться и ждёт подключения.
func cmdConnect(cmd, profile string) int {
	req := control.Request{Cmd: cmd, Profile: profile}
	var resp control.Response
	up, starting := false, serviceStarting()
	if !starting {
		resp, up = call(req, 90*time.Second)
	}
	if !up && (starting || svcExpected()) {
		if resp, up = connectWhenServiceUp(req); !up {
			fmt.Println(serviceDownHint)
			return 1
		}
	}
	if !up {
		if cmd == control.CmdReconnect {
			profile = ""
		}
		if profile != "" && !profileExists(profile) {
			fmt.Printf("Нет сервера «%s». Список: wdtt servers\n", profile)
			return 1
		}
		fmt.Println("Приложение не запущено — запускаю…")
		if err := launchApp(profile); err != nil {
			fmt.Println("Не удалось запустить:", err)
			return 1
		}
		return waitConnected(90 * time.Second)
	}
	if code := report(resp); code != 0 {
		return code
	}
	return waitConnected(90 * time.Second)
}

func profileExists(name string) bool {
	_, ok := resolveProfile(readProfiles(), name)
	return ok
}

// resolveProfile — как findProfile в приложении: имя без учёта регистра или
// адрес сервера («203.0.113.10» или «203.0.113.10:3478»).
func resolveProfile(profiles []control.ProfileInfo, name string) (string, bool) {
	for _, p := range profiles {
		if strings.EqualFold(p.Name, name) {
			return p.Name, true
		}
	}
	for _, p := range profiles {
		if p.Peer == name || strings.HasPrefix(p.Peer, name+":") {
			return p.Name, true
		}
	}
	return "", false
}

func lastConnectPath() string { return filepath.Join(control.ConfigDir(), "last_connect.json") }

// selectedProfile — профиль из last_connect.json (последнее подключение или
// wdtt select).
func selectedProfile() string {
	b, err := os.ReadFile(lastConnectPath())
	if err != nil {
		return ""
	}
	var p struct {
		Profile string `json:"profile"`
	}
	_ = json.Unmarshal(b, &p)
	return p.Profile
}

// cmdSelect выбирает сервер для следующего подключения, не подключаясь.
// Приложение запущено — выбирает оно (и показывает в окне); не запущено
// (канала нет) — выбор записывается в last_connect.json, по нему подключится
// следующий запуск. Приложение есть, но не ответило — ошибка, файл не
// трогаем: его пишет и приложение.
func cmdSelect(profile string) int {
	profile = strings.TrimSpace(profile)
	if profile == "" {
		fmt.Println("Укажите сервер: wdtt select <сервер>. Список: wdtt servers")
		return 2
	}
	resp, err := control.Call(control.Request{Cmd: control.CmdSelect, Profile: profile}, 10*time.Second)
	if err == nil {
		return report(resp)
	}
	if !errors.Is(err, control.ErrNotRunning) {
		fmt.Println("Приложение WDTT не ответило:", err)
		return 1
	}
	if svcExpected() {
		fmt.Println(serviceDownHint)
		return 1
	}
	name, ok := resolveProfile(readProfiles(), profile)
	if !ok {
		fmt.Printf("Нет сервера «%s». Список: wdtt servers\n", profile)
		return 1
	}
	if err := checkProfileFile(name); err != nil {
		fmt.Println("Профиль не подходит для подключения:", err)
		return 1
	}
	if err := writeSelection(name); err != nil {
		fmt.Println("Не удалось сохранить выбор:", err)
		return 1
	}
	fmt.Printf("Выбран сервер %s — подключится при следующем запуске (wdtt start)\n", name)
	return 0
}

// checkProfileFile — profiles/<name>.json разбирается по схеме ProfileData
// бэкенда и содержит непустой peer (иначе приложение не сможет подключиться).
func checkProfileFile(name string) error {
	b, err := os.ReadFile(filepath.Join(control.ConfigDir(), "profiles", name+".json"))
	if err != nil {
		return err
	}
	var p struct {
		Peer        string   `json:"peer"`
		Password    string   `json:"password"`
		Hashes      []string `json:"hashes"`
		Listen      string   `json:"listen,omitempty"`
		TurnHost    string   `json:"turn,omitempty"`
		TurnPort    string   `json:"port,omitempty"`
		DeviceID    string   `json:"device_id,omitempty"`
		Fingerprint string   `json:"fingerprint,omitempty"`
		ClientIDs   string   `json:"client_ids,omitempty"`
		ObfsMode    string   `json:"obfsMode,omitempty"`
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return fmt.Errorf("%s.json: %w", name, err)
	}
	if strings.TrimSpace(p.Peer) == "" {
		return fmt.Errorf("%s.json: нет адреса сервера (peer)", name)
	}
	return nil
}

// subscriptionFields — разовые данные профиля подписки в last_connect.json;
// при выборе профиля из profiles/ сбрасываются всегда, даже если подписка
// называлась так же (как SelectProfile в приложении).
var subscriptionFields = []string{"peer", "password", "listen", "turn", "port", "device_id", "profileHashes"}

// writeSelection меняет профиль в last_connect.json, сохраняя прочие
// настройки прошлого подключения. Запись атомарная.
func writeSelection(name string) error {
	path := lastConnectPath()
	var m map[string]json.RawMessage
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &m) // испорчен — пишем заново
	} else if !os.IsNotExist(err) {
		return err
	}
	if m == nil { // нет файла, испорчен или «null»
		m = map[string]json.RawMessage{}
	}
	for _, k := range subscriptionFields {
		delete(m, k)
	}
	m["profile"], _ = json.Marshal(name)
	b, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(control.ConfigDir(), 0755); err != nil {
		return err
	}
	return control.WriteFileAtomic(path, b)
}

// waitConnected печатает смену состояний, пока туннель не поднимется.
func waitConnected(timeout time.Duration) int {
	deadline := time.Now().Add(timeout)
	last := ""
	for time.Now().Before(deadline) {
		resp, up := call(control.Request{Cmd: control.CmdStatus}, 5*time.Second)
		if up && resp.Status != nil {
			st := resp.Status
			if st.State != last {
				fmt.Printf("  %s %s\n", time.Now().Format("15:04:05"), stateRu[st.State])
				last = st.State
			}
			if st.State == control.StateConnected {
				fmt.Println()
				printStatus(st)
				return 0
			}
		}
		time.Sleep(time.Second)
	}
	fmt.Println("\nНе подключилось за", timeout, "— попробуйте другой сервер (wdtt switch) или посмотрите лог (wdtt logs).")
	return 1
}

func cmdCheck() int {
	ok := true
	st, up := call(control.Request{Cmd: control.CmdStatus}, 5*time.Second)
	if !up {
		fmt.Println("✗ приложение не запущено")
		ok = false
	} else {
		mark := "✓"
		if st.Status.State != control.StateConnected {
			mark, ok = "✗", false
		}
		fmt.Printf("%s приложение: %s, воркеров %d\n", mark, stateRu[st.Status.State], st.Status.Workers)
	}
	if err := hidden("ping.exe", "-n", "2", "-w", "2000", "10.66.66.1").Run(); err != nil {
		fmt.Println("✗ сервер внутри туннеля (10.66.66.1) не отвечает")
		ok = false
	} else {
		fmt.Println("✓ сервер внутри туннеля отвечает")
	}
	cl := &http.Client{Timeout: 10 * time.Second}
	if r, err := cl.Get("https://api.ipify.org"); err != nil {
		fmt.Println("✗ интернет:", err)
		ok = false
	} else {
		b := make([]byte, 64)
		n, _ := r.Body.Read(b)
		r.Body.Close()
		fmt.Printf("✓ интернет есть, внешний адрес %s\n", strings.TrimSpace(string(b[:n])))
	}
	if !ok {
		fmt.Println("\nДальше: wdtt switch (другой сервер) или wdtt restart (если приложение зависло).")
		return 1
	}
	return 0
}

func cmdLogs(arg string) int {
	n := 40
	if v, err := strconv.Atoi(strings.TrimSpace(arg)); err == nil && v > 0 {
		n = v
	}
	if viaService() {
		return serviceLogs(n)
	}
	path := ""
	if resp, up := call(control.Request{Cmd: control.CmdStatus}, 5*time.Second); up && resp.Status != nil {
		path = resp.Status.LogFile
	}
	if path == "" {
		path = newestLog()
	}
	if path == "" {
		fmt.Println("Логов нет.")
		return 1
	}
	f, err := os.Open(path)
	if err != nil {
		fmt.Println("Не открыть лог:", err)
		return 1
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
		if len(lines) > n {
			lines = lines[1:]
		}
	}
	fmt.Println("Лог:", path)
	for _, l := range lines {
		fmt.Println(l)
	}
	return 0
}

func newestLog() string {
	dir := filepath.Join(control.ConfigDir(), "logs")
	entries, _ := os.ReadDir(dir)
	best, bestT := "", time.Time{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".log") || e.Name() == "crash.log" || e.Name() == "startup.log" {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.ModTime().After(bestT) {
			best, bestT = filepath.Join(dir, e.Name()), fi.ModTime()
		}
	}
	return best
}

// waitAppExit ждёт полного выхода приложения: канал управления закрывается в
// начале завершения, а туннель снимается после — поэтому нужен и выход
// процесса.
func waitAppExit() bool {
	deadline := time.Now().Add(appExitWait)
	for appAnswers() || len(appGUIPIDs()) > 0 {
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(appExitPoll)
	}
	return true
}

// cmdQuit просит приложение отключить туннель и закрыться и ждёт выхода.
// Служба отключает туннель и продолжает работать.
func cmdQuit() int {
	if viaService() {
		resp, err := svcCall(control.Request{Cmd: control.CmdQuit}, 40*time.Second)
		if err != nil {
			fmt.Println("Служба WDTT не ответила:", err)
			return 1
		}
		return report(resp)
	}
	resp, err := appControlCall(control.Request{Cmd: control.CmdQuit}, quitCallTimeout)
	switch {
	case err == nil:
		if code := report(resp); code != 0 {
			return code
		}
	case len(appGUIPIDs()) > 0:
		// Канал закрывается в начале завершения: приложение, возможно, ещё
		// снимает туннель.
		fmt.Println("Канал управления не ответил, жду выхода приложения…")
	case errors.Is(err, control.ErrNotRunning):
		fmt.Println("Приложение WDTT не запущено.")
		return 0
	}
	if !waitAppExit() {
		fmt.Printf("Приложение не закрылось за %s. Если оно зависло: wdtt restart\n", appExitWait)
		return 1
	}
	fmt.Println("Приложение WDTT закрыто.")
	return 0
}

// cmdRestart закрывает приложение (или снимает зависшее) и запускает заново
// с подключением.
func cmdRestart(profile string) int {
	if viaService() || svcExpected() { // процессом управляет служба
		if profile != "" {
			return cmdConnect(control.CmdSwitch, profile)
		}
		return cmdConnect(control.CmdReconnect, "")
	}
	// Ответ не важен: и при ошибке канала приложение может ещё снимать туннель,
	// поэтому до taskkill всегда даём ему закончить.
	_, _ = appControlCall(control.Request{Cmd: control.CmdQuit}, quitCallTimeout)
	if appAnswers() || len(appGUIPIDs()) > 0 {
		fmt.Println("Закрываю приложение…")
		waitAppExit()
	}
	if pids := appGUIPIDs(); len(pids) > 0 {
		fmt.Println("Приложение не закрылось — снимаю процесс (Windows спросит разрешение)…")
		args := []string{"/f"}
		for _, p := range pids {
			args = append(args, "/pid", strconv.Itoa(int(p)))
		}
		if err := restartRunAs("taskkill.exe", strings.Join(args, " ")); err != nil {
			fmt.Println("Не удалось:", err)
			return 1
		}
		time.Sleep(restartKillPause)
	}
	fmt.Println("Запускаю…")
	if err := restartLaunch(profile); err != nil {
		fmt.Println("Не удалось запустить:", err)
		return 1
	}
	return restartWaitConnected(90 * time.Second)
}

// quitCallTimeout — ответ на quit приходит после снятия туннеля, поэтому ждём
// дольше, чем приложение (до 20 с, stopTimeout в backend).
const quitCallTimeout = 25 * time.Second

// Подменяются в тестах, чтобы не трогать живое приложение и его процесс.
// appExitWait тоже больше stopTimeout: канал закрывается до снятия туннеля.
var (
	appControlCall       = control.Call
	appGUIPIDs           = guiPIDs
	appExitWait          = 30 * time.Second
	appExitPoll          = 500 * time.Millisecond
	restartRunAs         = runAs
	restartKillPause     = 3 * time.Second
	restartLaunch        = launchApp
	restartWaitConnected = waitConnected
)

// Подменяются в тестах, чтобы не трогать живые адаптеры и мьютекс приложения.
var (
	restoreStaleDNS           = core.RestoreStaleDNSBackupWithFallback
	restoreStaleDNSBackupOnly = core.RestoreStaleDNSBackup
	lockDNS                   = control.LockDNS
	updateCfg                 = updater.Config{}
	updateControlCall         = control.Call
	updateGUIExe              = guiExe
	updateGUIPIDs             = guiPIDs
)

type updateArgs struct{ checkOnly, prerelease, force, status bool }

func parseUpdateArgs(args []string) (o updateArgs, err error) {
	for i, raw := range args {
		word := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case word == "--check" || word == "-c":
			o.checkOnly = true
		case word == "--prerelease" || word == "--beta" || word == "--pre":
			o.prerelease = true
		case word == "--force":
			o.force = true
		case word == "apply" && i == 0: // то же, что без слова
		case word == "status" && i == 0:
			o.status = true
		default:
			return updateArgs{}, fmt.Errorf("неизвестный параметр update: %q (поддерживаются apply, status, --check, --prerelease, --force)", raw)
		}
	}
	return o, nil
}

// cmdUpdate проверяет или устанавливает обновление WDTT.
// Когда приложение запущено — команда идёт через канал управления (без лишнего UAC).
// Когда приложение не запущено — выполняется автономная проверка и замена файлов.
func cmdUpdate(args []string) int {
	o, err := parseUpdateArgs(args)
	if err != nil {
		fmt.Println(err)
		return 2
	}
	if viaService() {
		return cmdServiceUpdate(o)
	}
	if svcExpected() {
		fmt.Println(serviceDownHint)
		return 1
	}
	if o.status || o.force {
		fmt.Println("Доступно только со службой WDTT (wdtt svc status).")
		return 1
	}
	checkOnly, prerelease := o.checkOnly, o.prerelease

	timeout := 6 * time.Minute
	if checkOnly {
		timeout = 30 * time.Second
	}
	resp, err := updateControlCall(control.Request{
		Cmd:        control.CmdUpdate,
		CheckOnly:  checkOnly,
		Prerelease: prerelease,
	}, timeout)
	if err == nil {
		if !resp.OK {
			fmt.Println("Ошибка:", resp.Error)
			return 1
		}
		if resp.Message != "" {
			fmt.Println(resp.Message)
		}
		if checkOnly || resp.Update == nil || !resp.Update.Applying {
			return 0
		}
		return waitUpdatedApp(resp.Update.LatestVersion, 45*time.Second)
	}
	if !errors.Is(err, control.ErrNotRunning) {
		fmt.Println("Приложение WDTT запущено, но не ответило:", err)
		return 1
	}

	return cmdUpdateStandalone(checkOnly, prerelease)
}

func waitUpdatedApp(targetVersion string, timeout time.Duration) int {
	// Даём старому процессу время остановиться и запустить новый.
	time.Sleep(1500 * time.Millisecond)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := updateControlCall(control.Request{Cmd: control.CmdStatus}, 3*time.Second)
		if err == nil && resp.OK && resp.Status != nil && resp.Status.Version != "" {
			if !updater.IsNewerVersion(resp.Status.Version, targetVersion) {
				fmt.Printf("✓ Обновлено до версии %s\n", resp.Status.Version)
				return 0
			}
		}
		time.Sleep(time.Second)
	}
	fmt.Printf("Приложение не подтвердило версию %s за %s — проверьте wdtt status.\n", targetVersion, timeout)
	return 1
}

func cmdUpdateStandalone(checkOnly, prerelease bool) int {
	if !checkOnly {
		if pids := updateGUIPIDs(); len(pids) > 0 {
			fmt.Println("Обнаружен процесс wdtt.exe без ответа канала управления — сначала завершите его (wdtt restart или закрытие окна).")
			return 1
		}
	}
	exe := updateGUIExe()
	curVer := ""
	if exe != "" {
		curVer = updater.ReadExeVersion(exe)
	}
	if curVer == "" {
		curVer = cliVersion
	}

	cfg := updateCfg
	if cfg.UserAgent == "" {
		cfg.UserAgent = "WDTT-CLI/" + curVer
	}
	if cfg.StageRoot == "" && exe != "" {
		cfg.StageRoot = updater.StageRootForExe(exe)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	info, err := updater.CheckRelease(ctx, cfg, curVer, prerelease)
	if err != nil {
		fmt.Println("Не удалось проверить обновления:", err)
		return 1
	}
	if !info.Available {
		fmt.Printf("У вас актуальная версия (%s).\n", curVer)
		return 0
	}

	tag := info.Version
	if info.Prerelease {
		tag += " (pre-release)"
	}
	fmt.Printf("Доступно обновление: %s → %s\n", curVer, tag)
	if checkOnly {
		return 0
	}

	if exe == "" {
		fmt.Println("Не удалось определить путь к wdtt.exe.")
		return 1
	}
	if _, err := os.Stat(exe); err != nil {
		fmt.Printf("Не найден %s: %v\n", exe, err)
		return 1
	}
	if !updater.CanWriteDir(filepath.Dir(exe)) {
		fmt.Printf("Нет прав на запись в %s.\n", filepath.Dir(exe))
		if !updater.IsElevated() {
			fmt.Println("Запустите консоль от имени администратора или обновитесь через окно WDTT.")
		}
		return 1
	}

	lastPct := -1
	pending, err := updater.StageRelease(ctx, cfg, info, func(pct int) {
		if pct != lastPct {
			lastPct = pct
			fmt.Printf("\rЗагрузка и проверка SHA-256: %3d%%", pct)
		}
	})
	if lastPct >= 0 {
		fmt.Println()
	}
	if err != nil {
		fmt.Println("Ошибка загрузки/проверки обновления:", err)
		return 1
	}

	updater.ClearVersionBlock(cfg, info.Version)
	if _, err := updater.ApplyPending(cfg, exe, pending); err != nil {
		fmt.Println("Не удалось заменить файлы:", err)
		return 1
	}
	updater.ClearPending(cfg, pending.Version)
	fmt.Printf("✓ Обновлено до версии %s (приложение не запущено — новая версия откроется при следующем старте).\n", info.Version)
	return 0
}

// cmdRestoreDNS возвращает DNS адаптеров, оставленный аварийно завершившимся
// процессом. Право менять DNS делится с приложением через системный мьютекс:
// если приложение запущено (мьютекс занят), в ручном режиме DNS возвращает оно
// само по запросу через канал управления и только при отключённом туннеле.
// С флагом --backup-only (задача при запуске Windows и деинсталляция) откат
// идёт строго по сохранённой резервной копии, не трогая чужие 127.0.0.1-резолверы.
func cmdRestoreDNS(args []string) int {
	backupOnly := false
	switch len(args) {
	case 0:
	case 1:
		if strings.EqualFold(args[0], "--backup-only") {
			backupOnly = true
		} else {
			fmt.Printf("Неизвестный параметр restore-dns: %q (поддерживается --backup-only).\n", args[0])
			return 2
		}
	default:
		fmt.Println("Лишние параметры restore-dns (поддерживается только --backup-only).")
		return 2
	}

	unlock, err := lockDNS(0)
	switch {
	case err == nil:
		defer unlock()
	case errors.Is(err, control.ErrDNSLockBusy):
		if backupOnly {
			fmt.Println("Приложение WDTT уже запущено — восстановление по резервной копии не требуется.")
			return 0
		}
		return restoreDNSViaApp()
	default:
		fmt.Println("Не удалось проверить, запущено ли приложение WDTT — DNS не трогаю:", err)
		return 1
	}
	var restored []string
	if backupOnly {
		restored, err = restoreStaleDNSBackupOnly()
	} else {
		restored, err = restoreStaleDNS()
	}
	printRestoredDNS(restored)
	if err != nil {
		fmt.Println("Не удалось вернуть DNS:", err)
		if !windows.GetCurrentProcessToken().IsElevated() {
			fmt.Println("Нужны права администратора: запустите консоль от имени администратора.")
		}
		return 1
	}
	if len(restored) == 0 {
		fmt.Println("Подменённого DNS не найдено.")
	}
	return 0
}

func restoreDNSViaApp() int {
	resp, err := control.Call(control.Request{Cmd: control.CmdRestoreDNS}, 60*time.Second)
	if err != nil {
		fmt.Println("Приложение WDTT запущено, но канал управления недоступен — DNS не трогаю:", err)
		fmt.Println("Перезапустите приложение (wdtt restart) или закройте его и повторите.")
		return 1
	}
	if !resp.OK {
		fmt.Println("Приложение WDTT отказало:", resp.Error)
		return 1
	}
	fmt.Println("Приложение WDTT:", resp.Message)
	return 0
}

func printRestoredDNS(restored []string) {
	for _, iface := range restored {
		fmt.Printf("DNS адаптера %s возвращён.\n", iface)
	}
}

func appAnswers() bool {
	_, err := appControlCall(control.Request{Cmd: control.CmdStatus}, 2*time.Second)
	return err == nil
}

// guiExe — приложение лежит на уровень выше папки cli.
func guiExe() string {
	self, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Join(filepath.Dir(filepath.Dir(self)), "wdtt.exe")
}

// guiPIDs — процессы wdtt.exe, кроме этой утилиты (она тоже wdtt.exe).
func guiPIDs() []uint32 {
	self, _ := os.Executable()
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	var out []uint32
	for err := windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		if !strings.EqualFold(windows.UTF16ToString(pe.ExeFile[:]), "wdtt.exe") || pe.ProcessID == uint32(os.Getpid()) {
			continue
		}
		if path := processPath(pe.ProcessID); path != "" && strings.EqualFold(path, self) {
			continue // другая копия этой утилиты
		}
		out = append(out, pe.ProcessID)
	}
	return out
}

func processPath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "" // процесс с правами администратора — путь не прочитать
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// launchApp просит приложение подключиться при запуске и запускает его:
// задачей планировщика (без UAC) или, если задачи нет, через UAC.
func launchApp(profile string) error {
	_ = os.MkdirAll(control.ConfigDir(), 0755)
	if err := os.WriteFile(control.PendingConnectPath(), []byte(profile), 0600); err != nil {
		return err
	}
	if err := hidden("schtasks.exe", "/run", "/tn", control.TaskName).Run(); err == nil {
		return nil
	}
	exe := guiExe()
	if _, err := os.Stat(exe); err != nil {
		return fmt.Errorf("нет задачи планировщика %q и не найден %s — переустановите (scripts\\install.ps1)", control.TaskName, exe)
	}
	return runAs(exe, "")
}

func hidden(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return c
}

func runAs(exe, args string) error {
	if os.Getenv("WDTT_NO_ELEVATE") == "1" { // отладка: никогда не спрашивать UAC
		return fmt.Errorf("нужны права администратора (WDTT_NO_ELEVATE=1): %s %s", exe, args)
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(args)
	return windows.ShellExecute(0, verb, file, params, nil, windows.SW_HIDE)
}
