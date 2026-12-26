package backend

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"wdtt-desktop/control"
	"wdtt-desktop/service"
	"wg-turn-client/wdttcore/failover"
)

// Резервный носитель не через VK: программа Ghostlane-Runner, которая ведёт
// olcrtc и hev-socks5-tunnel — со своим адаптером, маршрутами, DNS и журналом
// отката. Служба запускает её от SYSTEM, поэтому берёт только из фиксированной
// папки в Program Files, куда посторонний писать не может.
const (
	olcrtcDirName = "Ghostlane-Runner"
	olcrtcAdapter = "Ghostlane-Tun"
	olcrtcCLI     = "ghostlane-cli.exe"

	olcrtcStartTimeout = 40 * time.Second
	olcrtcQuitTimeout  = 12 * time.Second
	olcrtcPoll         = 250 * time.Millisecond

	olcrtcPipePrefix = `\\.\pipe\wdtt-olcrtc-`
)

var olcrtcFiles = []string{olcrtcCLI, "olcrtc.exe", "hev.exe", "wintun.dll"}

// olcrtcProcess — запущенная программа носителя.
type olcrtcProcess interface {
	Done() <-chan struct{}
	Kill() error
}

// olcrtcDeps — где лежит программа и как с ней говорить. Функции подменяются
// в тестах: ни процессов, ни адаптеров они тогда не касаются.
type olcrtcDeps struct {
	Home string // папка с программой
	Data string // client.yaml и всё, что программа пишет

	Verify  func(home string, files ...string) error
	Launch  func(exe string, args []string) (olcrtcProcess, error)
	Run     func(ctx context.Context, exe string, args []string) error
	Request func(pipe, cmd string, timeout time.Duration) error

	AdapterPresent func() bool
	ExitProbe      func(ctx context.Context) error
	// ReleaseDNS отдаёт право менять DNS: пока туннель WDTT снят, DNS
	// управляет программа носителя.
	ReleaseDNS func()
}

// OlcRTCCarrier — резервный носитель olcRTC.
type OlcRTCCarrier struct {
	deps olcrtcDeps

	mu   sync.Mutex
	proc olcrtcProcess // nil — нами не запущен
	// broken — последний запуск не удался: торопиться сюда с VK незачем.
	broken bool
}

func newOlcRTCCarrier(deps olcrtcDeps) *OlcRTCCarrier { return &OlcRTCCarrier{deps: deps} }

// defaultOlcRTCDeps — настоящая программа; configDir — каталог службы.
func defaultOlcRTCDeps(configDir string, releaseDNS func()) olcrtcDeps {
	home := ""
	if dir := programFilesDir(); dir != "" {
		home = filepath.Join(dir, olcrtcDirName)
	}
	return olcrtcDeps{
		Home: home, Data: filepath.Join(configDir, "olcrtc"),
		Verify: service.CheckTrustedFiles, Launch: launchHidden, Run: runHiddenCommand,
		Request: func(pipe, cmd string, timeout time.Duration) error {
			resp, err := control.CallPipe(pipe, control.Request{Cmd: cmd}, timeout)
			if err == nil && !resp.OK {
				err = errors.New(resp.Error)
			}
			return err
		},
		AdapterPresent: func() bool { return adapterPresent(olcrtcAdapter) },
		ExitProbe:      newExitProbe(olcrtcAdapter),
		ReleaseDNS:     releaseDNS,
	}
}

func (*OlcRTCCarrier) Name() string  { return control.CarrierOlcRTC }
func (*OlcRTCCarrier) Priority() int { return 10 }

func (c *OlcRTCCarrier) clientConfig() string { return filepath.Join(c.deps.Data, "client.yaml") }
func (c *OlcRTCCarrier) journal() string      { return filepath.Join(c.deps.Data, "journal.json") }

// pipeFile хранит имя канала запущенной программы: его находит и следующий
// запуск службы. Имя случайное, чтобы его не заняли заранее.
func (c *OlcRTCCarrier) pipeFile() string { return filepath.Join(c.deps.Data, "pipe") }

func (c *OlcRTCCarrier) pipe() string {
	b, err := os.ReadFile(c.pipeFile())
	if name := string(b); err == nil && strings.HasPrefix(name, olcrtcPipePrefix) {
		return name
	}
	return ""
}

// newOlcRTCPipe — имя, которое никто не мог занять заранее.
func newOlcRTCPipe() string { return olcrtcPipePrefix + uuid.NewString() }

// request — команда программе носителя. Чужой канал с её именем (другой
// владелец или запрет доступа) значит то же, что его отсутствие: нашей
// программы там нет, и занявший имя не должен мешать снятию.
func (c *OlcRTCCarrier) request(pipe, cmd string, timeout time.Duration) error {
	err := c.deps.Request(pipe, cmd, timeout)
	if errors.Is(err, control.ErrNotService) || errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("%w: %w", control.ErrNotRunning, err)
	}
	return err
}

// Available — почему носитель нельзя использовать; nil — можно.
func (c *OlcRTCCarrier) Available() error {
	if c.deps.Home == "" {
		return errors.New("папка Program Files не определена")
	}
	if err := c.deps.Verify(c.deps.Home, olcrtcFiles...); err != nil {
		return fmt.Errorf("программа резервного носителя не установлена или ненадёжна: %w", err)
	}
	if _, err := os.Stat(c.clientConfig()); err != nil {
		return fmt.Errorf("нет настроек резервного носителя: %w", err)
	}
	return nil
}

// args: по умолчанию программа сама останавливает и запускает WDTT и
// переключает задачи автозапуска. Здесь этим управляет служба, поэтому
// -no-wdtt обязателен; версия, которая его не знает, просто не запустится.
func (c *OlcRTCCarrier) args(pipe, cmd string) []string {
	return []string{"-home", c.deps.Home, "-data", c.deps.Data, "-pipe", pipe, "-no-wdtt", cmd}
}

// Broken — носитель в прошлый раз не поднялся.
func (c *OlcRTCCarrier) Broken() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.broken
}

func (c *OlcRTCCarrier) setBroken(broken bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.broken = broken
}

// Start поднимает носитель и ждёт, пока через него появится интернет.
func (c *OlcRTCCarrier) Start(ctx context.Context) error {
	err := c.start(ctx)
	c.setBroken(err != nil)
	return err
}

func (c *OlcRTCCarrier) start(ctx context.Context) error {
	if err := c.Available(); err != nil {
		return err
	}
	// Остатки прошлого запуска, если служба упала вместе с ним.
	if err := c.Stop(ctx); err != nil {
		return err
	}
	if c.deps.AdapterPresent() {
		return fmt.Errorf("адаптер %s занят другой программой", olcrtcAdapter)
	}
	pipe := newOlcRTCPipe()
	if err := control.WriteFileAtomic(c.pipeFile(), []byte(pipe)); err != nil {
		return err
	}
	c.deps.ReleaseDNS()
	proc, err := c.deps.Launch(filepath.Join(c.deps.Home, olcrtcCLI), c.args(pipe, "run"))
	if err != nil {
		return fmt.Errorf("запуск резервного носителя: %w", err)
	}
	c.mu.Lock()
	c.proc = proc
	c.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, olcrtcStartTimeout)
	defer cancel()
	for {
		probeCtx, cancelProbe := context.WithTimeout(ctx, vkProbeTimeout)
		err := c.deps.ExitProbe(probeCtx)
		cancelProbe()
		if err == nil && ctx.Err() == nil {
			return nil
		}
		select {
		case <-proc.Done():
			return errors.New("программа резервного носителя завершилась (см. runner.log)")
		case <-ctx.Done():
			return fmt.Errorf("резервный носитель не дал выхода в интернет: %w", errors.Join(ctx.Err(), err))
		case <-time.After(olcrtcPoll):
		}
	}
}

// Stop просит программу отключиться и выйти: маршруты и DNS она возвращает
// сама. Если она не справилась, её процесс снимается, а откат по журналу
// выполняет отдельный запуск.
func (c *OlcRTCCarrier) Stop(ctx context.Context) error {
	c.mu.Lock()
	proc := c.proc
	c.mu.Unlock()
	pipe := c.pipe()
	if proc == nil && pipe == "" && !c.unfinished() {
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, olcrtcQuitTimeout)
	defer cancel()
	if pipe != "" {
		if err := c.request(pipe, "quit", 5*time.Second); err != nil && !errors.Is(err, control.ErrNotRunning) {
			log.Printf("[РЕЗЕРВ] Программа носителя не ответила на просьбу выйти: %v", err)
		}
	}
	if !c.waitExit(ctx, proc, pipe) {
		if proc == nil {
			return errors.New("программа резервного носителя не завершилась")
		}
		if err := proc.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return fmt.Errorf("снятие резервного носителя: %w", err)
		}
		<-proc.Done()
	}
	c.mu.Lock()
	c.proc = nil
	c.mu.Unlock()
	if c.unfinished() {
		if err := c.recover(); err != nil {
			return err
		}
	}
	for c.deps.AdapterPresent() { // адаптер исчезает не мгновенно
		select {
		case <-ctx.Done():
			return fmt.Errorf("адаптер %s не снят", olcrtcAdapter)
		case <-time.After(olcrtcPoll):
		}
	}
	return os.RemoveAll(c.pipeFile())
}

// waitExit ждёт завершения программы: своей — по процессу, доставшейся от
// прошлого запуска службы — по её каналу.
func (c *OlcRTCCarrier) waitExit(ctx context.Context, proc olcrtcProcess, pipe string) bool {
	if proc != nil {
		select {
		case <-proc.Done():
			return true
		case <-ctx.Done():
			return false
		}
	}
	for pipe != "" && !errors.Is(c.request(pipe, "status", 2*time.Second), control.ErrNotRunning) {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(olcrtcPoll):
		}
	}
	return true
}

// unfinished — журнал отката не пуст: маршруты или DNS ещё не возвращены.
func (c *OlcRTCCarrier) unfinished() bool {
	_, err := os.Stat(c.journal())
	return err == nil
}

// recover откатывает журнал отдельным запуском программы. Имя канала всегда
// новое: на нём никто не отвечает, поэтому откат она выполняет сама, а не
// передаёт тому, кто занял прежнее имя.
func (c *OlcRTCCarrier) recover() error {
	if err := c.deps.Verify(c.deps.Home, olcrtcFiles...); err != nil {
		return fmt.Errorf("откат резервного носителя: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), olcrtcQuitTimeout)
	defer cancel()
	if err := c.deps.Run(ctx, filepath.Join(c.deps.Home, olcrtcCLI), c.args(newOlcRTCPipe(), "recover")); err != nil {
		return fmt.Errorf("откат резервного носителя: %w", err)
	}
	if c.unfinished() {
		return errors.New("откат резервного носителя не завершён: журнал остался")
	}
	return nil
}

// Probe проверяет выход через работающий носитель, у остановленного — готов ли
// он к запуску.
func (c *OlcRTCCarrier) Probe(ctx context.Context) error {
	c.mu.Lock()
	running := c.proc != nil
	c.mu.Unlock()
	if !running {
		return c.Available()
	}
	return c.deps.ExitProbe(ctx)
}

// Health: программа не должна завершаться сама.
func (c *OlcRTCCarrier) Health() failover.CarrierHealth {
	c.mu.Lock()
	proc := c.proc
	c.mu.Unlock()
	if proc != nil {
		select {
		case <-proc.Done():
			return failover.CarrierHealth{Failed: true, Err: errors.New("программа резервного носителя завершилась")}
		default:
		}
	}
	return failover.CarrierHealth{}
}
