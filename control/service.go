package control

import (
	"encoding/json"
	"errors"
	"os"
	"time"
)

// Протокол службы Windows (wdtt-svc). Служба слушает тот же канал, что и
// приложение, и понимает все его команды; команды ниже есть только у неё.
// Приложение без службы отвечает на них «неизвестная команда» — так клиент и
// отличает службу от окна.

// ServiceName — имя службы в диспетчере служб Windows.
const ServiceName = "WDTTService"

const (
	// CmdPingService — жива ли служба: ответ с Service != nil даёт только она.
	CmdPingService = "ping-service"
	// CmdUpdateStatus — состояние A/B-обновления (Response.SvcUpdate).
	CmdUpdateStatus = "update-status"
	// CmdApplyUpdate — скачать, проверить и установить обновление силами службы.
	CmdApplyUpdate = "apply-update"
	// CmdSubmitAuth — результат капчи или входа VK, полученный в окне (Auth).
	CmdSubmitAuth = "submit-auth"
	// CmdAuthInteractive — окно показало запрос Auth.ID пользователю. Отдельная
	// команда, а не поле ответа: прежняя служба приняла бы его за сам ответ.
	CmdAuthInteractive = "auth-interactive"
	// CmdEvents — события для окна после Since; ждёт новых до WaitMs.
	CmdEvents = "events"
	// CmdProfiles — профили без секретов (Data: имя → профиль).
	CmdProfiles = "profiles"
	// CmdSaveProfile — сохранить профиль Profile (Params). Замаскированные
	// секреты означают «оставить прежние».
	CmdSaveProfile = "save-profile"
	// CmdDeleteProfile — удалить профиль Profile.
	CmdDeleteProfile = "delete-profile"
	// CmdSettings — настройки туннеля: с Params — изменить; ответ в Data.
	CmdSettings = "settings"
	// CmdExclusions — домены мимо туннеля: с Params — заменить; ответ в Data.
	CmdExclusions = "exclusions"
	// CmdLogs — последние Lines строк лога службы (Data: LogTail).
	CmdLogs = "logs"
	// CmdFailover — запасные серверы и резервный носитель: с Params
	// (FailoverConfig) — изменить; ответ в Data (FailoverStatus).
	CmdFailover = "failover"
	// CmdConfigStatus — принятый подписанный конфиг (Data: RemoteConfigStatus).
	CmdConfigStatus = "config-status"
	// CmdConfigApply — проверить и применить подписанный конфиг (Params —
	// содержимое файла как есть).
	CmdConfigApply = "config-apply"
)

// Носители связи.
const (
	CarrierVK     = "vk"
	CarrierOlcRTC = "olcrtc"
)

// FailoverConfig — настройки переключения. nil — не менять.
type FailoverConfig struct {
	// Entries — запасные серверы (имена профилей) по порядку предпочтения.
	Entries *[]string `json:"entries,omitempty"`
	// Fallback — разрешить резервный носитель olcRTC, когда не работает ни
	// один сервер через VK. Где лежит его программа, решает служба.
	Fallback *bool `json:"fallback,omitempty"`
}

// FailoverStatus — ответ failover.
type FailoverStatus struct {
	Entries  []string `json:"entries"`
	Fallback bool     `json:"fallback"`
	// FallbackError — почему резервный носитель сейчас недоступен.
	FallbackError string `json:"fallbackError,omitempty"`

	// Running — подключением управляет переключатель (есть запасные серверы
	// или резервный носитель).
	Running bool   `json:"running"`
	Carrier string `json:"carrier,omitempty"` // активный носитель
	Entry   string `json:"entry,omitempty"`   // активный сервер VK
	Healthy bool   `json:"healthy"`
	Problem string `json:"problem,omitempty"`

	LastSwitch *FailoverEvent `json:"lastSwitch,omitempty"`
}

// FailoverEvent — переход между серверами или носителями.
type FailoverEvent struct {
	At     string `json:"at"` // RFC3339
	From   string `json:"from,omitempty"`
	To     string `json:"to"`
	Reason string `json:"reason,omitempty"`
}

// RemoteConfigStatus — ответ config-status и config-apply. Секретов в нём нет.
type RemoteConfigStatus struct {
	Enabled     bool     `json:"enabled"` // задан хотя бы один доверенный ключ
	TrustedKeys []string `json:"trustedKeys,omitempty"`
	// DevicePublicKey — кому шифровать секреты в конфиге для этой машины.
	DevicePublicKey string `json:"devicePublicKey,omitempty"`

	Seq       uint64   `json:"seq,omitempty"`
	IssuedAt  string   `json:"issuedAt,omitempty"`
	ExpiresAt string   `json:"expiresAt,omitempty"`
	Expired   bool     `json:"expired,omitempty"`
	Applied   bool     `json:"applied,omitempty"`
	Entries   []string `json:"entries,omitempty"`
	// Skipped — серверы без пароля: ни в конфиге, ни на этой машине его нет.
	Skipped []string `json:"skipped,omitempty"`
	Problem string   `json:"problem,omitempty"`
}

// ServiceInfo — ответ ping-service.
type ServiceInfo struct {
	PID     int    `json:"pid"`
	Version string `json:"version"`
	// Slot — версия из дерева versions, которую запустил супервизор.
	Slot string `json:"slot,omitempty"`
	// Ready — служба загрузила настройки и готова подключаться.
	Ready bool `json:"ready"`
}

// UpdateState — состояние A/B-обновления службы.
type UpdateState struct {
	Current     string   `json:"current"`
	Active      string   `json:"active"`
	Previous    string   `json:"previous,omitempty"`
	Pending     string   `json:"pending,omitempty"`
	Deadline    string   `json:"deadline,omitempty"` // RFC3339
	Quarantined []string `json:"quarantined,omitempty"`
	LastResult  string   `json:"lastResult,omitempty"`
	Busy        bool     `json:"busy,omitempty"`
}

// Виды запросов авторизации.
const (
	AuthCaptcha   = "captcha"
	AuthTurnCreds = "turn-creds"
)

// AuthRequest — служба просит окно показать пользователю капчу или вход VK.
type AuthRequest struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Капча.
	Mode         string `json:"mode,omitempty"`
	RedirectURI  string `json:"redirectUri,omitempty"`
	SessionToken string `json:"sessionToken,omitempty"`
	// Креды аккаунта VK.
	Link string `json:"link,omitempty"`
	// Quiet — фоновая проверка: окно входа не показывать.
	Quiet bool `json:"quiet,omitempty"`
}

// AuthResult — ответ окна на AuthRequest с тем же ID.
type AuthResult struct {
	ID    string   `json:"id"`
	Token string   `json:"token,omitempty"` // капча
	User  string   `json:"user,omitempty"`  // turn-creds
	Pass  string   `json:"pass,omitempty"`
	URLs  []string `json:"urls,omitempty"`
	Error string   `json:"error,omitempty"`
	// Cancelled — пользователь закрыл окно; DeadCode — VK ответил, что звонка
	// больше нет.
	Cancelled bool `json:"cancelled,omitempty"`
	DeadCode  int  `json:"deadCode,omitempty"`
}

// UIEvent — событие окна (то же, что служба отправила бы в Wails).
type UIEvent struct {
	Seq  int64             `json:"seq"`
	Name string            `json:"name"`
	Args []json.RawMessage `json:"args,omitempty"`
}

// EventBatch — ответ events.
type EventBatch struct {
	// Instance меняется при каждом запуске службы: счётчик Seq начат заново.
	Instance string        `json:"instance"`
	Next     int64         `json:"next"`
	Events   []UIEvent     `json:"events,omitempty"`
	Auth     []AuthRequest `json:"auth,omitempty"`
}

// LogTail — ответ logs.
type LogTail struct {
	File  string   `json:"file"`
	Lines []string `json:"lines"`
}

// ErrNotService — на канале отвечает приложение, а не служба.
var ErrNotService = errors.New("на канале управления отвечает приложение WDTT, а не служба")

// customPipe — имя канала задано вручную (тесты, отладка, опытный запуск).
func customPipe() bool { return os.Getenv("WDTT_PIPE") != "" }

// CallService — Call, который сначала проверяет, что канал действительно
// открыт службой (его владелец — SYSTEM). Без этого процесс без прав мог бы
// занять имя канала раньше службы и получить пароли профилей и токены VK.
// Для канала, заданного через WDTT_PIPE, владелец не проверяется.
func CallService(req Request, timeout time.Duration) (Response, error) {
	return call(PipeName(), req, timeout, dialService)
}

// PingService спрашивает службу. ErrNotRunning — канала нет, ErrNotService —
// отвечает приложение без службы.
func PingService(timeout time.Duration) (*ServiceInfo, error) {
	resp, err := CallService(Request{Cmd: CmdPingService}, timeout)
	if err != nil {
		return nil, err
	}
	if !resp.OK || resp.Service == nil {
		return nil, ErrNotService
	}
	return resp.Service, nil
}

// ServiceExpected — служба установлена и не отключена, даже если ещё не
// запустилась (отложенный автозапуск): окно не должно поднимать свой туннель
// рядом с ней.
func ServiceExpected() bool { return !customPipe() && serviceInstalled() }
