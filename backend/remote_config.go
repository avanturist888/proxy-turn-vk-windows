package backend

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"wdtt-desktop/control"
	"wdtt-desktop/service"
	"wg-turn-client/wdttcore/remoteconfig"
)

// Подписанный удалённый конфиг: адреса серверов, ссылки VK и порядок запасных
// путей меняются одним файлом, которому можно доверять независимо от того, кто
// и как его принёс. Передать файл службе может любой пользователь — решает
// подпись.
//
// Пароли сюда попадают либо зашифрованными ключом этой машины, либо остаются
// прежними, сохранёнными в профиле.

// remoteConfigKeys — встроенные доверенные ключи (base64 через запятую):
// -ldflags "-X wdtt-desktop/backend.remoteConfigKeys=...". Дополнительные
// задаёт администратор в service.json.
var remoteConfigKeys = ""

// carrierTypeOlcRTC — тип резервного носителя в конфиге.
const carrierTypeOlcRTC = "olcrtc"

type remoteConfig struct {
	dir      string
	verifier *remoteconfig.Verifier // nil — ключей нет, конфиги не принимаются
	store    *remoteconfig.Store
	keyIDs   []string
	keyErr   error

	mu         sync.Mutex // один конфиг за раз
	installErr error      // почему принятый конфиг не разложен до конца
}

// remoteApplied — remote_applied.json: какой конфиг уже разложен по профилям.
// Пишется последним: пока номера здесь нет, применение не закончено.
type remoteApplied struct {
	Seq     uint64   `json:"seq"`
	Entries []string `json:"entries,omitempty"`
	Skipped []string `json:"skipped,omitempty"`
}

func newRemoteConfig(l service.Layout) *remoteConfig {
	r := &remoteConfig{dir: l.ConfigDir()}
	opts, err := l.LoadOptions()
	if err != nil {
		r.keyErr = err
		return r
	}
	var keys []ed25519.PublicKey
	for _, s := range append(strings.Split(remoteConfigKeys, ","), opts.RemoteConfigKeys...) {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			r.keyErr = errors.New("доверенный ключ удалённого конфига задан неверно")
			return r
		}
		keys = append(keys, raw)
		r.keyIDs = append(r.keyIDs, remoteconfig.KeyID(raw))
	}
	if len(keys) == 0 {
		return r
	}
	if r.verifier, r.keyErr = remoteconfig.NewVerifier(keys...); r.keyErr == nil {
		r.store = remoteconfig.NewStore(filepath.Join(r.dir, "remote_config.json"), r.verifier)
	}
	return r
}

func (r *remoteConfig) ready() error {
	if r.keyErr != nil {
		return r.keyErr
	}
	if r.store == nil {
		return errors.New("удалённый конфиг выключен: не задан доверенный ключ")
	}
	return nil
}

func (r *remoteConfig) appliedPath() string { return filepath.Join(r.dir, "remote_applied.json") }

func (r *remoteConfig) applied() (a remoteApplied) {
	if b, err := os.ReadFile(r.appliedPath()); err == nil {
		_ = json.Unmarshal(b, &a)
	}
	return a
}

// deviceKey — ключ, которым шифруют секреты для этой машины; создаётся один
// раз и каталог службы не покидает.
func (r *remoteConfig) deviceKey() (*remoteconfig.DeviceKey, error) {
	path := filepath.Join(r.dir, "remote_device.key")
	b, err := os.ReadFile(path)
	if err == nil {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil {
			return nil, errors.New("ключ устройства повреждён")
		}
		return remoteconfig.DeviceKeyFromPrivate(raw)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := remoteconfig.NewDeviceKey()
	if err != nil {
		return nil, err
	}
	return key, control.WriteFileAtomic(path, []byte(base64.StdEncoding.EncodeToString(key.Private[:])))
}

func (r *remoteConfig) status() control.RemoteConfigStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.statusLocked()
}

func (r *remoteConfig) statusLocked() control.RemoteConfigStatus {
	st := control.RemoteConfigStatus{Enabled: r.ready() == nil, TrustedKeys: r.keyIDs}
	if err := r.ready(); err != nil {
		st.Problem = err.Error()
		return st
	}
	key, err := r.deviceKey()
	if err != nil {
		st.Problem = err.Error()
		return st
	}
	st.DevicePublicKey = base64.StdEncoding.EncodeToString(key.Public[:])
	b, expired, err := r.store.Current()
	if err != nil {
		st.Problem = err.Error()
	}
	if b == nil {
		return st
	}
	done := r.applied()
	st.Seq, st.Expired, st.Applied = b.Seq, expired, done.Seq == b.Seq
	st.IssuedAt, st.ExpiresAt = b.IssuedAt.Format(time.RFC3339), b.ExpiresAt.Format(time.RFC3339)
	if st.Applied {
		st.Entries, st.Skipped = done.Entries, done.Skipped
	} else if st.Problem == "" {
		st.Problem = errPartlyApplied(b.Seq, r.installErr).Error()
	}
	return st
}

// errPartlyApplied — конфиг seq принят, но на машине действует не весь.
func errPartlyApplied(seq uint64, cause error) error {
	if cause == nil {
		return fmt.Errorf("конфиг %d принят, но ещё не применён", seq)
	}
	return fmt.Errorf("конфиг %d принят, но применён не полностью (повторите его или перезапустите службу): %w", seq, cause)
}

// unfinished — b уже принят хранилищем, но не разложен до конца. Другой конфиг
// с тем же номером сюда не попадает: его отклонит хранилище.
func (r *remoteConfig) unfinished(b *remoteconfig.Bundle) bool {
	cur, _, err := r.store.Current()
	return err == nil && cur != nil && r.applied().Seq != cur.Seq && reflect.DeepEqual(cur, b)
}

// remotePlan — что конфиг изменит на этой машине; всё уже проверено.
type remotePlan struct {
	profiles map[string]ProfileData
	entries  []string // по порядку предпочтения
	skipped  []string
	hashes   []string
	fallback bool
}

// planRemote переводит конфиг в профили. Из записи берутся только поля,
// которые вправе менять удалённый конфиг, а результат проходит ту же проверку,
// что и профиль от окна.
func planRemote(b *remoteconfig.Bundle, key *remoteconfig.DeviceKey, stored map[string]ProfileData) (*remotePlan, error) {
	remote, _, err := b.ResolveSecrets(nil, key)
	if err != nil {
		return nil, err
	}
	if len(b.Entries) > maxFailoverEntries {
		return nil, errors.New("слишком много серверов")
	}
	plan := &remotePlan{profiles: map[string]ProfileData{}, hashes: b.VKHashes}
	entries := slices.Clone(b.Entries)
	slices.SortStableFunc(entries, func(a, b remoteconfig.EntryConfig) int { return a.Priority - b.Priority })
	seen := map[string]bool{}
	for _, e := range entries {
		if err := service.ValidProfileName(e.ID); err != nil {
			return nil, fmt.Errorf("сервер %.64q: %w", e.ID, err)
		}
		if seen[strings.ToLower(e.ID)] {
			return nil, fmt.Errorf("сервер %q указан дважды", e.ID)
		}
		seen[strings.ToLower(e.ID)] = true
		// Имена файлов в Windows не различают регистр.
		name := e.ID
		for existing := range stored {
			if strings.EqualFold(existing, name) {
				name = existing
			}
		}
		p := stored[name]
		p.PeerAddr = net.JoinHostPort(e.Host, strconv.Itoa(e.Ports[0]))
		if secret := remote[e.SecretRef]; secret != "" {
			p.Password = secret
		}
		if len(b.VKHashes) > 0 {
			p.Hashes = slices.Clone(b.VKHashes)
		}
		for param, field := range map[string]*string{
			"turn": &p.TurnHost, "port": &p.TurnPort, "fingerprint": &p.Fingerprint, "obfsMode": &p.ObfsMode,
		} {
			if v, ok := e.Params[param]; ok {
				*field = v
			}
		}
		if err := validateProfile(&p); err != nil {
			return nil, fmt.Errorf("сервер %q: %w", e.ID, err)
		}
		if p.Password == "" {
			plan.skipped = append(plan.skipped, name)
			continue
		}
		plan.entries = append(plan.entries, name)
		plan.profiles[name] = p
	}
	if len(plan.entries) == 0 {
		return nil, errors.New("ни для одного сервера нет пароля")
	}
	for _, c := range b.FallbackCarriers {
		if c.Type == carrierTypeOlcRTC {
			plan.fallback = true
		} else {
			log.Printf("[КОНФИГ] Носитель типа %.32q этой версии неизвестен", c.Type)
		}
	}
	return plan, nil
}

// applyRemoteConfig принимает подписанный конфиг. Он либо действует целиком,
// либо отклонён и ничего не изменил.
func (h *ServiceHost) applyRemoteConfig(raw []byte) control.Response {
	r := h.remote
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.ready(); err != nil {
		return h.fail(err)
	}
	// Сначала подпись, срок и содержимое: конфиг, который нельзя применить, не
	// должен занять свой номер.
	b, err := r.verifier.Verify(raw, 0)
	if err != nil {
		return h.fail(err)
	}
	h.profileMu.Lock()
	defer h.profileMu.Unlock()
	plan, err := h.planRemote(b)
	if err != nil {
		return h.fail(fmt.Errorf("конфиг отклонён: %w", err))
	}
	if !r.unfinished(b) { // прерванный конфиг принят раньше: доводим до конца
		if _, err := r.store.Apply(raw); err != nil { // здесь же — запрет отката
			return h.fail(err)
		}
	}
	if err := h.installRemote(b.Seq, plan); err != nil {
		return h.fail(errPartlyApplied(b.Seq, err))
	}
	resp := dataResponse(r.statusLocked())
	resp.Message = fmt.Sprintf("конфиг %d применён", b.Seq)
	if h.failover.IsRunning() {
		resp.Message += ", подействует со следующего подключения (wdtt reconnect)"
	}
	return resp
}

// planRemote — план для этой машины с учётом того, что на ней задано вручную.
// Вызывать под profileMu.
func (h *ServiceHost) planRemote(b *remoteconfig.Bundle) (*remotePlan, error) {
	key, err := h.remote.deviceKey()
	if err != nil {
		return nil, err
	}
	stored, err := h.app.store.ListProfiles()
	if err != nil {
		return nil, err
	}
	plan, err := planRemote(b, key, stored)
	if err != nil {
		return nil, err
	}
	// Записи пользователя молча не вытесняются: не помещаются — отказ.
	s := loadFailoverSettings()
	s.setManaged(plan.entries, plan.fallback)
	if n := len(s.Entries); n > maxFailoverEntries {
		return nil, fmt.Errorf("вместе с заданными вручную получается %d запасных серверов, а можно не больше %d — уберите лишние: wdtt failover set --entries",
			n, maxFailoverEntries)
	}
	return plan, nil
}

// installRemote раскладывает проверенный план и запоминает, чем это кончилось.
// Повтор безвреден: отметка о применении ставится последней. Вызывать под
// remote.mu и profileMu.
func (h *ServiceHost) installRemote(seq uint64, plan *remotePlan) error {
	err := h.writeRemote(seq, plan)
	if err != nil {
		err = errors.New(h.redact(err.Error()))
	}
	h.remote.installErr = err
	return err
}

func (h *ServiceHost) writeRemote(seq uint64, plan *remotePlan) error {
	for _, name := range plan.entries {
		if err := h.app.store.SaveProfile(name, plan.profiles[name]); err != nil {
			return err
		}
	}
	if len(plan.hashes) > 0 {
		if err := h.app.orch.replaceSavedHashes(plan.hashes); err != nil {
			return err
		}
	}
	h.refreshSecrets()
	s := loadFailoverSettings()
	s.setManaged(plan.entries, plan.fallback)
	if err := saveFailoverSettings(s); err != nil {
		return err
	}
	b, err := json.Marshal(remoteApplied{Seq: seq, Entries: plan.entries, Skipped: plan.skipped})
	if err != nil {
		return err
	}
	if err := control.WriteFileAtomic(h.remote.appliedPath(), b); err != nil {
		return err
	}
	log.Printf("[КОНФИГ] Применён конфиг %d: серверов %d, без пароля %d", seq, len(plan.entries), len(plan.skipped))
	return nil
}

// finishRemoteConfig доводит до конца применение, прерванное сбоем.
func (h *ServiceHost) finishRemoteConfig() {
	r := h.remote
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ready() != nil {
		return
	}
	b, _, err := r.store.Current()
	if err != nil {
		log.Printf("[КОНФИГ] %v", err)
	}
	if b == nil || r.applied().Seq == b.Seq {
		return
	}
	h.profileMu.Lock()
	defer h.profileMu.Unlock()
	plan, err := h.planRemote(b)
	if err != nil {
		r.installErr = errors.New(h.redact(err.Error()))
	} else {
		err = h.installRemote(b.Seq, plan)
	}
	if err != nil {
		log.Printf("[КОНФИГ] %v", errPartlyApplied(b.Seq, r.installErr))
	}
}
