//go:build windows

package backend

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"wdtt-desktop/control"
	"wg-turn-client/wdttcore/remoteconfig"
)

const remoteSecret = "remote-password-77"

// remoteHost — служба, доверяющая ключу key, с профилем alpha.
func remoteHost(t *testing.T) (*ServiceHost, ed25519.PrivateKey) {
	t.Helper()
	h := testHost(t)
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	opts := `{"remote_config_keys":["` + base64.StdEncoding.EncodeToString(pub) + `"]}`
	if err := os.WriteFile(h.cfg.Layout.OptionsFile(), []byte(opts), 0o600); err != nil {
		t.Fatal(err)
	}
	h.remote = newRemoteConfig(h.cfg.Layout)
	saveTestProfile(t, h, "alpha")
	return h, key
}

func remoteBundle(seq uint64) *remoteconfig.Bundle {
	now := time.Now()
	return &remoteconfig.Bundle{
		SchemaVersion: remoteconfig.SchemaVersion, Seq: seq, IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
		Entries: []remoteconfig.EntryConfig{
			{ID: "beta", Host: "192.0.2.20", Ports: []int{443}, Priority: 2, SecretRef: "beta-pw"},
			{ID: "alpha", Host: "192.0.2.10", Ports: []int{8443, 443}, Priority: 1, SecretRef: "alpha-pw",
				Params: map[string]string{"obfsMode": "video", "listen": "0.0.0.0:9000", "device_id": "чужой"}},
		},
		VKHashes: []string{"RemoteHash_111222333"},
	}
}

func signRemote(t *testing.T, b *remoteconfig.Bundle, key ed25519.PrivateKey) json.RawMessage {
	t.Helper()
	raw, err := remoteconfig.Sign(b, key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func applyRemote(h *ServiceHost, raw json.RawMessage) control.Response {
	return h.Handle(control.Request{Cmd: control.CmdConfigApply, Params: raw})
}

func remoteStatus(t *testing.T, h *ServiceHost) (st control.RemoteConfigStatus) {
	t.Helper()
	if err := json.Unmarshal(mustOK(t, h.Handle(control.Request{Cmd: control.CmdConfigStatus})).Data, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func sealFor(t *testing.T, h *ServiceHost, b *remoteconfig.Bundle, secrets map[string]string) {
	t.Helper()
	pub, err := base64.StdEncoding.DecodeString(remoteStatus(t, h).DevicePublicKey)
	if err != nil || len(pub) != 32 {
		t.Fatalf("ключ машины: %v", err)
	}
	if err := b.SealSecrets([32]byte(pub), secrets); err != nil {
		t.Fatal(err)
	}
}

func TestRemoteConfigApply(t *testing.T) {
	h, key := remoteHost(t)
	h.app.orch.rememberParams(ConnectParams{Profile: "alpha", CaptchaMode: "auto", Hashes: []string{"OldGlobalHash_1"}})

	b := remoteBundle(5)
	sealFor(t, h, b, map[string]string{"beta-pw": remoteSecret})
	resp := mustOK(t, applyRemote(h, signRemote(t, b, key)))

	alpha, err := loadProfile("alpha")
	if err != nil {
		t.Fatal(err)
	}
	// Локальный пароль сохранён, адрес и ссылки обновлены, а поля, которыми
	// удалённый конфиг не распоряжается, не тронуты.
	if alpha.Password != testPassword || alpha.PeerAddr != "192.0.2.10:8443" || alpha.ObfsMode != "video" ||
		!slices.Equal(alpha.Hashes, b.VKHashes) || alpha.Listen != "" || alpha.DeviceID != "" {
		t.Fatalf("alpha: %+v", alpha)
	}
	if beta, err := loadProfile("beta"); err != nil || beta.Password != remoteSecret || beta.PeerAddr != "192.0.2.20:443" {
		t.Fatalf("beta: %+v, %v", beta, err)
	}
	if last, _ := h.app.orch.LastParams(); !slices.Equal(last.Hashes, b.VKHashes) {
		t.Fatalf("ссылки прошлого подключения: %v", last.Hashes)
	}
	if s := loadFailoverSettings(); !slices.Equal(s.Entries, []string{"alpha", "beta"}) || s.Fallback {
		t.Fatalf("запасные серверы: %+v", s)
	}
	st := remoteStatus(t, h)
	if st.Seq != 5 || !st.Applied || st.Expired || st.Problem != "" || !slices.Equal(st.Entries, []string{"alpha", "beta"}) {
		t.Fatalf("состояние: %+v", st)
	}

	// Секретов нет ни в ответах, ни в тексте для лога.
	private, err := os.ReadFile(filepath.Join(h.cfg.Layout.ConfigDir(), "remote_device.key"))
	if err != nil {
		t.Fatal(err)
	}
	all := string(params(t, resp)) + string(params(t, h.Handle(control.Request{Cmd: control.CmdConfigStatus}))) +
		string(params(t, h.Handle(control.Request{Cmd: control.CmdFailover}))) + h.redact("в логе "+remoteSecret+" "+b.VKHashes[0])
	for _, secret := range []string{testPassword, remoteSecret, b.VKHashes[0], strings.TrimSpace(string(private))} {
		if strings.Contains(all, secret) {
			t.Errorf("секрет раскрыт: %s", all)
		}
	}
}

func TestRemoteConfigRejects(t *testing.T) {
	h, key := remoteHost(t)
	mustOK(t, applyRemote(h, signRemote(t, remoteBundle(5), key)))
	before, _ := os.ReadFile(profilePath("alpha"))
	if st := remoteStatus(t, h); !slices.Equal(st.Skipped, []string{"beta"}) {
		t.Fatalf("сервер без пароля не отмечен: %+v", st)
	}

	_, foreign, _ := ed25519.GenerateKey(nil)
	change := func(f func(*remoteconfig.Bundle)) *remoteconfig.Bundle {
		b := remoteBundle(9)
		f(b)
		return b
	}
	expired := change(func(b *remoteconfig.Bundle) {
		b.IssuedAt, b.ExpiresAt = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	})
	tampered := strings.Replace(string(signRemote(t, remoteBundle(9), key)), `"sig":"`, `"sig":"AAAA`, 1)
	for what, raw := range map[string]json.RawMessage{
		"чужая подпись":     signRemote(t, remoteBundle(9), foreign),
		"испорчена подпись": json.RawMessage(tampered),
		"тот же номер":      signRemote(t, remoteBundle(5), key),
		"откат":             signRemote(t, remoteBundle(4), key),
		"просрочен":         signRemote(t, expired, key),
		"имя с путём":       signRemote(t, change(func(b *remoteconfig.Bundle) { b.Entries[0].ID = `..\..\evil` }), key),
		"повтор имени":      signRemote(t, change(func(b *remoteconfig.Bundle) { b.Entries[0].ID = "ALPHA" }), key),
		"адрес":             signRemote(t, change(func(b *remoteconfig.Bundle) { b.Entries[0].Host = `x" & calc` }), key),
		"ссылка VK":         signRemote(t, change(func(b *remoteconfig.Bundle) { b.VKHashes = []string{"a b"} }), key),
		"параметр": signRemote(t, change(func(b *remoteconfig.Bundle) {
			b.Entries[1].Params = map[string]string{"turn": `x" & calc`}
		}), key),
		"не конфиг": json.RawMessage(`{}`),
	} {
		if r := applyRemote(h, raw); r.OK {
			t.Errorf("принят конфиг: %s", what)
		}
	}
	if after, _ := os.ReadFile(profilePath("alpha")); string(after) != string(before) {
		t.Error("отклонённый конфиг изменил профиль")
	}
	if st := remoteStatus(t, h); st.Seq != 5 {
		t.Errorf("отклонённый конфиг занял номер: %+v", st)
	}
	// Номер отклонённого конфига свободен: исправленный с ним же принимается.
	mustOK(t, applyRemote(h, signRemote(t, remoteBundle(9), key)))
}

func TestRemoteConfigDisabledWithoutKeys(t *testing.T) {
	h := testHost(t)
	_, key, _ := ed25519.GenerateKey(nil)
	if r := applyRemote(h, signRemote(t, remoteBundle(1), key)); r.OK {
		t.Fatal("конфиг принят без доверенного ключа")
	}
	if st := remoteStatus(t, h); st.Enabled || st.Problem == "" {
		t.Fatalf("состояние: %+v", st)
	}
}

// Сбой между приёмом конфига и записью профилей: применение доводится до конца
// при следующем запуске.
func TestRemoteConfigFinishesAfterCrash(t *testing.T) {
	h, key := remoteHost(t)
	if _, err := h.remote.store.Apply(signRemote(t, remoteBundle(3), key)); err != nil {
		t.Fatal(err)
	}
	if st := remoteStatus(t, h); st.Applied {
		t.Fatal("конфиг ещё не разложен")
	}
	h.finishRemoteConfig()
	if p, err := loadProfile("alpha"); err != nil || p.PeerAddr != "192.0.2.10:8443" || p.Password != testPassword {
		t.Fatalf("профиль: %+v, %v", p, err)
	}
	if st := remoteStatus(t, h); !st.Applied {
		t.Fatalf("состояние: %+v", st)
	}
}

// Запись сорвалась после первого профиля: об этом сказано честно, а тот же
// конфиг доводится до конца повтором или при запуске службы.
func TestRemoteConfigFinishesPartialInstall(t *testing.T) {
	for name, finish := range map[string]func(t *testing.T, h *ServiceHost, raw json.RawMessage){
		"повтор":        func(t *testing.T, h *ServiceHost, raw json.RawMessage) { mustOK(t, applyRemote(h, raw)) },
		"запуск службы": func(_ *testing.T, h *ServiceHost, _ json.RawMessage) { h.finishRemoteConfig() },
	} {
		t.Run(name, func(t *testing.T) {
			h, key := remoteHost(t)
			mustOK(t, applyRemote(h, signRemote(t, remoteBundle(2), key)))

			b := remoteBundle(3)
			b.Entries[1].Host = "192.0.2.99"
			sealFor(t, h, b, map[string]string{"beta-pw": remoteSecret})
			raw := signRemote(t, b, key)
			if err := os.Mkdir(profilePath("beta"), 0o700); err != nil { // на месте файла — папка
				t.Fatal(err)
			}
			if r := applyRemote(h, raw); r.OK || !strings.Contains(r.Error, "не полностью") {
				t.Fatalf("сбой записи: %+v", r)
			}
			if p, err := loadProfile("alpha"); err != nil || p.PeerAddr != "192.0.2.99:8443" {
				t.Fatalf("первый профиль должен быть записан: %+v, %v", p, err)
			}
			h.finishRemoteConfig() // диск ещё не починен
			if st := remoteStatus(t, h); st.Seq != 3 || st.Applied || !strings.Contains(st.Problem, "не полностью") || len(st.Entries) != 0 {
				t.Fatalf("состояние после сбоя: %+v", st)
			}
			// Другой конфиг с тем же номером — не повтор.
			other := remoteBundle(3)
			if r := applyRemote(h, signRemote(t, other, key)); r.OK {
				t.Fatal("принят другой конфиг с тем же номером")
			}

			if err := os.Remove(profilePath("beta")); err != nil {
				t.Fatal(err)
			}
			finish(t, h, raw)
			if p, err := loadProfile("beta"); err != nil || p.Password != remoteSecret {
				t.Fatalf("второй профиль: %+v, %v", p, err)
			}
			if st := remoteStatus(t, h); !st.Applied || st.Problem != "" || !slices.Equal(st.Entries, []string{"alpha", "beta"}) {
				t.Fatalf("состояние после завершения: %+v", st)
			}
			if r := applyRemote(h, raw); r.OK {
				t.Fatal("применённый конфиг принят ещё раз")
			}
		})
	}
}

// Список конфига вместе с ручными записями не помещается: конфиг отклонён, а не
// записи пользователя вытеснены. Помещается — после отзыва они на месте.
func TestRemoteConfigKeepsManualEntriesAtLimit(t *testing.T) {
	h, key := remoteHost(t)
	saveTestProfile(t, h, "manual")
	if err := saveFailoverSettings(failoverSettings{Entries: []string{"manual"}}); err != nil {
		t.Fatal(err)
	}
	bundle := func(seq uint64, n int) json.RawMessage {
		b := remoteBundle(seq)
		b.Entries = nil
		for i := range n {
			id := fmt.Sprintf("remote-%d", i)
			saveTestProfile(t, h, id) // пароль уже есть
			b.Entries = append(b.Entries, remoteconfig.EntryConfig{ID: id, Host: "192.0.2.10", Ports: []int{443}, Priority: i, SecretRef: id})
		}
		return signRemote(t, b, key)
	}
	before, err := os.ReadFile(failoverSettingsPath())
	if err != nil {
		t.Fatal(err)
	}
	if r := applyRemote(h, bundle(1, maxFailoverEntries)); r.OK || !strings.Contains(r.Error, "17") {
		t.Fatalf("переполнение: %+v", r)
	}
	if after, _ := os.ReadFile(failoverSettingsPath()); string(after) != string(before) {
		t.Fatalf("отклонённый конфиг изменил список: %s", after)
	}
	if st := remoteStatus(t, h); st.Seq != 0 {
		t.Fatalf("отклонённый конфиг занял номер: %+v", st)
	}

	mustOK(t, applyRemote(h, bundle(1, maxFailoverEntries-1)))
	if s := loadFailoverSettings(); len(s.Entries) != maxFailoverEntries || !containsName(s.Entries, "manual") {
		t.Fatalf("полный список: %+v", s)
	}
	mustOK(t, applyRemote(h, bundle(2, 1)))
	if s := loadFailoverSettings(); !slices.Equal(s.Entries, []string{"remote-0", "manual"}) {
		t.Fatalf("после отзыва: %+v", s)
	}

	// Ручная запись, которую называет и сам конфиг, места не занимает и отзыв
	// переживает.
	if err := saveFailoverSettings(failoverSettings{Entries: []string{"remote-3"}}); err != nil {
		t.Fatal(err)
	}
	mustOK(t, applyRemote(h, bundle(3, maxFailoverEntries)))
	mustOK(t, applyRemote(h, bundle(4, 1)))
	if s := loadFailoverSettings(); !slices.Equal(s.Entries, []string{"remote-0", "remote-3"}) {
		t.Fatalf("после отзыва общего имени: %+v", s)
	}
}

// Новый конфиг убирает серверы и резервный носитель, добавленные прошлым;
// заданное вручную остаётся.
func TestRemoteConfigRevokesManaged(t *testing.T) {
	h, key := remoteHost(t)
	for _, name := range []string{"beta", "gamma", "manual"} {
		saveTestProfile(t, h, name)
	}
	if err := saveFailoverSettings(failoverSettings{Entries: []string{"manual", "gamma"}}); err != nil {
		t.Fatal(err)
	}
	apply := func(seq uint64, fallback bool, ids ...string) failoverSettings {
		t.Helper()
		b := remoteBundle(seq)
		b.Entries = nil
		for i, id := range ids {
			b.Entries = append(b.Entries, remoteconfig.EntryConfig{ID: id, Host: "192.0.2.10", Ports: []int{443}, Priority: i, SecretRef: id})
		}
		if fallback {
			b.FallbackCarriers = []remoteconfig.FallbackCarrierConfig{{ID: "reserve", Type: carrierTypeOlcRTC}}
		}
		mustOK(t, applyRemote(h, signRemote(t, b, key)))
		return loadFailoverSettings()
	}
	// gamma задана и вручную, и конфигом.
	if s := apply(1, true, "alpha", "beta", "gamma"); !slices.Equal(s.Entries, []string{"alpha", "beta", "gamma", "manual"}) || !s.Fallback {
		t.Fatalf("первый конфиг: %+v", s)
	}
	if s := apply(2, false, "alpha"); !slices.Equal(s.Entries, []string{"alpha", "manual", "gamma"}) &&
		!slices.Equal(s.Entries, []string{"alpha", "gamma", "manual"}) || s.Fallback {
		t.Fatalf("отзыв: %+v", s)
	}
	// Резерв, разрешённый пользователем, конфиг не отнимает.
	s := loadFailoverSettings()
	s.Fallback = true
	if err := saveFailoverSettings(s); err != nil {
		t.Fatal(err)
	}
	apply(3, true, "alpha")
	if s := apply(4, false, "alpha"); !s.Fallback {
		t.Fatalf("ручное разрешение отнято: %+v", s)
	}
}
