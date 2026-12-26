package service

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Секреты профиля (пароль и хеши приглашений VK) служба окну не отдаёт: в
// профилях, событиях и логах вместо них метки. Исключение — вход через аккаунт
// VK: ссылка на звонок уходит в AuthRequest.Link как есть, потому что её
// открывает WebView2 окна. То есть от вошедшего в систему пользователя, который
// проходит этот вход, хеш не скрыт. Метка в запросе означает «то же значение,
// что сохранено». В метках нет «#», «?» и пробелов — их окно отрезает от
// ссылок VK.
const (
	maskPrefix = "hidden:"
	// MaskedPassword — метка сохранённого пароля. Она одинакова для всех
	// паролей: отпечаток короткого пароля можно было бы подобрать.
	MaskedPassword = maskPrefix + "password"
)

// maskHash — метка хеша приглашения: разные хеши различимы, сам хеш (десятки
// случайных символов) по ней не восстановить.
func maskHash(h string) string {
	sum := sha256.Sum256([]byte(h))
	return fmt.Sprintf("%s%x", maskPrefix, sum[:6])
}

// IsMasked — значение является меткой секрета.
func IsMasked(s string) bool { return strings.HasPrefix(s, maskPrefix) }

// profilePublicFields — поля, которые окно видит как есть. Остальные поля, в
// том числе неизвестные, не отдаются.
var profilePublicFields = []string{"peer", "listen", "turn", "port", "fingerprint", "obfsMode"}

// RedactProfile — профиль для окна: открытые поля и метки секретов.
func RedactProfile(raw []byte) (json.RawMessage, error) {
	var in map[string]json.RawMessage
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, err
	}
	out := map[string]any{}
	for _, k := range profilePublicFields {
		if v, ok := in[k]; ok {
			out[k] = v
		}
	}
	password, hashes := profileSecrets(in)
	out["password"] = ""
	if password != "" {
		out["password"] = MaskedPassword
	}
	masked := make([]string, 0, len(hashes))
	for _, h := range hashes {
		if h != "" {
			masked = append(masked, maskHash(h))
		}
	}
	out["hashes"] = masked
	return json.Marshal(out)
}

func profileSecrets(m map[string]json.RawMessage) (password string, hashes []string) {
	_ = json.Unmarshal(m["password"], &password)
	_ = json.Unmarshal(m["hashes"], &hashes)
	return password, hashes
}

// MergeProfile — профиль next от окна поверх сохранённого stored (nil — новый
// профиль): метки заменяются сохранёнными секретами, а поля, которых окно не
// видит, остаются прежними.
func MergeProfile(stored, next []byte) (json.RawMessage, error) {
	var in map[string]json.RawMessage
	if err := json.Unmarshal(next, &in); err != nil {
		return nil, fmt.Errorf("профиль: %w", err)
	}
	if in == nil {
		return nil, fmt.Errorf("профиль: пустые данные")
	}
	old := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(stored)) > 0 {
		if err := json.Unmarshal(stored, &old); err != nil {
			return nil, fmt.Errorf("сохранённый профиль: %w", err)
		}
	}
	oldPassword, oldHashes := profileSecrets(old)
	password, hashes := profileSecrets(in)
	password, err := Unmask(password, oldPassword)
	if err != nil {
		return nil, err
	}
	if hashes, err = UnmaskHashes(hashes, oldHashes); err != nil {
		return nil, err
	}
	in["password"], _ = json.Marshal(password)
	in["hashes"], _ = json.Marshal(hashes)

	visible := map[string]bool{"password": true, "hashes": true}
	for _, k := range profilePublicFields {
		visible[k] = true
	}
	for k, v := range old {
		if _, given := in[k]; !given && !visible[k] {
			in[k] = v
		}
	}
	return json.MarshalIndent(in, "", "  ")
}

// Unmask возвращает value или, если это метка пароля, сохранённый пароль.
func Unmask(value, stored string) (string, error) {
	if !IsMasked(value) {
		return value, nil
	}
	if value != MaskedPassword || stored == "" {
		return "", fmt.Errorf("сохранённого пароля нет — введите его заново")
	}
	return stored, nil
}

// UnmaskHashes заменяет метки хешей сохранёнными хешами.
func UnmaskHashes(values, stored []string) ([]string, error) {
	known := make(map[string]string, len(stored))
	for _, h := range stored {
		known[maskHash(h)] = h
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if IsMasked(v) {
			h, ok := known[v]
			if !ok {
				return nil, fmt.Errorf("сохранённого хеша VK нет — введите ссылку заново")
			}
			v = h
		}
		out = append(out, v)
	}
	return out, nil
}

// minSecretLen — короче не вырезаем из текста: замена задела бы обычные слова.
const minSecretLen = 4

// NewRedactor вырезает перечисленные секреты из текста (логи и события для
// окна).
func NewRedactor(secrets []string) func(string) string {
	uniq := map[string]bool{}
	for _, s := range secrets {
		if len(s) >= minSecretLen {
			uniq[s] = true
		}
	}
	if len(uniq) == 0 {
		return func(s string) string { return s }
	}
	// Длинные первыми: иначе секрет, начинающийся с другого, раскрыл бы хвост.
	list := make([]string, 0, len(uniq))
	for s := range uniq {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool {
		if len(list[i]) != len(list[j]) {
			return len(list[i]) > len(list[j])
		}
		return list[i] < list[j]
	})
	pairs := make([]string, 0, 2*len(list))
	for _, s := range list {
		pairs = append(pairs, s, "***")
	}
	return strings.NewReplacer(pairs...).Replace
}
