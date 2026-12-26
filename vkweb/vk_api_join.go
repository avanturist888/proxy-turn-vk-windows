package vkweb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"wg-turn-client/core"
)

// Вход в звонок VK через HTTP API, без WebView2: токен веб-версии VK по
// сохранённым кукам сессии, затем три запроса — messages.getCallToken,
// OK auth.anonymLogin (session_data v3 с auth_token) и
// vchat.joinConversationByLink с turn_server в ответе. Доли секунды вместо
// загрузки страницы звонка. Любая ошибка, кроме «звонок мёртв», — повод
// вызывающему пойти старым путём через окно VK.

const (
	vkAPIJoinVersion    = "5.275"
	vkWebAppID          = "6287487"
	vkDefaultOKBase     = "https://calls.okcdn.ru/"
	vkTokenTTL          = 30 * time.Minute
	vkAPIRequestTimeout = 10 * time.Second
	vkAPIRetryDelay     = 400 * time.Millisecond
	// vkAPIJoinTimeout — предел всей попытки: дальше быстрее окно VK.
	vkAPIJoinTimeout = 25 * time.Second
	vkAPIMaxBody     = 1 << 20
	okAppKey         = "CGMMEJLGDIHBABABA"
	vkBrowserUA      = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
)

// vkCookieDomains — сессия бывает на vk.ru (новый вход) или vk.com (старый);
// куки — те, что браузер отправил бы на login.<домен>.
var vkCookieDomains = []string{"vk.ru", "vk.com"}

// errNoVkCookies — сохранённой сессии VK нет: нужен вход через окно.
var errNoVkCookies = errors.New("no saved VK session")

// vkAPIError — ошибка VK/OK без секретов и свободного текста ответа сервера:
// Error() содержит только шаг и числовой код; rawMsg используется лишь внутри
// классификатора isDeadJoinError и наружу не отдаётся.
type vkAPIError struct {
	Step   string
	Code   int
	rawMsg string
}

func (e *vkAPIError) Error() string {
	if e.Code != 0 {
		return fmt.Sprintf("%s: VK error %d", e.Step, e.Code)
	}
	return fmt.Sprintf("%s: VK error", e.Step)
}

// isTokenError — токен VK протух или отозван: имеет смысл взять новый.
func isTokenError(err error) bool {
	var apiErr *vkAPIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.Code == 5 || apiErr.Code == 1114
}

// vkAPIJoiner — получатель TURN-кредов через API. Поля для подмены в тестах.
type vkAPIJoiner struct {
	client        *http.Client
	cookies       func() (map[string]string, error) // домен -> заголовок Cookie
	deviceID      func(hash string) string
	loginURL      func(domain string) string // https://login.<domain>/
	apiURL        string                     // https://api.vk.ru/
	defaultOKBase string
	now           func() time.Time
	retryDelay    time.Duration

	// tokenLock — одно обновление токена за раз; канал, чтобы ожидание
	// уважало ctx.
	tokenLock  chan struct{}
	mu         sync.Mutex
	token      string
	tokenAt    time.Time
	tokenEpoch uint64
}

func newVkAPIJoiner(cookies func() (map[string]string, error), deviceID func(string) string) *vkAPIJoiner {
	return &vkAPIJoiner{
		client:        newVkAPIHTTPClient(),
		cookies:       cookies,
		deviceID:      deviceID,
		loginURL:      func(domain string) string { return "https://login." + domain + "/" },
		apiURL:        "https://api.vk.ru/",
		defaultOKBase: vkDefaultOKBase,
		now:           time.Now,
		retryDelay:    vkAPIRetryDelay,
		tokenLock:     make(chan struct{}, 1),
	}
}

func newVkAPIHTTPClient() *http.Client {
	return &http.Client{
		Timeout: vkAPIRequestTimeout,
		// Редиректы не нужны ни одному шагу; переход на чужой хост унёс бы
		// куки или токены.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// resetToken — забыть токен (новые куки после входа, другой аккаунт) и
// увеличить версию сессии, чтобы уже запущенный со старыми куками запрос не
// записал устаревший токен обратно в общий кэш.
func (j *vkAPIJoiner) resetToken() {
	j.mu.Lock()
	j.tokenEpoch++
	j.token = ""
	j.tokenAt = time.Time{}
	j.mu.Unlock()
}

func (j *vkAPIJoiner) currentEpoch() uint64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.tokenEpoch
}

// join — TURN-креды звонка hash. *core.CallUnavailableError — VK прямо
// ответил, что звонок не найден или завершён; остальные ошибки — повод
// перейти к окну VK.
func (j *vkAPIJoiner) join(ctx context.Context, hash string) (creds turnCredsPayload, err error) {
	clean := cleanVkHash(hash)
	if clean == "" {
		return creds, fmt.Errorf("empty VK call hash")
	}
	defer func() {
		if err != nil {
			err = scrubVkError(err, clean)
		}
	}()
	if err := ctx.Err(); err != nil {
		return creds, err
	}
	ctx, cancel := context.WithTimeout(ctx, vkAPIJoinTimeout)
	defer cancel()

	epoch := j.currentEpoch()
	cookies, err := j.cookies()
	if err != nil {
		return creds, err
	}
	if len(cookies) == 0 {
		return creds, errNoVkCookies
	}

	token, err := j.webToken(ctx, cookies, "", epoch)
	if err != nil {
		return creds, err
	}
	callToken, endpoint, err := j.callToken(ctx, token)
	if isTokenError(err) {
		// Токен протух — один раз берём новый.
		if token, err = j.webToken(ctx, cookies, token, epoch); err != nil {
			return creds, err
		}
		callToken, endpoint, err = j.callToken(ctx, token)
	}
	if err != nil {
		return creds, err
	}

	sessionData, _ := json.Marshal(map[string]interface{}{
		"version":        3,
		"device_id":      j.deviceID(clean),
		"client_version": 1.1,
		"client_type":    "SDK_JS",
		"auth_token":     callToken,
	})
	login, err := j.post(ctx, endpoint, url.Values{
		"session_data":    {string(sessionData)},
		"method":          {"auth.anonymLogin"},
		"format":          {"JSON"},
		"application_key": {okAppKey},
	}, nil)
	if err != nil {
		return creds, fmt.Errorf("anonymLogin: %w", err)
	}
	if apiErr := vkResponseError("anonymLogin", login); apiErr != nil {
		return creds, apiErr
	}
	sessionKey, _ := login["session_key"].(string)
	if sessionKey == "" {
		return creds, fmt.Errorf("anonymLogin: no session_key")
	}

	joined, err := j.post(ctx, endpoint, url.Values{
		"joinLink":        {clean},
		"isVideo":         {"false"},
		"protocolVersion": {"5"},
		"capabilities":    {"2F7F"},
		"method":          {"vchat.joinConversationByLink"},
		"format":          {"JSON"},
		"application_key": {okAppKey},
		"session_key":     {sessionKey},
	}, nil)
	if err != nil {
		return creds, fmt.Errorf("join: %w", err)
	}
	if apiErr := vkResponseError("join", joined); apiErr != nil {
		if isDeadJoinError(apiErr) {
			return creds, &core.CallUnavailableError{Code: apiErr.Code, Message: "call unavailable"}
		}
		return creds, apiErr
	}
	creds, ok := parseVkTurnServer(joined["turn_server"])
	if !ok {
		return creds, fmt.Errorf("join: no valid turn_server")
	}
	return creds, nil
}

// webToken — токен веб-версии VK (так его получает сам vk.com: POST на
// login.<домен>/?act=web_token с куками сессии). Кэш на vkTokenTTL; stale —
// токен, который VK только что отверг: его не возвращаем, а если другой
// поток уже взял новый — отдаём тот. epoch — версия сессии на момент чтения
// cookies: после resetToken() устаревший ответ в кэш не записывается.
func (j *vkAPIJoiner) webToken(ctx context.Context, cookies map[string]string, stale string, epoch uint64) (string, error) {
	j.mu.Lock()
	if j.token != "" && j.token != stale && j.now().Sub(j.tokenAt) < vkTokenTTL {
		t := j.token
		j.mu.Unlock()
		return t, nil
	}
	j.mu.Unlock()

	select {
	case j.tokenLock <- struct{}{}:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	defer func() { <-j.tokenLock }()

	// Пока ждали, другой поток мог обновить токен.
	j.mu.Lock()
	if j.token != "" && j.token != stale && j.now().Sub(j.tokenAt) < vkTokenTTL {
		t := j.token
		j.mu.Unlock()
		return t, nil
	}
	if j.tokenEpoch == epoch {
		j.token = ""
	}
	j.mu.Unlock()

	var reasons []string
	for _, domain := range vkCookieDomains {
		cookie := cookies[domain]
		if cookie == "" {
			continue
		}
		resp, err := j.post(ctx, j.loginURL(domain)+"?act=web_token", url.Values{
			"version":      {"1"},
			"app_id":       {vkWebAppID},
			"access_token": {""},
		}, map[string]string{
			"Cookie":  cookie,
			"Origin":  "https://" + domain,
			"Referer": "https://" + domain + "/",
		})
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			reasons = append(reasons, domain+": "+err.Error())
			continue
		}
		data, _ := resp["data"].(map[string]interface{})
		token, _ := data["access_token"].(string)
		if token != "" {
			j.mu.Lock()
			if j.tokenEpoch == epoch {
				j.token = token
				j.tokenAt = j.now()
			}
			j.mu.Unlock()
			return token, nil
		}
		reasons = append(reasons, domain+": "+vkWebTokenFailureKind(resp))
	}
	if len(reasons) == 0 {
		return "", errNoVkCookies
	}
	return "", fmt.Errorf("web_token: %s", strings.Join(reasons, "; "))
}

// vkWebTokenFailureKind — фиксированная метка отказа web_token без цитирования
// произвольного текста ответа сервера (type/error_info).
func vkWebTokenFailureKind(resp map[string]interface{}) string {
	switch strings.ToLower(strings.TrimSpace(fmt.Sprint(resp["type"]))) {
	case "error":
		return "no access_token (error)"
	case "fail":
		return "no access_token (fail)"
	case "captcha":
		return "no access_token (captcha)"
	case "redirect":
		return "no access_token (redirect)"
	case "okay":
		return "no access_token (empty)"
	default:
		return "no access_token"
	}
}

// callToken — messages.getCallToken: токен звонков и адрес API OK.
func (j *vkAPIJoiner) callToken(ctx context.Context, token string) (callToken, endpoint string, err error) {
	resp, err := j.post(ctx, j.apiURL+"method/messages.getCallToken?v="+vkAPIJoinVersion,
		url.Values{"access_token": {token}}, nil)
	if err != nil {
		return "", "", fmt.Errorf("getCallToken: %w", err)
	}
	if apiErr := vkResponseError("getCallToken", resp); apiErr != nil {
		return "", "", apiErr
	}
	r, _ := resp["response"].(map[string]interface{})
	callToken, _ = r["token"].(string)
	if callToken == "" {
		return "", "", fmt.Errorf("getCallToken: no token")
	}
	base, _ := r["api_base_url"].(string)
	return callToken, okEndpoint(base, j.defaultOKBase), nil
}

// vkTransientError — временный транспортный или шлюзовой сбой HTTP-шага
// (таймаут, DNS, обрыв соединения, 502/503/504), который безопасно повторить
// один раз в пределах общего бюджета vkAPIJoinTimeout.
type vkTransientError struct {
	msg string
}

func (e *vkTransientError) Error() string { return e.msg }

func isRetryableVkTransportError(err error) bool {
	var te *vkTransientError
	return errors.As(err, &te)
}

// post — POST формы с ответом JSON и одним повтором при временном
// транспортном сбое (таймаут, обрыв keep-alive, DNS, HTTP 502/503/504).
// Тело ограничено vkAPIMaxBody.
func (j *vkAPIJoiner) post(ctx context.Context, endpoint string, form url.Values, headers map[string]string) (map[string]interface{}, error) {
	out, err := j.postOnce(ctx, endpoint, form, headers)
	if err == nil || !isRetryableVkTransportError(err) || ctx.Err() != nil {
		return out, err
	}
	if j.retryDelay > 0 {
		timer := time.NewTimer(j.retryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return j.postOnce(ctx, endpoint, form, headers)
}

func (j *vkAPIJoiner) postOnce(ctx context.Context, endpoint string, form url.Values, headers map[string]string) (map[string]interface{}, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json, */*")
	req.Header.Set("User-Agent", vkBrowserUA)
	req.Header.Set("Origin", "https://vk.ru")
	req.Header.Set("Referer", "https://vk.ru/")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := j.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, classifyHTTPTransportError(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, vkAPIMaxBody))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &vkTransientError{msg: "read failed"}
	}
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
		if resp.StatusCode == http.StatusBadGateway ||
			resp.StatusCode == http.StatusServiceUnavailable ||
			resp.StatusCode == http.StatusGatewayTimeout {
			return nil, &vkTransientError{msg: msg}
		}
		return nil, errors.New(msg)
	}
	var out map[string]interface{}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("not JSON (%d bytes)", len(body))
	}
	return out, nil
}

// classifyHTTPTransportError сводит транспортную ошибку к короткой причине
// без URL и произвольных строк ответа.
func classifyHTTPTransportError(err error) error {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return &vkTransientError{msg: "request timeout"}
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return &vkTransientError{msg: "dns lookup failed"}
	}
	return &vkTransientError{msg: "network error"}
}

// vkResponseError — ошибка из ответа VK ({"error":{...}}) или OK
// (error_code/error_msg на верхнем уровне); nil — ошибки нет.
func vkResponseError(step string, resp map[string]interface{}) *vkAPIError {
	src := resp
	if e, ok := resp["error"].(map[string]interface{}); ok {
		src = e
	} else if _, ok := resp["error_code"]; !ok {
		return nil
	}
	code := vkErrorCodeOf(src["error_code"])
	msg, _ := src["error_msg"].(string)
	return &vkAPIError{Step: step, Code: code, rawMsg: msg}
}

func vkErrorCodeOf(raw interface{}) int {
	switch v := raw.(type) {
	case float64:
		return int(v)
	case string:
		var n int
		_, _ = fmt.Sscanf(v, "%d", &n)
		return n
	}
	return 0
}

// isDeadJoinError — ответ на вход по ссылке: звонок не найден или завершён.
// Коды — как isDeadCallCode (951, 954, 9xxx кроме 9005). Ошибки сессии/авторизации
// (5, 102..105, 1114 или упоминание session/token/auth) никогда не помечают
// звонок мёртвым — они уходят на восстановление через WebView2. При проверке по
// тексту требуются и предмет (звонок/беседа/ссылка), и признак завершения/отсутствия.
func isDeadJoinError(e *vkAPIError) bool {
	switch e.Code {
	case 5, 102, 103, 104, 105, 1114, 9005:
		return false
	case 951, 954:
		return true
	}
	if e.Code >= 9000 && e.Code <= 9999 {
		return true
	}
	msg := strings.ToLower(e.rawMsg)
	for _, authWord := range []string{"session", "token", "auth", "login", "cookie"} {
		if strings.Contains(msg, authWord) {
			return false
		}
	}
	hasSubject := false
	for _, subj := range []string{"call", "conversation", "conference", "joinlink", "join_link", "join link", "chat"} {
		if strings.Contains(msg, subj) {
			hasSubject = true
			break
		}
	}
	if !hasSubject {
		return false
	}
	for _, state := range []string{"not found", "not_found", "notfound", "finished", "ended", "deleted"} {
		if strings.Contains(msg, state) {
			return true
		}
	}
	return false
}

// okEndpoint — адрес fb.do API OK из api_base_url ответа VK: только https и
// известные домены звонков, иначе defaultBase.
func okEndpoint(apiBaseURL, defaultBase string) string {
	base := defaultBase
	if u, err := url.Parse(strings.TrimSpace(apiBaseURL)); err == nil &&
		u.Scheme == "https" && u.User == nil && u.RawQuery == "" && u.Fragment == "" &&
		(u.Port() == "" || u.Port() == "443") && isTrustedOKHost(u.Hostname()) {
		base = u.String()
	}
	return strings.TrimRight(base, "/") + "/fb.do"
}

func isTrustedOKHost(host string) bool {
	host = strings.ToLower(host)
	return host == "ok.ru" || strings.HasSuffix(host, ".ok.ru") || strings.HasSuffix(host, ".okcdn.ru")
}

// parseVkTurnServer — turn_server из ответа join: username, credential
// (или password), urls (или url); адреса — host:port, как у окна VK.
func parseVkTurnServer(raw interface{}) (turnCredsPayload, bool) {
	ts, ok := raw.(map[string]interface{})
	if !ok {
		return turnCredsPayload{}, false
	}
	var c turnCredsPayload
	c.User, _ = ts["username"].(string)
	c.Pass, _ = ts["credential"].(string)
	if c.Pass == "" {
		c.Pass, _ = ts["password"].(string)
	}
	var urls []string
	switch v := ts["urls"].(type) {
	case []interface{}:
		for _, u := range v {
			if s, ok := u.(string); ok {
				urls = append(urls, s)
			}
		}
	case string:
		urls = append(urls, v)
	}
	if s, ok := ts["url"].(string); ok {
		urls = append(urls, s)
	}
	c.URLs = core.NormalizeTurnAddrs(urls)
	if c.User == "" || c.Pass == "" || len(c.URLs) == 0 {
		return turnCredsPayload{}, false
	}
	return c, true
}

// cleanVkHash — хеш звонка из хеша или ссылки .../call/join/<hash>.
func cleanVkHash(s string) string {
	s = strings.TrimSpace(s)
	const marker = "/call/join/"
	if i := strings.Index(strings.ToLower(s), marker); i >= 0 {
		s = s[i+len(marker):]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	return s
}

// vkStableDeviceID — постоянный device_id на пару «установка + звонок»: при
// обновлении кредов VK видит то же устройство, а не новое каждые 9 минут.
func vkStableDeviceID(installID, hash string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("wdtt:"+installID+":"+hash)).String()
}

var (
	vkLongTokenRe = regexp.MustCompile(`[A-Za-z0-9_$-]{32,}`)
	vkJoinPathRe  = regexp.MustCompile(`(?i)/call/join/[^\s/?#"']+`)
)

// scrubVkText вырезает длинные токены и хеш приглашения: OK любит
// возвращать присланные данные в тексте ошибки.
func scrubVkText(s, hash string) string {
	if hash != "" {
		s = strings.ReplaceAll(s, hash, "<hash>")
	}
	s = vkJoinPathRe.ReplaceAllString(s, "/call/join/<redacted>")
	return vkLongTokenRe.ReplaceAllString(s, "<redacted>")
}

// scrubVkError — та же чистка для ошибки; типы, по которым решает
// вызывающий (отмена ctx, мёртвый звонок, нет сессии), сохраняются.
func scrubVkError(err error, hash string) error {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, errNoVkCookies) {
		return err
	}
	var dead *core.CallUnavailableError
	if errors.As(err, &dead) {
		return &core.CallUnavailableError{Code: dead.Code, Message: scrubVkText(dead.Message, hash)}
	}
	var apiErr *vkAPIError
	if errors.As(err, &apiErr) {
		return &vkAPIError{Step: apiErr.Step, Code: apiErr.Code}
	}
	return errors.New(scrubVkText(err.Error(), hash))
}
