package core

// TURN-креды через VK Teams: регистрируем гостя, сами создаём звонок в OK Calls
// и берём turn_server из ответа. Не нужны ни аккаунт VK, ни ссылка на звонок.
//
// Токены, aimsid и пароли в логи и тексты ошибок не попадают.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	neturl "net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
	"github.com/google/uuid"
)

const (
	vkAuthModeTeams = "teams"
	// teamsLinkPlaceholder стоит вместо хеша звонка: ссылки в этом режиме нет,
	// а остальной клиент различает по нему кэш кредов и группы.
	teamsLinkPlaceholder = "vkteams"

	teamsBaseURL = "https://u.myteam.vmailru.net/api/v149"
	teamsOKURL   = "https://calls.okcdn.ru/fb.do"
	teamsAppKey  = "CIAPPDKGDIHBABABA"
	// После "zm" — буква l, не цифра 1.
	teamsWimKey = "ic1zmlWFTdkiTnkL"

	teamsUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	teamsExpiryMargin     = 10 * time.Minute
	teamsMinInterval      = time.Second
	teamsRateLimitLockout = time.Minute
	teamsAttempts         = 3
	// Предохранитель: если креды раз за разом бракуются, не регистрируем
	// гостей бесконечно.
	teamsBudgetWindow = 10 * time.Minute
	teamsBudget       = 20
	// Сохранённые креды берём, пока до конца их срока больше этого: иначе
	// они истекут вскоре после подключения и потоки сразу пойдут за новыми.
	teamsReuseMinLeft = 30 * time.Minute
)

// teamsPost отправляет один POST и возвращает разобранный JSON и значение
// заголовка Date (для поправки на часы устройства).
type teamsPost func(ctx context.Context, url, contentType, body string, headers map[string]string) (map[string]interface{}, string, error)

var (
	teamsMu          sync.Mutex
	teamsLastFetch   time.Time
	teamsLockedUntil time.Time
	teamsRecent      []time.Time // регистрации за teamsBudgetWindow

	teamsNewPost    = newTeamsPost
	teamsRetryDelay = time.Second

	errTeamsRateLimit = errors.New("rate_limit")
)

// fetchTeamsCredentials — источник кредов для режима teams. Сначала берёт
// сохранённые на диске креды (переподключение не создаёт новых гостей), иначе
// регистрирует гостя и создаёт звонок. Регистрации идут строго по одной.
func fetchTeamsCredentials(ctx context.Context, _ string, streamID int) (TurnCredentials, error) {
	cacheID := getCacheID(streamID)

	teamsMu.Lock()
	defer teamsMu.Unlock()

	if creds, ok := loadTeamsStored(cacheID, time.Now()); ok {
		log.Printf("[STREAM %d] [VK Teams] Креды получены из кэша: TURN %s", streamID, strings.Join(creds.ServerAddrs, ", "))
		return creds, nil
	}

	var lastErr error
	for attempt := 1; attempt <= teamsAttempts; attempt++ {
		if err := teamsWait(ctx, attempt); err != nil {
			return TurnCredentials{}, err
		}
		post, err := teamsNewPost()
		if err != nil {
			return TurnCredentials{}, err
		}
		log.Printf("[STREAM %d] [VK Teams] Регистрирую гостя и создаю звонок (попытка %d/%d)...", streamID, attempt, teamsAttempts)
		creds, err := mintTeamsCredentials(ctx, post, time.Now)
		teamsLastFetch = time.Now()
		teamsRecent = append(teamsRecent, teamsLastFetch)
		if err == nil {
			log.Printf("[STREAM %d] [VK Teams] Креды получены: TURN %s, живут ещё %v",
				streamID, strings.Join(creds.ServerAddrs, ", "), time.Until(creds.ExpiresAt).Truncate(time.Minute))
			saveTeamsStored(cacheID, creds)
			return creds, nil
		}
		lastErr = err
		log.Printf("[STREAM %d] [VK Teams] Не вышло: %v", streamID, err)
		if errors.Is(err, errTeamsRateLimit) {
			teamsLockedUntil = time.Now().Add(teamsRateLimitLockout)
			break
		}
		if ctx.Err() != nil {
			break
		}
	}
	return TurnCredentials{}, lastErr
}

// teamsWait выдерживает паузы перед регистрацией и проверяет ограничения.
// Вызывается под teamsMu.
func teamsWait(ctx context.Context, attempt int) error {
	if left := time.Until(teamsLockedUntil); left > 0 {
		return fmt.Errorf("VK Teams: пауза после rate limit ещё %v", left.Truncate(time.Second))
	}

	recent := teamsRecent[:0]
	for _, t := range teamsRecent {
		if time.Since(t) < teamsBudgetWindow {
			recent = append(recent, t)
		}
	}
	teamsRecent = recent
	if len(teamsRecent) >= teamsBudget {
		return fmt.Errorf("VK Teams: слишком много регистраций (%d за %v), жду", len(teamsRecent), teamsBudgetWindow)
	}

	wait := teamsMinInterval - time.Since(teamsLastFetch)
	if attempt > 1 {
		wait = time.Duration(attempt-1) * teamsRetryDelay
	}
	if wait <= 0 {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(wait):
		return nil
	}
}

func newTeamsPost() (teamsPost, error) {
	client, err := tlsclient.NewHttpClient(tlsclient.NewNoopLogger(),
		tlsclient.WithTimeoutSeconds(20),
		tlsclient.WithClientProfile(profiles.Chrome_146),
		tlsclient.WithCookieJar(tlsclient.NewCookieJar()),
	)
	if err != nil {
		return nil, fmt.Errorf("VK Teams: create tls client: %w", err)
	}

	return func(ctx context.Context, url, contentType, body string, headers map[string]string) (map[string]interface{}, string, error) {
		req, err := fhttp.NewRequestWithContext(ctx, "POST", url, strings.NewReader(body))
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("User-Agent", teamsUserAgent)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Origin", "https://myteam.mail.ru")
		req.Header.Set("Referer", "https://myteam.mail.ru/")
		for k, v := range headers {
			req.Header.Set(k, v)
		}

		resp, err := client.Do(req)
		if err != nil {
			return nil, "", err
		}
		defer resp.Body.Close()

		return readTeamsHTTPResponse(resp.StatusCode, resp.Body, resp.Header.Get("Date"))
	}, nil
}

// readTeamsHTTPResponse классифицирует HTTP 429 до чтения тела (чтобы обрыв
// соединения при чтении тела не терял паузу rate limit) и не включает тело
// ответа в текст ошибки.
func readTeamsHTTPResponse(statusCode int, body io.Reader, dateHeader string) (map[string]interface{}, string, error) {
	if statusCode == fhttp.StatusTooManyRequests {
		return nil, "", fmt.Errorf("HTTP 429 (%w)", errTeamsRateLimit)
	}
	raw, err := io.ReadAll(io.LimitReader(body, 1<<20))
	if err != nil {
		return nil, "", err
	}
	return parseTeamsHTTPResponse(statusCode, raw, dateHeader)
}

// parseTeamsHTTPResponse проверяет статус HTTP до разбора JSON (в том числе
// HTTP 429 с пустым или текстовым телом), не включая тело ответа в текст ошибки.
func parseTeamsHTTPResponse(statusCode int, raw []byte, dateHeader string) (map[string]interface{}, string, error) {
	if statusCode == fhttp.StatusTooManyRequests {
		return nil, "", fmt.Errorf("HTTP 429 (%w)", errTeamsRateLimit)
	}
	var out map[string]interface{}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, "", fmt.Errorf("HTTP %d, ответ не JSON", statusCode)
	}
	return out, dateHeader, nil
}

// mintTeamsCredentials проходит всю цепочку: гость → сессия → токен звонков →
// анонимный вход в OK → новый звонок.
func mintTeamsCredentials(ctx context.Context, post teamsPost, now func() time.Time) (TurnCredentials, error) {
	deviceID := uuid.NewString()
	var serverDate string

	call := func(step, url, contentType, body string, headers map[string]string) (map[string]interface{}, error) {
		resp, date, err := post(ctx, url, contentType, body, headers)
		if err != nil {
			return nil, fmt.Errorf("VK Teams %s: %w", step, err)
		}
		serverDate = date
		return resp, nil
	}
	postJSON := func(step, path string, payload interface{}, headers map[string]string) (map[string]interface{}, error) {
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("VK Teams %s: %w", step, err)
		}
		return call(step, teamsBaseURL+path, "application/json", string(body), headers)
	}
	postForm := func(step, url string, form neturl.Values) (map[string]interface{}, error) {
		return call(step, url, "application/x-www-form-urlencoded", form.Encode(), nil)
	}
	need := func(step string, resp map[string]interface{}, key string) (string, error) {
		if v, ok := teamsFind(resp, key).(string); ok && v != "" {
			return v, nil
		}
		return "", teamsStepError(step, key, resp)
	}

	// 1. Гость
	resp, err := postJSON("guest", "/rapi/auth/guest", map[string]interface{}{
		"reqId":  fmt.Sprintf("78200-%d", now().Unix()),
		"params": map[string]interface{}{"name": generateName(), "scopes": []string{"calls/probe"}},
	}, nil)
	if err != nil {
		return TurnCredentials{}, err
	}
	guestToken, err := need("guest", resp, "token")
	if err != nil {
		return TurnCredentials{}, err
	}
	sn, err := need("guest", resp, "sn")
	if err != nil {
		return TurnCredentials{}, err
	}

	// 2. Сессия
	resp, err = postForm("startSession", teamsBaseURL+"/wim/aim/startSession", neturl.Values{
		"ts":             {strconv.FormatInt(now().Unix(), 10)},
		"a":              {guestToken},
		"userSn":         {sn},
		"k":              {teamsWimKey},
		"view":           {"online"},
		"clientName":     {"webVKTeams"},
		"language":       {"en-US"},
		"deviceId":       {deviceID},
		"sessionTimeout": {"2592000"},
		"assertCaps":     {"094613584C7F11D18222444553540000,0946135C4C7F11D18222444553540000"},
		"events":         {"myInfo,presence,webrtcMsg"},
	})
	if err != nil {
		return TurnCredentials{}, err
	}
	aimsid, err := need("startSession", resp, "aimsid")
	if err != nil {
		return TurnCredentials{}, err
	}

	// 3. Токен платформы звонков
	resp, err = postJSON("getAuthToken", "/rapi/okcalls/getAuthToken", map[string]interface{}{
		"reqId":  fmt.Sprintf("10711-%d", now().Unix()),
		"aimsid": aimsid,
	}, map[string]string{"X-Teams-Aimsid": aimsid})
	if err != nil {
		return TurnCredentials{}, err
	}
	authToken, err := need("getAuthToken", resp, "token")
	if err != nil {
		return TurnCredentials{}, err
	}

	// 4. Анонимный вход в OK Calls
	sessionData, err := json.Marshal(map[string]interface{}{
		"version":        3,
		"device_id":      deviceID,
		"client_version": "1.1",
		"client_type":    "SDK_JS",
		"auth_token":     authToken,
	})
	if err != nil {
		return TurnCredentials{}, fmt.Errorf("VK Teams anonymLogin: %w", err)
	}
	resp, err = postForm("anonymLogin", teamsOKURL, neturl.Values{
		"method":          {"auth.anonymLogin"},
		"application_key": {teamsAppKey},
		"format":          {"JSON"},
		"session_data":    {string(sessionData)},
	})
	if err != nil {
		return TurnCredentials{}, err
	}
	sessionKey, err := need("anonymLogin", resp, "session_key")
	if err != nil {
		return TurnCredentials{}, err
	}

	// 5. Свой звонок
	resp, err = postForm("startConversation", teamsOKURL, neturl.Values{
		"method":          {"vchat.startConversation"},
		"application_key": {teamsAppKey},
		"format":          {"JSON"},
		"session_key":     {sessionKey},
		"anonymToken":     {authToken},
		"conversationId":  {uuid.NewString()},
		"isVideo":         {"false"},
		"protocolVersion": {"6"},
		"createJoinLink":  {"true"},
	})
	if err != nil {
		return TurnCredentials{}, err
	}
	turn, ok := teamsFind(resp, "turn_server").(map[string]interface{})
	if !ok {
		return TurnCredentials{}, teamsStepError("startConversation", "turn_server", resp)
	}
	user, _ := turn["username"].(string)
	pass, _ := turn["credential"].(string)
	var urls []string
	if list, ok := turn["urls"].([]interface{}); ok {
		for _, item := range list {
			if s, ok := item.(string); ok {
				urls = append(urls, s)
			}
		}
	}
	addresses := normalizeTurnAddrs(urls)
	if user == "" || pass == "" || len(addresses) == 0 {
		return TurnCredentials{}, fmt.Errorf("VK Teams startConversation: неполный turn_server")
	}

	return TurnCredentials{
		Username:    user,
		Password:    pass,
		ServerAddrs: addresses,
		ExpiresAt:   teamsExpiry(user, serverDate, now()),
		Link:        teamsLinkPlaceholder,
		Mode:        vkAuthModeTeams,
	}, nil
}

// teamsExpiry: username начинается с unix-времени окончания по часам сервера.
// Остаток считаем по заголовку Date, чтобы неверные часы устройства не ломали
// кэш. Если время не разобрать — короткий срок, как у обычных кредов VK.
func teamsExpiry(username, serverDate string, now time.Time) time.Time {
	fallback := now.Add(credentialLifetime - cacheSafetyMargin)
	head, _, _ := strings.Cut(username, ":")
	unix, err := strconv.ParseInt(head, 10, 64)
	if err != nil {
		return fallback
	}
	serverNow := now
	if t, err := fhttp.ParseTime(serverDate); err == nil {
		serverNow = t
	}
	left := time.Unix(unix, 0).Sub(serverNow) - teamsExpiryMargin
	if left <= 0 || left > 48*time.Hour {
		return fallback
	}
	return now.Add(left)
}

// teamsFind ищет первое непустое значение ключа на любой глубине.
func teamsFind(node interface{}, key string) interface{} {
	switch v := node.(type) {
	case map[string]interface{}:
		if found, ok := v[key]; ok && found != nil && found != "" {
			return found
		}
		for _, child := range v {
			if found := teamsFind(child, key); found != nil {
				return found
			}
		}
	case []interface{}:
		for _, child := range v {
			if found := teamsFind(child, key); found != nil {
				return found
			}
		}
	}
	return nil
}

// teamsStepError строит ошибку шага с числовыми кодами и локальной категорией,
// не включая сырой текст ответа (error_msg/statusText/reason) в лог и ошибки.
func teamsStepError(step, missing string, resp map[string]interface{}) error {
	summary, rateLimited := teamsErrorDetails(resp)
	if rateLimited {
		return fmt.Errorf("VK Teams %s: в ответе нет %s (%s): %w", step, missing, summary, errTeamsRateLimit)
	}
	return fmt.Errorf("VK Teams %s: в ответе нет %s (%s)", step, missing, summary)
}

func isASCIIDigits(s string) bool {
	if s == "" || len(s) > 10 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// teamsErrorDetails извлекает только числовые коды ошибок и локально
// определённую категорию; свободный текст ответа никогда не возвращается.
func teamsErrorDetails(resp map[string]interface{}) (string, bool) {
	var parts []string
	rateLimited := false
	hasCode := false

	for _, key := range []string{"error_code", "code", "statusCode"} {
		switch v := teamsFind(resp, key).(type) {
		case float64:
			n := int64(v)
			parts = append(parts, key+"="+strconv.FormatInt(n, 10))
			hasCode = true
			if n == fhttp.StatusTooManyRequests {
				rateLimited = true
			}
		case string:
			trimmed := strings.TrimSpace(v)
			if isASCIIDigits(trimmed) {
				parts = append(parts, key+"="+trimmed)
				hasCode = true
				if trimmed == "429" {
					rateLimited = true
				}
			}
		}
	}

	category := ""
	for _, key := range []string{"error_msg", "statusText", "reason"} {
		s, ok := teamsFind(resp, key).(string)
		if !ok || strings.TrimSpace(s) == "" {
			continue
		}
		lower := strings.ToLower(s)
		switch {
		case strings.Contains(lower, "rate limit"),
			strings.Contains(lower, "too many"),
			strings.Contains(lower, "flood"),
			strings.Contains(lower, "throttl"):
			rateLimited = true
			category = "rate_limit"
		case strings.Contains(lower, "captcha"):
			if category == "" {
				category = "captcha"
			}
		case strings.Contains(lower, "unauthorized"),
			strings.Contains(lower, "forbidden"),
			strings.Contains(lower, "token"),
			strings.Contains(lower, "auth"),
			strings.Contains(lower, "session"):
			if category == "" {
				category = "auth_error"
			}
		case strings.Contains(lower, "invalid"),
			strings.Contains(lower, "bad request"),
			strings.Contains(lower, "param"):
			if category == "" {
				category = "bad_request"
			}
		default:
			if category == "" {
				category = "api_error"
			}
		}
	}

	if rateLimited {
		category = "rate_limit"
	} else if category == "" {
		if hasCode {
			category = "api_error"
		} else {
			category = "unknown_error"
		}
	}
	parts = append(parts, "category="+category)
	return strings.Join(parts, ", "), rateLimited
}
