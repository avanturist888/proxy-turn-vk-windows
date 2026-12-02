package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)


const (
	workersPerGroup = 9
)

// WorkerGroup:
// Запускает 9 потоков с одними кредами. Ротации нет — работает до смерти воркеров.
func WorkerGroup(
	ctx context.Context,
	groupID int,
	hashIndex int,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	localPort string,
	getConfig bool,
	configCh chan<- string,
	workerIDs []int,
	pauseFlag *int32,
	deviceID, password string,
	stats *Stats,
	waitReady <-chan struct{},
	signalReady chan<- struct{},
) {
	// Каскадный запуск: ждем свою очередь
	if waitReady != nil {
		log.Printf("[ГРУППА #%d] Ожидание сигнала от предыдущей группы...", groupID)
		select {
		case <-waitReady:
		case <-ctx.Done():
			return
		}
	}

	var configSent int32
	if !getConfig {
		configSent = 1
	}

	// Doze-mode пауза
	for atomic.LoadInt32(pauseFlag) != 0 {
		if ctx.Err() != nil {
			return
		}
		time.Sleep(1 * time.Second)
	}

	const (
		initialCredRetryWait   = 15 * time.Second
		initialCredCaptchaWait = 65 * time.Second
	)

	credStreamID := groupID * 100
	creds, activeHashIndex, ok := acquireInitialCreds(
		ctx,
		groupID,
		tp.Hashes,
		hashIndex,
		credStreamID,
		initialCredRetryWait,
		initialCredCaptchaWait,
		func(callCtx context.Context, hash string, streamID int) (string, string, []string, error) {
			credsCtx, credsCancel := context.WithTimeout(callCtx, credsFetchTimeout(120*time.Second))
			defer credsCancel()
			return GetCreds(credsCtx, hash, streamID)
		},
	)
	if !ok {
		return
	}

	// Регистрируем TURN IP-адреса для исключения из WG-маршрутизации
	registerTurnExcludes(creds.TurnURLs)

	log.Printf("[ГРУППА #%d] Креды OK, TURN: %v, %d воркеров", groupID, creds.TurnURLs, len(workerIDs))
	emitEvent(Event{Type: EventEvent, Name: "vk_creds_ok", Data: fmt.Sprintf("group=%d urls=%d", groupID, len(creds.TurnURLs))})

	var configRequestInFlight int32
	var wg sync.WaitGroup
	var credsMu sync.RWMutex
	var refreshMu sync.Mutex
	var lastCredRefresh atomic.Int64 // unix-время последней ПОПЫТКИ обновления

	refreshCreds := func(reason string) bool {
		refreshMu.Lock()
		defer refreshMu.Unlock()

		// Троттлим попытки, а не только успехи: при мёртвой сети (после сна,
		// смены Wi-Fi) обновление падает по таймауту, и раньше все 9 воркеров
		// группы по очереди ждали его на refreshMu по 35с каждый.
		now := time.Now().Unix()
		last := lastCredRefresh.Load()
		if last > 0 && now-last < 15 {
			log.Printf("[TURN] Креды уже обновлялись %d сек назад, ждём следующий retry (%s)", now-last, reason)
			return true
		}
		lastCredRefresh.Store(now)

		getStreamCache(credStreamID).invalidate(credStreamID)
		// Hard timeout 35s — иначе зависший auth endpoint блокирует ретраи навсегда
		// (в режиме аккаунта — время на вход в окне VK).
		// От ctx ядра — чтобы Stop не ждал завершения зависшего запроса.
		refreshCtx, refreshCancel := context.WithTimeout(ctx, credsFetchTimeout(35*time.Second))
		defer refreshCancel()
		newCreds, refreshErr := refreshGroupCreds(
			refreshCtx,
			tp.Hashes,
			&activeHashIndex,
			credStreamID,
			reason,
			func(hash string) {
				if GetVkAuthMode() == "account" {
					InvalidateInjectedTurnCreds(hash)
				}
			},
			GetCreds,
			func(updated *Credentials) {
				credsMu.Lock()
				creds = updated
				credsMu.Unlock()
			},
		)
		if refreshErr != nil {
			log.Printf("[TURN] Не удалось обновить креды после %s: %v", reason, refreshErr)
			return false
		}

		// Новые креды могут прийти с другими TURN-серверами — их тоже нужно
		// вывести из-под WG-маршрута, иначе трафик воркера зациклится в туннеле.
		registerTurnExcludes(newCreds.TurnURLs)
		log.Printf("[TURN] Креды обновлены после %s, хеш #%d/%d (%s), TURN urls=%d",
			reason, activeHashIndex+1, len(tp.Hashes), hashLabel(tp.Hashes[activeHashIndex]), len(newCreds.TurnURLs))
		return true
	}

	// Сигнализируем следующей группе, что мы успешно запустились (креды получены + 2 сек форы)
	if signalReady != nil {
		go func() {
			select {
			case <-time.After(2000 * time.Millisecond):
				if ctx.Err() == nil {
					close(signalReady)
					log.Printf("[ГРУППА #%d] Успешный старт! Передача эстафеты следующей группе...", groupID)
				}
			case <-ctx.Done():
			}
		}()
	}

	for i, wid := range workerIDs {
		wg.Add(1)

		// Stagger: 500мс между воркерами
		workerDelay := time.Duration(i) * 500 * time.Millisecond

		go func(wid int, delay time.Duration) {
			defer wg.Done()

			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-ctx.Done():
					return
				}
			}

			shouldGetConfig := getConfig
			attempt := 0
			deadRelayStreak := 0 // подряд таймаутов DTLS-хендшейка (см. deadRelayFastRetries)

			for {
				if ctx.Err() != nil {
					return
				}

				getConf := false
				if shouldGetConfig && atomic.LoadInt32(&configSent) == 0 {
					getConf = atomic.CompareAndSwapInt32(&configRequestInFlight, 0, 1)
				}
				var cc chan<- string
				if getConf {
					cc = configCh
				}

				credsMu.RLock()
				credsSnapshot := *creds
				credsSnapshot.TurnURLs = cloneStringSlice(creds.TurnURLs)
				credsMu.RUnlock()

				// Результат GETCONF приходит колбэком сразу после попытки, а не
				// после смерти сессии — иначе неудачный запрос блокировал бы
				// конфиг на всё время жизни сессии.
				var onConfigAttempt func(bool)
				if getConf {
					onConfigAttempt = func(delivered bool) {
						if delivered {
							atomic.StoreInt32(&configSent, 1)
						} else {
							atomic.StoreInt32(&configRequestInFlight, 0)
						}
					}
				}

				sessStart := time.Now()
				_, sessErr := RunSession(ctx, tp, peer, d, localPort,
					getConf, cc, wid, &credsSnapshot, deviceID, password, stats, onConfigAttempt)

				// Сессия прожила достаточно долго → это был не «неудачный
				// коннект», а нормальная работа с последующим обрывом.
				// Сбрасываем backoff, чтобы переподключение было быстрым.
				if time.Since(sessStart) > 60*time.Second {
					attempt = 0
				}

				handshakeTimedOut := sessErr != nil && isHandshakeTimeout(sessErr)
				if handshakeTimedOut {
					deadRelayStreak++
				} else {
					deadRelayStreak = 0
				}

				if sessErr != nil {
					if ctx.Err() != nil {
						return
					}
					errStr := sessErr.Error()
					errStrLower := strings.ToLower(errStr)

					turnAllocAttrMissing := strings.Contains(errStrLower, "turn allocate") &&
						strings.Contains(errStrLower, "attribute not found")
					turnCredRefreshNeeded := turnAllocAttrMissing ||
						turnErrorNeedsCredRefresh(errStrLower, GetVkAuthMode() == "account")

					if strings.Contains(errStrLower, "rate limit") ||
						strings.Contains(errStrLower, "flood control") ||
						strings.Contains(errStrLower, "ip mismatch") ||
						strings.Contains(errStrLower, "error 29") {
						errStr += " (ошибка со стороны ВК)"
					}

					if strings.Contains(errStrLower, "хеш мёртв") ||
						strings.Contains(errStrLower, "fatal_auth") {
						log.Printf("[ВОРКЕР #%d] Фатальная ошибка: %s", wid, errStr)
						return
					}

					// Таймаут хендшейка при живых кредах и TURN — обычно мёртвый
					// путь relay ↔ сервер для этой аллокации (см.
					// deadRelayFastRetries), backoff не наращиваем.
					if !handshakeTimedOut || deadRelayStreak > deadRelayFastRetries {
						attempt++
					}
					if turnAllocAttrMissing {
						log.Printf("[ВОРКЕР #%d] [TURN] Allocate вернул неполный ответ, обновляем TURN-креды и повторяем (попытка %d): %s", wid, attempt, errStr)
						refreshCreds("TURN Allocate attribute-not-found")
					} else if turnCredRefreshNeeded {
						log.Printf("[ВОРКЕР #%d] [TURN] Ошибка allocation/кредов, обновляем TURN-креды и повторяем (попытка %d): %s", wid, attempt, errStr)
						refreshCreds("TURN allocation error")
					} else {
						log.Printf("[ВОРКЕР #%d] Ошибка (попытка %d): %s", wid, attempt, errStr)
					}

					// Раньше «error 29» / «cannot create socket» считались
					// невосстановимыми и воркер выходил навсегда. На практике
					// это временные состояния (сеть ещё не поднялась после сна,
					// VK-флуд-контроль), после которых воркер должен вернуться.
					// Оставляем воркер в retry-цикле с обычным backoff.
				}

				if ctx.Err() != nil {
					return
				}

				// Exponential backoff с jitter — предотвращает thundering herd,
				// когда у VK hiccup и все 9 воркеров ретраят одновременно.
				// 0: 1-3s (сессия умерла после долгой работы — переподключаемся
				// быстро), 1: 2-5s, 2: 4-7s, 3: 8-11s, 4: 16-19s, 5+: 30-33s.
				base := 1
				if attempt > 0 {
					base = 2 << uint(attempt-1)
				}
				if base > 30 {
					base = 30
				}
				retryDelay := time.Duration(base)*time.Second + time.Duration(rand.Intn(3))*time.Second
				if handshakeTimedOut && deadRelayStreak <= deadRelayFastRetries {
					retryDelay = 300*time.Millisecond + time.Duration(rand.Intn(500))*time.Millisecond
					log.Printf("[ВОРКЕР #%d] Сервер не ответил через relay — берём новую аллокацию (%d/%d)", wid, deadRelayStreak, deadRelayFastRetries)
				}
				select {
				case <-time.After(retryDelay):
				case <-ctx.Done():
					return
				}
			}
		}(wid, workerDelay)
	}

	wg.Wait()
	log.Printf("[ГРУППА #%d] Все воркеры группы завершились.", groupID)
}

type credsFetchFunc func(ctx context.Context, hash string, streamID int) (string, string, []string, error)

// credsFetchTimeout — предел одного получения кредов. В режиме аккаунта VK
// получение может ждать входа пользователя в окне, поэтому дольше.
func credsFetchTimeout(base time.Duration) time.Duration {
	if GetVkAuthMode() == "account" && vkAccountAuthTimeout > base {
		return vkAccountAuthTimeout
	}
	return base
}

// isTurnQuotaError — TURN отказал по квоте аллокаций (486/508).
func isTurnQuotaError(errStrLower string) bool {
	return strings.Contains(errStrLower, "error 486") ||
		strings.Contains(errStrLower, "error 508") ||
		strings.Contains(errStrLower, "turn квота") ||
		strings.Contains(errStrLower, "quota")
}

// turnErrorNeedsCredRefresh — ошибка TURN означает, что креды надо обновить.
//
// pion отдаёт отказ в авторизации как
// "Allocate error response (error 401: Unauthorized)" — после сна / смены сети
// креды протухают именно так. Без этого паттерна креды не обновлялись
// никогда, и воркеры бесконечно ретраили с мёртвыми.
//
// Квота аллокаций у анонимных кредов лечится новыми кредами. У аккаунта VK
// квота relay на сессию — свойство аккаунта: новые креды её не снимут, а
// каждое обновление открывало бы окно VK. Там квота — повод подождать
// (обычный backoff), а не обновлять действующие креды.
func turnErrorNeedsCredRefresh(errStrLower string, accountMode bool) bool {
	if strings.Contains(errStrLower, "error 401") ||
		strings.Contains(errStrLower, "unauthorized") ||
		strings.Contains(errStrLower, "turn allocate auth") ||
		strings.Contains(errStrLower, "invalid credential") ||
		strings.Contains(errStrLower, "stale nonce") ||
		strings.Contains(errStrLower, "allocation mismatch") {
		return true
	}
	return !accountMode && isTurnQuotaError(errStrLower)
}

func normalizeHashIndex(index, n int) int {
	if n <= 0 {
		return 0
	}
	idx := index % n
	if idx < 0 {
		idx += n
	}
	return idx
}

// acquireInitialCreds obtains initial TURN credentials for a worker group.
// Each attempt is one failover pass over the hash pool (see
// fetchCredsWithHashFailover): dead hashes (CallUnavailableError) are skipped
// immediately. If every hash in the pool is dead, it emits vk_fatal and gives
// up at once — VK answered definitively, retrying cannot help. Transient
// errors are retried on the same hash after retryWait (captchaWait for
// captcha lockouts).
func acquireInitialCreds(
	ctx context.Context,
	groupID int,
	hashes []string,
	startIndex int,
	streamID int,
	retryWait time.Duration,
	captchaWait time.Duration,
	fetch credsFetchFunc,
) (*Credentials, int, bool) {
	if len(hashes) == 0 {
		return nil, 0, false
	}

	activeIdx := normalizeHashIndex(startIndex, len(hashes))
	log.Printf("[ГРУППА #%d] Запрос кредов (хеш: %s)", groupID, hashLabel(hashes[activeIdx]))

	// Retry-цикл: при получении капчи VK требует подождать ~60 секунд перед
	// повторной попыткой. Без ретраев группа умирает на первой же капче и
	// теряет воркеров.
	for {
		if ctx.Err() != nil {
			return nil, activeIdx, false
		}

		creds, idx, err := fetchCredsWithHashFailover(ctx, hashes, activeIdx, streamID, "начальный запрос", nil, fetch)
		activeIdx = idx
		if err == nil {
			return creds, activeIdx, true
		}

		if ctx.Err() != nil || strings.Contains(err.Error(), "FATAL_AUTH") || strings.Contains(err.Error(), "context canceled") {
			log.Printf("[ГРУППА #%d] Ошибка кредов: %v", groupID, err)
			return nil, activeIdx, false
		}

		if _, disabled := asAnonCallsDisabledError(err); disabled {
			// Запрет анонимных звонков действует на все хеши: повторы и
			// автопереподключение бессмысленны, нужен режим «Аккаунт».
			log.Printf("[ГРУППА #%d] Ошибка кредов: VK отключил анонимные звонки (%v) — включите режим «Аккаунт» в настройках VK Авторизации", groupID, err)
			emitEvent(Event{Type: EventEvent, Name: "vk_fatal", Data: anonCallsDisabledMessage})
			return nil, activeIdx, false
		}

		if errors.Is(err, ErrVkAccountAuthCancelled) {
			// Пользователь закрыл окно входа — не открываем его снова.
			log.Printf("[ГРУППА #%d] Ошибка кредов: вход в аккаунт VK отменён", groupID)
			emitEvent(Event{Type: EventEvent, Name: "vk_fatal", Data: vkAccountAuthCancelledMessage})
			return nil, activeIdx, false
		}

		if _, isDead := asCallUnavailableError(err); isDead {
			// fetchCredsWithHashFailover возвращает CallUnavailableError,
			// только когда мёртвы все хеши пула: VK ответил окончательно,
			// повторы не помогут.
			msg := deadHashesMessage(hashes)
			log.Printf("[ГРУППА #%d] Ошибка кредов: %s (%v)", groupID, msg, err)
			emitEvent(Event{Type: EventEvent, Name: "vk_fatal", Data: msg})
			return nil, activeIdx, false
		}

		log.Printf("[ГРУППА #%d] Ошибка кредов: %v", groupID, err)
		wait := retryWait
		isCaptchaWait := strings.Contains(err.Error(), "CAPTCHA_WAIT_REQUIRED")
		if isCaptchaWait {
			wait = captchaWait
			emitEvent(Event{Type: EventEvent, Name: "captcha_wait", Data: ""})
		} else if isDNSLookupError(err) {
			emitEvent(Event{Type: EventEvent, Name: "dns_error", Data: "не удалось получить адрес VK через DNS — проверьте подключение к сети и DNS"})
		} else {
			// Имя VK разрешилось, ошибка дальше по цепочке — этап DNS пройден.
			emitEvent(Event{Type: EventEvent, Name: "vk_start", Data: ""})
		}
		log.Printf("[ГРУППА #%d] Повторная попытка через %v...", groupID, wait)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return nil, activeIdx, false
		}
		if isCaptchaWait {
			// Пауза капчи завершена — возвращаем схему к запросу VK и снова взводим таймер.
			emitEvent(Event{Type: EventEvent, Name: "vk_start", Data: ""})
		}
	}
}

// Причины vk_fatal для пользователя.
const (
	anonCallsDisabledMessage      = "VK отключил анонимные звонки — включите режим «Аккаунт» в разделе «VK Авторизация» в настройках"
	vkAccountAuthCancelledMessage = "Вход в аккаунт VK отменён"
)

// hashLabel — безопасная подпись хеша для пользователя: максимум 8 рун,
// короткие строки также маскируются (половина рун + многоточие), без разрыва UTF-8.
func hashLabel(hash string) string {
	r := []rune(hash)
	if len(r) <= 1 {
		return "…"
	}
	if len(r) > 8 {
		return string(r[:8]) + "…"
	}
	return string(r[:len(r)/2]) + "…"
}

// deadHashesMessage — действие для пользователя, когда все хеши пула
// отвечают «звонок не найден».
func deadHashesMessage(hashes []string) string {
	if len(hashes) == 1 {
		return fmt.Sprintf("Ссылка VK (%s) не найдена или удалена — замените или удалите хеш в настройках", hashLabel(hashes[0]))
	}
	labels := make([]string, len(hashes))
	for i, h := range hashes {
		labels[i] = hashLabel(h)
	}
	return fmt.Sprintf("Ссылки VK (%s) не найдены или удалены — замените хеши в настройках", strings.Join(labels, ", "))
}

// isDNSLookupError — ошибка разрешения имени VK. Часть путей оборачивает
// ошибку через %v, поэтому проверяем и текст.
func isDNSLookupError(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "lookup ") || strings.Contains(s, "no such host")
}

// fetchCredsWithHashFailover fetches TURN credentials starting from activeIndex.
// If the active hash returns CallUnavailableError and multiple hashes exist,
// it tries the remaining hashes in the same call and returns the succeeding index.
// A CallUnavailableError is returned only when every hash in the pool is dead.
func fetchCredsWithHashFailover(
	ctx context.Context,
	hashes []string,
	activeIndex int,
	streamID int,
	reason string,
	onBeforeAttempt func(hash string),
	fetch credsFetchFunc,
) (*Credentials, int, error) {
	if len(hashes) == 0 {
		return nil, 0, fmt.Errorf("no VK hashes configured")
	}

	idx := normalizeHashIndex(activeIndex, len(hashes))
	var lastErr error
	for tried := 0; tried < len(hashes); tried++ {
		if ctx.Err() != nil {
			return nil, idx, ctx.Err()
		}
		hash := hashes[idx]
		if onBeforeAttempt != nil {
			onBeforeAttempt(hash)
		}
		u, p, urls, err := fetch(ctx, hash, streamID)
		if err == nil {
			return &Credentials{User: u, Pass: p, TurnURLs: urls, CacheStreamID: streamID}, idx, nil
		}
		lastErr = err
		// Перебираем хеши только при мёртвом звонке. Запрет анонимных звонков
		// (AnonCallsDisabledError) и отмена входа — не про конкретный хеш:
		// возвращаем сразу.
		if _, isDead := asCallUnavailableError(err); !isDead || len(hashes) <= 1 || tried == len(hashes)-1 {
			return nil, idx, err
		}
		nextIdx := (idx + 1) % len(hashes)
		// VK уже ответил на первый хеш — этап DNS пройден, сообщаем схеме до
		// обращения к следующему хешу, чтобы медленный запасной запрос не
		// упал по ложному таймауту DNS.
		emitEvent(Event{Type: EventEvent, Name: "vk_start", Data: ""})
		// Тег [ХЕШ VK] — предупреждение (classifyLevel в backend): подключение
		// продолжается на другом хеше, но мёртвый хеш стоит убрать.
		log.Printf("[ХЕШ VK] Ссылка VK (%s) не найдена или удалена (%v) — пропущена (%s), пробуем хеш #%d/%d (%s); удалите её в настройках",
			hashLabel(hash), err, reason, nextIdx+1, len(hashes), hashLabel(hashes[nextIdx]))
		idx = nextIdx
	}
	return nil, idx, lastErr
}

// refreshGroupCreds runs fetchCredsWithHashFailover, always persisting the rotated
// activeHashIndex across failed refreshes while publishing new credentials only on success.
func refreshGroupCreds(
	ctx context.Context,
	hashes []string,
	activeHashIndex *int,
	streamID int,
	reason string,
	onBeforeAttempt func(hash string),
	fetch credsFetchFunc,
	publish func(*Credentials),
) (*Credentials, error) {
	newCreds, newHashIndex, err := fetchCredsWithHashFailover(
		ctx,
		hashes,
		*activeHashIndex,
		streamID,
		reason,
		onBeforeAttempt,
		fetch,
	)
	*activeHashIndex = newHashIndex
	if err != nil {
		return nil, err
	}
	if publish != nil {
		publish(newCreds)
	}
	return newCreds, nil
}

// turnURLHost извлекает хост из TURN URL вида "turn:1.2.3.4:443",
// "turns:host:5349?transport=udp", "turn://…". Возвращает "" если не разобрать.
func turnURLHost(u string) string {
	u = strings.TrimSpace(u)
	for _, prefix := range []string{"turns://", "turn://", "turns:", "turn:"} {
		if strings.HasPrefix(strings.ToLower(u), prefix) {
			u = u[len(prefix):]
			break
		}
	}
	if idx := strings.IndexAny(u, "?#"); idx >= 0 {
		u = u[:idx]
	}
	if host, _, err := net.SplitHostPort(u); err == nil {
		return host
	}
	return u
}

// registerTurnExcludes выводит хосты TURN-серверов из-под WG-маршрута.
// Старая версия делала TrimPrefix("turn://") на URL вида "turn:IP:PORT" и
// SplitHostPort всегда падал с «too many colons» — исключения не добавлялись
// вообще, спасали только широкие VK CIDR.
func registerTurnExcludes(urls []string) {
	for _, u := range urls {
		if host := turnURLHost(u); host != "" {
			AddTurnExcludeIP(host)
		}
	}
}

// ParseHashes — парсит строку хешей
func ParseHashes(raw string) []string {
	var result []string
	seen := make(map[string]struct{})
	for _, h := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		h = normalizeVKJoinHash(h)
		if h != "" {
			if _, exists := seen[h]; exists {
				continue
			}
			seen[h] = struct{}{}
			result = append(result, h)
		}
	}
	return result
}

func normalizeVKJoinHash(input string) string {
	s := strings.Trim(strings.TrimSpace(input), "<>\"'")
	if s == "" {
		return ""
	}

	lower := strings.ToLower(s)
	if idx := strings.Index(lower, "/call/join/"); idx >= 0 {
		s = s[idx+len("/call/join/"):]
	} else if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return ""
	}

	if idx := strings.IndexAny(s, "?#/"); idx != -1 {
		s = s[:idx]
	}
	s = strings.Trim(strings.TrimSpace(s), "/")

	if s == "" {
		return ""
	}

	if lower2 := strings.ToLower(s); strings.HasPrefix(lower2, "vk.com/") ||
		strings.HasPrefix(lower2, "vk.ru/") ||
		strings.HasPrefix(lower2, "m.vk.com/") ||
		strings.HasPrefix(lower2, "m.vk.ru/") {
		if idx := strings.Index(s, "/"); idx >= 0 {
			s = s[idx+1:]
		}
	}
	return s
}

// TurnParams — конфигурация TURN
type TurnParams struct {
	Host     string
	Port     string
	Hashes   []string
	WrapKey  []byte // Password-derived WRAP key (32 bytes), nil = disabled
	ObfsMode string // "audio" or "video" — RTP masking mode
}

// Credentials — учетные данные TURN
type Credentials struct {
	User          string
	Pass          string
	TurnURLs      []string
	CacheStreamID int
}



