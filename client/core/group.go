package core

import (
	"context"
	"crypto/sha256"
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
	// TeamsInitialCredsTimeout — ограничение времени на получение кредов VK Teams
	// (до 5 последовательных HTTP-запросов по 20с + повторы). Используется и
	// группой воркеров, и таймером этапа в backend pipeline.
	TeamsInitialCredsTimeout = 120 * time.Second
)

// Режим аккаунта VK: у каждой ссылки звонка свои TURN-креды и своя квота VK —
// 10 relay на ссылку, квоты разных ссылок независимы. По умолчанию 8: два relay
// запаса, пока VK не отпустил соединения, брошенные при переподключении или
// смене сети.
const (
	accountDefaultWorkersPerHash = 8
	accountMaxWorkersPerHash     = 10
)

var (
	accountWorkersPerHash atomic.Int32
	// errAccountHashQuotaFull — все живые ссылки уже заняты другими группами до
	// предела accountHashQuota (до 10 потоков на ссылку в режиме аккаунта).
	errAccountHashQuotaFull = errors.New("account VK hash quota full")
)

// SetAccountWorkersPerHash задаёт число потоков на ссылку VK в режиме аккаунта
// (1..10; <=0 сбрасывает к значению по умолчанию 8) и возвращает итоговое.
func SetAccountWorkersPerHash(n int) int {
	v := clampAccountPerHash(n)
	accountWorkersPerHash.Store(int32(v))
	return v
}

// GetAccountWorkersPerHash — текущее число потоков на ссылку VK в режиме аккаунта.
func GetAccountWorkersPerHash() int {
	return clampAccountPerHash(int(accountWorkersPerHash.Load()))
}

// clampAccountPerHash приводит «потоков на ссылку» к 1..10; 0 и меньше —
// значение по умолчанию.
func clampAccountPerHash(n int) int {
	if n <= 0 {
		return accountDefaultWorkersPerHash
	}
	if n > accountMaxWorkersPerHash {
		return accountMaxWorkersPerHash
	}
	return n
}

func canonicalAccountHash(h string) string {
	if n := normalizeVKJoinHash(h); n != "" {
		return n
	}
	return strings.TrimSpace(h)
}

// dedupeHashes нормализует ссылки и убирает дубликаты, сохраняя порядок:
// одинаковая ссылка, указанная дважды, не должна получать двойную квоту.
func dedupeHashes(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, h := range raw {
		key := canonicalAccountHash(h)
		if key == "" {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	return out
}

type hashClaim struct {
	key     string
	workers int
}

// accountHashQuota следит, чтобы суммарное число воркеров всех групп на одной
// нормализованной ссылке VK не превышало limit (1..10) ни при старте, ни после
// ротации при смерти соседней ссылки.
type accountHashQuota struct {
	mu      sync.Mutex
	limit   int
	byGroup map[int]hashClaim
}

func newAccountHashQuota(limit int) *accountHashQuota {
	return &accountHashQuota{
		limit:   clampAccountPerHash(limit),
		byGroup: make(map[int]hashClaim),
	}
}

func (q *accountHashQuota) tryAcquire(groupID int, rawHash string, workers int) bool {
	if q == nil {
		return true
	}
	key := canonicalAccountHash(rawHash)
	if key == "" || workers <= 0 {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	used := 0
	for gid, claim := range q.byGroup {
		if gid != groupID && claim.key == key {
			used += claim.workers
		}
	}
	if used+workers > q.limit {
		return false
	}
	q.byGroup[groupID] = hashClaim{key: key, workers: workers}
	return true
}

func (q *accountHashQuota) release(groupID int) {
	if q == nil {
		return
	}
	q.mu.Lock()
	delete(q.byGroup, groupID)
	q.mu.Unlock()
}

func (q *accountHashQuota) releaseHash(groupID int, rawHash string) {
	if q == nil {
		return
	}
	key := canonicalAccountHash(rawHash)
	q.mu.Lock()
	if claim, ok := q.byGroup[groupID]; ok && claim.key == key {
		delete(q.byGroup, groupID)
	}
	q.mu.Unlock()
}

func (q *accountHashQuota) usedFor(rawHash string) int {
	if q == nil {
		return 0
	}
	key := canonicalAccountHash(rawHash)
	q.mu.Lock()
	defer q.mu.Unlock()
	total := 0
	for _, claim := range q.byGroup {
		if claim.key == key {
			total += claim.workers
		}
	}
	return total
}

// accountWorkerPlan — сколько потоков запускать в режиме аккаунта и по сколько
// в группе. Группа = одна ссылка (WorkerGroup стартует с хеша по номеру
// группы), поэтому групп не больше, чем ссылок, и квота ни одной ссылки не
// превышается.
func accountWorkerPlan(requested, perHash, hashCount int) (total, groupSize int) {
	groupSize = clampAccountPerHash(perHash)
	if hashCount < 1 {
		hashCount = 1
	}
	total = requested
	if max := groupSize * hashCount; total > max {
		total = max
	}
	if total < 1 {
		total = 1
	}
	return total, groupSize
}

// workerPlan — итоговое число потоков и размер группы для режима запуска.
// Анонимный режим: кратно workersPerGroup (не меньше одной группы) с верхним
// пределом maxTotal. Режим аккаунта: accountWorkerPlan с выбранным perHash
// (0 = значение по умолчанию 8, максимум 10).
func workerPlan(requested, maxTotal, perHash, hashCount int, account bool) (total, groupSize int) {
	if requested > maxTotal {
		requested = maxTotal
	}
	if account {
		return accountWorkerPlan(requested, perHash, hashCount)
	}
	total = requested
	if total < workersPerGroup {
		total = workersPerGroup
	}
	if total%workersPerGroup != 0 {
		total = ((total / workersPerGroup) + 1) * workersPerGroup
	}
	return total, workersPerGroup
}

type sessionRunnerFunc func(
	ctx context.Context,
	tp *TurnParams,
	peer *net.UDPAddr,
	d *Dispatcher,
	localPort string,
	getConfig bool,
	configCh chan<- string,
	workerID int,
	creds *Credentials,
	deviceID, password string,
	stats *Stats,
	onConfigAttempt func(bool),
) (bool, error)

// WorkerGroup:
// Запускает группу потоков с общими кредами. Ротации нет — работает до смерти воркеров.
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
	sessionMode := tp.VkAuthMode
	if strings.TrimSpace(sessionMode) == "" {
		sessionMode = GetVkAuthMode()
	} else {
		sessionMode = normalizeVkAuthMode(sessionMode)
	}
	fetchCreds := func(callCtx context.Context, hash string, streamID int) (string, string, []string, error) {
		return GetCredsForMode(callCtx, hash, streamID, sessionMode)
	}
	workerGroupWithHooks(
		ctx, groupID, hashIndex, tp, peer, d, localPort,
		getConfig, configCh, workerIDs, pauseFlag,
		deviceID, password, stats, waitReady, signalReady,
		sessionMode, fetchCreds, RunSession, 500*time.Millisecond,
	)
}

func workerGroupWithHooks(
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
	sessionMode string,
	fetchCreds credsFetchFunc,
	runSession sessionRunnerFunc,
	staggerStep time.Duration,
) {
	groupCtx, cancelGroup := context.WithCancel(ctx)
	defer cancelGroup()
	accountMode := sessionMode == "account"

	var signalReadyOnce sync.Once
	closeSignalReady := func() {
		if signalReady != nil {
			signalReadyOnce.Do(func() { close(signalReady) })
		}
	}
	defer func() {
		if tp.accountQuota != nil {
			tp.accountQuota.release(groupID)
		}
		if ctx.Err() == nil {
			closeSignalReady()
		}
	}()

	// Каскадный запуск: ждем свою очередь
	if waitReady != nil {
		log.Printf("[ГРУППА #%d] Ожидание сигнала от предыдущей группы...", groupID)
		select {
		case <-waitReady:
		case <-groupCtx.Done():
			return
		}
	}

	cfgCoord := tp.cfgCoord
	if cfgCoord == nil {
		cfgCoord = &configCoordinator{}
	}
	if !getConfig {
		cfgCoord = &configCoordinator{}
		cfgCoord.sent.Store(1)
	}

	// Doze-mode пауза
	for atomic.LoadInt32(pauseFlag) != 0 {
		if groupCtx.Err() != nil {
			return
		}
		time.Sleep(1 * time.Second)
	}

	const (
		initialCredRetryWait   = 15 * time.Second
		initialCredCaptchaWait = 65 * time.Second
	)

	credStreamID := groupID * 100
	if sessionMode == vkAuthModeTeams {
		emitEvent(Event{Type: EventEvent, Name: "vk_start", Data: ""})
	}
	creds, activeHashIndex, ok := acquireInitialCredsWithQuota(
		groupCtx,
		groupID,
		tp.Hashes,
		hashIndex,
		credStreamID,
		initialCredRetryWait,
		initialCredCaptchaWait,
		tp.accountQuota,
		len(workerIDs),
		func(callCtx context.Context, hash string, streamID int) (string, string, []string, error) {
			credsCtx, credsCancel := context.WithTimeout(callCtx, credsFetchTimeoutForMode(TeamsInitialCredsTimeout, sessionMode))
			defer credsCancel()
			return fetchCreds(credsCtx, hash, streamID)
		},
	)
	if !ok {
		return
	}

	// Регистрируем TURN IP-адреса для исключения из WG-маршрутизации
	registerTurnExcludes(creds.TurnURLs)

	log.Printf("[ГРУППА #%d] Креды OK, TURN: %v, %d воркеров", groupID, creds.TurnURLs, len(workerIDs))
	emitEvent(Event{Type: EventEvent, Name: "vk_creds_ok", Data: fmt.Sprintf("group=%d urls=%d", groupID, len(creds.TurnURLs))})

	var wg sync.WaitGroup
	var credsMu sync.RWMutex
	var refreshMu sync.Mutex
	var lastCredRefresh atomic.Int64 // unix-время последней ПОПЫТКИ обновления

	refreshCreds := func(reason, failedUser, failedPass string) bool {
		refreshMu.Lock()
		defer refreshMu.Unlock()

		if groupCtx.Err() != nil {
			return false
		}

		// Другой воркер уже обновил креды группы — не сбрасываем свежую замену.
		if failedUser != "" {
			credsMu.RLock()
			curUser, curPass := creds.User, creds.Pass
			credsMu.RUnlock()
			if !sameCredsIdentity(curUser, curPass, failedUser, failedPass) {
				return true
			}
		}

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

		if failedUser != "" {
			getStreamCache(credStreamID).invalidateIfMatch(credStreamID, failedUser, failedPass)
			if sessionMode == vkAuthModeTeams {
				dropTeamsStoredIfMatch(getCacheID(credStreamID), failedUser, failedPass)
			}
		} else {
			getStreamCache(credStreamID).invalidate(credStreamID)
			if sessionMode == vkAuthModeTeams {
				dropTeamsStored(getCacheID(credStreamID))
			}
		}
		// Hard timeout 35s — иначе зависший auth endpoint блокирует ретраи навсегда
		// (в режиме аккаунта — время на вход в окне VK).
		// От groupCtx — чтобы Stop или остановка лишней группы не ждали зависшего запроса.
		refreshCtx, refreshCancel := context.WithTimeout(groupCtx, credsFetchTimeoutForMode(35*time.Second, sessionMode))
		defer refreshCancel()
		newCreds, refreshErr := refreshGroupCredsWithQuota(
			refreshCtx,
			tp.Hashes,
			&activeHashIndex,
			credStreamID,
			reason,
			tp.accountQuota,
			groupID,
			len(workerIDs),
			func(hash string) {
				if accountMode {
					InvalidateInjectedTurnCreds(hash)
				}
			},
			fetchCreds,
			func(updated *Credentials) {
				// Новые креды могут прийти с другими TURN-серверами — выводим
				// их из-под WG-маршрута до публикации, иначе соседний воркер
				// откроет сокет раньше установки /32 и зациклится в туннеле.
				registerTurnExcludes(updated.TurnURLs)
				credsMu.Lock()
				creds = updated
				credsMu.Unlock()
			},
		)
		if refreshErr != nil {
			if errors.Is(refreshErr, errAccountHashQuotaFull) {
				log.Printf("[ГРУППА #%d] Ссылка VK недоступна, квота остальных ссылок заполнена — останавливаю лишнюю группу", groupID)
				cancelGroup()
				return false
			}
			log.Printf("[TURN] Не удалось обновить креды после %s: %v", reason, refreshErr)
			return false
		}

		log.Printf("[TURN] Креды обновлены после %s, хеш #%d/%d (ссылка %s), TURN urls=%d",
			reason, activeHashIndex+1, len(tp.Hashes), hashLogTag(tp.Hashes[activeHashIndex]), len(newCreds.TurnURLs))
		return true
	}

	// Сигнализируем следующей группе, что мы успешно запустились (креды получены + 2 сек форы)
	if signalReady != nil {
		go func() {
			select {
			case <-time.After(2000 * time.Millisecond):
				if groupCtx.Err() == nil {
					closeSignalReady()
					log.Printf("[ГРУППА #%d] Успешный старт! Передача эстафеты следующей группе...", groupID)
				}
			case <-groupCtx.Done():
			}
		}()
	}

	for i, wid := range workerIDs {
		wg.Add(1)

		// Stagger: 500мс между воркерами
		workerDelay := time.Duration(i) * staggerStep

		go func(wid int, delay time.Duration) {
			defer wg.Done()

			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-groupCtx.Done():
					return
				}
			}

			shouldGetConfig := getConfig
			attempt := 0
			deadRelayStreak := 0 // подряд таймаутов DTLS-хендшейка (см. deadRelayFastRetries)

			for {
				if groupCtx.Err() != nil {
					return
				}

				getConf := false
				if shouldGetConfig && cfgCoord.sent.Load() == 0 {
					getConf = cfgCoord.inFlight.CompareAndSwap(0, 1)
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
				// конфиг на всё время жизни сессии. Если RunSession завершилась
				// до вызова колбэка (например, TURN 401), слот освобождается
				// сразу после выхода из runSession, чтобы другая группа могла
				// доставить WG-конфиг.
				var onConfigAttempt func(bool)
				var cfgReleased atomic.Bool
				if getConf {
					onConfigAttempt = func(delivered bool) {
						if delivered {
							cfgCoord.sent.Store(1)
							cfgReleased.Store(true)
						} else if cfgReleased.CompareAndSwap(false, true) {
							cfgCoord.inFlight.Store(0)
						}
					}
				}

				sessStart := time.Now()
				_, sessErr := runSession(groupCtx, tp, peer, d, localPort,
					getConf, cc, wid, &credsSnapshot, deviceID, password, stats, onConfigAttempt)
				if getConf && cfgReleased.CompareAndSwap(false, true) && cfgCoord.sent.Load() == 0 {
					cfgCoord.inFlight.Store(0)
				}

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
					if groupCtx.Err() != nil {
						return
					}
					errStr := sessErr.Error()
					errStrLower := strings.ToLower(errStr)

					turnAllocAttrMissing := strings.Contains(errStrLower, "turn allocate") &&
						strings.Contains(errStrLower, "attribute not found")
					turnCredRefreshNeeded := turnAllocAttrMissing ||
						turnErrorNeedsCredRefresh(errStrLower, accountMode)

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
						refreshCreds("TURN Allocate attribute-not-found", credsSnapshot.User, credsSnapshot.Pass)
					} else if turnCredRefreshNeeded {
						log.Printf("[ВОРКЕР #%d] [TURN] Ошибка allocation/кредов, обновляем TURN-креды и повторяем (попытка %d): %s", wid, attempt, errStr)
						refreshCreds("TURN allocation error", credsSnapshot.User, credsSnapshot.Pass)
					} else {
						log.Printf("[ВОРКЕР #%d] Ошибка (попытка %d): %s", wid, attempt, errStr)
					}

					// Раньше «error 29» / «cannot create socket» считались
					// невосстановимыми и воркер выходил навсегда. На практике
					// это временные состояния (сеть ещё не поднялась после сна,
					// VK-флуд-контроль), после которых воркер должен вернуться.
					// Оставляем воркер в retry-цикле с обычным backoff.
				}

				if groupCtx.Err() != nil {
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
				case <-groupCtx.Done():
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
	return credsFetchTimeoutForMode(base, GetVkAuthMode())
}

func credsFetchTimeoutForMode(base time.Duration, mode string) time.Duration {
	switch normalizeVkAuthMode(mode) {
	case "account":
		if vkAccountAuthTimeout > base {
			return vkAccountAuthTimeout
		}
	case vkAuthModeTeams:
		if TeamsInitialCredsTimeout > base {
			return TeamsInitialCredsTimeout
		}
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
	return acquireInitialCredsWithQuota(ctx, groupID, hashes, startIndex, streamID, retryWait, captchaWait, nil, 0, fetch)
}

func acquireInitialCredsWithQuota(
	ctx context.Context,
	groupID int,
	hashes []string,
	startIndex int,
	streamID int,
	retryWait time.Duration,
	captchaWait time.Duration,
	quota *accountHashQuota,
	workers int,
	fetch credsFetchFunc,
) (*Credentials, int, bool) {
	if len(hashes) == 0 {
		return nil, 0, false
	}

	activeIdx := normalizeHashIndex(startIndex, len(hashes))
	log.Printf("[ГРУППА #%d] Запрос кредов (ссылка %s)", groupID, hashLogTag(hashes[activeIdx]))

	// Retry-цикл: при получении капчи VK требует подождать ~60 секунд перед
	// повторной попыткой. Без ретраев группа умирает на первой же капче и
	// теряет воркеров.
	for {
		if ctx.Err() != nil {
			return nil, activeIdx, false
		}

		creds, idx, err := fetchCredsWithHashFailoverWithQuota(ctx, hashes, activeIdx, streamID, "начальный запрос", quota, groupID, workers, nil, fetch)
		activeIdx = idx
		if err == nil {
			return creds, activeIdx, true
		}

		if ctx.Err() != nil || strings.Contains(err.Error(), "FATAL_AUTH") || strings.Contains(err.Error(), "context canceled") {
			log.Printf("[ГРУППА #%d] Ошибка кредов: %v", groupID, err)
			return nil, activeIdx, false
		}

		if errors.Is(err, errAccountHashQuotaFull) {
			log.Printf("[ГРУППА #%d] Все живые ссылки VK уже заняты в пределах квоты — группа остановлена", groupID)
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
			log.Printf("[ГРУППА #%d] Ошибка кредов: все ссылки VK (%d) недоступны (%v)", groupID, len(hashes), err)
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
	anonCallsDisabledMessage      = "VK отключил анонимные звонки — включите режим «VK Teams» или «Аккаунт» в разделе «VK Авторизация» в настройках"
	vkAccountAuthCancelledMessage = "Вход в аккаунт VK отменён"
)

// hashLogTag — короткий необратимый идентификатор ссылки для журналов
// (SHA-256, без байтов самого приглашения).
func hashLogTag(raw string) string {
	sum := sha256.Sum256([]byte(canonicalAccountHash(raw)))
	return fmt.Sprintf("#%x", sum[:3])
}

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
	return fetchCredsWithHashFailoverWithQuota(ctx, hashes, activeIndex, streamID, reason, nil, 0, 0, onBeforeAttempt, fetch)
}

func fetchCredsWithHashFailoverWithQuota(
	ctx context.Context,
	hashes []string,
	activeIndex int,
	streamID int,
	reason string,
	quota *accountHashQuota,
	groupID int,
	workers int,
	onBeforeAttempt func(hash string),
	fetch credsFetchFunc,
) (*Credentials, int, error) {
	if len(hashes) == 0 {
		return nil, 0, fmt.Errorf("no VK hashes configured")
	}

	idx := normalizeHashIndex(activeIndex, len(hashes))
	var lastErr error
	skippedByQuota := false
	for tried := 0; tried < len(hashes); tried++ {
		if ctx.Err() != nil {
			return nil, idx, ctx.Err()
		}
		hash := hashes[idx]
		if quota != nil && !quota.tryAcquire(groupID, hash, workers) {
			skippedByQuota = true
			idx = (idx + 1) % len(hashes)
			continue
		}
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
		_, isDead := asCallUnavailableError(err)
		if !isDead {
			return nil, idx, err
		}
		if quota != nil {
			quota.releaseHash(groupID, hash)
		}
		if len(hashes) <= 1 || tried == len(hashes)-1 {
			break
		}
		nextIdx := (idx + 1) % len(hashes)
		// VK уже ответил на первый хеш — этап DNS пройден, сообщаем схеме до
		// обращения к следующему хешу, чтобы медленный запасной запрос не
		// упал по ложному таймауту DNS.
		emitEvent(Event{Type: EventEvent, Name: "vk_start", Data: ""})
		// Тег [ХЕШ VK] — предупреждение (classifyLevel в backend): подключение
		// продолжается на другом хеше, но мёртвый хеш стоит убрать.
		log.Printf("[ХЕШ VK] Ссылка VK (%s) не найдена или удалена (%v) — пропущена (%s), пробуем хеш #%d/%d (%s); удалите её в настройках",
			hashLogTag(hash), err, reason, nextIdx+1, len(hashes), hashLogTag(hashes[nextIdx]))
		idx = nextIdx
	}
	if skippedByQuota {
		return nil, idx, errAccountHashQuotaFull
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
	return refreshGroupCredsWithQuota(ctx, hashes, activeHashIndex, streamID, reason, nil, 0, 0, onBeforeAttempt, fetch, publish)
}

func refreshGroupCredsWithQuota(
	ctx context.Context,
	hashes []string,
	activeHashIndex *int,
	streamID int,
	reason string,
	quota *accountHashQuota,
	groupID int,
	workers int,
	onBeforeAttempt func(hash string),
	fetch credsFetchFunc,
	publish func(*Credentials),
) (*Credentials, error) {
	newCreds, newHashIndex, err := fetchCredsWithHashFailoverWithQuota(
		ctx,
		hashes,
		*activeHashIndex,
		streamID,
		reason,
		quota,
		groupID,
		workers,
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

// configCoordinator гарантирует, что GETCONF выполняется ровно один раз на
// запуск Core, даже если первая группа завершилась до доставки WG-конфига.
type configCoordinator struct {
	sent     atomic.Int32
	inFlight atomic.Int32
}

// TurnParams — конфигурация TURN
type TurnParams struct {
	Host         string
	Port         string
	Hashes       []string
	WrapKey      []byte // Password-derived WRAP key (32 bytes), nil = disabled
	ObfsMode     string // "audio" or "video" — RTP masking mode
	VkAuthMode   string // закреплённый за сессией режим VK-авторизации
	accountQuota *accountHashQuota
	cfgCoord     *configCoordinator
	pongSeen     *atomic.Bool // общий для запуска флаг: сервер отвечает на keepalive (0xFF pong)
}

// Credentials — учетные данные TURN
type Credentials struct {
	User          string
	Pass          string
	TurnURLs      []string
	CacheStreamID int
}



