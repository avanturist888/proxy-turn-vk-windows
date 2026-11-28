package backend

import (
	"context"
	"testing"
	"time"

	"wg-turn-client/core"
)

// testPipeline — контроллер схемы с заглушкой UI-событий и счётчиком остановок.
func testPipeline(t *testing.T) (*Orchestrator, *pipelineController, <-chan struct{}) {
	t.Helper()
	stopped := make(chan struct{}, 1)
	pc := newPipelineController(func() { stopped <- struct{}{} })
	pc.emit = func(context.Context, string, ...interface{}) {}
	t.Cleanup(pc.close)
	return &Orchestrator{appCtx: context.Background(), pipeline: pc}, pc, stopped
}

func pipelineSnapshot(pc *pipelineController) pipelineState {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	st := pc.state
	st.Completed = append([]string(nil), pc.state.Completed...)
	return st
}

func hasStep(st pipelineState, step connectionStep) bool {
	for _, c := range st.Completed {
		if c == string(step) {
			return true
		}
	}
	return false
}

func TestPipelineVKFatalFailsOnVKNotDNS(t *testing.T) {
	o, pc, stopped := testPipeline(t)
	const reason = "Ссылка VK (deadhash…) не найдена или удалена — замените или удалите хеш в настройках"

	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "wrap_ready"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "pipeline_start"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_fatal", Data: reason})

	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("vk_fatal must stop the session immediately")
	}
	st := pipelineSnapshot(pc)
	if st.Failed == nil || *st.Failed != string(stepVK) {
		t.Fatalf("expected failed=vk, got %v", st.Failed)
	}
	if !hasStep(st, stepDNS) {
		t.Fatalf("expected dns completed, got %v", st.Completed)
	}
	if st.Reason != reason || st.TimedOut {
		t.Fatalf("expected reason %q without timeout, got reason=%q timedOut=%v", reason, st.Reason, st.TimedOut)
	}
}

func TestPipelineVKStartLeavesDNS(t *testing.T) {
	o, pc, _ := testPipeline(t)
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "pipeline_start"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_start"})
	st := pipelineSnapshot(pc)
	if st.Current != stepVK || !hasStep(st, stepDNS) {
		t.Fatalf("expected current=vk with dns completed, got current=%s completed=%v", st.Current, st.Completed)
	}
}

func TestPipelineCredsOKAdvancesPastReadyWrap(t *testing.T) {
	o, pc, _ := testPipeline(t)
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "wrap_ready"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "pipeline_start"})
	if st := pipelineSnapshot(pc); st.Current != stepDNS {
		t.Fatalf("pipeline_start must move to dns, got %s", st.Current)
	}
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_creds_ok"})
	st := pipelineSnapshot(pc)
	if st.Current != stepTurn || !hasStep(st, stepDNS) || !hasStep(st, stepVK) {
		t.Fatalf("expected current=turn with dns,vk completed, got current=%s completed=%v", st.Current, st.Completed)
	}
}

func TestPipelineCaptchaWaitDisarmsAndVKStartRearmsTimer(t *testing.T) {
	o, pc, _ := testPipeline(t)
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "pipeline_start"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "captcha_wait"})

	pc.mu.Lock()
	timer := pc.timer
	pc.mu.Unlock()
	st := pipelineSnapshot(pc)
	if st.Current != stepCaptcha || !hasStep(st, stepDNS) {
		t.Fatalf("expected current=captcha with dns completed, got current=%s completed=%v", st.Current, st.Completed)
	}
	if timer != nil {
		t.Fatalf("expected timer to be disarmed while waiting on captcha")
	}

	// После окончания паузы капчи повторный запрос VK должен вернуть этап на vk и снова взвести таймер.
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_start"})
	pc.mu.Lock()
	timer = pc.timer
	pc.mu.Unlock()
	st = pipelineSnapshot(pc)
	if st.Current != stepVK || timer == nil {
		t.Fatalf("expected current=vk with armed timer after captcha wait, got current=%s timer=%v", st.Current, timer)
	}
}

func TestPipelineCaptchaWaitIgnoredAfterCredsOK(t *testing.T) {
	o, pc, _ := testPipeline(t)
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "wrap_ready"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "pipeline_start"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_creds_ok"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "captcha_wait"})

	pc.mu.Lock()
	timer := pc.timer
	pc.mu.Unlock()
	st := pipelineSnapshot(pc)
	if st.Current != stepTurn || timer == nil {
		t.Fatalf("captcha_wait from another group after vk_creds_ok must not revert turn or disarm timer, got current=%s timer=%v", st.Current, timer)
	}
}

func TestPipelineLateVKFatalAfterWGUpIgnored(t *testing.T) {
	o, pc, stopped := testPipeline(t)
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "pipeline_start"})
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "wg_up"})

	if failed := o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_fatal", Data: "late"}); failed {
		t.Fatalf("late vk_fatal after wg_up must not report pipeline failure")
	}
	st := pipelineSnapshot(pc)
	if st.Failed != nil {
		t.Fatalf("expected no failure after wg_up, got %v", *st.Failed)
	}
	select {
	case <-stopped:
		t.Fatal("late vk_fatal must not stop an already-up session")
	default:
	}
}

func TestPipelineStaleTimerDoesNotFailNextStep(t *testing.T) {
	o, pc, stopped := testPipeline(t)
	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "pipeline_start"})

	pc.mu.Lock()
	staleGen := pc.timerGen
	pc.mu.Unlock()

	o.handlePipelineEvent(core.Event{Type: core.EventEvent, Name: "vk_start"})

	// Вызываем реальный обработчик истечения таймера со старым поколением.
	pc.onStepTimeout(o.appCtx, stepDNS, staleGen, 30*time.Second)

	st := pipelineSnapshot(pc)
	if st.Failed != nil || st.Current != stepVK {
		t.Fatalf("stale timer must not fail vk step, got current=%s failed=%v", st.Current, st.Failed)
	}
	select {
	case <-stopped:
		t.Fatal("stale timer must not stop session")
	default:
	}
}
