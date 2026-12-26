import { useEffect, useState } from 'react';
import { BrowserRouter, Routes, Route } from 'react-router-dom';
import Layout from './components/Layout';
import Tunnel from './pages/Tunnel';
import Deploy from './pages/Deploy';
import Logs from './pages/Logs';
import Info from './pages/Info';
import SettingsPage from './pages/Settings';
import Exclusions from './pages/Exclusions';
import Toast from './components/Toast';
import CloseDialog from './modals/CloseDialog';
import CaptchaSolve from './modals/CaptchaSolve';
import { wdttLinkStore, parseWdttUrl } from './lib/utils/wdttLink';
import { toastStore } from './lib/stores/toastStore';
import { logStore } from './lib/stores/logStore';
import { tunnelStore } from './lib/stores/tunnelStore';
import { pipelineStore } from './lib/stores/pipelineStore';
import type { LogLevel } from './lib/stores/logStore';
import { EventsOn } from '../wailsjs/runtime/runtime';
import { serverStore, selectionStore, settingsStore } from './lib/store';
import { stripVkUrl } from './lib/utils/qwdttParser';
import { ListProfilesMap, SetTrayEnabled, SetCloseAction, SetCloseActionPreference, GetCurrentState, InstallUpdate } from '../wailsjs/go/backend/App';
import { backend } from '../wailsjs/go/models';

function useWdttPaste() {
  useEffect(() => {
    const handler = (e: ClipboardEvent) => {
      const text = e.clipboardData?.getData('text') ?? '';
      if (!text.trim().startsWith('wdtt://')) return;
      const tag = (document.activeElement as HTMLElement)?.tagName;
      if (tag === 'INPUT' || tag === 'TEXTAREA') return;
      e.preventDefault();
      const link = parseWdttUrl(text.trim());
      if (!link) { toastStore.show('Неверный формат ссылки'); return; }
      wdttLinkStore.set(link);
    };
    document.addEventListener('paste', handler);
    document.body.tabIndex = 0;
    return () => document.removeEventListener('paste', handler);
  }, []);
}

function applyTunnelStatus(s: string) {
  if (s === 'running') { tunnelStore.set('connected'); logStore.push('INFO', '✓ Туннель активен'); }
  else if (s === 'connecting') { tunnelStore.set('connecting'); logStore.push('INFO', '⟳ Подключение...'); }
  else if (s === 'reconnecting') { tunnelStore.set('reconnecting'); logStore.push('WARN', '⟳ Обрыв — переподключение...'); pipelineStore.hide(); }
  else if (s === 'stopped' || s === 'error' || s === 'disconnected') { tunnelStore.set('idle'); logStore.push('INFO', '— Отключено'); pipelineStore.hideIfNotFailed(); }
}

// Сервер, к которому подключён бэкенд (переключили из консоли или до открытия
// окна), делаем выбранным; профиля, которого в окне ещё нет, — добавляем.
async function selectActiveProfile(targetName: string) {
  if (!targetName) return;
  try {
    const profs = await ListProfilesMap();
    if (profs) {
      const all = serverStore.getAll();
      let changed = false;
      for (const s of all) {
        if (s.subscriptionId || profs[s.name]) continue;
        const match = Object.entries(profs).filter(([n, p]) => p.peer === s.host && !all.some(x => x.name === n));
        if (match.length === 1) { s.name = match[0][0]; changed = true; }
      }
      const basePower = all.find(s => !s.subscriptionId)?.power ?? 9;
      for (const [n, p] of Object.entries(profs)) {
        if (!p.peer || all.some(s => !s.subscriptionId && s.name === n)) continue;
        const clean = (p.hashes || []).map(stripVkUrl).filter(Boolean);
        all.push({
          id: crypto.randomUUID(), name: n, host: p.peer, password: p.password || '',
          hashes: [clean[0] ?? '', clean[1] ?? '', clean[2] ?? '', clean[3] ?? ''],
          useGlobalHashes: clean.length === 0, power: basePower,
        });
        changed = true;
      }
      if (changed) serverStore.save(all);
    }
  } catch {
    // ignore
  }
  const s = serverStore.getAll().find(x => !x.subscriptionId && x.name === targetName);
  if (s) {
    selectionStore.set(s.id);
    window.dispatchEvent(new CustomEvent('wdtt_profile_switched', { detail: s.id }));
  }
}

function useWailsEvents() {
  useEffect(() => {
    // Ошибка схемы останавливает подключение — показываем причину тостом,
    // даже если пользователь не на вкладке логов. Один раз на ошибку.
    let lastFailure = '';
    const offs = [
      EventsOn('log', (level: unknown, msg: unknown) => {
        logStore.push((level as LogLevel) ?? 'INFO', String(msg ?? ''));
      }),
      EventsOn('error', (msg: unknown) => {
        logStore.push('ERROR', String(msg ?? ''));
      }),
      EventsOn('state_changed', (status: unknown) => applyTunnelStatus(String(status ?? ''))),
      EventsOn('pipeline_state', (payload: unknown) => {
        const p = payload && typeof payload === 'object' ? payload : {};
        const next = {
          visible: Boolean((p as any).visible),
          current: (p as any).current ?? null,
          completed: Array.isArray((p as any).completed) ? (p as any).completed : [],
          failed: (p as any).failed ?? null,
          timedOut: Boolean((p as any).timedOut),
          timeoutSec: Number((p as any).timeoutSec ?? 0),
          reason: String((p as any).reason ?? ''),
        };
        pipelineStore.setFromBackend(next);
        const failure = next.failed ? pipelineStore.currentDetail(next) : '';
        if (failure && failure !== lastFailure) toastStore.show(failure, 8000);
        lastFailure = failure;
      }),
      EventsOn('event', (name: unknown) => {
        if (name === 'wg_config') tunnelStore.set('connected');
      }),
      EventsOn('vk_auth_required', (hash: unknown) => {
        logStore.push('WARN', `Требуется вход через VK для хеша: ${String(hash ?? '')}`);
        window.dispatchEvent(new CustomEvent('vk_auth_required', { detail: String(hash ?? '') }));
      }),
      EventsOn('captcha_required', (data: unknown) => {
        const str = String(data ?? '');
        logStore.push('WARN', 'Требуется решение капчи');
        // Извлекаем redirectURI из data (формат: mode|redirectURI|sessionToken)
        const parts = str.split('|');
        if (parts.length >= 2) {
          window.open(parts[1], '_blank');
        }
        window.dispatchEvent(new CustomEvent('captcha_required', { detail: str }));
      }),
      EventsOn('profile_switched', (name: unknown) => { void selectActiveProfile(String(name ?? '')); }),
    ];
    return () => offs.forEach(off => off());
  }, []);
}

export default function App() {
  useWailsEvents();
  useWdttPaste();
  const [closeDialog, setCloseDialog] = useState(false);
  const [showCaptcha, setShowCaptcha] = useState(false);
  const [updateStatus, setUpdateStatus] = useState<backend.UpdateStatus | null>(null);
  const [showUpdateModal, setShowUpdateModal] = useState(false);
  const [updateSubmitting, setUpdateSubmitting] = useState(false);

  useEffect(() => {
    const s = settingsStore.get();
    SetTrayEnabled(s.tray);
    SetCloseActionPreference(s.closeAction);
  }, []);

  useEffect(() => {
    const off1 = EventsOn('show_close_dialog', () => setCloseDialog(true));
    const off2 = EventsOn('captcha_required', () => setShowCaptcha(true));
    let disposed = false;
    let updateSeen = false;
    const off3 = EventsOn('update_status', (payload: unknown) => {
      if (!payload || typeof payload !== 'object') return;
      updateSeen = true;
      const st = backend.UpdateStatus.createFrom(payload);
      setUpdateStatus(st);
    });
    const off4 = EventsOn('update_prompt', (payload: unknown) => {
      if (payload && typeof payload === 'object') {
        setUpdateStatus(backend.UpdateStatus.createFrom(payload));
      }
      setShowUpdateModal(true);
    });
    const onOpenModal = (e: Event) => {
      const detail = (e as CustomEvent<backend.UpdateStatus | undefined>).detail;
      if (detail) setUpdateStatus(detail);
      setShowUpdateModal(true);
    };
    window.addEventListener('wdtt_open_update_modal', onOpenModal);
    // Все слушатели (и здесь, и в useWailsEvents) уже подписаны — берём снимок
    // того, что произошло до загрузки окна: туннель службы мог работать давно.
    // Событие или действие пользователя, пришедшее раньше ответа, новее снимка.
    const revision = tunnelStore.revision();
    GetCurrentState().then(st => {
      if (disposed || !st) return;
      tunnelStore.setService(st.service);
      if (tunnelStore.revision() === revision && st.state !== 'disconnected') {
        applyTunnelStatus(st.state);
        if (st.profile) void selectActiveProfile(st.profile);
      }
      const up = st.update;
      if (!updateSeen && up && up.state !== 'idle') {
        setUpdateStatus(up);
        if (up.state === 'ready' && up.version) setShowUpdateModal(true);
      }
    }).catch(() => {});
    return () => {
      disposed = true;
      off1();
      off2();
      off3();
      off4();
      window.removeEventListener('wdtt_open_update_modal', onOpenModal);
    };
  }, []);

  const updateBusy = updateSubmitting ||
    updateStatus?.state === 'checking' ||
    updateStatus?.state === 'downloading' ||
    updateStatus?.state === 'applying';

  const handleInstallUpdate = () => {
    if (updateBusy) return;
    setUpdateSubmitting(true);
    const pre = Boolean(updateStatus?.prerelease);
    InstallUpdate(pre).catch((err: unknown) => {
      setUpdateSubmitting(false);
      const msg = err instanceof Error ? err.message : String(err ?? 'Ошибка обновления');
      setUpdateStatus(prev => backend.UpdateStatus.createFrom({
        ...(prev ?? { currentVersion: '', progress: 0, staged: false }),
        state: 'error',
        error: msg,
      }));
    });
  };

  const handleCloseChoice = (action: 'hide' | 'exit', remember: boolean) => {
    setCloseDialog(false);
    if (remember) {
      const s = settingsStore.get();
      const next = { ...s, closeAction: action };
      settingsStore.save(next);
    }
    SetCloseAction(action, remember);
  };

  return (
    <BrowserRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route path="/" element={<Tunnel />} />
          <Route path="/deploy" element={<Deploy />} />
          <Route path="/logs" element={<Logs />} />
          <Route path="/info" element={<Info />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="/exclusions" element={<Exclusions />} />
        </Route>
      </Routes>
      <Toast />
      {closeDialog && (
        <CloseDialog
          onClose={() => setCloseDialog(false)}
          onChoose={handleCloseChoice}
        />
      )}
      {showCaptcha && (
        <CaptchaSolve onClose={() => setShowCaptcha(false)} />
      )}
      {showUpdateModal && updateStatus && updateStatus.version && (
        <div style={{
          position: 'fixed', inset: 0, zIndex: 9999,
          background: 'rgba(0,0,0,0.55)', display: 'flex',
          alignItems: 'center', justifyContent: 'center',
        }} onClick={() => { if (!updateBusy) setShowUpdateModal(false); }}>
          <div style={{
            background: 'var(--surface)', borderRadius: 'var(--r-card)',
            padding: 24, maxWidth: 440, width: '92%',
            boxShadow: '0 8px 32px rgba(0,0,0,0.35)',
            border: '1px solid var(--border)',
          }} onClick={e => e.stopPropagation()}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
              <h3 style={{ margin: 0, color: 'var(--text)', fontSize: 18 }}>Доступно обновление</h3>
              {updateStatus.prerelease && (
                <span style={{
                  fontSize: 11, fontWeight: 600, padding: '2px 8px',
                  borderRadius: 'var(--r-pill)', background: 'var(--accent-soft)', color: 'var(--accent)',
                }}>pre-release</span>
              )}
            </div>
            <p style={{ margin: '0 0 12px', color: 'var(--text-2)', fontSize: 14, lineHeight: 1.45 }}>
              Версия <strong style={{ color: 'var(--text)' }}>v{updateStatus.version}</strong>{' '}
              {updateStatus.staged
                ? 'уже загружена и проверена. Нажмите «Обновить» сейчас или «Позже» — она установится сама при следующем запуске.'
                : 'готова к установке. Приложение скачает её, проверит контрольную сумму SHA-256 и перезапустится.'}
            </p>
            {updateStatus.body && updateStatus.body.trim() && (
              <div style={{
                margin: '0 0 14px', padding: '10px 12px',
                background: 'var(--surface-2)', border: '1px solid var(--border-2)',
                borderRadius: 'var(--r-input)', color: 'var(--text-2)',
                fontSize: 12, lineHeight: 1.45, maxHeight: 140, overflowY: 'auto',
                whiteSpace: 'pre-wrap',
              }}>
                {updateStatus.body.trim()}
              </div>
            )}
            {updateBusy && (
              <div style={{ margin: '0 0 16px' }}>
                <div style={{
                  height: 8, borderRadius: 999, background: 'var(--bg-2)',
                  overflow: 'hidden', marginBottom: 8,
                }}>
                  <div style={{
                    height: '100%',
                    width: `${Math.max(4, Math.min(100, updateStatus.state === 'applying' ? 100 : updateStatus.progress))}%`,
                    background: 'var(--accent)',
                    transition: 'width 0.15s ease',
                  }} />
                </div>
                <div style={{ fontSize: 12, color: 'var(--text-3)' }}>
                  {updateStatus.state === 'applying'
                    ? 'Замена файлов и перезапуск приложения…'
                    : updateStatus.state === 'checking'
                      ? 'Проверка обновления…'
                      : `Загрузка и проверка SHA-256… ${updateStatus.progress}%`}
                </div>
              </div>
            )}
            {updateStatus.state === 'error' && updateStatus.error && (
              <div style={{
                margin: '0 0 14px', padding: '8px 12px',
                borderRadius: 'var(--r-input)', border: '1px solid var(--danger)',
                color: 'var(--danger)', fontSize: 12, lineHeight: 1.4,
              }}>
                {updateStatus.error}
              </div>
            )}
            <div style={{ display: 'flex', gap: 10, justifyContent: 'flex-end' }}>
              <button
                type="button"
                disabled={updateBusy}
                onClick={() => setShowUpdateModal(false)}
                style={{
                  padding: '9px 16px',
                  borderRadius: 'var(--r-pill)',
                  border: '1px solid var(--border)',
                  background: 'var(--surface-2)',
                  color: 'var(--text-2)',
                  fontSize: 13,
                  fontWeight: 600,
                  cursor: updateBusy ? 'default' : 'pointer',
                  opacity: updateBusy ? 0.5 : 1,
                  fontFamily: 'Geist, sans-serif',
                }}
              >
                {updateStatus.state === 'error' ? 'Закрыть' : 'Позже'}
              </button>
              <button
                type="button"
                disabled={updateBusy}
                onClick={handleInstallUpdate}
                style={{
                  padding: '9px 18px',
                  borderRadius: 'var(--r-pill)',
                  border: '1px solid var(--accent)',
                  background: 'var(--accent)',
                  color: 'var(--accent-fg)',
                  fontSize: 13,
                  fontWeight: 600,
                  cursor: updateBusy ? 'default' : 'pointer',
                  opacity: updateBusy ? 0.7 : 1,
                  fontFamily: 'Geist, sans-serif',
                }}
              >
                {updateBusy
                  ? 'Обновление…'
                  : updateStatus.state === 'error'
                    ? 'Повторить'
                    : 'Обновить'}
              </button>
            </div>
          </div>
        </div>
      )}
    </BrowserRouter>
  );
}

