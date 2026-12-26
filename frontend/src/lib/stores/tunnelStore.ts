import type { TunnelState } from '../types';

type Listener = (state: TunnelState) => void;

let state: TunnelState = 'idle';
let revision = 0;
let service = false;
const listeners = new Set<Listener>();

export const tunnelStore = {
  get: () => state,
  set: (s: TunnelState) => {
    state = s;
    revision++;
    listeners.forEach(fn => fn(state));
  },
  /** Растёт с каждым изменением: снимок состояния старше события не применяем. */
  revision: () => revision,
  /** Туннель держит служба Windows, а не это окно. */
  isService: () => service,
  setService: (v: boolean) => { service = v; },
  subscribe: (fn: Listener) => {
    listeners.add(fn);
    fn(state);
    return () => { listeners.delete(fn); };
  },
};

