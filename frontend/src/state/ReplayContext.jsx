import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api/client.js';
import { setUrgentProbability } from '../utils/incidents.js';

// The backend drives the live feed (GET/PUT /live): it replays the held-out test traffic one 5-minute window
// after another, at a multiple of real time. Every console only watches: it polls GET /incidents and GET /live.
// Review mode (asOf) is local to this console: the Overview shows the state as of a past window.

export const SPEED_LABEL = {
  1: '1× real time · 1 window / 5 min',
  60: '60× · 1 window / 5 s',
  300: '300× · 1 window / s',
  1200: '1200× · 4 windows / s',
};
const POLL_RUNNING_MS = 1000;
const POLL_FAST_MS = 400;         // 300x and faster: the clock and the bars move several times a second
const POLL_IDLE_MS = 5000;
const POLL_LIVE_MS = 2000;
const TOAST_MS = 8000;
const ALERT_GAP_MS = 4000;

const ReplayContext = createContext(null);

export function ReplayProvider({ children }) {
  const [data, setData] = useState(null);        // GET /incidents response
  const [live, setLive] = useState(null);        // GET /live response
  const [error, setError] = useState(null);
  const [seenIds, setSeenIds] = useState(null);  // incidents the analyst has already been shown
  const [asOf, setAsOf] = useState(null);        // review mode: ISO time of the window being looked at
  const [toasts, setToasts] = useState([]);
  const [beat, setBeat] = useState(0);           // windows scored since the page opened (the live model's pulse)
  const [alert, setAlert] = useState(null);      // the latest high-confidence attack window: { key, text }
  const [tick, setTick] = useState(null);        // { window_start, at }: when the clock last moved, for a smooth clock
  const lastWindow = useRef(null);
  const lastAlert = useRef(0);
  const known = useRef(null);                    // incident ids already known, to announce only new ones
  const busy = useRef(false);

  const toast = useCallback((items) => {
    const at = Date.now();
    setToasts((prev) => [...items.map((i, k) => ({ ...i, key: `${i.incident_id}-${at}-${k}` })), ...prev].slice(0, 3));
  }, []);
  useEffect(() => {
    if (!toasts.length) return undefined;
    const timer = setTimeout(() => setToasts((prev) => prev.slice(0, -1)), TOAST_MS);
    return () => clearTimeout(timer);
  }, [toasts]);

  const refresh = useCallback(async () => {
    const next = await api.listIncidents();
    setUrgentProbability(next.high_confidence);   // before the re-render, so isUrgent uses the new level
    const ids = next.incidents.map((i) => i.incident_id);
    let newIncidents = [];
    if (known.current) {
      newIncidents = next.incidents.filter((i) => !known.current.has(i.incident_id));
      if (newIncidents.length) toast(newIncidents.slice(-3).reverse());
    }
    known.current = new Set(ids);
    // new windows since the last poll: pulse the live model, and flash the Overview on a high-confidence attack
    const head = next.replay?.window_start ?? null;
    if (head !== lastWindow.current) {
      const prevT = lastWindow.current ? Date.parse(lastWindow.current) : null;
      const fresh = prevT != null ? (next.windows || []).filter((w) => Date.parse(w.window_start) > prevT) : [];
      if (prevT != null && Date.parse(head) > prevT) {
        setBeat((b) => b + Math.max(1, fresh.length));
        // flash for a new high-confidence incident (not every flagged window), at most every few seconds
        const level = next.high_confidence ?? 0.8;
        const hot = newIncidents.filter((i) => i.max_attack_probability >= level)
          .sort((x, y) => y.max_attack_probability - x.max_attack_probability)[0];
        if (hot && Date.now() - lastAlert.current > ALERT_GAP_MS) {
          lastAlert.current = Date.now();
          setAlert({ key: Date.now(), text: `${hot.technique_id} ${hot.technique_name} · ${hot.source_ip}` });
        }
      }
      lastWindow.current = head;
      setTick(head ? { window_start: head, at: Date.now() } : null);
    }
    setData(next);
    setSeenIds((prev) => prev ?? new Set(ids));
    return next;
  }, [toast]);

  const refreshLive = useCallback(async () => {
    const next = await api.live();
    setLive(next);
    if (next.error) setError(next.error);
    return next;
  }, []);

  /** Forget what was announced, e.g. after a reset: the next refresh records incidents without toasts. */
  const startFresh = () => { known.current = null; lastWindow.current = null; setToasts([]); setSeenIds(null); setAsOf(null); };

  // first load; the backend keeps its state between page loads
  useEffect(() => {
    refresh().catch((e) => setError(e.message));
    refreshLive().catch(() => {});   // an older backend without /live: the controls still step and jump
  }, [refresh, refreshLive]);

  // watch the feed: fast while it runs, slowly otherwise (another console may have changed something)
  const running = !!live?.running;
  const fast = (live?.speed ?? 0) >= 300;
  useEffect(() => {
    let stop = false;
    let timer;
    // one request at a time: the next poll starts after the last answer, so a slow backend is not flooded
    const tick = async () => {
      try { await refresh(); } catch (e) { setError(e.message); }
      if (!stop) timer = setTimeout(tick, running ? (fast ? POLL_FAST_MS : POLL_RUNNING_MS) : POLL_IDLE_MS);
    };
    timer = setTimeout(tick, running ? POLL_FAST_MS : POLL_IDLE_MS);
    return () => { stop = true; clearTimeout(timer); };
  }, [running, fast, refresh]);
  useEffect(() => {
    if (!live) return undefined;
    const timer = setInterval(() => { refreshLive().catch(() => {}); }, POLL_LIVE_MS);
    return () => clearInterval(timer);
  }, [live == null, refreshLive]); // eslint-disable-line react-hooks/exhaustive-deps

  const call = useCallback(async (fn) => {
    if (busy.current) return undefined;
    busy.current = true;
    try {
      const out = await fn();
      setError(null);
      return out;
    } catch (e) {
      setError(e.message);
      return undefined;
    } finally {
      busy.current = false;
    }
  }, []);

  const setRunning = useCallback((on) => call(async () => {
    const next = await api.setLive({ running: on });
    setLive(next);
    if (on) setAsOf(null);
    await refresh();
    return next;
  }), [call, refresh]);

  const value = useMemo(() => {
    const finished = !!live?.finished;
    // review mode: only the windows and incidents up to the chosen time
    const cut = asOf ? new Date(asOf).getTime() : null;
    const viewData = data && cut != null ? {
      ...data,
      replay: { ...data.replay, window_start: asOf },
      windows: data.windows.filter((w) => new Date(w.window_start).getTime() <= cut),
    } : data;
    const viewIncidents = (data?.incidents ?? []).filter((i) => cut == null || new Date(i.first_seen).getTime() <= cut);
    return {
      data,
      incidents: data?.incidents ?? [],
      viewData,
      viewIncidents,
      live,
      playing: running,
      finished,
      speed: live?.speed ?? 300,
      speeds: live?.speeds ?? [1, 60, 300, 1200],
      scenarios: live?.scenarios ?? [],
      asOf,
      beat,
      alert,
      tick,
      error,
      seenIds: seenIds ?? new Set(),
      toasts,
      dismissToast: (key) => setToasts((prev) => prev.filter((t) => t.key !== key)),
      /** A short confirmation in the corner, e.g. "Live model changed to HGT". */
      notify: (text, link) => setToasts((prev) => [{ key: `note-${Date.now()}`, note: text, ...(link || {}) }, ...prev].slice(0, 3)),
      togglePlay: () => setRunning(!running),
      pause: () => setRunning(false),
      setSpeed: (speed) => call(async () => setLive(await api.setLive({ speed }))),
      step: () => call(async () => {
        if (running) setLive(await api.setLive({ running: false }));
        setAsOf(null);
        await api.detect();
        await refresh();
      }),
      jumpTo: (windowStart) => call(async () => {
        if (running) setLive(await api.setLive({ running: false }));
        setAsOf(null);
        try {
          await api.detect({ windowStart });
        } catch (e) {
          // The test split has gaps; not every day starts with a recorded window.
          if (e.status === 400) throw new Error(`No traffic was recorded at ${windowStart.replace('T', ' ').replace(':00Z', ' UTC')}. Pick another day.`);
          throw e;
        }
        await refresh();
        await refreshLive();
      }),
      restart: () => call(async () => {
        await api.detect({ reset: true });
        startFresh();
        await refresh();
        await refreshLive();
      }),
      /** Skip to just before the next labelled attack of a kind and keep playing (POST /live/next-attack). */
      nextAttack: (kind) => call(async () => {
        const out = await api.nextAttack(kind);
        setAsOf(null);
        await refresh();
        await refreshLive();
        return out;
      }),
      /** Review mode: look at the Overview as of a past window. Pauses the feed. */
      review: (when) => {
        setAsOf(when);
        if (running) setRunning(false);
      },
      backToLive: () => { setAsOf(null); if (!finished) setRunning(true); },
      /** Switch the live model; the backend restarts the replay, so the new model's incidents start fresh. */
      switchModel: async (id) => {
        await api.setModel(id);
        startFresh();
        await refresh();
        await refreshLive();
      },
      markAllSeen: () => setSeenIds(new Set((data?.incidents ?? []).map((i) => i.incident_id))),
      refresh,
      clearError: () => setError(null),
    };
  }, [data, live, running, asOf, error, seenIds, toasts, beat, alert, tick, call, refresh, refreshLive, setRunning]);

  return <ReplayContext.Provider value={value}>{children}</ReplayContext.Provider>;
}

export function useReplay() {
  const ctx = useContext(ReplayContext);
  if (!ctx) throw new Error('useReplay must be used inside <ReplayProvider>');
  return ctx;
}
