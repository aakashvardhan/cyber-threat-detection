import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { api } from '../api/client.js';
import { setUrgentProbability } from '../utils/incidents.js';
import { playAlert, readMuted, saveMuted } from '../utils/alertSound.js';
import { useAuth } from './AuthContext.jsx';

// The backend runs the live feed (GET/PUT /live): it plays the held-out test traffic as a live stream, one batch
// (5 minutes of traffic) after another at x1-x8 batches per second, stamps each batch with its arrival time and
// starts over when the data runs out. Every console only watches: it polls GET /incidents and GET /live.

export const SPEED_LABEL = {
  1: '×1 · 1 batch / s',
  2: '×2 · 2 batches / s',
  4: '×4 · 4 batches / s',
  8: '×8 · 8 batches / s',
};
const POLL_RUNNING_MS = 400;
const POLL_IDLE_MS = 5000;
const POLL_LIVE_MS = 2000;
const TOAST_MS = 8000;
const MAX_TOASTS = 3;
const ALERT_GAP_MS = 4000;        // the Overview flash and the alert sound: at most once every few seconds

const ReplayContext = createContext(null);

export function ReplayProvider({ children }) {
  // alerts (pop-ups and sound) are for analysts; an admin account gets none
  const { role } = useAuth();
  const alertsOn = useRef(role !== 'admin');
  alertsOn.current = role !== 'admin';
  const [data, setData] = useState(null);        // GET /incidents response
  const [live, setLive] = useState(null);        // GET /live response
  const [error, setError] = useState(null);
  const [seenIds, setSeenIds] = useState(null);  // incidents the analyst has already been shown
  const [toasts, setToasts] = useState([]);
  const [beat, setBeat] = useState(0);           // batches scored since the page opened (the live model's pulse)
  const [alert, setAlert] = useState(null);      // the latest high-confidence attack: { key, text }
  const [muted, setMuted] = useState(readMuted);
  const lastBatch = useRef(null);
  const lastAlert = useRef(0);
  const known = useRef(null);                    // incident ids already known, to announce only new ones
  const busy = useRef(false);
  const mutedRef = useRef(muted);
  mutedRef.current = muted;

  const toast = useCallback((items) => {
    const at = Date.now();
    setToasts((prev) => [...items.map((i, k) => ({ ...i, key: `${i.incident_id}-${at}-${k}` })), ...prev].slice(0, MAX_TOASTS));
  }, []);
  useEffect(() => {
    if (!toasts.length) return undefined;
    const timer = setTimeout(() => setToasts((prev) => prev.slice(0, -1)), TOAST_MS);
    return () => clearTimeout(timer);
  }, [toasts]);

  const refresh = useCallback(async () => {
    const next = await api.listIncidents();
    setUrgentProbability(next.high_confidence);   // before the re-render, so isUrgent uses the analyst's level
    const ids = next.incidents.map((i) => i.incident_id);
    let newIncidents = [];
    if (known.current) {
      newIncidents = next.incidents.filter((i) => !known.current.has(i.incident_id));
      // only incidents at or above the analyst's alert threshold pop up (the rest wait in the Incidents list)
      const alerting = newIncidents.filter((i) => i.max_attack_probability >= (next.high_confidence ?? 0.8));
      if (alerting.length && alertsOn.current) toast(alerting.slice(-MAX_TOASTS).reverse());
    }
    known.current = new Set(ids);
    // new batches since the last poll: pulse the live model; a new incident at or above the analyst's alert
    // threshold flashes the Overview and plays the alert sound (at most every few seconds)
    const head = next.replay?.batch ?? 0;
    if (lastBatch.current != null && head > lastBatch.current) {
      setBeat((b) => b + Math.min(50, head - lastBatch.current));
      const level = next.high_confidence ?? 0.8;
      const hot = newIncidents.filter((i) => i.max_attack_probability >= level)
        .sort((x, y) => y.max_attack_probability - x.max_attack_probability)[0];
      if (hot && Date.now() - lastAlert.current > ALERT_GAP_MS) {
        lastAlert.current = Date.now();
        setAlert({ key: Date.now(), text: `${hot.technique_id} ${hot.technique_name} · ${hot.source_ip}` });
        if (!mutedRef.current && alertsOn.current) playAlert();
      }
    }
    lastBatch.current = head;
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

  /** Forget what was announced, e.g. after a model switch: the next refresh records incidents without toasts. */
  const startFresh = () => { known.current = null; lastBatch.current = null; setToasts([]); setSeenIds(null); };

  // first load; the backend keeps its state between page loads. When an analyst signs in, the live feed starts
  // (an admin's sign-in leaves it as it is; with login off nothing starts on its own)
  const started = useRef(false);
  useEffect(() => {
    refresh().catch((e) => setError(e.message));
    refreshLive().then((l) => {
      if (role === 'analyst' && !started.current && l && !l.running) {
        started.current = true;
        api.setLive({ running: true }).then(setLive).catch(() => {});
      }
    }).catch(() => {});
  }, [refresh, refreshLive, role]);

  // watch the feed: fast while it runs, slowly otherwise (another console may have changed something)
  const running = !!live?.running;
  useEffect(() => {
    let stop = false;
    let timer;
    // one request at a time: the next poll starts after the last answer, so a slow backend is not flooded
    const tick = async () => {
      try { await refresh(); } catch (e) { setError(e.message); }
      if (!stop) timer = setTimeout(tick, running ? POLL_RUNNING_MS : POLL_IDLE_MS);
    };
    timer = setTimeout(tick, running ? POLL_RUNNING_MS : POLL_IDLE_MS);
    return () => { stop = true; clearTimeout(timer); };
  }, [running, refresh]);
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
    await refresh();
    return next;
  }), [call, refresh]);

  const value = useMemo(() => {
    const incidents = data?.incidents ?? [];
    return {
      data,
      incidents,
      // kept for the pages that used the old review mode: the console always shows the live state now
      viewData: data,
      viewIncidents: incidents,
      asOf: null,
      live,
      playing: running,
      finished: !!live?.finished,
      speed: live?.speed ?? 4,
      speeds: live?.speeds ?? [1, 2, 4, 8],
      scenarios: live?.scenarios ?? [],
      beat,
      alert,
      error,
      muted,
      /** Mute or unmute the alert sound (unmuting plays it once, so the analyst hears what it sounds like). */
      toggleMuted: () => {
        const next = !muted;
        setMuted(next);
        saveMuted(next);
        if (!next) playAlert();
      },
      seenIds: seenIds ?? new Set(),
      toasts,
      dismissToast: (key) => setToasts((prev) => prev.filter((t) => t.key !== key)),
      /** A short confirmation in the corner, e.g. "Live model changed to HGT". */
      notify: (text, link) => setToasts((prev) => [{ key: `note-${Date.now()}`, note: text, ...(link || {}) }, ...prev].slice(0, MAX_TOASTS)),
      togglePlay: () => setRunning(!running),
      pause: () => setRunning(false),
      setSpeed: (speed) => call(async () => setLive(await api.setLive({ speed }))),
      /** Skip to just before the next labelled attack of a kind and keep playing (POST /live/next-attack). */
      nextAttack: (kind) => call(async () => {
        const out = await api.nextAttack(kind);
        await refresh();
        await refreshLive();
        return out;
      }),
      /** Switch the live model (admins); the backend restarts the feed, so the new model's incidents start fresh. */
      switchModel: async (id) => {
        await api.setModel(id);
        startFresh();
        await refresh();
        await refreshLive();
      },
      markAllSeen: () => setSeenIds(new Set(incidents.map((i) => i.incident_id))),
      refresh,
      clearError: () => setError(null),
    };
  }, [data, live, running, error, seenIds, toasts, beat, alert, muted, call, refresh, refreshLive, setRunning]);

  return <ReplayContext.Provider value={value}>{children}</ReplayContext.Provider>;
}

export function useReplay() {
  const ctx = useContext(ReplayContext);
  if (!ctx) throw new Error('useReplay must be used inside <ReplayProvider>');
  return ctx;
}
