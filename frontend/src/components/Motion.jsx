import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { dateTime } from '../utils/format.js';

// Small pieces of motion for the live view: a clock that keeps ticking between windows, a flash when a
// high-confidence attack arrives, and a bump when a number changes. All respect prefers-reduced-motion in CSS.

const WINDOW_MS = 5 * 60 * 1000;

/** True for `ms` after `key` changes (not on the first render). */
export function useFlash(key, ms = 1300) {
  const [on, setOn] = useState(false);
  const first = useRef(true);
  useEffect(() => {
    if (first.current) { first.current = false; return undefined; }
    if (key == null) return undefined;
    setOn(true);
    const t = setTimeout(() => setOn(false), ms);
    return () => clearTimeout(t);
  }, [key, ms]);
  return on;
}

/** Re-runs the .bump animation whenever `value` changes. */
export function Bump({ value, children, className = '', style }) {
  const prev = useRef(value);
  const [n, setN] = useState(0);
  useEffect(() => {
    if (prev.current !== value) { prev.current = value; setN((x) => x + 1); }
  }, [value]);
  return <span key={n} className={`${className}${n ? ' bump' : ''}`} style={style}>{children}</span>;
}

/** Traffic time, moving at the replay speed between windows (to the second) and snapping to each new window. */
export function LiveClock({ tick, playing, speed }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!playing) return undefined;
    const t = setInterval(() => setNow(Date.now()), 200);
    return () => clearInterval(t);
  }, [playing]);
  if (!tick?.window_start) return null;
  const base = Date.parse(tick.window_start);
  const ahead = playing ? Math.min(WINDOW_MS - 1000, Math.max(0, (now - tick.at) * (speed || 1))) : 0;
  const t = new Date(base + ahead).toISOString();
  return (
    <span className="live-clock">
      {dateTime(t).replace(/ UTC$/, '')}<span className="live-sec">:{t.slice(17, 19)}</span> UTC
    </span>
  );
}

/**
 * Slide an element left by `unitPx` per new unit (window / slot) with a CSS transition, so the browser's compositor
 * runs the motion and a busy main thread (the page re-rendering after each poll) cannot make it stutter. Each new
 * batch starts from wherever the running slide is, and the slide lasts a little longer than the time between
 * batches, so it never stops while data keeps coming.
 */
export function useCssSlide(ref, target, { unitPx, active, maxLag = 8, stretch = 1.4 }) {
  const st = useRef({ last: target, at: 0, gap: 500 });
  useLayoutEffect(() => {
    const el = ref.current;
    const s = st.current;
    const now = performance.now();
    const k = target != null && s.last != null ? target - s.last : 0;
    s.last = target;
    if (!el) return;
    const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    if (!active || reduced || k <= 0 || k > maxLag || !(unitPx > 0)) {
      el.style.transition = 'none';
      el.style.transform = '';
      s.at = 0;
      return;
    }
    if (s.at) s.gap = s.gap * 0.7 + Math.min(4000, now - s.at) * 0.3;
    s.at = now;
    const shown = getComputedStyle(el).transform;
    const current = shown && shown !== 'none' ? new DOMMatrixReadOnly(shown).m41 : 0;   // where the running slide is
    el.style.transition = 'none';
    el.style.transform = `translateX(${(current + unitPx * k).toFixed(2)}px)`;
    void el.offsetWidth;                                                             // start from there
    el.style.transition = `transform ${Math.round(s.gap * stretch)}ms linear`;
    el.style.transform = 'translateX(0px)';
  }, [target]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!active && ref.current) { ref.current.style.transition = 'none'; ref.current.style.transform = ''; }
  }, [active, ref]);
}

/**
 * A conveyor for the live timeline: the track moves left at a steady speed, the average rate at which windows really
 * arrive (last ~10 s), and shows the data about `buffer` windows late, so a window that arrives early or late never
 * stops it. The speed is adjusted every half second; the motion itself is a CSS transition run by the compositor, so
 * the page re-rendering after each poll cannot make it stutter.
 *
 * Bar i sits at x = i * unit inside the track; the track's right edge shows window `shown`.
 */
export function useConveyor(ref, { count, unit, viewport, active, nominalRate, buffer = 2.5 }) {
  const st = useRef({ shown: count, arrivals: [], timer: null });
  const live = useRef({});
  live.current = { count, unit, viewport, active, nominalRate };

  // record when windows arrive, to know the real rate
  useEffect(() => {
    const s = st.current;
    const now = performance.now();
    s.arrivals.push([now, count]);
    while (s.arrivals.length > 2 && now - s.arrivals[0][0] > 10000) s.arrivals.shift();
  }, [count]);

  const place = (shown, ms) => {
    const el = ref.current;
    const { unit: u, viewport: w } = live.current;
    if (!el) return;
    el.style.transition = ms ? `transform ${ms}ms linear` : 'none';
    el.style.transform = `translateX(${(w - shown * u).toFixed(2)}px)`;
  };

  useEffect(() => {
    const s = st.current;
    if (!active || !(unit > 0)) {
      clearInterval(s.timer);
      s.timer = null;
      return undefined;
    }
    s.shown = Math.max(0, count - buffer);
    place(s.shown, 0);
    const steer = () => {
      const { count: n, unit: u, viewport: w, nominalRate } = live.current;
      const el = ref.current;
      if (!el) return;
      // where the running transition is now
      const m = getComputedStyle(el).transform;
      const x = m && m !== 'none' ? new DOMMatrixReadOnly(m).m41 : w - s.shown * u;
      let shown = (w - x) / u;
      let lag = n - shown;
      if (lag < 0 || lag > 12) { shown = Math.max(0, n - buffer); lag = buffer; place(shown, 0); }   // far off: snap
      const a = s.arrivals;
      const span = a.length > 1 ? (a[a.length - 1][0] - a[0][0]) / 1000 : 0;
      const measured = span > 1.5 ? (a[a.length - 1][1] - a[0][1]) / span : null;
      const base = Math.min(nominalRate, measured ?? nominalRate);
      const rate = base * Math.max(0.5, Math.min(1.6, 1 + 0.35 * (lag - buffer) / buffer));
      const target = Math.min(n, shown + rate * 1.0);                 // one second ahead, never past the data
      s.shown = shown;
      place(target, 1000);
    };
    steer();
    s.timer = setInterval(steer, 500);
    return () => { clearInterval(s.timer); s.timer = null; };
  }, [active, unit, viewport]); // eslint-disable-line react-hooks/exhaustive-deps
}
