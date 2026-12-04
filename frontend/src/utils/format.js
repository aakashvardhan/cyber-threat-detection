// Display helpers. All times from the API are UTC ISO strings and are shown in UTC.

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const pad = (n) => String(n).padStart(2, '0');

export function hhmm(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
}

/** "22:05:13": arrival times on the live feed (several batches arrive per second at x4). */
export function hms(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
}

export function shortDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return `${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}`;
}

export function dateTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return `${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}, ${d.getUTCFullYear()}, ${hms(iso)} UTC`;
}

/** "Dec 3, 22:05:13–22:05:19 UTC", or with both dates when the span crosses midnight. */
export function timeSpan(first, last) {
  if (!first) return '—';
  if (!last || hms(first) === hms(last)) return `${shortDate(first)}, ${hms(first)} UTC`;
  if (sameDay(first, last)) return `${shortDate(first)}, ${hms(first)}–${hms(last)} UTC`;
  return `${shortDate(first)} ${hms(first)} – ${shortDate(last)} ${hms(last)} UTC`;
}

/** Compact span for table cells: "22:05:13–22:05:19", "22:05:13", or with dates across midnight. */
export function shortSpan(first, last) {
  if (!first) return '—';
  if (!last || hms(first) === hms(last)) return hms(first);
  if (sameDay(first, last)) return `${hms(first)}–${hms(last)}`;
  return `${shortDate(first)} ${hms(first)} – ${shortDate(last)} ${hms(last)}`;
}

export const num = (n) => (n == null ? '—' : Number(n).toLocaleString('en-US'));
/** Model scores at two decimals; never show 1.00 or 0.00, since the model is never certain. */
export const prob = (p) => {
  if (p == null) return '—';
  const x = Number(p);
  if (x >= 0.995) return '>0.99';
  if (x < 0.005) return '<0.01';
  return x.toFixed(2);
};
export const pct = (x, digits = 1) => (x == null ? '—' : `${(x * 100).toFixed(digits)}%`);

export function bytes(b) {
  if (b == null) return '—';
  if (b < 1024) return `${Math.round(b)} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / 1024 / 1024).toFixed(1)} MB`;
}

export const plural = (n, word, many = `${word}s`) => `${num(n)} ${n === 1 ? word : many}`;

export function service(edge) {
  const svc = edge.service || edge.traffic_features?.dominant_zeek_service;
  const port = edge.port ?? edge.traffic_features?.dominant_destination_port;
  if (!svc && port == null) return '—';
  return [svc, port].filter((x) => x != null && x !== '').join('/');
}

export const sameDay = (a, b) => !!a && !!b && new Date(a).toISOString().slice(0, 10) === new Date(b).toISOString().slice(0, 10);
