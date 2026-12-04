// Incident rules shared by the pages, so they all rank and label the same way.

export const STATUSES = ['new', 'confirmed', 'investigating', 'contained', 'closed', 'dismissed'];
export const STATUS_LABEL = {
  new: 'New', confirmed: 'Confirmed', investigating: 'Investigating',
  contained: 'Contained', closed: 'Closed', dismissed: 'Benign (dismissed)',
};
/** The Incidents page tabs. Confirming moves an incident straight to Investigating, so there is no Confirmed tab. */
export const TABS = ['new', 'investigating', 'contained', 'closed', 'dismissed'];
export const STATUS_COLOR = {
  new: 'var(--accent)', confirmed: 'var(--sev-high)', investigating: 'var(--sev-medium)',
  contained: 'var(--ok)', closed: 'var(--ok)', dismissed: 'var(--muted)',
};
/** Next step in the workflow for each status, shown as the primary action. */
export const NEXT_ACTION = {
  new: { to: 'confirmed', label: 'Confirm attack' },
  confirmed: { to: 'investigating', label: 'Start investigating' },
  investigating: { to: 'contained', label: 'Mark contained' },
  contained: { to: 'closed', label: 'Close incident' },
};
export const WORKFLOW = ['new', 'confirmed', 'investigating', 'contained', 'closed'];
/** Where Reopen takes an incident that was finished or dismissed. */
export const REOPEN_TO = { closed: 'investigating', dismissed: 'new' };

const SEV_RANK = { high: 3, medium: 2, low: 1 };

/** Probability at or above which an unrated incident counts as urgent (high-confidence).
    Used only when the primary model gives no severity (API: severity is null). Each analyst sets their own on
    My account; GET /incidents returns it (high_confidence) and the live state applies it. */
export const DEFAULT_URGENT_PROBABILITY = 0.8;
let urgentLevel = DEFAULT_URGENT_PROBABILITY;
export const urgentProbability = () => urgentLevel;
export function setUrgentProbability(value) {
  if (typeof value === 'number' && value >= 0.5 && value <= 0.98) urgentLevel = value;
}

export const isOpen = (inc) => !['contained', 'closed', 'dismissed'].includes(inc.status);

export function isUrgent(inc) {
  if (inc.severity) return inc.severity === 'high';
  return inc.max_attack_probability >= urgentLevel;
}

/** Severity first, then attack probability (the API contract's rule when severity is null). */
export function byPriority(a, b) {
  const s = (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0);
  if (s) return s;
  return b.max_attack_probability - a.max_attack_probability;
}

export const hasSeverity = (incidents) => incidents.some((i) => i.severity);

/** Technique shown to people: the analyst's override wins over the model. */
export const techniqueOf = (inc) => inc.technique_override || inc.technique_id;
