// Labels for retrieved evidence. Report chunks from CTI-HAL, an uploaded report or a CISA advisory share the
// source "cti"; `origin` says which ("upload", "cisa"; none for CTI-HAL).

const ORIGIN = { upload: 'Added report', cisa: 'CISA advisory' };

export function evidenceLabel(e, labels) {
  if (e.source === 'cti' && ORIGIN[e.origin]) return ORIGIN[e.origin];
  return labels[e.source] || e.source;
}
