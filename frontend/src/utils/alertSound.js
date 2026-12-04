// The alert sound for a new high-confidence incident, made with the Web Audio API (no audio file). Sound is on by
// default. Browsers only allow sound after the user has interacted with the page (a click or a key press), so until
// then the console shows "Click to enable sound"; the first click anywhere unlocks it. Muting is remembered in this
// browser.

const MUTE_KEY = 'console.alertMuted.v2';      // v2: everyone starts with sound on again
let ctx = null;
const listeners = new Set();

/** True once the browser lets the page play sound. */
export const soundUnlocked = () => !!ctx && ctx.state === 'running';

/** Call fn(unlocked) whenever that changes; returns the unsubscribe function. */
export function onSoundUnlock(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function context() {
  if (ctx) return ctx;
  const Ctor = window.AudioContext || window.webkitAudioContext;
  if (!Ctor) return null;
  try { ctx = new Ctor(); } catch { ctx = null; }
  return ctx;
}

function unlock() {
  const c = context();
  if (!c) return;
  const tell = () => listeners.forEach((fn) => fn(c.state === 'running'));
  if (c.state === 'suspended') c.resume().then(tell).catch(() => {});
  else tell();
}
if (typeof window !== 'undefined') {
  window.addEventListener('pointerdown', unlock, { passive: true });
  window.addEventListener('keydown', unlock);
}

export function readMuted() {
  try { return localStorage.getItem(MUTE_KEY) === 'true'; } catch { return false; }
}

export function saveMuted(muted) {
  try { localStorage.setItem(MUTE_KEY, muted ? 'true' : 'false'); } catch { /* storage off */ }
}

/** A low security alarm (about 1.4 s): two deep, rising "whoop" sirens like an intruder alarm. Sawtooth tones
    sweep up from about 140 Hz, through a low-pass filter so they sound deep rather than shrill. Silent when the
    browser has not allowed sound yet. */
export function playAlert() {
  const c = context();
  if (!c || c.state !== 'running') return;
  const now = c.currentTime;
  const lowpass = c.createBiquadFilter();
  lowpass.type = 'lowpass';
  lowpass.frequency.value = 900;
  lowpass.Q.value = 4;
  const out = c.createGain();
  out.gain.value = 0.55;
  const comp = c.createDynamicsCompressor();
  lowpass.connect(out).connect(comp).connect(c.destination);

  [0, 0.7].forEach((at) => {
    // two detuned sawtooth voices make the siren thick
    [0, 7].forEach((detune) => {
      const osc = c.createOscillator();
      const g = c.createGain();
      osc.type = 'sawtooth';
      osc.detune.value = detune;
      osc.frequency.setValueAtTime(140, now + at);
      osc.frequency.exponentialRampToValueAtTime(330, now + at + 0.55);
      g.gain.setValueAtTime(0.0001, now + at);
      g.gain.exponentialRampToValueAtTime(0.5, now + at + 0.06);
      g.gain.setValueAtTime(0.5, now + at + 0.48);
      g.gain.exponentialRampToValueAtTime(0.0001, now + at + 0.62);
      osc.connect(g).connect(lowpass);
      osc.start(now + at);
      osc.stop(now + at + 0.64);
    });
  });
}
