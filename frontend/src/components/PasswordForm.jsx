import { useState } from 'react';
import { api } from '../api/client.js';

const MIN = 10;

/** Change your own password: current, new, repeat. Used at the first sign-in and from the sidebar. */
export default function PasswordForm({ user, onDone, onCancel, first = false }) {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [again, setAgain] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const submit = async (e) => {
    e.preventDefault();
    if (next.length < MIN) return setError(`Use at least ${MIN} characters`);
    if (next !== again) return setError("The two new passwords don't match");
    if (next === current) return setError('Choose a password that is not the old one');
    if (user && next.toLowerCase().includes(user.toLowerCase())) return setError("Don't put your name in the password");
    setBusy(true);
    setError(null);
    try {
      const status = await api.changePassword(current, next);
      onDone(status);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
    return null;
  };
  const field = (label, value, set, auto, focus) => (
    <label className="login-field">
      <span>{label}</span>
      <input className="ctl" type="password" autoComplete={auto} autoFocus={focus} value={value}
        onChange={(e) => { set(e.target.value); setError(null); }} required />
    </label>
  );
  return (
    <form onSubmit={submit} className="password-form">
      {field(first ? 'Temporary password' : 'Current password', current, setCurrent, 'current-password', true)}
      {field('New password', next, setNext, 'new-password')}
      {field('Repeat the new password', again, setAgain, 'new-password')}
      <p className="small muted" style={{ margin: 0 }}>At least {MIN} characters; not the old one and not your name. Your other sessions sign out.</p>
      {error && <p className="login-error" role="alert">{error}</p>}
      <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
        {onCancel && <button type="button" className="btn" onClick={onCancel}>Cancel</button>}
        <button className="btn btn-primary" disabled={busy || !current || !next || !again}>
          {busy ? 'Saving…' : first ? 'Save and continue' : 'Change password'}
        </button>
      </div>
    </form>
  );
}
