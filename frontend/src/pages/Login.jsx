import { useState } from 'react';
import { api } from '../api/client.js';
import { Logo } from '../components/icons.jsx';

export default function Login({ onSignedIn }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const s = await api.login(username.trim(), password);
      onSignedIn(s);
    } catch (err) {
      setError(err.message);
      setPassword('');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login-screen">
      <form className="login-card" onSubmit={submit} aria-labelledby="login-title">
        <div className="brand"><Logo />Threat Console</div>
        <h1 id="login-title">Sign in</h1>
        <label className="login-field">
          <span>User name</span>
          <input className="ctl" autoComplete="username" autoFocus value={username} onChange={(e) => setUsername(e.target.value)} required />
        </label>
        <label className="login-field">
          <span>Password</span>
          <input className="ctl" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </label>
        {error && <p className="login-error" role="alert">{error}</p>}
        <button className="btn btn-primary" type="submit" disabled={busy || !username.trim() || !password}>{busy ? 'Signing in…' : 'Sign in'}</button>
        <p className="small muted" style={{ margin: 0 }}>Ask the console's administrator for an account.</p>
      </form>
    </div>
  );
}
