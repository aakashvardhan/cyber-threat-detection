import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { homeOf } from '../utils/roles.js';
import { api } from '../api/client.js';
import { Logo } from '../components/icons.jsx';
import PasswordForm from '../components/PasswordForm.jsx';
import Login from '../pages/Login.jsx';

// Login: GET /auth/me says whether the server asks for one, who is signed in and their role. Until the analyst signs
// in (and, after a temporary password, chooses their own), nothing else is rendered, so the replay and the pages
// never call the API without a session.

const AuthContext = createContext({ user: null, role: null, loginRequired: false, logout: async () => {}, setStatus: () => {} });

export function AuthGate({ children }) {
  const [status, setStatus] = useState(null);      // GET /auth/me
  const [error, setError] = useState(null);
  const navigate = useNavigate();
  // after signing in, everyone starts on their home page: analysts on the Overview, admins on System status
  const signedIn = useCallback((s) => {
    setStatus(s);
    if (s?.user && !s.must_change_password) navigate(homeOf(s.role), { replace: true });
  }, [navigate]);

  const check = useCallback(() => api.me().then((s) => { setStatus(s); setError(null); }).catch((e) => setError(e.message)), []);
  useEffect(() => { check(); }, [check]);
  useEffect(() => {
    const expired = () => setStatus((s) => (s ? { ...s, user: null } : s));
    window.addEventListener('auth:required', expired);
    window.addEventListener('auth:changed', check);
    return () => { window.removeEventListener('auth:required', expired); window.removeEventListener('auth:changed', check); };
  }, [check]);

  const logout = useCallback(async () => {
    try { await api.logout(); } finally { setStatus((s) => ({ ...s, user: null })); }
  }, []);

  if (error && !status) {
    return <div className="login-screen"><div className="login-card"><h1>Threat Console</h1><p role="alert">{error}</p>
      <button className="btn" onClick={check}>Retry</button></div></div>;
  }
  if (!status) return null;
  if (status.login_required && !status.user) {
    return <Login onSignedIn={signedIn} />;
  }
  if (status.must_change_password) {
    return (
      <div className="login-screen">
        <div className="login-card" aria-labelledby="choose-title">
          <div className="brand"><Logo />Threat Console</div>
          <h1 id="choose-title">Choose your password</h1>
          <p className="small muted" style={{ margin: 0 }}>Signed in as <strong className="mono">{status.user}</strong> with a temporary password. Choose your own to continue.</p>
          <PasswordForm user={status.user} first onDone={signedIn} />
          <button type="button" className="btn btn-ghost btn-sm" onClick={logout}>Sign out</button>
        </div>
      </div>
    );
  }
  return (
    <AuthContext.Provider value={{ user: status.user, role: status.role, loginRequired: status.login_required, logout, setStatus }}>
      {children}
    </AuthContext.Provider>
  );
}

export const useAuth = () => useContext(AuthContext);
