import { useCallback, useEffect, useState } from 'react';
import { api } from '../api/client.js';
import Modal from '../components/Modal.jsx';
import AlertLevel from '../components/AlertLevel.jsx';
import { ReplayStrip } from '../components/ReplayBar.jsx';
import { useAuth } from '../state/AuthContext.jsx';
import PasswordForm from '../components/PasswordForm.jsx';
import { dateTime } from '../utils/format.js';

// Users: everyone sees their own account and changes their password here; admins also manage everyone's accounts.
// Passwords are stored as salted hashes; a new or reset account gets a temporary password shown once here, and its
// owner chooses their own at the first sign-in.

function TempPassword({ title, password, onClose }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(password); setCopied(true); } catch { setCopied(false); }
  };
  return (
    <Modal title={title} onClose={onClose} footer={<button className="btn btn-primary" onClick={onClose}>Done</button>}>
      <p className="small muted" style={{ margin: 0 }}>
        Temporary password. It is shown only now: copy it and send it to them privately (not in a group chat).
        They choose their own password at the first sign-in.
      </p>
      <div className="temp-password">
        <span className="mono" data-testid="temp-password">{password}</span>
        <button className="btn btn-sm" onClick={copy}>{copied ? 'Copied' : 'Copy'}</button>
      </div>
    </Modal>
  );
}

function AddUser({ onCancel, onAdded }) {
  const [name, setName] = useState('');
  const [role, setRole] = useState('analyst');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const submit = async () => {
    const n = name.trim();
    if (!n) return setError('Enter a name');
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(n)) return setError("Use letters, digits, '.', '_' and '-'");
    setBusy(true);
    try { onAdded(await api.createUser(n, role)); } catch (e) { setError(e.message); setBusy(false); }
    return null;
  };
  return (
    <Modal title="Add user" onClose={onCancel}
      footer={<><button className="btn" onClick={onCancel}>Cancel</button><button className="btn btn-primary" disabled={busy} onClick={submit}>Add</button></>}>
      <label className="dialog-field">
        <span className="small muted">Name</span>
        <input className="ctl" value={name} autoFocus placeholder="vedika" onChange={(e) => { setName(e.target.value); setError(null); }}
          onKeyDown={(e) => e.key === 'Enter' && submit()} />
      </label>
      <label className="dialog-field">
        <span className="small muted">Role</span>
        <select className="ctl" value={role} onChange={(e) => setRole(e.target.value)}>
          <option value="analyst">Analyst: incidents, reports, knowledge base, live model</option>
          <option value="admin">Admin: everything, plus managing users</option>
        </select>
      </label>
      {error && <p className="small warn-text" role="alert" style={{ margin: 0 }}>{error}</p>}
    </Modal>
  );
}

function EditUser({ user, onCancel, onSave, onReset, busy }) {
  const [role, setRole] = useState(user.role);
  const [status, setStatus] = useState(user.status);
  const changed = role !== user.role || status !== user.status;
  return (
    <Modal title={`Edit ${user.name}`} onClose={onCancel}
      footer={(
        <>
          <button className="btn btn-ghost" style={{ marginRight: 'auto' }} disabled={busy} onClick={onReset}>Reset password…</button>
          <button className="btn" onClick={onCancel}>Cancel</button>
          <button className="btn btn-primary" disabled={busy || !changed}
            onClick={() => onSave({ ...(role !== user.role ? { role } : {}), ...(status !== user.status ? { status } : {}) })}>Save</button>
        </>
      )}>
      <label className="dialog-field">
        <span className="small muted">Role</span>
        <select className="ctl" value={role} onChange={(e) => setRole(e.target.value)}>
          <option value="analyst">Analyst: incidents, reports, knowledge base, live model</option>
          <option value="admin">Admin: everything, plus managing users</option>
        </select>
      </label>
      <fieldset className="dialog-field">
        <legend className="small muted">Status</legend>
        <label className="check-row"><input type="radio" name="status" checked={status === 'active'} onChange={() => setStatus('active')} />Active: can sign in</label>
        <label className="check-row"><input type="radio" name="status" checked={status === 'disabled'} onChange={() => setStatus('disabled')} />Disabled: signed out, can't sign in; can be enabled again</label>
      </fieldset>
    </Modal>
  );
}

function MyAccount({ me, role }) {
  const [changed, setChanged] = useState(false);
  const [key, setKey] = useState(0);
  return (
    <section className="panel" aria-label="Your account">
      <div className="panel-head">
        <h2>Your account</h2>
        <span className="small muted"><span className="mono">{me}</span> · {role}</span>
      </div>
      <div className="panel-body account-body">
        <h3 className="mini-head" style={{ margin: 0 }}>Change password</h3>
        {changed ? (
          <div className="account-done" role="status">
            Password changed. Your other sessions are signed out.
            <button className="btn btn-sm" onClick={() => { setChanged(false); setKey((k) => k + 1); }}>Change it again</button>
          </div>
        ) : <PasswordForm key={key} user={me} onDone={() => setChanged(true)} />}
      </div>
    </section>
  );
}

export default function Users() {
  const { user: me, role } = useAuth();
  const admin = role === 'admin';
  const [users, setUsers] = useState(null);
  const [error, setError] = useState(null);
  const [adding, setAdding] = useState(false);
  const [temp, setTemp] = useState(null);           // { title, password }
  const [confirm, setConfirm] = useState(null);     // { kind: 'reset' | 'delete', name }
  const [editing, setEditing] = useState(null);     // the account being edited
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => (admin ? api.users().then((r) => { setUsers(r.users); setError(null); }).catch((e) => setError(e.message))
    : Promise.resolve()), [admin]);
  useEffect(() => { load(); }, [load]);

  const act = async (fn) => {
    setBusy(true);
    try { await fn(); await load(); } catch (e) { setError(e.message); } finally { setBusy(false); setConfirm(null); }
  };
  const reset = (name) => act(async () => {
    const r = await api.resetUserPassword(name);
    setTemp({ title: `New temporary password for ${name}`, password: r.temporary_password });
  });

  return (
    <>
      <ReplayStrip />
      <div className="page">
        <header className="page-head">
          <div>
            <h1>{admin ? 'Users' : 'My account'}</h1>
            <p>{admin ? 'Your account, and who can sign in to the console.' : 'Your password and your alert threshold.'} Passwords are stored only as salted hashes; nobody, admins included, can see them.</p>
          </div>
          {admin && <button className="btn btn-primary" onClick={() => setAdding(true)}>Add user</button>}
        </header>
        {!admin && <MyAccount me={me} role={role} />}
        {!admin && <AlertLevel />}
        {error && <section className="panel empty" role="alert">{error}</section>}
        {admin && users && (
          <section className="panel" aria-label="Accounts">
            <div className="panel-head"><h2>Accounts</h2><span className="small muted">{users.length} {users.length === 1 ? 'person' : 'people'}</span></div>
            <div className="table-scroll">
              <table className="eval-table users-table">
                <thead><tr><th>Name</th><th>Role</th><th>Status</th><th>Last sign-in</th><th>Added</th><th /></tr></thead>
                <tbody>
                  {users.map((u) => {
                    const self = u.name === me;
                    return (
                      <tr key={u.name} className={u.status === 'disabled' ? 'is-disabled' : ''}>
                        <th scope="row"><span className="mono">{u.name}</span>{self && <span className="small muted"> (you)</span>}</th>
                        <td><span className={`tag${u.role === 'admin' ? ' tag-admin' : ''}`}>{u.role}</span></td>
                        <td>{u.status === 'disabled' ? 'Disabled' : u.must_change_password ? <span className="warn-text">Must set password</span> : 'Active'}</td>
                        <td className="small">{u.last_login ? dateTime(u.last_login) : '—'}</td>
                        <td className="small muted">{u.created_at ? dateTime(u.created_at) : '—'}{u.created_by ? ` by ${u.created_by}` : ''}</td>
                        <td className="users-actions">
                          {!self && (
                            <>
                              <button className="btn btn-sm" disabled={busy} onClick={() => setEditing(u)} aria-label={`Edit ${u.name}`}>Edit</button>
                              <button className="btn btn-sm btn-danger" disabled={busy} onClick={() => setConfirm({ kind: 'delete', name: u.name })}
                                aria-label={`Delete ${u.name}`}>Delete</button>
                            </>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <p className="small muted" style={{ margin: 0, padding: '0 20px 16px' }}>
              Admins manage users; analysts work on incidents, reports, the knowledge base and the live model. The activity log and
              reports record who did what.
            </p>
          </section>
        )}
        {admin && <MyAccount me={me} role={role} />}
      </div>
      {adding && (
        <AddUser onCancel={() => setAdding(false)}
          onAdded={(r) => { setAdding(false); load(); setTemp({ title: `${r.user.name} can sign in`, password: r.temporary_password }); }} />
      )}
      {temp && <TempPassword {...temp} onClose={() => setTemp(null)} />}
      {editing && (
        <EditUser user={editing} busy={busy} onCancel={() => setEditing(null)}
          onSave={(change) => act(async () => { await api.updateUser(editing.name, change); setEditing(null); })}
          onReset={() => { const name = editing.name; setEditing(null); setConfirm({ kind: 'reset', name }); }} />
      )}
      {confirm && (
        <Modal title={confirm.kind === 'reset' ? `Reset ${confirm.name}'s password?` : `Delete ${confirm.name}?`} onClose={() => setConfirm(null)}
          footer={(
            <>
              <button className="btn" onClick={() => setConfirm(null)}>Cancel</button>
              <button className="btn btn-primary" disabled={busy}
                onClick={() => (confirm.kind === 'reset' ? reset(confirm.name) : act(() => api.deleteUser(confirm.name)))}>
                {confirm.kind === 'reset' ? 'Reset' : 'Delete'}
              </button>
            </>
          )}>
          <p style={{ margin: 0 }}>
            {confirm.kind === 'reset'
              ? `${confirm.name} is signed out and gets a new temporary password, shown to you once.`
              : `${confirm.name}'s account is removed and they are signed out. Their name stays in past activity and reports. To block someone only for a while, use Edit → Disabled instead.`}
          </p>
        </Modal>
      )}
    </>
  );
}
