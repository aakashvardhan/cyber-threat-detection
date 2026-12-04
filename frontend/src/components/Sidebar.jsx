import { Link, NavLink } from 'react-router-dom';
import { useReplay } from '../state/ReplayContext.jsx';
import { useAuth } from '../state/AuthContext.jsx';
import { ModelLogo, modelInfo } from '../models/catalog.jsx';
import { SPEED_LABEL } from '../state/ReplayContext.jsx';
import { useFlash } from './Motion.jsx';
import { BookIcon, ChipIcon, IncidentsIcon, Logo, OverviewIcon, ReportIcon, UsersIcon } from './icons.jsx';

// GET /incidents names the live model ("GraphSAGE", "HGT"); the catalog is keyed by model ID
const idOf = (name) => ({ GraphSAGE: 'graphsage', HGT: 'hgt' }[name] ?? name);

export default function Sidebar() {
  const { data, incidents, beat, alert, playing, speed, asOf } = useReplay();
  const hit = useFlash(alert?.key, 1200);
  const rate = (SPEED_LABEL[speed] ?? '').split('·')[1]?.trim();
  const { user, role, logout } = useAuth();
  const awaiting = incidents.filter((i) => i.status === 'new').length;
  const live = modelInfo(data?.primary_model_id ?? idOf(data?.primary_model), data?.primary_model ?? '…');

  return (
    <nav className="nav" aria-label="Main">
      <div className="brand"><Logo />Threat Console</div>
      <NavLink to="/" end><OverviewIcon />Overview</NavLink>
      <NavLink to="/incidents">
        <IncidentsIcon />Incidents
        {awaiting > 0 && <span className="badge" aria-label={`${awaiting} awaiting review`}>{awaiting}</span>}
      </NavLink>
      <NavLink to="/reports"><ReportIcon />Reports</NavLink>
      <div className="nav-group">Research</div>
      <NavLink to="/models"><ChipIcon />Models</NavLink>
      <NavLink to="/knowledge-base"><BookIcon />Knowledge base</NavLink>
      {user && (
        <>
          <div className="nav-group">{role === 'admin' ? 'Admin' : 'Account'}</div>
          <NavLink to="/users"><UsersIcon />{role === 'admin' ? 'Users' : 'My account'}</NavLink>
        </>
      )}
      <Link to="/models" className="model-box" aria-label={`Live model: ${live.name}. Open Models`}>
        <span>Live model</span>
        <span className="model-box-row">
          {/* re-keyed on every scored window, so the logo's strokes light up in turn: the model is working */}
          <span key={beat} className={`fan-logo tiny${playing ? ' is-beating' : ' is-idle'}${hit ? ' is-hit' : ''}`}>
            <ModelLogo icon={live.icon} size={18} />
          </span>
          <strong>{live.name}</strong>
        </span>
        <span className={`model-state${playing && !asOf ? ' is-live' : ''}`}>
          {playing ? `Scoring live${rate ? ` · ${rate}` : ''}` : 'Idle'}
        </span>
      </Link>
      {user && (
        <div className="user-box">
          <span className="small muted">Signed in as</span>
          <span><strong className="mono">{user}</strong>{role && <span className={`tag${role === 'admin' ? ' tag-admin' : ''}`} style={{ marginLeft: 6 }}>{role}</span>}</span>
          <button className="btn btn-sm" onClick={logout}>Log out</button>
        </div>
      )}

    </nav>
  );
}
