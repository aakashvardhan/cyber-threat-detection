import { NavLink } from 'react-router-dom';
import { useReplay } from '../state/ReplayContext.jsx';
import { useAuth } from '../state/AuthContext.jsx';
import { ModelLogo, modelInfo } from '../models/catalog.jsx';
import { useFlash } from './Motion.jsx';
import { BookIcon, ChipIcon, IncidentsIcon, Logo, OverviewIcon, ReportIcon, UsersIcon } from './icons.jsx';
import { showsAdmin, showsAnalyst } from '../utils/roles.js';

// GET /incidents names the live model ("GraphSAGE", "HGT"); the catalog is keyed by model ID
const idOf = (name) => ({ GraphSAGE: 'graphsage', HGT: 'hgt' }[name] ?? name);

function StatusIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
      <path d="M1.5 8h3l2-5 3 10 2-5h3" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export default function Sidebar() {
  const { data, incidents, beat, alert, playing } = useReplay();
  const hit = useFlash(alert?.key, 1200);
  const { user, role, logout } = useAuth();
  const analyst = showsAnalyst(role);
  const admin = showsAdmin(role);
  const awaiting = incidents.filter((i) => i.status === 'new').length;
  const live = modelInfo(data?.primary_model_id ?? idOf(data?.primary_model), data?.primary_model ?? '…');

  return (
    <nav className="nav" aria-label="Main">
      <div className="brand"><Logo />Threat Console</div>
      {analyst && (
        <>
          <NavLink to="/" end><OverviewIcon />Overview</NavLink>
          <NavLink to="/incidents">
            <IncidentsIcon />Incidents
            {awaiting > 0 && <span className="badge" aria-label={`${awaiting} awaiting review`}>{awaiting}</span>}
          </NavLink>
          <NavLink to="/reports"><ReportIcon />Reports</NavLink>
        </>
      )}
      {admin && (
        <>
          <div className="nav-group">Admin</div>
          <NavLink to="/system"><StatusIcon />System status</NavLink>
          <NavLink to="/models"><ChipIcon />Models</NavLink>
          <NavLink to="/knowledge-base"><BookIcon />Knowledge base</NavLink>
          {user && <NavLink to="/users"><UsersIcon />Users</NavLink>}
        </>
      )}
      {user && !admin && (
        <>
          <div className="nav-group">Account</div>
          <NavLink to="/users"><UsersIcon />My account</NavLink>
        </>
      )}
      {/* the detection model at work: its logo pulses on every scored batch (no name: the analyst needs the result);
          analysts only, like the live feed */}
      {analyst && <div className="model-box model-box-icon" role="img" aria-label={playing ? 'Detection is running' : 'Detection is paused'}
        title={playing ? 'Detection is running' : 'Detection is paused'}>
        <span key={beat} className={`fan-logo${playing ? ' is-beating' : ' is-idle'}${hit ? ' is-hit' : ''}`}>
          <ModelLogo icon={live.icon} size={26} />
        </span>
      </div>}
      {!analyst && <div style={{ marginTop: 'auto' }} aria-hidden="true" />}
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
