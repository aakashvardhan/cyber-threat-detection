import { useEffect } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import KnowledgeBase from './pages/KnowledgeBase.jsx';
import Sidebar from './components/Sidebar.jsx';
import { IncidentToasts } from './components/ReplayBar.jsx';
import ComingNext from './pages/ComingNext.jsx';
import IncidentDetail from './pages/IncidentDetail.jsx';
import Incidents from './pages/Incidents.jsx';
import Overview from './pages/Overview.jsx';
import Models from './pages/Models.jsx';
import Users from './pages/Users.jsx';
import { useAuth } from './state/AuthContext.jsx';
import Reports from './pages/Reports.jsx';
import ReportView from './pages/ReportView.jsx';
import SystemStatus from './pages/SystemStatus.jsx';
import { homeOf, showsAdmin, showsAnalyst } from './utils/roles.js';

/** A new page opens at the top (React Router keeps the scroll position otherwise). Hash links keep theirs. */
function ScrollToTop() {
  const { pathname, hash } = useLocation();
  useEffect(() => {
    if (hash) return;
    window.scrollTo(0, 0);
    document.querySelector('.main')?.scrollTo?.(0, 0);
  }, [pathname, hash]);
  return null;
}

/** The Users page needs an account (with LOGIN=off there are none): admins manage everyone, others their own. */
function SignedIn({ children }) {
  const { user } = useAuth();
  return user ? children : <Navigate to="/" replace />;
}

/** Analyst pages (Overview, Incidents, Reports) and admin pages (System status, Models, Knowledge base). */
function Analyst({ children }) {
  const { role } = useAuth();
  return showsAnalyst(role) ? children : <Navigate to={homeOf(role)} replace />;
}
function Admin({ children }) {
  const { role } = useAuth();
  return showsAdmin(role) ? children : <Navigate to={homeOf(role)} replace />;
}

export default function App() {
  return (
    <div className="app">
      <ScrollToTop />
      <Sidebar />
      <main className="main">
        <Routes>
          <Route path="/" element={<Analyst><Overview /></Analyst>} />
          <Route path="/incidents" element={<Analyst><Incidents /></Analyst>} />
          <Route path="/incidents/:id" element={<Analyst><IncidentDetail /></Analyst>} />
          <Route path="/reports" element={<Analyst><Reports /></Analyst>} />
          <Route path="/reports/:id" element={<Analyst><ReportView /></Analyst>} />
          <Route path="/system" element={<Admin><SystemStatus /></Admin>} />
          <Route path="/models" element={<Admin><Models /></Admin>} />
          <Route path="/knowledge-base" element={<Admin><KnowledgeBase /></Admin>} />
          <Route path="/users" element={<SignedIn><Users /></SignedIn>} />
          <Route path="/evaluation" element={<Navigate to="/models" replace />} />
          <Route path="/settings" element={<Navigate to="/users" replace />} />
          <Route path="*" element={<ComingNext title="Page not found" what="Use the menu to go back." />} />
        </Routes>
      </main>
      <IncidentToasts />
    </div>
  );
}
