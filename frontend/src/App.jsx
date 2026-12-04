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

export default function App() {
  return (
    <div className="app">
      <ScrollToTop />
      <Sidebar />
      <main className="main">
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/incidents" element={<Incidents />} />
          <Route path="/incidents/:id" element={<IncidentDetail />} />
          <Route path="/models" element={<Models />} />
          <Route path="/users" element={<SignedIn><Users /></SignedIn>} />
          <Route path="/evaluation" element={<Navigate to="/models" replace />} />
          <Route path="/knowledge-base" element={<KnowledgeBase />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/reports/:id" element={<ReportView />} />
          <Route path="/settings" element={<Navigate to="/models" replace />} />
          <Route path="*" element={<ComingNext title="Page not found" what="Use the menu to go back." />} />
        </Routes>
      </main>
      <IncidentToasts />
    </div>
  );
}
