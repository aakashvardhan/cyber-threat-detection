// Who sees which pages. Analysts: Overview, Incidents, Reports, My account. Admins: System status, Models,
// Knowledge base, Users. With login off (local development) there are no roles, so every page is shown.

export const showsAnalyst = (role) => role !== 'admin';
export const showsAdmin = (role) => role === 'admin' || role == null;
export const homeOf = (role) => (role === 'admin' ? '/system' : '/');
