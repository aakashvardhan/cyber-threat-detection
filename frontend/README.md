# Frontend: Threat Console

React app for the analyst console (SJSU-114, under SJSU-112 Frontend–backend integration). Built from UI design v1.1 (scheme A, Midnight Ops) and API contract v0.4.1 (`docs/api/openapi.yaml`). It talks to the FastAPI backend in `backend/` (SJSU-115).

Stack: Node.js, Vite, React 19, React Router, plain CSS, Playwright for end-to-end tests. JavaScript, no TypeScript.

## Run

You need Node.js 20.19 or newer (`node -v`).

1. Start the backend (see `backend/README.md`). Note the `API_KEY` you set there.
2. In another terminal:

```bash
cd frontend
npm install
cp .env.example .env.local   # set VITE_API_KEY to the backend's API_KEY
npm run dev
```

3. Open <http://localhost:5173> and press **Play**.

Port 5173 is already allowed in the backend's `CORS_ORIGINS`.

`npm run build` writes a static site to `dist/`. For deployment use the Docker image (`frontend/Dockerfile`): it builds
with `VITE_API_BASE_URL=/api` and no key, and its nginx adds the key when it proxies `/api` to the backend, so the key
is never in the browser bundle (see DEPLOYMENT.md).

## What is built

| Page | Route | Who | Status |
|---|---|---|---|
| Overview | `/` | Analyst | Built. Live feed simulated from the test traffic (batches stamped with the current time; Start/Pause, x1-x8, Next attack, alert sound on/off), scrolling batch strip, key numbers, needs review, traffic per batch, techniques |
| Incidents | `/incidents` | Analyst | Built. AI summary per incident, update banner, status tabs (Benign (dismissed) for false positives), filters, bulk confirm/dismiss, who handled it, CSV export |
| Incident detail | `/incidents/:id` | Analyst | Built. Attack and explanation (one paragraph written from the top-k chunks, shown with source and similarity), Model analysis (GNNExplainer, technique candidates) and Response tabs; guided workflow, dismiss reasons, chat drawer |
| Reports | `/reports`, `/reports/:id` | Analyst | Built. Draft, final and summary reports drawn as charts, PDF download |
| My account | `/users` | Everyone | Built. Change password; analysts set their own alert threshold |
| System status | `/system` | Admin | Built. Each part of the system and whether it works (admins get no live strip, pop-ups or alert sound) |
| Models | `/models` | Admin | Built. Model cards (switch with confirmation), full-split comparison of all six models. `/evaluation` redirects here |
| Knowledge base | `/knowledge-base` | Admin | Built. ATT&CK, CTI-HAL and CVE sources, how the knowledge graph is built, a Graph tab per technique, adding threat reports (upload or paste) and CISA auto sync |
| Users | `/users` | Admin | Built. Add, edit, reset and delete accounts |
| Login | shown before the app | | On by default (backend `CONSOLE_USERS`); off only with `LOGIN=off` (then every page is shown) |

New incidents at or above the analyst's alert threshold pop up in the corner on every analyst page and play a short
sound (Web Audio, no file; it can be turned off and the choice is remembered).

## End-to-end tests

`e2e/console.spec.js` runs the real frontend against the real backend in a browser (Playwright). It covers the checklist for SJSU-112 "Connect and test end to end": loading, Step and Play/Pause, the update banner, incident detail and the evidence funnel, confirming, mitigations and notes, reopening, jumping, a down backend and a wrong API key.

**It restarts the backend replay**, which clears the backend's incidents. Don't run it against a shared demo server.

```bash
npx playwright install chromium   # once
# start the backend first, with LOGIN=off (the tests do not log in), then:
npm run test:e2e
```

The frontend dev server is started for you if it isn't running. The API key comes from `.env.local`. A report is written to `playwright-report/`.

## How it works

- **Replay** (`src/state/ReplayContext.jsx`): the browser drives the replay. Each tick calls `POST /detect`, then `GET /incidents`. Default speed is one window every 5 seconds. The replay keeps running while you move between pages.
- **New incidents wait behind a banner** on the Incidents page so the list never jumps. The banner is red when a new incident is high severity (or, without severity, attack probability ≥ 0.80), yellow otherwise.
- **Explanations** are written in the background. The detail page polls `GET /incidents/{id}` every 2 seconds while `explanation.status` is `generating`, and offers **Regenerate** when `stale` is true.
- **No severity yet**: the backend's fallback detector returns `severity: null`. The UI then shows an "Unrated" chip, ranks by attack probability (as the contract says), and the urgent count uses probability ≥ 0.80 (`URGENT_PROBABILITY` in `src/utils/incidents.js`).

## Code map

```
src/
  api/client.js            All API calls; adds the X-API-Key header
  state/ReplayContext.jsx  Replay loop and shared incident list
  pages/                   Overview, Incidents, IncidentDetail, ComingNext (placeholder)
  components/              Sidebar, ReplayBar, badges, icons, EvidenceFunnel
  utils/                   Formatting and incident rules (status order, priority)
  styles/tokens.css        Design tokens: every color, font and radius
  styles/app.css           Component styles
```

Colors live only in `tokens.css`. To change a color, change it there.

## Known gaps

- "Compared with normal traffic" and connection states (REJ, SF) from the design need fields the API does not return yet, so the Traffic panel shows connections, bytes and protocol only.
- `GET /incidents` returns every incident and window on each tick. It gets slower as the replay goes on (about 1 MB after 2,400 windows). A `since` parameter on the backend would fix this.
- The test split has gaps (5,325 windows spread over May 23 to Jul 31). **Jump to** lists the first recorded window of each day from `replay.day_starts` (API v0.4.2); with an older backend it falls back to 00:00 of each day and shows a message when a day has no traffic then.
- Service and port show "—" with the Oct 6 demo data, which has no service column.
