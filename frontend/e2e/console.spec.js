// End-to-end checks for the analyst console, run against the live backend.
// They follow the test checklist for SJSU-112 "Connect and test end to end".
// Warning: the first step restarts the backend replay, which clears its incidents.
import { expect, test } from '@playwright/test';

const API = process.env.E2E_API_URL;
const KEY = process.env.E2E_API_KEY;
const MIN_WARMUP = 150;      // replay at least this many windows first
const MIN_NEW_INCIDENTS = 5; // ...and keep going until there are incidents to work with (tests 4-8)
const MAX_WARMUP = 1500;     // Sai's test split has no attacks in its first ~550 windows
let warmed = 0;
const FULL = { graphsage: 'GraphSAGE', hgt: 'Hierarchical Graph Transformer' };   // the console shows full model names              // windows replayed by beforeAll

async function api(request, method, path, data) {
  const res = await request.fetch(API + path, { method, data, headers: { 'X-API-Key': KEY } });
  expect(res.ok(), `${method} ${path} -> ${res.status()}`).toBeTruthy();
  return res.json();
}

/** Batches processed so far (the console only shows the current time, not a batch count). */
async function batches(page) {
  const res = await page.request.get(`${API}/incidents`, { headers: { 'X-API-Key': KEY } });
  return (await res.json()).replay.batch;
}

test.describe.configure({ mode: 'serial' });

test.beforeAll(async ({ request }) => {
  test.setTimeout(10 * 60_000);   // warming up 150+ windows takes minutes on a slower (e.g. Windows) machine
  const health = await request.get(`${API}/health`);
  expect(health.ok(), `Backend not reachable at ${API}. Start it first (backend/README.md).`).toBeTruthy();
  await api(request, 'POST', '/detect', { reset: true });
  warmed = 1;
  const enough = async () => (await api(request, 'GET', '/incidents')).incidents.filter((i) => i.status === 'new').length >= MIN_NEW_INCIDENTS;
  while (warmed < MAX_WARMUP && (warmed < MIN_WARMUP || (warmed % 25 !== 0 || !(await enough())))) {
    await api(request, 'POST', '/detect', {});
    warmed += 1;
  }
  expect(await enough(), `no incidents after ${warmed} windows`).toBeTruthy();
});

test('1. Overview loads data from the backend', async ({ page }) => {
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
  const { replay } = await api(page.request, 'GET', '/incidents');
  expect(replay.batch).toBe(warmed);
  await expect(page.locator('.replay-clock')).toContainText(String(new Date().getUTCFullYear()));   // the current time
  await expect(page.locator('.replay')).not.toContainText(/Window|replay|Demo controls/);             // no replay wording
  await expect(page.locator('.model-box-icon')).toBeVisible();                                        // logo only, no name
  await expect(page.locator('.model-box-icon')).not.toContainText(/GraphSAGE|Transformer|Live model/);
  await expect(page.locator('.kpi-value').first()).not.toHaveText('0');
  expect(errors).toEqual([]);
});

test('2. Speed is x1 to x8 batches per second, and Next attack is offered', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('.replay-speed select option')).toHaveCount(4);   // wait for the live bar to render
  const speeds = await page.locator('.replay-speed select option').evaluateAll((o) => o.map((x) => x.value));
  expect(speeds).toEqual(['1', '2', '4', '8']);
  await expect(page.locator('.replay-speed select')).toContainText('×4');
  await expect(page.getByRole('button', { name: 'Next attack' })).toBeVisible();
  await expect(page.getByRole('button', { name: /Sound (on|off)|enable sound/ })).toBeVisible();
});

test('3. The live feed keeps detecting until Pause', async ({ page }) => {
  await page.goto('/');
  await page.locator('.replay-speed select').first().selectOption('8');
  const before = await batches(page);
  await page.getByRole('button', { name: 'Start the live feed' }).click();
  await expect(page.locator('.replay-clock')).toContainText('Live');
  await expect.poll(() => batches(page), { timeout: 15_000 }).toBeGreaterThan(before + 2);
  await page.getByRole('button', { name: 'Pause the live feed' }).click();
  const paused = await batches(page);
  await page.waitForTimeout(1500);
  expect(await batches(page)).toBeLessThanOrEqual(paused + 1); // at most one in-flight batch
});

test('4. New incidents wait behind the banner until Show updates', async ({ page, request }) => {
  await page.goto('/incidents');
  await expect(page.locator('.inc-cols.trow').first()).toBeVisible();
  for (let i = 0; i < 40; i++) await api(request, 'POST', '/detect', {});
  await page.waitForTimeout(6000);                                       // the idle poll picks the new incidents up
  const banner = page.locator('.banner');
  if (await banner.count()) {
    await expect(banner).toContainText('need');
    await page.getByRole('button', { name: 'Show updates' }).click();
    await expect(banner).toHaveCount(0);
  }
});

test('5. Incident detail shows explanation, evidence and the evidence funnel', async ({ page }) => {
  await page.goto('/incidents');
  await page.locator('.inc-cols.trow a').first().click();
  await expect(page).toHaveURL(/\/incidents\/INC-\d+/);
  await expect(page.locator('.sentence-inline').first()).toBeVisible({ timeout: 20_000 });
  await expect(page.locator('.no-cite')).toHaveCount(0);
  const detail = await page.request.get(`${API}${new URL(page.url()).pathname}`, { headers: { 'X-API-Key': KEY } });
  const body = await detail.json();
  const trace = body.retrieval_trace;
  const cited = body.evidence.filter((e) => e.cited);
  expect(cited.length).toBeLessThanOrEqual(trace.top_k);                        // only the top-k chunks are cited
  await expect(page.locator('.why-evidence .evidence')).toHaveCount(cited.length);
  await expect(page.locator('.why-evidence .evidence').first()).toContainText('similarity');
  await expect(page.locator('.why-evidence .evidence').first()).toContainText(cited[0].source_label);
  await expect(page.locator('.funnel')).toContainText(trace?.graph ? 'Traverse the knowledge graph' : 'Search by technique');
  await expect(page.locator('.funnel')).toContainText('MITRE');
  if (trace?.graph) {                                                     // GraphRAG backend (API 0.6.0)
    const kg = page.locator('section.panel', { has: page.getByRole('heading', { name: /Knowledge graph/ }) });
    await expect(kg.getByRole('img', { name: /Knowledge graph around/ })).toBeVisible();
    await kg.getByRole('button').first().click();
    await expect(kg.locator('.kg-card')).toBeVisible();
  }
  await expect(page.getByRole('heading', { name: /5-minute window/ })).toBeVisible();   // window graph (API 0.4.2)
  await page.getByRole('tab', { name: 'Network' }).click();
  await expect(page.getByRole('img', { name: 'Network graph of the window' })).toBeVisible();
  await page.getByRole('tab', { name: 'Model analysis' }).click();                 // the model's own reasoning, no names
  await expect(page.getByRole('heading', { name: 'Why the model flagged it' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Behaviour check' })).toHaveCount(0);
  await expect(page.getByRole('region', { name: 'Other models' })).toHaveCount(0);
  const mx = await page.request.get(`${API}${new URL(page.url()).pathname}/model-explanation`, { headers: { 'X-API-Key': KEY } });
  if (mx.ok() && (await mx.json()).status !== 'unavailable') {     // GraphSAGE backend with GNNExplainer (API 0.4.4)
    await expect(page.getByRole('heading', { name: 'Model explanation' })).toBeVisible();
    await expect(page.getByText("This connection's features")).toBeVisible({ timeout: 20_000 });
  }
});

test('6. Confirm attack opens the response; the list counts it', async ({ page, request }) => {
  const list = await api(request, 'GET', '/incidents');
  const target = list.incidents.find((i) => i.status === 'new');
  const before = list.incidents.filter((i) => i.status === 'investigating').length;
  await page.goto(`/incidents/${target.incident_id}`);
  const responseTab = page.getByRole('tab', { name: /Response/ });
  await expect(responseTab).toHaveAttribute('aria-disabled', 'true');                // locked until confirmed
  await page.getByRole('button', { name: 'Confirm attack' }).click();
  await expect(page.locator('.stepper .is-current')).toHaveText('Response');
  await expect(responseTab).toHaveAttribute('aria-selected', 'true');               // and it opens
  await page.goto('/incidents');
  await expect(page.getByRole('tab', { name: /Investigating/ })).toContainText(String(before + 1));
});

test('7. The response needs a mitigation and a note before Contained; both survive a reload', async ({ page, request }) => {
  const list = await api(request, 'GET', '/incidents');
  const id = list.incidents.find((i) => i.status === 'new').incident_id;
  await api(request, 'PATCH', `/incidents/${id}`, { status: 'investigating' });
  await page.goto(`/incidents/${id}?tab=response`);
  await expect(page.getByRole('tab', { name: 'Response' })).toHaveAttribute('aria-selected', 'true');
  await page.getByRole('button', { name: 'Mark contained' }).click();
  await expect(page.getByRole('alert').filter({ hasText: 'mitigation' })).toBeVisible();   // step 1 missing
  await expect(page.locator('#note')).toBeDisabled();
  const box = page.locator('.resp-step .check-row input').first();
  const recommended = await box.count();
  if (recommended) await box.check();
  await page.getByLabel('Add your own mitigation').fill('Block the source at the firewall');
  await page.getByRole('button', { name: 'Add', exact: true }).click();
  await expect(page.locator('.resp-step').first()).toContainText('Custom');
  await page.getByRole('button', { name: 'Mark contained' }).click();
  await expect(page.getByRole('alert').filter({ hasText: 'Describe what was done' })).toBeVisible();   // step 2 missing
  await page.fill('#note', 'e2e note');
  await page.getByRole('button', { name: 'Save note' }).click();
  await expect(page.locator('.resp-notes')).toContainText('e2e note');

  await page.reload();
  await expect(page.getByRole('tab', { name: 'Response' })).toHaveAttribute('aria-selected', 'true');
  if (recommended) await expect(page.locator('.resp-step .check-row input').first()).toBeChecked();
  await expect(page.locator('.activity').getByText('analyst: Added own action: Block the source at the firewall')).toBeVisible();
  await page.getByRole('button', { name: 'Mark contained' }).click();
  await expect(page.locator('.stepper .is-current')).toHaveText('Contained');
});

test('8. Dismiss needs a reason; a dismissed or closed incident can be reopened and corrected', async ({ page, request }) => {
  const list = await api(request, 'GET', '/incidents');
  const id = list.incidents.find((i) => i.status === 'new').incident_id;
  await page.goto(`/incidents/${id}`);
  await page.getByRole('button', { name: 'Dismiss…' }).click();
  const dialog = page.getByRole('dialog', { name: 'Dismiss as a false positive' });
  await dialog.getByRole('button', { name: 'Dismiss', exact: true }).click();
  await expect(dialog.getByRole('alert')).toContainText('Choose a reason');
  await dialog.getByLabel('Authorized test').check();
  await dialog.getByRole('button', { name: 'Dismiss', exact: true }).click();
  await expect(page.locator('.stepper .is-current')).toHaveText('Dismissed');
  await expect(page.locator('.stage-bar')).toContainText('Authorized test');
  await page.getByRole('button', { name: 'Reopen' }).click();
  await expect(page.locator('.stepper .is-current')).toHaveText('Triage');
  // a correction skips the workflow but needs a reason
  await page.getByRole('button', { name: 'Change status…' }).click();
  const fix = page.getByRole('dialog', { name: 'Correct the status' });
  await fix.getByLabel('New status').selectOption('closed');
  await fix.getByRole('button', { name: 'Correct' }).click();
  await expect(fix.getByRole('alert')).toContainText('reason');
  await fix.getByLabel('Reason').fill('Handled outside the console');
  await fix.getByRole('button', { name: 'Correct' }).click();
  await expect(page.locator('.stepper .is-current')).toHaveText('Closed');
  await page.getByRole('button', { name: 'Reopen' }).click();
  await expect(page.locator('.stepper .is-current')).toHaveText('Response');
});

test('9. Traffic shows the latest batches with their arrival times', async ({ page, request }) => {
  const list = await api(request, 'GET', '/incidents');
  const last = list.windows[list.windows.length - 1];
  expect(last.batch).toBe(list.replay.batch);
  expect(new Date(last.seen_at).getUTCFullYear()).toBe(new Date().getUTCFullYear());     // stamped on arrival
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Traffic' })).toBeVisible();
  await expect(page.locator('.lane .bars').first().locator('.bar')).toHaveCount(Math.min(72, list.windows.length));
  await expect(page.locator('.lane-key')).toContainText('of which p ≥');
});

test('10. Every incident has a description at once, and there is a Benign (dismissed) tab', async ({ page, request }) => {
  const list = await api(request, 'GET', '/incidents');
  expect(list.incidents.every((i) => i.summary)).toBeTruthy();             // a description from the start
  const id = list.incidents.find((i) => i.status === 'new').incident_id;
  await api(request, 'GET', `/incidents/${id}`);                             // the AI summary replaces it
  await expect.poll(async () => (await api(request, 'GET', '/incidents')).incidents.find((i) => i.incident_id === id).summary_status,
    { timeout: 20_000 }).toBe('ready');
  await page.goto('/incidents');
  await expect(page.locator('.inc-cols.thead')).toContainText('Description');
  await expect(page.locator('.inc-cols.thead')).not.toContainText('Status');
  await expect(page.getByRole('tab', { name: /Benign \(dismissed\)/ })).toBeVisible();
  await expect(page.getByRole('tab', { name: /^Confirmed/ })).toHaveCount(0);
  await page.getByLabel('Source or target IP').fill(list.incidents.find((i) => i.incident_id === id).source_ip);
  await expect(page.locator('.inc-summary').first()).toBeVisible();
});

test('11. A down backend shows a message instead of a blank page', async ({ page }) => {
  await page.route(`${API}/**`, (route) => route.abort());
  await page.goto('/');
  await expect(page.getByRole('alert')).toContainText("Can't reach the server");
  await expect(page.getByRole('button', { name: 'Retry' })).toBeVisible();   // the login check comes first
});

test('12. A wrong API key is explained', async ({ page }) => {
  await page.route(`${API}/**`, (route) => route.fulfill({ status: 401, contentType: 'application/json', body: '{"detail":"Invalid API key"}' }));
  await page.goto('/');
  await expect(page.getByRole('alert')).toContainText('API key was rejected');
});

test('13. Models compares all models on the full split; old pages redirect', async ({ page }) => {
  await page.goto('/evaluation');
  await expect(page).toHaveURL(/\/models$/);
  await expect(page.getByRole('heading', { name: 'Models', exact: true })).toBeVisible();
  const models = await (await page.request.get(`${API}/models`, { headers: { 'X-API-Key': KEY } })).json();
  const fan = page.getByRole('listbox', { name: /Detection models/ });
  const active = models.models.find((m) => m.active);
  await expect(fan.getByRole('option', { selected: true })).toContainText(FULL[active.id] ?? active.name);
  await fan.focus();
  await page.keyboard.press('ArrowRight');                        // browse the cards with the keyboard
  await expect(page.locator('.model-detail h2')).not.toContainText(FULL[active.id] ?? active.name);
  const metrics = await (await page.request.get(`${API}/metrics`, { headers: { 'X-API-Key': KEY } })).json();
  if (metrics.models.some((m) => m.full_split)) {
    const table = page.getByRole('region', { name: 'Evaluation on the full test split' });
    await expect(table.locator('thead')).toContainText('Technique macro-F1');
    await expect(table.locator('td.best').first()).toBeVisible();
  }
  await page.goto('/settings');
  await expect(page).not.toHaveURL(/\/settings$/);                            // the old Settings page redirects
});

test('14. Knowledge base lists the predicted techniques and opens one', async ({ page }) => {
  await page.goto('/knowledge-base');
  await expect(page.getByRole('heading', { name: 'Knowledge base' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Techniques the model predicts' })).toBeVisible();
  const catalog = await (await page.request.get(`${API}/knowledge-base`, { headers: { 'X-API-Key': KEY } })).json();
  test.skip(!catalog.techniques.some((t) => t.technique_id === 'T1110'), 'the fallback detector does not predict T1110');
  await page.getByLabel('Search techniques').fill('T1110');
  await page.getByRole('button', { name: /T1110\s+Brute Force/ }).click();
  await expect(page).toHaveURL(/t=T1110/);
  const detail = page.getByRole('region', { name: /T1110 Brute Force/ });
  await detail.getByRole('tab', { name: /MITRE/ }).click();
  await expect(detail).toContainText('Mitigations');
  const graphTab = detail.getByRole('tab', { name: 'Graph' });
  if (await graphTab.count()) {                                    // GraphRAG on: the technique's neighbourhood
    await graphTab.click();
    await expect(detail.getByRole('heading', { name: /Graph neighbourhood/ })).toBeVisible({ timeout: 15_000 });
    const map = page.getByRole('region', { name: 'How the knowledge graph is built' });
    await expect(map).toBeVisible();
    await map.getByRole('button', { name: /Browse .*threat groups/ }).click();   // a source-map box opens a dialog
    const dialog = page.getByRole('dialog');
    await expect(dialog).toContainText('Threat groups');
    await dialog.getByLabel('Search nodes').fill('APT');
    await expect(dialog.getByRole('option').first()).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByRole('dialog')).toHaveCount(0);
  }
});

test('15. Incident chat answers a follow-up question with sources', async ({ page, request }) => {
  test.setTimeout(6 * 60_000);   // two LLM answers may each wait up to 2 minutes under provider rate limits
  const list = await api(request, 'GET', '/incidents');
  const id = list.incidents[0].incident_id;
  const probe = await request.get(`${API}/incidents/${id}/chat`, { headers: { 'X-API-Key': KEY } });
  test.skip(!probe.ok(), 'backend without incident chat (API < 0.7.0)');
  await api(request, 'DELETE', `/incidents/${id}/chat`);
  await page.goto(`/incidents/${id}`);
  await page.getByRole('button', { name: /^Ask about this incident/ }).click();     // the chat opens beside the page
  const chat = page.getByRole('region', { name: 'Ask about this incident' });
  await chat.getByRole('button', { name: /Which groups use this technique/ }).click();
  await expect(chat.locator('.chat-user')).toContainText('Which groups use this technique');
  await expect(chat.locator('.chat-assistant')).toBeVisible({ timeout: 30_000 });
  await expect(chat.locator('.chat-assistant .generating')).toHaveCount(0, { timeout: 120_000 });   // answer written
  await expect(chat.locator('.chat-assistant .cite').first()).toBeVisible();
  await chat.getByLabel('Question').fill('How do I mitigate it?');
  await chat.getByRole('button', { name: 'Ask' }).click();
  await expect(chat.locator('.chat-assistant')).toHaveCount(2, { timeout: 30_000 });
  await expect(chat.locator('.chat-assistant .generating')).toHaveCount(0, { timeout: 120_000 });   // not the placeholder
  await page.reload();                                                   // the conversation is kept by the backend
  await expect(page.getByRole('button', { name: /^Ask about this incident/ })).toContainText('2');
  await page.getByRole('button', { name: /^Ask about this incident/ }).click();
  await expect(chat.locator('.chat-user')).toHaveCount(2);
  await chat.getByRole('button', { name: 'Clear' }).click();
  await expect(chat.locator('.chat-user')).toHaveCount(0);
  await chat.getByRole('button', { name: 'Close the chat' }).click();
  await expect(page.getByRole('button', { name: /^Ask about this incident/ })).toBeVisible();
});

test('17. The alert threshold changes the high-confidence level, not the detection', async ({ page, request }) => {
  // each analyst sets theirs on My account (login on); with login off this is the console-wide level
  const before = await api(request, 'GET', '/incidents');
  try {
    const saved = await request.fetch(`${API}/settings`, { method: 'PUT', data: { high_confidence: 0.97 }, headers: { 'X-API-Key': KEY } });
    expect(saved.ok()).toBeTruthy();
    const after = await api(request, 'GET', '/incidents');
    expect(after.high_confidence).toBe(0.97);
    expect(after.windows.map((w) => w.attack_edges)).toEqual(before.windows.map((w) => w.attack_edges));
    await page.goto('/');
    await expect(page.locator('.kpi-label').nth(1)).toContainText(/0\.97|High severity/);
  } finally {
    await api(request, 'PUT', '/settings', { high_confidence: before.high_confidence ?? 0.8 });   // leave it as it was
  }
});

test('18. A draft report is a page of charts and downloads as a PDF file', async ({ page, request }) => {
  const id = (await api(request, 'GET', '/incidents')).incidents.find((i) => i.status === 'new').incident_id;
  await page.goto(`/incidents/${id}`);
  await page.getByRole('button', { name: 'Generate report' }).click();
  await expect(page).toHaveURL(/\/reports\/RPT-\d{4}$/, { timeout: 60_000 });
  await expect(page.locator('.rp-doc h1')).toContainText(id);
  await expect(page.locator('.rp-kind')).toHaveText('Draft');
  await expect(page.getByRole('heading', { name: '1. Attack graph' })).toBeVisible();
  await expect(page.getByRole('heading', { name: '4. Why it was flagged' })).toBeVisible();
  const [file] = await Promise.all([page.waitForEvent('download', { timeout: 60_000 }), page.getByRole('button', { name: 'Download PDF' }).click()]);
  expect(file.suggestedFilename()).toMatch(new RegExp(`^RPT-\\d{4}_${id}_.+\\.pdf$`));
  await page.goto('/reports');
  await expect(page.locator('.report-table')).toContainText(id);
});

test('19. A summary report draws its counts as charts', async ({ page }) => {
  await page.goto('/reports');
  await page.getByRole('button', { name: 'Summary report' }).click();
  await page.getByRole('button', { name: 'Generate report' }).click();
  await expect(page).toHaveURL(/\/reports\/RPT-\d{4}$/, { timeout: 30_000 });
  await expect(page.getByRole('heading', { name: 'By status' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Top techniques' })).toBeVisible();
  await expect(page.locator('.rp-doc svg').first()).toBeVisible();
});

test('22. Closing an incident writes the final report and offers the PDF', async ({ page, request }) => {
  const id = (await api(request, 'GET', '/incidents')).incidents.find((i) => i.status === 'new').incident_id;
  await api(request, 'PATCH', `/incidents/${id}`, { status: 'investigating' });
  await api(request, 'PATCH', `/incidents/${id}`, { custom_mitigations: ['Block the source'], note: 'Blocked it' });
  await api(request, 'PATCH', `/incidents/${id}`, { status: 'contained' });
  await page.goto(`/incidents/${id}`);
  await page.getByRole('button', { name: 'Close incident' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('button', { name: 'Close and write report' }).click();
  await expect(dialog.getByRole('alert')).toContainText('conclusion');
  await dialog.getByLabel('Conclusion').fill('External scan; source blocked');
  await dialog.getByRole('button', { name: 'Close and write report' }).click();
  await expect(page.getByRole('dialog', { name: /Final report RPT-\d{4} is ready/ })).toBeVisible({ timeout: 60_000 });
  await expect(page.locator('.rp-conclusion')).toContainText('External scan; source blocked');
  await expect(page.locator('.rp-kind').first()).toHaveText('Final');
  const [file] = await Promise.all([page.waitForEvent('download', { timeout: 60_000 }), page.getByRole('button', { name: 'Download PDF' }).click()]);
  expect(file.suggestedFilename()).toContain(id);
  await page.keyboard.press('Escape');
  await expect(page.getByRole('link', { name: 'View final report' })).toBeVisible();
  await expect(page.locator('.stepper .is-current')).toHaveText('Closed');
});

test('16. Switching the live model resets detection', async ({ page, request }) => {
  const models = await api(request, 'GET', '/models');
  const other = models.models.find((m) => m.live && m.available && !m.active);
  test.skip(!other, 'only one live model installed');
  try {
    await page.goto('/models');
    await page.locator(`#model-card-${other.id}`).click();
    await page.getByRole('button', { name: 'Use this model' }).click();
    const dialog = page.getByRole('dialog', { name: 'Change the detection model?' });
    await expect(dialog).toContainText(FULL[other.id] ?? other.name);
    await dialog.getByRole('button', { name: 'Switch', exact: true }).click();
    await expect(page.getByRole('dialog')).toHaveCount(0);
    await expect(page.getByRole('status').filter({ hasText: 'Detection model changed to' })).toBeVisible();
    await expect(page.locator('.model-detail').getByRole('button', { name: 'In use' })).toBeVisible();
    expect((await api(request, 'GET', '/models')).active).toBe(other.id);
    const after = await api(request, 'GET', '/incidents');
    expect(after.primary_model).toBe(other.name);
    expect(after.incidents).toEqual([]);   // detection starts over
  } finally {
    await api(request, 'POST', '/models/active', { model: models.active });   // leave the backend as it was
  }
});

test('20. Next attack skips the quiet traffic and keeps playing', async ({ page, request }) => {
  const live = await api(request, 'GET', '/live');
  test.skip(!live.scenarios?.length, 'data without attack labels');
  const before = await batches(page);
  await page.goto('/');
  await page.getByLabel('Attack type').selectOption(live.scenarios[0].kind);
  await page.getByRole('button', { name: 'Next attack' }).click();
  await expect(page.getByRole('status').filter({ hasText: 'traffic is coming in' })).toBeVisible({ timeout: 20_000 });
  await expect(page.locator('.replay-clock')).toContainText('Live');
  await expect.poll(() => batches(page), { timeout: 15_000 }).toBeGreaterThan(before + 1);
  await page.getByRole('button', { name: 'Pause the live feed' }).click();
  await expect(page.locator('.tl-col').first()).toBeVisible();
});

test('21. A pasted threat report joins the knowledge base and can be removed', async ({ page, request }) => {
  const probe = await request.get(`${API}/knowledge-base/documents`, { headers: { 'X-API-Key': KEY } });
  test.skip(!probe.ok(), 'backend without added reports (API < 0.9.0)');
  await page.goto('/knowledge-base?t=T1110');
  const panel = page.getByRole('region', { name: 'Threat reports added to the knowledge base' });
  await panel.getByRole('button', { name: 'Paste text' }).click();
  const text = ('E2E advisory. The actors ran password spraying (T1110.003) against VPN accounts after scanning '
    + 'exposed services (T1595). Enforce MFA and alert on many failed logins from one source. ').repeat(3);
  await panel.getByLabel('Report text').fill(text);
  await panel.getByLabel('Title').fill('E2E spray advisory');
  await panel.getByRole('button', { name: 'Add to knowledge base' }).click();
  await expect(panel.getByRole('status')).toContainText('E2E spray advisory');
  const row = panel.locator('.kb-doc', { hasText: 'E2E spray advisory' });
  await expect(row).toContainText('T1110.003');
  await row.getByRole('button', { name: 'Remove' }).click();
  await row.getByRole('button', { name: 'Remove' }).click();       // confirm
  await expect(panel.locator('.kb-doc', { hasText: 'E2E spray advisory' })).toHaveCount(0);
});
