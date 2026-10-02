// Aegis Scan front end. Every value that comes from a scanned site is written
// with textContent, never innerHTML.
(() => {
  'use strict';

  const GROUPS = ['connection', 'page', 'email', 'contact'];
  const GROUP_NAMES = {
    connection: 'connection and certificate',
    page: 'headers, cookies and software',
    email: 'email records',
    contact: 'security contact',
  };
  const LEVELS = {
    now: { label: 'Fix now', weight: 20, order: 0 },
    soon: { label: 'Fix soon', weight: 8, order: 1 },
    later: { label: 'Later', weight: 3, order: 2 },
  };
  const REQUEST_TIMEOUT_MS = 25000;

  const $ = (id) => document.getElementById(id);
  const views = { home: $('view-home'), scan: $('view-scan'), results: $('view-results') };
  const form = $('scan-form');
  const input = $('site');
  const formError = $('site-error');

  const state = { site: '', results: {}, filter: 'all', run: 0 };

  /* ---------- views ---------- */

  function show(name, focusEl) {
    for (const [key, el] of Object.entries(views)) el.hidden = key !== name;
    window.scrollTo(0, 0);
    if (focusEl) focusEl.focus({ preventScroll: true });
  }

  function goHome(push = true, hash = '') {
    state.run += 1; // cancels any scan in flight
    if (push) history.pushState({}, '', `/${hash}`);
    document.title = 'Aegis Scan: free website security check';
    show('home');
    if (hash) document.querySelector(hash)?.scrollIntoView();
  }

  /* ---------- input ---------- */

  function cleanSite(value) {
    let v = String(value || '').trim().toLowerCase();
    v = v.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/^[^@/]*@/, '');
    v = v.split(/[/?#]/)[0].replace(/\.$/, '');
    return v;
  }

  function validSite(host) {
    return /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/.test(host)
      && !/^\d+$/.test(host.split('.').pop());
  }

  function showFormError(message) {
    formError.textContent = message;
    formError.hidden = false;
    input.setAttribute('aria-invalid', 'true');
    input.focus();
  }

  function clearFormError() {
    formError.hidden = true;
    formError.textContent = '';
    input.removeAttribute('aria-invalid');
  }

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const host = cleanSite(input.value);
    if (!host) return showFormError('Type a web address such as example.com.');
    if (!validSite(host)) return showFormError('That does not look like a web address. It should look like example.com.');
    clearFormError();
    startScan(host, true);
  });
  input.addEventListener('input', () => { if (!formError.hidden) clearFormError(); });

  /* ---------- scanning ---------- */

  async function fetchGroup(host, group) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      const res = await fetch(`/api/scan?site=${encodeURIComponent(host)}&group=${group}`, { signal: controller.signal });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) return { ok: false, status: res.status, title: body.title || 'Check failed', detail: body.detail || 'Try again in a moment.' };
      return { ok: true, data: body };
    } catch (err) {
      const timedOut = err && err.name === 'AbortError';
      return {
        ok: false,
        status: 0,
        title: timedOut ? 'The check took too long' : 'No connection',
        detail: timedOut ? 'The site was slow to answer. Try this check again.' : 'Check your internet connection, then try again.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  function setStep(group, stepState, note = '') {
    const li = document.querySelector(`.step[data-group="${group}"]`);
    li.dataset.state = stepState;
    li.querySelector('.step-note').textContent = note;
    const status = li.querySelector('.step-status');
    status.textContent = '';
    if (stepState === 'done') status.append(icon('check'));
    if (stepState === 'failed') status.append(icon('x'));
  }

  function setProgress(done) {
    const pct = Math.round((done / GROUPS.length) * 100);
    $('progress-bar').style.width = `${pct}%`;
    $('progress').setAttribute('aria-valuenow', String(pct));
    $('progress-label').textContent = `${pct}%`;
  }

  async function startScan(host, push) {
    const run = ++state.run;
    state.site = host;
    state.results = {};
    state.filter = 'all';
    if (push) history.pushState({ site: host }, '', `/?site=${encodeURIComponent(host)}`);
    document.title = `Scanning ${host} · Aegis Scan`;
    $('scan-site').textContent = host;
    $('scan-title').textContent = 'Scanning';
    $('scan-live').textContent = `Scanning ${host}.`;
    GROUPS.forEach((g) => setStep(g, 'running'));
    setProgress(0);
    show('scan', $('scan-title'));

    let done = 0;
    await Promise.all(GROUPS.map(async (group) => {
      const result = await fetchGroup(host, group);
      if (run !== state.run) return;
      state.results[group] = result;
      done += 1;
      setStep(group, result.ok ? 'done' : 'failed', result.ok ? '' : 'Could not check');
      setProgress(done);
    }));
    if (run !== state.run) return;

    const failures = GROUPS.map((g) => state.results[g]).filter((r) => !r.ok);
    // Bad input, a private address, an unknown domain or the rate limit: the
    // scan cannot produce a report, so go back to the form and say why.
    const fatal = failures.find((f) => [400, 404, 422, 429].includes(f.status));
    if (fatal) {
      goHome(true);
      input.value = host;
      showFormError(`${fatal.title}. ${fatal.detail}`);
      return;
    }

    $('scan-title').textContent = 'Scan complete';
    $('scan-live').textContent = 'Scan complete. Showing results.';
    setTimeout(() => { if (run === state.run) renderResults(true); }, 450);
  }

  /* ---------- results ---------- */

  function allFindings() {
    const list = [];
    for (const g of GROUPS) {
      const r = state.results[g];
      if (r && r.ok) list.push(...r.data.findings);
    }
    return list.sort((a, b) => LEVELS[a.level].order - LEVELS[b.level].order);
  }

  function scoreFor(findings) {
    const lost = findings.reduce((sum, f) => sum + LEVELS[f.level].weight, 0);
    return Math.max(0, 100 - lost);
  }

  function gradeFor(score) {
    if (score >= 90) return 'Excellent';
    if (score >= 75) return 'Good';
    if (score >= 55) return 'Fair';
    return 'Poor';
  }

  function summaryFor(findings) {
    const count = (l) => findings.filter((f) => f.level === l).length;
    const now = count('now');
    const soon = count('soon');
    if (now) return `${now === 1 ? 'One issue needs' : `${now} issues need`} attention today.`;
    if (soon) return `Nothing urgent. ${soon === 1 ? 'One thing' : `${soon} things`} to fix soon.`;
    if (findings.length) return 'In good shape. A few small improvements left.';
    return 'Everything we checked looks good.';
  }

  function renderResults(moveFocus) {
    const findings = allFindings();
    const score = scoreFor(findings);
    const okGroups = GROUPS.filter((g) => state.results[g] && state.results[g].ok);
    const checkedAt = okGroups.length ? new Date(state.results[okGroups[0]].data.checkedAt) : new Date();

    document.title = `${state.site}: ${score}/100 · Aegis Scan`;
    $('score').textContent = String(score);
    $('result-meta').textContent = `${state.site} · ${checkedAt.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}`;
    $('summary-line').textContent = `${gradeFor(score)}. ${summaryFor(findings)}`;

    renderFailures();
    renderFilters(findings);
    renderFindings(findings);
    renderPassed();
    renderFacts();
    show('results', moveFocus ? $('result-heading') : null);
  }

  function renderFailures() {
    const box = $('failures');
    box.textContent = '';
    for (const g of GROUPS) {
      const r = state.results[g];
      if (!r || r.ok) continue;
      const notice = el('div', 'notice');
      notice.append(el('p', '', `We could not check ${GROUP_NAMES[g]}. ${r.detail}`));
      const retry = el('button', 'btn', 'Try again');
      retry.type = 'button';
      retry.addEventListener('click', async () => {
        retry.disabled = true;
        retry.textContent = 'Checking…';
        const run = state.run;
        const result = await fetchGroup(state.site, g);
        if (run !== state.run) return;
        state.results[g] = result;
        renderResults(false);
      });
      notice.append(retry);
      box.append(notice);
    }
    box.hidden = !box.children.length;
  }

  function renderFilters(findings) {
    const bar = $('filters');
    bar.textContent = '';
    const options = [['all', 'All', findings.length]].concat(
      Object.entries(LEVELS).map(([key, l]) => [key, l.label, findings.filter((f) => f.level === key).length]),
    );
    for (const [key, label, n] of options) {
      const b = el('button', 'filter');
      b.type = 'button';
      b.setAttribute('aria-pressed', String(state.filter === key));
      b.append(document.createTextNode(`${label} `), el('span', '', String(n)));
      b.addEventListener('click', () => {
        state.filter = key;
        renderFilters(findings);
        renderFindings(findings);
      });
      bar.append(b);
    }
  }

  function renderFindings(findings) {
    const list = $('findings');
    list.textContent = '';
    const shown = findings.filter((f) => state.filter === 'all' || f.level === state.filter);
    if (!shown.length) {
      const msg = findings.length ? 'Nothing at this level.' : 'No issues found in the checks that ran.';
      list.append(el('li', 'empty', msg));
      return;
    }
    const tpl = $('tpl-finding');
    shown.forEach((f, i) => {
      const node = tpl.content.firstElementChild.cloneNode(true);
      const toggle = node.querySelector('.finding-toggle');
      const body = node.querySelector('.finding-body');
      const bodyId = `finding-${f.id}-${i}`;
      body.id = bodyId;
      toggle.setAttribute('aria-controls', bodyId);
      node.querySelector('.dot').classList.add(f.level);
      node.querySelector('.row-title').textContent = f.title;
      node.querySelector('.row-meta').textContent = LEVELS[f.level].label;
      node.querySelector('.why').textContent = f.why;
      node.querySelector('.fix').textContent = f.fix;
      const details = node.querySelector('.dev-details');
      if (f.detail) {
        node.querySelector('.code').textContent = f.detail;
        node.querySelector('.copy-btn').addEventListener('click', (e) => copy(f.detail, e.currentTarget));
      } else {
        details.remove();
      }
      toggle.addEventListener('click', () => {
        const open = toggle.getAttribute('aria-expanded') === 'true';
        toggle.setAttribute('aria-expanded', String(!open));
        body.hidden = open;
      });
      if (i === 0 && f.level === 'now') {
        toggle.setAttribute('aria-expanded', 'true');
        body.hidden = false;
      }
      list.append(node);
    });
  }

  function renderPassed() {
    const items = [];
    for (const g of GROUPS) {
      const r = state.results[g];
      if (r && r.ok) items.push(...r.data.passed);
    }
    const ul = $('passed');
    ul.textContent = '';
    for (const text of items) {
      const li = el('li');
      li.append(el('span', 'dot ok'), el('span', '', text));
      ul.append(li);
    }
    $('passed-title').textContent = `What passed (${items.length})`;
    $('passed-block').hidden = !items.length;
  }

  function renderFacts() {
    const dl = $('facts');
    dl.textContent = '';
    const c = state.results.connection;
    const p = state.results.page;
    const e = state.results.email;
    const rows = [];
    if (p && p.ok) rows.push(['Address checked', p.data.facts.finalUrl]);
    if (c && c.ok && c.data.facts.protocol) rows.push(['Encryption', c.data.facts.protocol.replace('TLSv', 'TLS ')]);
    if (c && c.ok && c.data.facts.issuer) rows.push(['Certificate issuer', c.data.facts.issuer]);
    if (c && c.ok && c.data.facts.certificateExpires) {
      const d = new Date(c.data.facts.certificateExpires);
      rows.push(['Certificate expires', `${d.toLocaleDateString(undefined, { dateStyle: 'medium' })} (${c.data.facts.certificateDaysLeft} days)`]);
    }
    if (e && e.ok) {
      rows.push(['SPF record', e.data.facts.spf ? 'Present' : 'Missing']);
      rows.push(['DMARC record', e.data.facts.dmarc ? 'Present' : 'Missing']);
    }
    for (const [k, v] of rows) {
      const wrap = el('div');
      wrap.append(el('dt', '', k), el('dd', '', v));
      dl.append(wrap);
    }
    dl.hidden = !rows.length;
  }

  /* ---------- helpers ---------- */

  function el(tag, className = '', text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function icon(kind) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('width', '16');
    svg.setAttribute('height', '16');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.8');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', kind === 'check' ? 'Done' : 'Could not check');
    const path = document.createElementNS(ns, 'path');
    path.setAttribute('d', kind === 'check' ? 'M5 12.5l4.5 4.5L19 7.5' : 'M7 7l10 10M17 7L7 17');
    svg.append(path);
    return svg;
  }

  async function copy(text, button) {
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = 'Copied';
    } catch {
      button.textContent = 'Select and copy';
    }
    setTimeout(() => { button.textContent = 'Copy'; }, 1800);
  }

  /* ---------- wiring ---------- */

  $('rescan-btn').addEventListener('click', () => startScan(state.site, false));
  $('print-btn').addEventListener('click', () => window.print());
  window.addEventListener('beforeprint', () => {
    document.querySelectorAll('.finding-body').forEach((b) => { b.hidden = false; });
    document.querySelectorAll('.dev-details, #passed-block').forEach((d) => { d.open = true; });
  });

  document.querySelectorAll('[data-home]').forEach((a) => a.addEventListener('click', (e) => {
    e.preventDefault();
    goHome(true);
    input.focus();
  }));
  document.querySelectorAll('[data-home-link]').forEach((a) => a.addEventListener('click', (e) => {
    if (!views.home.hidden) return;
    e.preventDefault();
    goHome(true, new URL(a.href).hash);
  }));
  $('about-cta').addEventListener('click', (e) => {
    e.preventDefault();
    window.scrollTo({ top: 0, behavior: 'smooth' });
    input.focus({ preventScroll: true });
  });

  const toggle = $('theme-toggle');
  function currentTheme() {
    const set = document.documentElement.getAttribute('data-theme');
    if (set) return set;
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  function syncToggleLabel() {
    toggle.setAttribute('aria-label', currentTheme() === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
  }
  toggle.addEventListener('click', () => {
    const next = currentTheme() === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try { localStorage.setItem('aegis-theme', next); } catch { /* not saved, still applied */ }
    syncToggleLabel();
  });
  syncToggleLabel();

  function route() {
    const site = new URLSearchParams(location.search).get('site');
    const host = cleanSite(site);
    if (host && validSite(host)) {
      input.value = host;
      startScan(host, false);
    } else {
      goHome(false, location.hash);
    }
  }
  window.addEventListener('popstate', route);
  route();
})();
