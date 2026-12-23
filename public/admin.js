// Espace admin Rhetor : accès des inscrits et séries de cartes envoyées aux trois apps.
// Firebase (Authentication + Firestore) par leurs API REST, sans SDK ni étape de construction.

const API_KEY = 'AIzaSyCduS2JeKe6vAEEc9Ii8t1_AhDPGY2IZsg';
const PROJECT = 'rhetor-iii';
const CLIENT_ID = '956966000100-jdumqhedeqvbpp2b8qb6m3jg432bhvpf.apps.googleusercontent.com';
const ADMINS = ['isidorehf@gmail.com'];
const APPS = {
  r1: { name: 'Rhetor I', collection: 'r1' },
  r2: { name: 'Rhetor II', collection: 'r2' },
  r3: { name: 'Rhetor III', collection: 'records' },
};

const DB = `projects/${PROJECT}/databases/(default)/documents`;
const FS = `https://firestore.googleapis.com/v1/${DB}`;
const SESSION_KEY = 'rhetor-admin-session';
const NONCE_KEY = 'google-signin-nonce';

const $ = (id) => document.getElementById(id);
const esc = (s) =>
  String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

function toast(msg, bad = false) {
  const t = $('toast');
  t.textContent = msg;
  t.className = `toast${bad ? ' bad' : ''}`;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (t.hidden = true), 3500);
}

/* ───────────── Session ───────────── */

const readSession = () => {
  try {
    return JSON.parse(localStorage.getItem(SESSION_KEY) || 'null');
  } catch {
    return null;
  }
};
const saveSession = (s) =>
  s ? localStorage.setItem(SESSION_KEY, JSON.stringify(s)) : localStorage.removeItem(SESSION_KEY);

async function call(url, init = {}) {
  const res = await fetch(url, { ...init, headers: { 'Content-Type': 'application/json', ...init.headers } });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const e = new Error(body?.error?.message || `Erreur ${res.status}`);
    e.status = res.status;
    throw e;
  }
  return body;
}

async function idToken() {
  const s = readSession();
  if (!s) throw new Error('Session expirée');
  if (s.expiresAt - Date.now() > 120000) return s.idToken;
  const r = await call(`https://securetoken.googleapis.com/v1/token?key=${API_KEY}`, {
    method: 'POST',
    body: JSON.stringify({ grant_type: 'refresh_token', refresh_token: s.refreshToken }),
  });
  const next = { ...s, idToken: r.id_token, refreshToken: r.refresh_token, expiresAt: Date.now() + r.expires_in * 1000 };
  saveSession(next);
  return next.idToken;
}

async function fs(path, body, method = 'POST') {
  const token = await idToken();
  return call(`${FS}${path}`, {
    method,
    headers: { Authorization: `Bearer ${token}` },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

/* ───────────── Connexion Google ───────────── */

const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
async function sha(raw) {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw))));
}
function jwtPayload(t) {
  try {
    const p = t.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(p + '='.repeat((4 - (p.length % 4)) % 4));
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0))));
  } catch {
    return {};
  }
}

async function completeReturn() {
  const m = location.hash.match(/[#&]google_(credential|error)=([^&]*)/);
  if (!m) return;
  history.replaceState(null, '', location.pathname);
  const nonce = localStorage.getItem(NONCE_KEY);
  localStorage.removeItem(NONCE_KEY);
  if (m[1] === 'error' || !nonce) throw new Error('Connexion Google interrompue');
  const token = decodeURIComponent(m[2]);
  if (jwtPayload(token).nonce !== (await sha(nonce))) throw new Error('Retour Google invalide');
  const r = await call(`https://identitytoolkit.googleapis.com/v1/accounts:signInWithIdp?key=${API_KEY}`, {
    method: 'POST',
    body: JSON.stringify({
      postBody: `id_token=${encodeURIComponent(token)}&providerId=google.com`,
      requestUri: location.origin,
      returnSecureToken: true,
    }),
  });
  saveSession({
    uid: r.localId,
    email: r.email,
    name: r.displayName || r.fullName,
    photo: r.photoUrl,
    idToken: r.idToken,
    refreshToken: r.refreshToken,
    expiresAt: Date.now() + Number(r.expiresIn) * 1000,
  });
}

async function renderGoogle() {
  await new Promise((resolve, reject) => {
    if (window.google?.accounts?.id) return resolve();
    const s = document.createElement('script');
    s.src = 'https://accounts.google.com/gsi/client';
    s.onload = resolve;
    s.onerror = () => reject(new Error('Script Google indisponible'));
    document.head.appendChild(s);
  });
  const raw = toHex(crypto.getRandomValues(new Uint8Array(32)));
  localStorage.setItem(NONCE_KEY, raw);
  google.accounts.id.initialize({
    client_id: CLIENT_ID,
    ux_mode: 'redirect',
    login_uri: `${location.origin}/auth/google`,
    nonce: await sha(raw),
  });
  google.accounts.id.renderButton($('gbtn'), {
    theme: 'outline',
    size: 'large',
    text: 'continue_with',
    shape: 'pill',
    locale: 'fr',
    width: 280,
  });
}

/* ───────────── Firestore : petits outils ───────────── */

const sv = (f, k) => f?.[k]?.stringValue;
const tv = (f, k) => (f?.[k]?.timestampValue ? Date.parse(f[k].timestampValue) : 0);
const idOf = (name) => name.split('/').pop();

async function listRoot(collection, extra = {}) {
  const rows = await fs(':runQuery', { structuredQuery: { from: [{ collectionId: collection }], limit: 2000, ...extra } });
  return rows.filter((r) => r.document).map((r) => r.document);
}

/* ───────────── Accès ───────────── */

let users = [];

async function loadUsers() {
  $('users-summary').textContent = 'Chargement…';
  const [docs, access] = await Promise.all([listRoot('users'), listRoot('access')]);
  const acc = new Map(access.map((d) => [idOf(d.name), d.fields?.active?.booleanValue === true]));
  users = docs.map((d) => {
    const f = d.fields || {};
    const apps = f.apps?.mapValue?.fields || {};
    return {
      uid: idOf(d.name),
      email: sv(f, 'email') || '',
      name: sv(f, 'name') || '',
      photo: sv(f, 'photo') || '',
      apps: Object.fromEntries(Object.keys(APPS).map((k) => [k, tv(apps, k)])),
      active: acc.get(idOf(d.name)) === true,
      admin: ADMINS.includes((sv(f, 'email') || '').toLowerCase()),
    };
  });
  users.sort((a, b) => Number(a.active) - Number(b.active) || Math.max(...Object.values(b.apps)) - Math.max(...Object.values(a.apps)));
  renderUsers();
}

const ago = (t) => {
  if (!t) return '';
  const d = Math.round((Date.now() - t) / 86400000);
  return d <= 0 ? "aujourd’hui" : d === 1 ? 'hier' : `il y a ${d} j`;
};

function renderUsers() {
  const q = $('users-search').value.trim().toLowerCase();
  const filter = $('users-filter').value;
  const list = users.filter(
    (u) =>
      (!q || `${u.name} ${u.email}`.toLowerCase().includes(q)) &&
      (filter === 'all' || (filter === 'active' ? u.active || u.admin : !u.active && !u.admin)),
  );
  const active = users.filter((u) => u.active || u.admin).length;
  $('users-summary').textContent = `${users.length} inscrit${users.length > 1 ? 's' : ''} · ${active} activé${active > 1 ? 's' : ''} · ${users.length - active} en attente`;
  $('users').innerHTML =
    list
      .map(
        (u) => `
      <div class="item">
        ${u.photo ? `<img class="avatar" src="${esc(u.photo)}" alt="" referrerpolicy="no-referrer" />` : `<span class="avatar ph">${esc((u.name || u.email || '?')[0].toUpperCase())}</span>`}
        <div class="grow">
          <div class="strong">${esc(u.name || '(sans nom)')} ${u.admin ? '<span class="tag">admin</span>' : ''}</div>
          <div class="muted small">${esc(u.email)}</div>
          <div class="apps">${Object.entries(APPS)
            .map(([k, a]) => (u.apps[k] ? `<span class="tag soft" title="Dernière visite">${a.name} · ${ago(u.apps[k])}</span>` : ''))
            .join('')}</div>
        </div>
        ${
          u.admin
            ? '<span class="state on">Toujours actif</span>'
            : `<button class="btn ${u.active ? 'ghost' : 'primary'} small" data-toggle="${u.uid}">${u.active ? 'Désactiver' : 'Activer'}</button>`
        }
      </div>`,
      )
      .join('') || '<p class="muted">Personne pour le moment.</p>';
}

async function setAccess(uid, active) {
  const u = users.find((x) => x.uid === uid);
  await fs(`/access/${uid}`, {
    fields: {
      active: { booleanValue: active },
      email: { stringValue: u?.email || '' },
      name: { stringValue: u?.name || '' },
      updatedAt: { timestampValue: new Date().toISOString() },
    },
  }, 'PATCH');
  if (u) u.active = active;
  renderUsers();
  toast(active ? `Accès activé pour ${u?.name || u?.email}` : `Accès coupé pour ${u?.name || u?.email}`);
}

/* ───────────── Séries ───────────── */

let app = 'r1';
let mine = { folders: [], cards: [] };
let series = [];

function boundary(y, m) {
  const days = new Date(y, m + 1, 0).getDate();
  return new Date(y, m, Math.min(30, days) + 1).getTime();
}
function periodStart(now = new Date()) {
  const y = now.getFullYear();
  const m = now.getMonth();
  const b = boundary(y, m);
  return b <= now.getTime() ? b : boundary(m === 0 ? y - 1 : y, m === 0 ? 11 : m - 1);
}
function periodEndDate(now = new Date()) {
  const y = now.getFullYear();
  const m = now.getMonth();
  const next = boundary(y, m) > now.getTime() ? boundary(y, m) : boundary(y, m + 1);
  return new Date(next - 86400000);
}
const fmt = (t) =>
  new Date(t).toLocaleString('fr-FR', { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });

function localInput(d) {
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}
function nextWeekday(wd) {
  const d = new Date();
  d.setHours(8, 0, 0, 0);
  let add = (wd - d.getDay() + 7) % 7;
  if (add === 0 && d.getTime() <= Date.now()) add = 7;
  d.setDate(d.getDate() + add);
  return d;
}

async function loadMine() {
  const s = readSession();
  $('folder').innerHTML = '<option>Chargement…</option>';
  $('cards').innerHTML = '';
  const coll = APPS[app].collection;
  const docs = [];
  for (let offset = 0; ; offset += 1000) {
    const rows = await fs(`/users/${s.uid}:runQuery`, {
      structuredQuery: { from: [{ collectionId: coll }], offset, limit: 1000 },
    });
    const page = rows.filter((r) => r.document).map((r) => r.document);
    docs.push(...page);
    if (page.length < 1000) break;
  }
  const folders = [];
  const cards = [];
  for (const d of docs) {
    const f = d.fields || {};
    if (f.deleted?.booleanValue) continue;
    let data = null;
    try {
      data = JSON.parse(sv(f, 'data') || 'null');
    } catch {
      data = null;
    }
    if (!data) continue;
    if (sv(f, 'kind') === 'folders') folders.push(data);
    if (sv(f, 'kind') === 'cards') cards.push(data);
  }
  folders.sort((a, b) => (a.order ?? 0) - (b.order ?? 0) || String(a.name).localeCompare(String(b.name), 'fr'));
  mine = { folders, cards };
  const count = (id) => cards.filter((c) => (c.folderId || '') === id).length;
  $('folder').innerHTML =
    folders.map((f) => `<option value="${esc(f.id)}">${esc(f.name)} (${count(f.id)})</option>`).join('') +
    `<option value="">Non rangées (${count('')})</option>`;
  if (!cards.length)
    $('folder').innerHTML = `<option value="">Aucune carte dans ton ${APPS[app].name} en ligne</option>`;
  renderCards();
}

function folderCards() {
  const id = $('folder').value;
  return mine.cards
    .filter((c) => (c.folderId || '') === id)
    .sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0));
}

function renderCards() {
  const list = folderCards();
  const f = mine.folders.find((x) => x.id === $('folder').value);
  if (f && !$('series-title').dataset.touched) $('series-title').value = f.name;
  $('cards').innerHTML =
    list
      .map(
        (c, i) => `
      <label class="item card">
        <input type="checkbox" data-card="${esc(c.id)}" ${i < 10 ? 'checked' : ''} />
        <div class="grow">
          <div class="strong term">${esc(c.term)}</div>
          <div class="muted small">${esc(c.definition || '(sens à compléter)')}</div>
        </div>
      </label>`,
      )
      .join('') || '<p class="muted">Ce dossier est vide.</p>';
  countChecked();
}

function countChecked() {
  const n = document.querySelectorAll('#cards input:checked').length;
  $('cards-count').textContent = `Cartes sélectionnées : ${n}`;
  $('send').disabled = n === 0;
}

async function send() {
  const ids = new Set([...document.querySelectorAll('#cards input:checked')].map((i) => i.dataset.card));
  const chosen = folderCards().filter((c) => ids.has(c.id));
  if (!chosen.length) return toast('Choisis au moins une carte.', true);
  const when = $('series-date').value ? new Date($('series-date').value) : new Date();
  if (when.getTime() < periodStart()) return toast('Cette date est avant la période en cours (depuis le 30 dernier).', true);
  const title = $('series-title').value.trim() || 'Nouvelles cartes';
  const clean = chosen.map((c) => {
    const o = { ...c };
    for (const k of ['srs', 'stats', 'folderId', 'favorite', 'pendingCompletion', 'createdAt', 'updatedAt']) delete o[k];
    return o;
  });
  const ok = confirm(
    `Envoyer « ${title} » (${clean.length} cartes) à tous les comptes activés de ${APPS[app].name}, publication ${fmt(when)} ?`,
  );
  if (!ok) return;
  $('send').disabled = true;
  try {
    const id = `${app}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;
    await fs(`/series/${id}`, {
      fields: {
        app: { stringValue: app },
        title: { stringValue: title },
        publishAt: { timestampValue: when.toISOString() },
        cards: { stringValue: JSON.stringify(clean) },
        count: { integerValue: String(clean.length) },
        createdAt: { timestampValue: new Date().toISOString() },
      },
    }, 'PATCH');
    toast(`Série « ${title} » envoyée`);
    $('series-title').dataset.touched = '';
    await loadSeries();
  } catch (e) {
    toast(`Échec : ${e.message}`, true);
  } finally {
    countChecked();
  }
}

async function loadSeries() {
  $('series').innerHTML = '<p class="muted">Chargement…</p>';
  const docs = await listRoot('series', {
    orderBy: [{ field: { fieldPath: 'publishAt' }, direction: 'DESCENDING' }],
    limit: 300,
  });
  series = docs
    .map((d) => ({
      id: idOf(d.name),
      app: sv(d.fields, 'app'),
      title: sv(d.fields, 'title'),
      publishAt: tv(d.fields, 'publishAt'),
      count: Number(d.fields?.count?.integerValue || 0),
      cards: (() => {
        try {
          return JSON.parse(sv(d.fields, 'cards') || '[]');
        } catch {
          return [];
        }
      })(),
    }))
    .filter((s) => s.app === app);
  const start = periodStart();
  const now = Date.now();
  $('series').innerHTML =
    series
      .map((s) => {
        const state = s.publishAt > now ? ['Programmée', 'soon'] : s.publishAt >= start ? ['Visible', 'on'] : ['Expirée', 'off'];
        return `
      <details class="item block">
        <summary>
          <div class="grow">
            <div class="strong">${esc(s.title)}</div>
            <div class="muted small">${fmt(s.publishAt)} · ${s.count || s.cards.length} cartes</div>
          </div>
          <span class="state ${state[1]}">${state[0]}</span>
          <button class="btn ghost small danger" data-del="${esc(s.id)}">Supprimer</button>
        </summary>
        <ul class="terms">${s.cards.map((c) => `<li><b>${esc(c.term)}</b> — ${esc(c.definition || '')}</li>`).join('')}</ul>
      </details>`;
      })
      .join('') || '<p class="muted">Aucune série pour cette app.</p>';
}

async function deleteSeries(id) {
  const s = series.find((x) => x.id === id);
  if (!confirm(`Supprimer la série « ${s?.title} » ? Elle disparaîtra des apps (les cartes déjà enregistrées restent chez chacun).`)) return;
  await fs(`/series/${id}`, undefined, 'DELETE');
  toast('Série supprimée');
  await loadSeries();
}

/* ───────────── Démarrage ───────────── */

function show(id) {
  for (const s of ['login', 'denied', 'main']) $(s).hidden = s !== id;
}

async function start() {
  try {
    await completeReturn();
  } catch (e) {
    $('login-error').textContent = e.message;
    $('login-error').hidden = false;
  }
  const s = readSession();
  if (!s) {
    show('login');
    $('me').hidden = true;
    return renderGoogle().catch((e) => ((($('login-error').textContent = e.message), ($('login-error').hidden = false))));
  }
  $('me').hidden = false;
  $('me-name').textContent = s.name || s.email;
  if (s.photo) $('me-photo').src = s.photo;
  else $('me-photo').hidden = true;
  if (!ADMINS.includes(String(s.email || '').toLowerCase())) return show('denied');
  show('main');
  $('series-date').value = localInput(new Date());
  $('period-info').textContent = `Les cartes non enregistrées disparaissent à la fin du 30 de chaque mois (fin de la période en cours : ${periodEndDate().toLocaleDateString('fr-FR', { day: 'numeric', month: 'long' })}).`;
  loadUsers().catch((e) => toast(`Inscrits : ${e.message}`, true));
}

function logout() {
  saveSession(null);
  location.reload();
}

$('logout').onclick = logout;
$('denied-out').onclick = logout;
$('users-search').oninput = renderUsers;
$('users-filter').onchange = renderUsers;
$('users-reload').onclick = () => loadUsers().catch((e) => toast(e.message, true));
$('users').onclick = (e) => {
  const b = e.target.closest('[data-toggle]');
  if (!b) return;
  const u = users.find((x) => x.uid === b.dataset.toggle);
  b.disabled = true;
  setAccess(u.uid, !u.active).catch((err) => {
    b.disabled = false;
    toast(`Échec : ${err.message}`, true);
  });
};

let seriesLoaded = false;
document.querySelectorAll('[role=tab]').forEach((t) =>
  t.addEventListener('click', () => {
    document.querySelectorAll('[role=tab]').forEach((x) => x.setAttribute('aria-selected', String(x === t)));
    $('tab-acces').hidden = t.dataset.tab !== 'acces';
    $('tab-series').hidden = t.dataset.tab !== 'series';
    if (t.dataset.tab === 'series' && !seriesLoaded) {
      seriesLoaded = true;
      loadMine().catch((e) => toast(`Collection : ${e.message}`, true));
      loadSeries().catch((e) => toast(`Séries : ${e.message}`, true));
    }
  }),
);
$('app-seg').onclick = (e) => {
  const b = e.target.closest('[data-app]');
  if (!b) return;
  app = b.dataset.app;
  document.querySelectorAll('#app-seg button').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
  $('series-title').dataset.touched = '';
  loadMine().catch((err) => toast(`Collection : ${err.message}`, true));
  loadSeries().catch((err) => toast(`Séries : ${err.message}`, true));
};
$('folder').onchange = () => {
  $('series-title').dataset.touched = '';
  renderCards();
};
$('series-title').oninput = () => ($('series-title').dataset.touched = '1');
$('cards').onchange = countChecked;
$('check-10').onclick = () => {
  document.querySelectorAll('#cards input').forEach((i, k) => (i.checked = k < 10));
  countChecked();
};
$('check-all').onclick = () => {
  document.querySelectorAll('#cards input').forEach((i) => (i.checked = true));
  countChecked();
};
$('check-none').onclick = () => {
  document.querySelectorAll('#cards input').forEach((i) => (i.checked = false));
  countChecked();
};
document.querySelectorAll('[data-when]').forEach((b) =>
  b.addEventListener('click', () => {
    const w = b.dataset.when;
    $('series-date').value = localInput(w === 'now' ? new Date() : nextWeekday(Number(w)));
  }),
);
$('send').onclick = send;
$('series-reload').onclick = () => loadSeries().catch((e) => toast(e.message, true));
$('series').onclick = (e) => {
  const b = e.target.closest('[data-del]');
  if (!b) return;
  e.preventDefault();
  deleteSeries(b.dataset.del).catch((err) => toast(`Échec : ${err.message}`, true));
};

start();
