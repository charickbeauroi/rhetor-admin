// Concours général Rhetor (Cloudflare Pages Function, servie sur /api/contest/*).
//
// - Un examen par jour et par app (r1, r2, r3), le même pour tout le monde, créé par l'IA
//   au premier passage de la journée (heure du Bénin) puis gardé dans la base D1.
// - Les bonnes réponses ne quittent jamais le serveur avant que la question soit répondue :
//   les questions sont données une à une, avec un temps limité mesuré ici.
// - Classements : par app ou « Rhetor » (les trois apps), sur le jour, la semaine, le mois
//   ou depuis toujours. Les places du jour (1er, podium, top 10) sont gravées après minuit.
//
// Liaisons Cloudflare nécessaires : base D1 « DB » ; secret GEMINI_KEYS (une ou plusieurs
// clés Gemini séparées par des virgules) ; facultatif : GEMINI_MODEL.

const PROJECT = "rhetor-iii";
const OWNERS = ["isidorehf@gmail.com"];
const APPS = ["r1", "r2", "r3"];
const SCOPES = [...APPS, "all"];
const ORIGINS = [
  "https://rhetor-1.pages.dev",
  "https://rhetor-2.pages.dev",
  "https://rhetor-3.pages.dev",
  "https://rhetor.pages.dev",
  "https://rhetor-admin.pages.dev",
];
const COUNT = 10; // questions par examen
const TIME_MS = 20_000; // temps par question
const GRACE_MS = 2_500; // marge pour le réseau
const REVEAL_MS = 1_600; // pause pour montrer la correction avant la question suivante
const BASE_POINTS = 100;
const SPEED_POINTS = 30;
const TZ_MS = 3_600_000; // Bénin : UTC+1, sans heure d'été

// ─── Utilitaires ────────────────────────────────────────────────────────────

const pad = (n) => String(n).padStart(2, "0");
function dayKey(t = Date.now()) {
  const d = new Date(t + TZ_MS);
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
}
const dayStart = (key) => Date.parse(`${key}T00:00:00Z`) - TZ_MS;
const addDays = (key, n) => dayKey(dayStart(key) + n * 86_400_000 + 3_600_000);

/** Premier et dernier jour d'une période contenant `key`. */
function periodRange(period, key) {
  if (period === "day") return [key, key];
  if (period === "week") {
    const dow = (new Date(`${key}T12:00:00Z`).getUTCDay() + 6) % 7; // lundi = 0
    const from = addDays(key, -dow);
    return [from, addDays(from, 6)];
  }
  if (period === "month")
    return [`${key.slice(0, 7)}-01`, `${key.slice(0, 7)}-31`];
  return ["0000-00-00", "9999-99-99"];
}

class HttpError extends Error {
  constructor(status, message, extra) {
    super(message);
    this.status = status;
    this.extra = extra;
  }
}

function corsHeaders(request) {
  const origin = request.headers.get("Origin") ?? "";
  const ok =
    ORIGINS.includes(origin) || /^http:\/\/localhost:\d+$/.test(origin);
  return {
    "Access-Control-Allow-Origin": ok ? origin : ORIGINS[0],
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}

function json(request, data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders(request),
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

// ─── Vérification du compte (jeton Firebase) ────────────────────────────────

let jwks = null;
let jwksUntil = 0;
async function googleKeys() {
  if (jwks && Date.now() < jwksUntil) return jwks;
  const r = await fetch(
    "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com",
  );
  if (!r.ok)
    throw new HttpError(
      503,
      "Vérification du compte impossible pour le moment.",
    );
  const age = /max-age=(\d+)/.exec(r.headers.get("Cache-Control") ?? "")?.[1];
  jwks = (await r.json()).keys;
  jwksUntil = Date.now() + Math.min(Number(age ?? 3600), 21_600) * 1000;
  return jwks;
}

function b64urlBytes(s) {
  const b = atob(
    s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4),
  );
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}

async function verifyToken(token) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new HttpError(401, "Connexion requise.");
  let header, payload;
  try {
    header = JSON.parse(new TextDecoder().decode(b64urlBytes(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(b64urlBytes(parts[1])));
  } catch {
    throw new HttpError(401, "Connexion requise.");
  }
  const now = Date.now() / 1000;
  if (
    header.alg !== "RS256" ||
    payload.aud !== PROJECT ||
    payload.iss !== `https://securetoken.google.com/${PROJECT}` ||
    !payload.sub ||
    payload.exp < now - 30 ||
    payload.iat > now + 300
  )
    throw new HttpError(401, "Session expirée : reconnecte-toi.");
  const jwk = (await googleKeys()).find((k) => k.kid === header.kid);
  if (!jwk) throw new HttpError(401, "Session expirée : reconnecte-toi.");
  const key = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const ok = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    b64urlBytes(parts[2]),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
  );
  if (!ok) throw new HttpError(401, "Connexion requise.");
  return {
    uid: payload.sub,
    email: (payload.email ?? "").toLowerCase(),
    verified: payload.email_verified === true,
    name: typeof payload.name === "string" ? payload.name : "",
  };
}

const accessCache = new Map();
async function firestoreDoc(token, path) {
  const r = await fetch(
    `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/${path}`,
    { headers: { Authorization: `Bearer ${token}` } },
  );
  if (r.status === 404 || r.status === 403) return null;
  if (!r.ok)
    throw new HttpError(
      503,
      "Vérification de l’accès impossible pour le moment.",
    );
  return r.json();
}

/** Compte activé (payant) ? Un compte gratuit joue une fois par semaine et par app. */
async function isActive(token, user) {
  if (user.verified && OWNERS.includes(user.email)) {
    user.editor = true;
    user.access = true;
    user.stats = true;
    return true;
  }
  const hit = accessCache.get(user.uid);
  if (hit && hit.until > Date.now()) {
    user.editor = hit.editor;
    user.access = hit.access;
    user.stats = hit.stats;
    return hit.active;
  }
  const [acc, team] = await Promise.all([
    firestoreDoc(token, `access/${user.uid}`),
    user.email
      ? firestoreDoc(token, `team/${encodeURIComponent(user.email)}`)
      : null,
  ]);
  const end = acc?.fields?.until?.timestampValue;
  const perms = team?.fields?.perms?.mapValue?.fields;
  user.editor = !!team && perms?.series?.booleanValue === true;
  user.access = !!team && perms?.access?.booleanValue === true;
  user.stats = !!team && perms?.stats?.booleanValue === true;
  const active =
    !!team ||
    (acc?.fields?.active?.booleanValue === true &&
      (!end || Date.parse(end) > Date.now()));
  accessCache.set(user.uid, {
    active,
    editor: user.editor,
    access: user.access,
    stats: user.stats,
    until: Date.now() + (active ? 30 : 2) * 60_000,
  });
  return active;
}

async function authenticate(request) {
  const token = /^Bearer\s+(.+)$/.exec(
    request.headers.get("Authorization") ?? "",
  )?.[1];
  if (!token) throw new HttpError(401, "Connexion requise.");
  const user = await verifyToken(token);
  user.active = await isActive(token, user);
  return user;
}

// ─── Base de données ────────────────────────────────────────────────────────

let schemaReady = false;
async function ensureSchema(db) {
  if (schemaReady) return;
  await db.batch(
    [
      `CREATE TABLE IF NOT EXISTS players (uid TEXT PRIMARY KEY, name TEXT NOT NULL, created_at INTEGER, updated_at INTEGER)`,
      `CREATE TABLE IF NOT EXISTS exams (day TEXT NOT NULL, app TEXT NOT NULL, status TEXT NOT NULL, data TEXT, error TEXT, created_at INTEGER, PRIMARY KEY (day, app))`,
      `CREATE TABLE IF NOT EXISTS attempts (day TEXT NOT NULL, app TEXT NOT NULL, uid TEXT NOT NULL, started_at INTEGER, q_at INTEGER, cur INTEGER DEFAULT 0, answers TEXT DEFAULT '[]', correct INTEGER DEFAULT 0, score INTEGER DEFAULT 0, duration INTEGER DEFAULT 0, submitted_at INTEGER, PRIMARY KEY (day, app, uid))`,
      `CREATE INDEX IF NOT EXISTS attempts_uid ON attempts (uid, day)`,
      `CREATE TABLE IF NOT EXISTS awards (day TEXT NOT NULL, scope TEXT NOT NULL, uid TEXT NOT NULL, rank INTEGER NOT NULL, PRIMARY KEY (day, scope, uid))`,
      `CREATE INDEX IF NOT EXISTS awards_uid ON awards (uid)`,
      `CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)`,
      `CREATE TABLE IF NOT EXISTS push_subs (endpoint TEXT PRIMARY KEY, uid TEXT NOT NULL, app TEXT NOT NULL, minute INTEGER NOT NULL, last_day TEXT, created_at INTEGER)`,
      `CREATE INDEX IF NOT EXISTS push_minute ON push_subs (minute)`,
      // Ancienne table remplacée par ai_quota.
      `DROP TABLE IF EXISTS ai_usage`,
      `CREATE TABLE IF NOT EXISTS trials (uid TEXT PRIMARY KEY, created_at INTEGER)`,
      `CREATE TABLE IF NOT EXISTS promo_codes (code TEXT PRIMARY KEY, days INTEGER NOT NULL, max_uses INTEGER NOT NULL, used INTEGER DEFAULT 0, ends_at INTEGER, active INTEGER DEFAULT 1, note TEXT, created_at INTEGER, created_by TEXT)`,
      `CREATE TABLE IF NOT EXISTS promo_uses (code TEXT NOT NULL, uid TEXT NOT NULL, email TEXT, name TEXT, until INTEGER, at INTEGER, PRIMARY KEY (code, uid))`,
      `CREATE TABLE IF NOT EXISTS payments (id TEXT PRIMARY KEY, uid TEXT NOT NULL, amount INTEGER, mode TEXT, until INTEGER, created_at INTEGER)`,
      `CREATE TABLE IF NOT EXISTS referral_codes (code TEXT PRIMARY KEY, uid TEXT UNIQUE NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS referrals (referee TEXT PRIMARY KEY, referrer TEXT NOT NULL, created_at INTEGER, rewarded INTEGER DEFAULT 0)`,
      `CREATE TABLE IF NOT EXISTS ai_quota (uid TEXT NOT NULL, day TEXT NOT NULL, kind TEXT NOT NULL, used INTEGER DEFAULT 0, PRIMARY KEY (uid, day, kind))`,
      `CREATE TABLE IF NOT EXISTS daily_queue (id INTEGER PRIMARY KEY AUTOINCREMENT, app TEXT NOT NULL, term TEXT NOT NULL, card TEXT NOT NULL, source TEXT NOT NULL, added_at INTEGER, added_by TEXT)`,
      `CREATE INDEX IF NOT EXISTS daily_queue_app ON daily_queue (app, id)`,
      `CREATE TABLE IF NOT EXISTS daily_sent (day TEXT NOT NULL, app TEXT NOT NULL, cards TEXT NOT NULL, team INTEGER DEFAULT 0, ia INTEGER DEFAULT 0, sent_at INTEGER, PRIMARY KEY (day, app))`,
      `CREATE TABLE IF NOT EXISTS daily_terms (app TEXT NOT NULL, term TEXT NOT NULL, PRIMARY KEY (app, term))`,
      `CREATE TABLE IF NOT EXISTS reports (day TEXT NOT NULL, app TEXT NOT NULL, idx INTEGER NOT NULL, uid TEXT NOT NULL, note TEXT, created_at INTEGER, PRIMARY KEY (day, app, idx, uid))`,
      `CREATE TABLE IF NOT EXISTS errors (fp TEXT PRIMARY KEY, app TEXT NOT NULL, message TEXT NOT NULL, stack TEXT, page TEXT, ua TEXT, version TEXT, count INTEGER DEFAULT 1, first_at INTEGER, last_at INTEGER, last_email TEXT)`,
      `CREATE TABLE IF NOT EXISTS feedback (id INTEGER PRIMARY KEY AUTOINCREMENT, app TEXT NOT NULL, uid TEXT, email TEXT, name TEXT, kind TEXT, message TEXT NOT NULL, page TEXT, ua TEXT, version TEXT, at INTEGER, done INTEGER DEFAULT 0)`,
      `CREATE TABLE IF NOT EXISTS announcements (id INTEGER PRIMARY KEY AUTOINCREMENT, apps TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, url TEXT, banner INTEGER DEFAULT 1, push INTEGER DEFAULT 0, until INTEGER, created_at INTEGER, created_by TEXT, push_total INTEGER DEFAULT 0, push_sent INTEGER DEFAULT 0, push_cursor TEXT DEFAULT '')`,
      `CREATE TABLE IF NOT EXISTS challenges (code TEXT PRIMARY KEY, app TEXT NOT NULL, uid TEXT NOT NULL, data TEXT NOT NULL, created_at INTEGER)`,
      `CREATE INDEX IF NOT EXISTS challenges_uid ON challenges (uid, created_at)`,
      `CREATE TABLE IF NOT EXISTS challenge_plays (code TEXT NOT NULL, uid TEXT NOT NULL, name TEXT, cur INTEGER DEFAULT 0, q_at INTEGER, answers TEXT DEFAULT '[]', correct INTEGER DEFAULT 0, ms INTEGER DEFAULT 0, done_at INTEGER, created_at INTEGER, PRIMARY KEY (code, uid))`,
      `CREATE INDEX IF NOT EXISTS challenge_plays_uid ON challenge_plays (uid, created_at)`,
    ].map((s) => db.prepare(s)),
  );
  // Colonnes ajoutées après coup : qui a écrit l'examen (ia | equipe) ;
  // dernière annonce montrée à un appareil abonné aux notifications.
  for (const sql of [
    `ALTER TABLE exams ADD COLUMN source TEXT DEFAULT 'ia'`,
    `ALTER TABLE push_subs ADD COLUMN last_ann INTEGER DEFAULT 0`,
  ]) {
    try {
      await db.prepare(sql).run();
    } catch {
      /* déjà là */
    }
  }
  schemaReady = true;
}

// ─── Création de l'examen par l'IA ──────────────────────────────────────────

const THEMES = {
  r1: `Rhetor I enrichit le vocabulaire français : mots rares ou soutenus, groupes de mots, expressions idiomatiques, synonymes et contraires.
Varie les types de questions : « Que signifie … ? », « Quel mot correspond à cette définition ? », « Quel est un synonyme de … ? », « Quel est le contraire de … ? », « Complétez la phrase : … ____ … ».`,
  r2: `Rhetor II apprend à remplacer les mots passe-partout (faire, dire, chose, mettre, avoir, très, beaucoup…) par le mot juste, et à éviter les pièges du français (pléonasmes, anglicismes, mauvais accords, confusions de mots, tournures fautives).
Varie les types de questions : « Quel verbe remplace le mieux “faire” dans : … ? », « Quelle phrase est correcte ? », « Quel est le pléonasme ? », « Par quoi remplacer l'anglicisme … ? », « Quelle formulation est la plus précise ? ».`,
  r3: `Rhetor III aide à mieux parler en public : citations célèbres et leurs auteurs, belles tournures, anecdotes culturelles, figures de style, et techniques de prise de parole (capter l'attention, structurer, conclure, gérer le trac, répondre à une objection).
Varie les types de questions : « Qui a dit : … ? » (uniquement des citations très célèbres et attribuées avec certitude), « Complétez la citation : … », « Quelle figure de style est utilisée dans : … ? », « Dans cette situation, quelle technique est la plus efficace ? ».`,
};

function examPrompt(app, day) {
  return `Tu prépares l'examen du jour (${day}) d'un concours général en français pour l'application ${THEMES[app]}

Écris exactement ${COUNT} questions à choix multiples, de difficulté progressive (les 3 premières accessibles, les 3 dernières exigeantes), toutes différentes par leur thème.
Règles strictes :
- Chaque question a 4 choix courts (au plus 12 mots chacun), une seule réponse indiscutablement juste, et trois mauvaises réponses plausibles du même registre et de longueur proche.
- La question tient en 30 mots au plus : on dispose de 20 secondes pour répondre.
- Zéro erreur de fait, d'orthographe ou d'attribution. En cas de doute sur un fait, choisis une autre question.
- Une explication d'une phrase (25 mots au plus) dit pourquoi la bonne réponse est juste.
- Pas de question sur l'actualité, la politique, la religion ou des personnes vivantes controversées.

Réponds uniquement avec ce JSON :
{"questions":[{"q":"…","choices":["…","…","…","…"],"answer":0,"why":"…"}]}
où "answer" est l'indice (0 à 3) de la bonne réponse dans "choices".`;
}

function cleanExam(raw) {
  const text = String(raw)
    .replace(/^\s*```(?:json)?/i, "")
    .replace(/```\s*$/, "")
    .trim();
  const data = JSON.parse(text);
  const list = Array.isArray(data?.questions) ? data.questions : [];
  const out = [];
  const seen = new Set();
  for (const it of list) {
    const q = typeof it?.q === "string" ? it.q.trim() : "";
    const choices = Array.isArray(it?.choices)
      ? it.choices.map((c) => String(c ?? "").trim()).filter(Boolean)
      : [];
    const answer = Number(it?.answer);
    if (!q || q.length > 400 || seen.has(q.toLowerCase())) continue;
    if (
      choices.length !== 4 ||
      new Set(choices.map((c) => c.toLowerCase())).size !== 4
    )
      continue;
    if (!Number.isInteger(answer) || answer < 0 || answer > 3) continue;
    if (choices.some((c) => c.length > 160)) continue;
    seen.add(q.toLowerCase());
    // On mélange nous-mêmes les choix : la bonne réponse n'est jamais toujours au même endroit.
    const order = [0, 1, 2, 3].sort(() => Math.random() - 0.5);
    out.push({
      q,
      choices: order.map((i) => choices[i]),
      answer: order.indexOf(answer),
      why: typeof it?.why === "string" ? it.why.trim().slice(0, 300) : "",
    });
    if (out.length === COUNT) break;
  }
  if (out.length < COUNT)
    throw new Error(`Examen incomplet (${out.length}/${COUNT})`);
  return out;
}

async function askGemini(env, prompt) {
  const keys = String(env.GEMINI_KEYS ?? env.GEMINI_KEY ?? "")
    .split(/[\s,;]+/)
    .filter(Boolean);
  if (!keys.length)
    throw new Error("Aucune clé Gemini configurée (GEMINI_KEYS).");
  // Flash-Lite : rapide (le serveur n'a qu'environ 30 s en arrière-plan) et assez bon ici.
  const models = [env.GEMINI_MODEL || "gemini-3.5-flash-lite"];
  const until = Date.now() + 27_000;
  let last = "échec";
  for (const model of models) {
    for (const key of keys.sort(() => Math.random() - 0.5)) {
      const budget = until - Date.now();
      if (budget < 4_000) break;
      try {
        const r = await fetch(
          `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "x-goog-api-key": key,
            },
            body: JSON.stringify({
              contents: [{ role: "user", parts: [{ text: prompt }] }],
              generationConfig: {
                responseMimeType: "application/json",
                maxOutputTokens: 12_000,
                thinkingConfig: { thinkingLevel: "low" },
              },
            }),
            signal: AbortSignal.timeout(budget),
          },
        );
        if (!r.ok) {
          last = `${model} ${r.status}`;
          continue;
        }
        const data = await r.json();
        const text =
          data.candidates?.[0]?.content?.parts
            ?.filter((p) => !p.thought)
            .map((p) => p.text ?? "")
            .join("") ?? "";
        return cleanExam(text);
      } catch (e) {
        last = `${model} ${e?.message ?? e}`;
      }
    }
  }
  throw new Error(last);
}

async function generateExam(env, day, app) {
  const db = env.DB;
  try {
    const questions = await askGemini(env, examPrompt(app, day));
    await db
      .prepare(
        `UPDATE exams SET status='ready', data=?, error=NULL WHERE day=? AND app=?`,
      )
      .bind(JSON.stringify(questions), day, app)
      .run();
  } catch (e) {
    await db
      .prepare(
        `UPDATE exams SET status='failed', error=?, created_at=? WHERE day=? AND app=?`,
      )
      .bind(String(e?.message ?? e).slice(0, 300), Date.now(), day, app)
      .run();
  }
}

/** Examen du jour : le lance en arrière-plan s'il n'existe pas encore. */
async function examOf(ctx, day, app) {
  const db = ctx.env.DB;
  const now = Date.now();
  let row = await db
    .prepare(`SELECT * FROM exams WHERE day=? AND app=?`)
    .bind(day, app)
    .first();
  if (!row) {
    const ins = await db
      .prepare(
        `INSERT OR IGNORE INTO exams (day, app, status, created_at) VALUES (?, ?, 'generating', ?)`,
      )
      .bind(day, app, now)
      .run();
    if (ins.meta.changes === 1) ctx.waitUntil(generateExam(ctx.env, day, app));
    return { status: "preparing" };
  }
  const stale =
    (row.status === "generating" && now - row.created_at > 45_000) ||
    (row.status === "failed" && now - row.created_at > 60_000);
  if (stale) {
    const upd = await db
      .prepare(
        `UPDATE exams SET status='generating', created_at=? WHERE day=? AND app=? AND created_at=?`,
      )
      .bind(now, day, app, row.created_at)
      .run();
    if (upd.meta.changes === 1) ctx.waitUntil(generateExam(ctx.env, day, app));
    return { status: "preparing" };
  }
  if (row.status === "ready")
    return { status: "ready", questions: JSON.parse(row.data) };
  return { status: "preparing" };
}

/** Lance la préparation de l'examen d'un jour à venir s'il n'existe pas (sans attendre). */
async function prepareAhead(ctx, day, app) {
  const ins = await ctx.env.DB.prepare(
    `INSERT OR IGNORE INTO exams (day, app, status, created_at) VALUES (?, ?, 'generating', ?)`,
  )
    .bind(day, app, Date.now())
    .run();
  if (ins.meta.changes === 1) ctx.waitUntil(generateExam(ctx.env, day, app));
}

// ─── Points ─────────────────────────────────────────────────────────────────

/** Valide un examen écrit par l'équipe (même forme que celui de l'IA). */
function cleanTeamExam(list) {
  if (!Array.isArray(list) || list.length !== COUNT)
    throw new HttpError(400, `Il faut exactement ${COUNT} questions.`);
  return list.map((it, i) => {
    const q = String(it?.q ?? "").trim();
    const choices = Array.isArray(it?.choices)
      ? it.choices.map((c) => String(c ?? "").trim())
      : [];
    const answer = Number(it?.answer);
    if (!q) throw new HttpError(400, `Question ${i + 1} : l'énoncé est vide.`);
    if (choices.length !== 4 || choices.some((c) => !c))
      throw new HttpError(400, `Question ${i + 1} : il faut 4 choix remplis.`);
    if (new Set(choices.map((c) => c.toLowerCase())).size !== 4)
      throw new HttpError(
        400,
        `Question ${i + 1} : les 4 choix doivent être différents.`,
      );
    if (!Number.isInteger(answer) || answer < 0 || answer > 3)
      throw new HttpError(400, `Question ${i + 1} : indique la bonne réponse.`);
    return {
      q,
      choices,
      answer,
      why: String(it?.why ?? "")
        .trim()
        .slice(0, 300),
    };
  });
}

function requireStats(user) {
  if (!user.stats)
    throw new HttpError(403, "Réservé à l’équipe (droit « statistiques »).");
}

function requireAccessRight(user) {
  if (!user.access)
    throw new HttpError(403, "Réservé à l’équipe (droit « accès »).");
}

function requireEditor(user) {
  if (!user.editor)
    throw new HttpError(403, "Réservé à l’équipe (droit « séries »).");
}

async function attemptsCount(db, day, app) {
  const r = await db
    .prepare(`SELECT COUNT(*) AS n FROM attempts WHERE day=? AND app=?`)
    .bind(day, app)
    .first();
  return r?.n ?? 0;
}

const pointsFor = (ok, ms) =>
  ok
    ? BASE_POINTS + Math.round(SPEED_POINTS * Math.max(0, 1 - ms / TIME_MS))
    : 0;

/** Question à montrer (sans la réponse). */
const publicQuestion = (questions, i) => ({
  index: i,
  q: questions[i].q,
  choices: questions[i].choices,
});

/**
 * Fait avancer une tentative dont le temps de la question en cours est écoulé
 * (appli fermée, réseau coupé…) : chaque question non répondue compte comme ratée.
 */
function catchUp(att, now) {
  const answers = JSON.parse(att.answers || "[]");
  let { cur, q_at, duration } = att;
  while (cur < COUNT && now > q_at + TIME_MS + GRACE_MS) {
    answers[cur] = { c: null, ok: false, ms: TIME_MS, p: 0 };
    duration += TIME_MS;
    q_at += TIME_MS + REVEAL_MS;
    cur += 1;
  }
  return { answers, cur, q_at, duration };
}

function summary(att, questions) {
  const answers = JSON.parse(att.answers || "[]");
  return {
    done: att.submitted_at != null,
    correct: att.correct,
    total: COUNT,
    score: att.score,
    duration: att.duration,
    review: att.submitted_at
      ? questions.map((q, i) => ({
          q: q.q,
          choices: q.choices,
          answer: q.answer,
          why: q.why,
          chosen: answers[i]?.c ?? null,
          canceled: q.canceled || undefined,
        }))
      : undefined,
  };
}

async function finish(db, day, app, uid, s) {
  const correct = s.answers.filter((a) => a?.ok).length;
  const score = s.answers.reduce((t, a) => t + (a?.p ?? 0), 0);
  await db
    .prepare(
      `UPDATE attempts SET cur=?, q_at=?, answers=?, correct=?, score=?, duration=?, submitted_at=? WHERE day=? AND app=? AND uid=? AND submitted_at IS NULL`,
    )
    .bind(
      COUNT,
      s.q_at,
      JSON.stringify(s.answers),
      correct,
      score,
      s.duration,
      Date.now(),
      day,
      app,
      uid,
    )
    .run();
}

// ─── Classements ────────────────────────────────────────────────────────────

/** Liste complète classée (gardée 60 s en cache pour limiter les lectures). */
async function ranking(ctx, scope, from, to) {
  const cache = caches.default;
  const live = to >= dayKey();
  const cacheKey = new Request(
    `https://cache.rhetor/rank/${scope}/${from}/${to}`,
  );
  const hit = await cache.match(cacheKey);
  if (hit) return hit.json();
  const appFilter = scope === "all" ? "" : "AND a.app = ?3";
  const stmt = ctx.env.DB.prepare(
    `SELECT a.uid AS uid, COALESCE(p.name, 'Joueur') AS name, SUM(a.score) AS total,
            SUM(a.correct) AS correct, COUNT(*) AS n, SUM(a.duration) AS dur
       FROM attempts a LEFT JOIN players p ON p.uid = a.uid
      WHERE a.submitted_at IS NOT NULL AND a.day BETWEEN ?1 AND ?2 ${appFilter}
      GROUP BY a.uid
      ORDER BY total DESC, dur ASC, MIN(a.submitted_at) ASC`,
  );
  const res = await (
    scope === "all" ? stmt.bind(from, to) : stmt.bind(from, to, scope)
  ).all();
  const rows = res.results.map((r, i) => ({ ...r, rank: i + 1 }));
  ctx.waitUntil(
    cache.put(
      cacheKey,
      new Response(JSON.stringify(rows), {
        headers: { "Cache-Control": `max-age=${live ? 30 : 600}` },
      }),
    ),
  );
  return rows;
}

/** Grave les places des jours terminés (1er, podium, top 10) pour les profils. */
async function finalizeDays(ctx) {
  const db = ctx.env.DB;
  const today = dayKey();
  const done = (
    await db.prepare(`SELECT v FROM meta WHERE k='awarded_through'`).first()
  )?.v;
  if (done && done >= addDays(today, -1)) return;
  const pending = await db
    .prepare(
      `SELECT DISTINCT day FROM attempts WHERE submitted_at IS NOT NULL AND day < ? ${done ? "AND day > ?" : ""} ORDER BY day`,
    )
    .bind(...(done ? [today, done] : [today]))
    .all();
  for (const { day } of pending.results) {
    const stmts = [];
    for (const scope of SCOPES) {
      const rows = await ranking(ctx, scope, day, day);
      for (const r of rows.slice(0, 10))
        stmts.push(
          db
            .prepare(
              `INSERT OR IGNORE INTO awards (day, scope, uid, rank) VALUES (?, ?, ?, ?)`,
            )
            .bind(day, scope, r.uid, r.rank),
        );
    }
    if (stmts.length) await db.batch(stmts);
  }
  await db
    .prepare(`INSERT OR REPLACE INTO meta (k, v) VALUES ('awarded_through', ?)`)
    .bind(addDays(today, -1))
    .run();
}

// ─── Titres ─────────────────────────────────────────────────────────────────

function titlesOf(all, played, streak) {
  const t = [];
  if (all.firsts >= 10)
    t.push({ id: "legende", label: "Légende de Rhetor", tone: "gold" });
  else if (all.firsts >= 3)
    t.push({ id: "champion", label: "Champion", tone: "gold" });
  else if (all.firsts >= 1)
    t.push({ id: "vainqueur", label: "Vainqueur du jour", tone: "gold" });
  if (all.top3 >= 10)
    t.push({ id: "podium", label: "Abonné au podium", tone: "silver" });
  else if (all.top3 >= 1)
    t.push({ id: "podium1", label: "Sur le podium", tone: "silver" });
  if (all.top10 >= 30) t.push({ id: "elite", label: "Élite", tone: "bronze" });
  else if (all.top10 >= 5)
    t.push({ id: "top10", label: "Habitué du Top 10", tone: "bronze" });
  if (streak >= 30)
    t.push({ id: "fidele", label: "Fidèle au rendez-vous", tone: "accent" });
  else if (streak >= 7)
    t.push({ id: "regulier", label: "Régulier", tone: "accent" });
  if (played >= 100)
    t.push({ id: "veteran", label: "Vétéran", tone: "accent" });
  else if (played >= 1 && t.length === 0)
    t.push({ id: "candidat", label: "Candidat", tone: "accent" });
  return t;
}

// ─── Version gratuite : un examen par semaine et par app ─────────────────────

/** Jour d'un examen gratuit déjà passé cette semaine (autre qu'aujourd'hui), sinon null. */
async function freeUsedOn(db, uid, app, day) {
  const [from, to] = periodRange("week", day);
  const row = await db
    .prepare(
      `SELECT day FROM attempts WHERE uid=? AND app=? AND day BETWEEN ? AND ? AND day <> ? LIMIT 1`,
    )
    .bind(uid, app, from, to, day)
    .first();
  return row?.day ?? null;
}

const nextWeekInMs = (day) =>
  dayStart(addDays(periodRange("week", day)[1], 1)) - Date.now();

// ─── Notifications (Web Push sans contenu : le téléphone choisit le message) ─

const b64url = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");

/** Clés VAPID du serveur : créées une fois, gardées dans la base. */
async function vapidKeys(db) {
  const row = await db.prepare(`SELECT v FROM meta WHERE k='vapid'`).first();
  if (row?.v) return JSON.parse(row.v);
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const keys = {
    priv: await crypto.subtle.exportKey("jwk", pair.privateKey),
    pub: b64url(await crypto.subtle.exportKey("raw", pair.publicKey)),
  };
  await db
    .prepare(`INSERT OR IGNORE INTO meta (k, v) VALUES ('vapid', ?)`)
    .bind(JSON.stringify(keys))
    .run();
  return JSON.parse(
    (await db.prepare(`SELECT v FROM meta WHERE k='vapid'`).first()).v,
  );
}

async function vapidHeader(keys, endpoint) {
  const enc = (o) => b64url(new TextEncoder().encode(JSON.stringify(o)));
  const unsigned = `${enc({ typ: "JWT", alg: "ES256" })}.${enc({
    aud: new URL(endpoint).origin,
    exp: Math.floor(Date.now() / 1000) + 12 * 3600,
    sub: "mailto:isidorehf@gmail.com",
  })}`;
  const key = await crypto.subtle.importKey(
    "jwk",
    keys.priv,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    new TextEncoder().encode(unsigned),
  );
  return `vapid t=${unsigned}.${b64url(sig)}, k=${keys.pub}`;
}

/** Notification sans contenu : le service worker demande ensuite quoi afficher (push/next). */
async function pingSub(db, keys, endpoint) {
  try {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: {
        TTL: "43200",
        Urgency: "normal",
        Authorization: await vapidHeader(keys, endpoint),
      },
    });
    if (res.status === 404 || res.status === 410) {
      await db
        .prepare(`DELETE FROM push_subs WHERE endpoint=?`)
        .bind(endpoint)
        .run();
      return "gone";
    }
    return res.ok ? "ok" : "failed";
  } catch {
    return "failed";
  }
}

/** Requêtes sortantes par passage : Cloudflare en limite le nombre par requête. */
const PUSH_BUDGET = 40;

/**
 * Passage régulier : d'abord une annonce à tous en cours (par lots), puis les rappels
 * quotidiens dont l'heure est arrivée. Sans effet en double.
 */
async function pushTick(env) {
  const db = env.DB;
  let budget = PUSH_BUDGET;
  let sent = 0;
  const keys = await vapidKeys(db);

  const ann = await db
    .prepare(
      `SELECT id, apps, push_cursor FROM announcements WHERE push=1 AND push_cursor <> 'done' ORDER BY id LIMIT 1`,
    )
    .first();
  if (ann) {
    const apps = String(ann.apps)
      .split(",")
      .filter((a) => APPS.includes(a));
    const marks = apps.map(() => "?").join(",");
    const rows = apps.length
      ? await db
          .prepare(
            `SELECT endpoint FROM push_subs WHERE app IN (${marks}) AND endpoint > ? ORDER BY endpoint LIMIT ?`,
          )
          .bind(...apps, ann.push_cursor ?? "", budget)
          .all()
      : { results: [] };
    let ok = 0;
    for (const r of rows.results)
      if ((await pingSub(db, keys, r.endpoint)) === "ok") ok += 1;
    budget -= rows.results.length;
    sent += ok;
    const last = rows.results.at(-1)?.endpoint;
    await db
      .prepare(
        `UPDATE announcements SET push_cursor=?, push_sent=push_sent+? WHERE id=?`,
      )
      .bind(
        rows.results.length < PUSH_BUDGET || !last ? "done" : last,
        ok,
        ann.id,
      )
      .run();
  }
  if (budget <= 0) return sent;

  const now = new Date();
  const minute = now.getUTCHours() * 60 + now.getUTCMinutes();
  const today = now.toISOString().slice(0, 10);
  // Fenêtre de 45 minutes : un passage manqué est rattrapé au suivant.
  const from = minute - 45;
  const rows = await db
    .prepare(
      `SELECT endpoint FROM push_subs WHERE (last_day IS NULL OR last_day <> ?)
         AND ((minute BETWEEN ? AND ?) OR (? < 0 AND minute >= ?)) LIMIT ?`,
    )
    .bind(today, Math.max(0, from), minute, from, 1440 + from, budget)
    .all();
  for (const r of rows.results) {
    const res = await pingSub(db, keys, r.endpoint);
    if (res === "gone") continue;
    await db
      .prepare(`UPDATE push_subs SET last_day=? WHERE endpoint=?`)
      .bind(today, r.endpoint)
      .run();
    if (res === "ok") sent += 1;
  }
  return sent;
}

/** Passage régulier déclenché par le trafic (au plus toutes les 10 minutes). */
async function maybeTick(ctx) {
  const db = ctx.env.DB;
  const last = Number(
    (await db.prepare(`SELECT v FROM meta WHERE k='push_tick'`).first())?.v ??
      0,
  );
  if (Date.now() - last < 10 * 60_000) return;
  await db
    .prepare(`INSERT OR REPLACE INTO meta (k, v) VALUES ('push_tick', ?)`)
    .bind(String(Date.now()))
    .run();
  ctx.waitUntil(pushTick(ctx.env).catch(() => 0));
}

// ─── IA de l'équipe (les utilisateurs n'ont plus de clé à fournir) ─────────

/**
 * Limites par compte activé et par jour, comptées en ce que la personne reçoit :
 * cartes créées, corrections d'oral, corrections « Utilise-le ». Les tâches de fond (bg)
 * et l'analyse des vidéos ont une limite haute, invisible. Avec sa propre clé : aucune limite.
 */
const AI_LIMITS = { cards: 30, oral: 5, useit: 15, video: 10, bg: 150 };
const AI_LABEL = {
  cards: "cartes créées par l’IA",
  oral: "corrections d’exercices oraux",
  useit: "corrections « Utilise-le »",
  video: "analyses de vidéos",
  bg: "demandes à l’IA",
};

async function quotaUsed(db, uid, day) {
  const rows = (
    await db
      .prepare(`SELECT kind, used FROM ai_quota WHERE uid=? AND day=?`)
      .bind(uid, day)
      .all()
  ).results;
  return Object.fromEntries(rows.map((r) => [r.kind, r.used]));
}

async function useAiQuota(db, uid, kind, cost) {
  if (!AI_LIMITS[kind]) kind = "bg";
  cost = Math.max(1, Math.min(50, Math.round(cost) || 1));
  const day = dayKey();
  const used = (await quotaUsed(db, uid, day))[kind] ?? 0;
  if (used >= AI_LIMITS[kind])
    throw new HttpError(
      429,
      `Limite du jour atteinte : ${AI_LIMITS[kind]} ${AI_LABEL[kind]}. Reviens demain, ou ajoute ta propre clé IA dans Paramètres pour ne plus avoir de limite.`,
      { quota: kind, limit: AI_LIMITS[kind] },
    );
  await db
    .prepare(
      `INSERT INTO ai_quota (uid, day, kind, used) VALUES (?, ?, ?, ?) ON CONFLICT(uid, day, kind) DO UPDATE SET used = used + excluded.used`,
    )
    .bind(uid, day, kind, Math.min(cost, AI_LIMITS[kind] - used))
    .run();
  return { kind, cost: Math.min(cost, AI_LIMITS[kind] - used), day };
}

/** Rend le quota d'une demande qui n'a pas abouti. */
async function refundAiQuota(db, uid, q) {
  if (!q) return;
  await db
    .prepare(
      `UPDATE ai_quota SET used = MAX(0, used - ?) WHERE uid=? AND day=? AND kind=?`,
    )
    .bind(q.cost, uid, q.day, q.kind)
    .run();
}

const keysOf = (v) =>
  String(v ?? "")
    .split(/[\s,;]+/)
    .filter(Boolean)
    .sort(() => Math.random() - 0.5);

/** Fournisseurs « compatibles OpenAI » de l'équipe, dans l'ordre : Gemini, puis Groq. */
function chatUpstreams(env) {
  const out = [];
  for (const key of keysOf(env.GEMINI_KEYS ?? env.GEMINI_KEY))
    out.push({
      url: "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
      key,
      model: env.GEMINI_MODEL || "gemini-3.5-flash-lite",
      gemini: true,
    });
  for (const key of keysOf(env.GROQ_KEYS ?? env.GROQ_KEY))
    out.push({
      url: "https://api.groq.com/openai/v1/chat/completions",
      key,
      model: env.GROQ_MODEL || "openai/gpt-oss-120b",
      gemini: false,
    });
  return out;
}

function passthrough(request, res) {
  const headers = new Headers(corsHeaders(request));
  headers.set(
    "Content-Type",
    res.headers.get("Content-Type") ?? "application/json",
  );
  headers.set("Cache-Control", "no-store");
  return new Response(res.body, { status: res.status, headers });
}

/** Proxy « chat/completions » : même format qu'OpenAI, flux compris. */
async function aiChat(ctx, user, request, kind, cost) {
  if (!user.active)
    throw new HttpError(402, "L’IA est réservée aux comptes activés.", {
      needPremium: true,
    });
  const req = await body(request);
  // L'équipe (droit « séries ») n'a pas de limite : elle prépare les cartes de tout le monde.
  const q = user.editor
    ? null
    : await useAiQuota(ctx.env.DB, user.uid, kind, cost);
  const ups = chatUpstreams(ctx.env);
  if (!ups.length)
    throw new HttpError(503, "IA de l’équipe pas encore configurée.");
  let last = null;
  for (const u of ups) {
    const payload = { ...req, model: u.model };
    if (u.gemini) delete payload.reasoning_effort;
    else if (/gpt-oss/.test(u.model)) payload.reasoning_effort = "low";
    let res;
    try {
      res = await fetch(u.url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${u.key}`,
        },
        body: JSON.stringify(payload),
      });
    } catch (e) {
      last = new HttpError(502, String(e?.message ?? e));
      continue;
    }
    if (res.ok) return passthrough(request, res);
    // Quota, clé ou panne : on passe au suivant. Requête invalide : on la renvoie telle quelle.
    if ([401, 403, 404, 429].includes(res.status) || res.status >= 500) {
      last = res;
      continue;
    }
    await refundAiQuota(ctx.env.DB, user.uid, q);
    return passthrough(request, res);
  }
  await refundAiQuota(ctx.env.DB, user.uid, q);
  if (last instanceof Response) return passthrough(request, last);
  throw last ?? new HttpError(503, "IA indisponible pour le moment.");
}

/** Proxy Gemini « generateContent » (vidéo YouTube, audio). */
async function aiGemini(ctx, user, request, model, kind, cost) {
  if (!user.active)
    throw new HttpError(402, "L’IA est réservée aux comptes activés.", {
      needPremium: true,
    });
  if (!/^[\w.-]{3,60}$/.test(model))
    throw new HttpError(400, "Modèle invalide.");
  const raw = await request.text();
  if (raw.length > 25_000_000) throw new HttpError(413, "Fichier trop lourd.");
  const q = user.editor
    ? null
    : await useAiQuota(ctx.env.DB, user.uid, kind || "video", cost);
  const keys = keysOf(ctx.env.GEMINI_KEYS ?? ctx.env.GEMINI_KEY);
  if (!keys.length)
    throw new HttpError(503, "IA de l’équipe pas encore configurée.");
  let last = null;
  for (const key of keys) {
    let res;
    try {
      res = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-goog-api-key": key,
          },
          body: raw,
        },
      );
    } catch (e) {
      last = new HttpError(502, String(e?.message ?? e));
      continue;
    }
    if (res.ok) return passthrough(request, res);
    if (!([401, 403, 429].includes(res.status) || res.status >= 500)) {
      await refundAiQuota(ctx.env.DB, user.uid, q);
      return passthrough(request, res);
    }
    last = res;
  }
  await refundAiQuota(ctx.env.DB, user.uid, q);
  if (last instanceof Response) return passthrough(request, last);
  throw last;
}

// ─── Écriture des accès dans Firebase (compte de service de l'équipe) ───────

const DAY_MS = 86_400_000;
const PRICE_FCFA = 6000;
let saToken = null;
let saTokenUntil = 0;

function pemBytes(pem) {
  // Tolère une clé collée avec des « \n » écrits en toutes lettres ou des caractères parasites.
  const b64 = String(pem)
    .replace(/\\n/g, "\n")
    .replace(/-----[^-]+-----/g, "")
    .replace(/[^A-Za-z0-9+/=]/g, "");
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  // Ignore d'éventuels octets en trop après la structure DER (longueur annoncée en tête).
  if (bytes[0] === 0x30 && bytes[1] === 0x82)
    return bytes.slice(0, ((bytes[2] << 8) | bytes[3]) + 4);
  return bytes;
}

/**
 * Compte de service : soit le format « rhetor1:e-mail:clé-en-hexadécimal:contrôle » produit par
 * l'outil rhetor-admin.pages.dev/outil-cle.html (insensible au copier-coller), soit le JSON brut.
 */
async function serviceAccount(env) {
  const raw = String(env.FIREBASE_SA ?? "").trim();
  const m = /^rhetor1:([^:\s]+):([0-9a-f]+):([0-9a-f]{8})$/i.exec(
    raw.replace(/\s+/g, ""),
  );
  if (m) {
    const der = Uint8Array.from(m[2].match(/../g), (h) => parseInt(h, 16));
    const sum = [...new Uint8Array(await crypto.subtle.digest("SHA-256", der))]
      .slice(0, 4)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    if (sum !== m[3].toLowerCase())
      throw new HttpError(
        503,
        "Clé Firebase abîmée au collage : recopie-la avec l’outil.",
      );
    return { client_email: m[1], der };
  }
  try {
    const sa = JSON.parse(raw);
    return { client_email: sa.client_email, der: pemBytes(sa.private_key) };
  } catch {
    throw new HttpError(503, "Activation automatique pas encore configurée.", {
      notConfigured: true,
    });
  }
}

async function adminToken(env) {
  if (saToken && Date.now() < saTokenUntil) return saToken;
  const sa = await serviceAccount(env);
  const now = Math.floor(Date.now() / 1000);
  const enc = (o) => b64url(new TextEncoder().encode(JSON.stringify(o)));
  const unsigned = `${enc({ alg: "RS256", typ: "JWT" })}.${enc({
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/datastore",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600,
  })}`;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    sa.der,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(unsigned),
  );
  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: `grant_type=${encodeURIComponent("urn:ietf:params:oauth:grant-type:jwt-bearer")}&assertion=${unsigned}.${b64url(sig)}`,
  });
  if (!res.ok)
    throw new HttpError(
      503,
      "Activation automatique indisponible (compte de service).",
    );
  saToken = (await res.json()).access_token;
  saTokenUntil = Date.now() + 50 * 60_000;
  return saToken;
}

const ACCESS_URL = (uid) =>
  `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/access/${uid}`;

async function readAccess(env, uid) {
  const res = await fetch(ACCESS_URL(uid), {
    headers: { Authorization: `Bearer ${await adminToken(env)}` },
  });
  if (res.status === 404) return null;
  if (!res.ok) throw new HttpError(503, "Lecture de l’accès impossible.");
  const f = (await res.json()).fields ?? {};
  const until = f.until?.timestampValue
    ? Date.parse(f.until.timestampValue)
    : undefined;
  return {
    active: f.active?.booleanValue === true && (until ?? Infinity) > Date.now(),
    until,
    trial: f.trial?.booleanValue === true,
  };
}

/** Écrit l'accès (fusion des champs donnés). */
async function writeAccess(env, uid, fields) {
  const doc = {};
  for (const [k, v] of Object.entries(fields)) {
    if (typeof v === "boolean") doc[k] = { booleanValue: v };
    else if (k === "until" || k === "updatedAt")
      doc[k] = { timestampValue: new Date(v).toISOString() };
    else doc[k] = { stringValue: String(v) };
  }
  const mask = Object.keys(doc)
    .map((k) => `updateMask.fieldPaths=${k}`)
    .join("&");
  const res = await fetch(`${ACCESS_URL(uid)}?${mask}`, {
    method: "PATCH",
    headers: {
      Authorization: `Bearer ${await adminToken(env)}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ fields: doc }),
  });
  if (!res.ok)
    throw new HttpError(503, "Activation impossible pour le moment.");
  accessCache.delete(uid);
}

/** Prolonge l'accès de `days` jours (à partir de la fin actuelle si elle est à venir). */
async function extendAccess(env, uid, days, extra = {}) {
  const cur = await readAccess(env, uid);
  const base =
    cur?.active && cur.until ? Math.max(Date.now(), cur.until) : Date.now();
  const until = base + days * DAY_MS;
  await writeAccess(env, uid, {
    active: true,
    until,
    updatedAt: Date.now(),
    ...extra,
  });
  return until;
}

/** Code promo saisi : majuscules, lettres, chiffres et tirets seulement. */
const promoCode = (v) =>
  String(v ?? "")
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9-]/g, "")
    .slice(0, 24);

/** Code promo au hasard, sans lettres qui se confondent (O/0, I/1). */
function randomPromo() {
  const abc = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const r = crypto.getRandomValues(new Uint8Array(6));
  return "RHETOR-" + [...r].map((x) => abc[x % abc.length]).join("");
}

async function referralCode(db, uid) {
  const row = await db
    .prepare(`SELECT code FROM referral_codes WHERE uid=?`)
    .bind(uid)
    .first();
  if (row) return row.code;
  const hash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(uid)),
  );
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  for (let n = 6; n <= 10; n++) {
    let code = "";
    for (let i = 0; i < n; i++) code += alphabet[hash[i] % alphabet.length];
    const ins = await db
      .prepare(`INSERT OR IGNORE INTO referral_codes (code, uid) VALUES (?, ?)`)
      .bind(code, uid)
      .run();
    if (ins.meta.changes === 1) return code;
  }
  throw new HttpError(500, "Code de parrainage impossible.");
}

/** Premier paiement d'un filleul : un mois offert au filleul et au parrain. */
async function rewardReferral(env, uid) {
  const db = env.DB;
  const ref = await db
    .prepare(`SELECT referrer FROM referrals WHERE referee=? AND rewarded=0`)
    .bind(uid)
    .first();
  if (!ref) return false;
  const upd = await db
    .prepare(`UPDATE referrals SET rewarded=1 WHERE referee=? AND rewarded=0`)
    .bind(uid)
    .run();
  if (upd.meta.changes !== 1) return false;
  await extendAccess(env, uid, 30);
  await extendAccess(env, ref.referrer, 30, { trial: false });
  return true;
}

// ─── Cartes du jour : file de l'équipe, 10 par jour, l'IA en relais ─────────

const DAILY_COUNT = 10;
/** Sous ce seuil (en cartes), l'IA prépare à l'avance les cartes des jours suivants. */
const DAILY_LOW = 20;

/** Prompts de génération de chaque app (copiés depuis leur code : même qualité de cartes). */
const DAILY_PROMPTS = {
  r1: {
    system:
      "Tu es un lexicographe francophone et un excellent pédagogue : tu sais expliquer les mots les plus rares avec des mots d'enfant.\nTu écris un français impeccable, précis et naturel.\nTu réponds TOUJOURS par un unique objet JSON valide, sans texte avant ni après, sans bloc de code.",
    user: 'Propose 12 carte(s) de vocabulaire français.\n\nTypes acceptés : mots simples (un seul mot) ; expressions et locutions de plusieurs mots (ex. « à brûle-pourpoint », « tirer les marrons du feu »). Varie les types.\nNiveaux acceptés : courant, soutenu, litteraire, rare.\n- "courant" : connu de la plupart des locuteurs, mais pas banal.\n- "soutenu" : vocabulaire choisi, écrit soigné, discours formel.\n- "litteraire" : surtout présent en littérature, rare à l\'oral.\n- "rare" : peu usité, précieux ou vieilli, mais toujours compréhensible et utile à connaître.\nLe niveau décrit le MOT, jamais son explication : l\'explication est toujours simple.\nThème libre : varie les domaines.\n\nChoisis des termes INTÉRESSANTS, utiles et non banals, qui enrichissent réellement le vocabulaire d\'un adulte cultivé.\nTermes DÉJÀ connus, à ne JAMAIS proposer (ni variante orthographique) :\n__RHETOR_CONNUS__\n\nCLARTÉ ABSOLUE (règle prioritaire) : la définition et les exemples doivent être compris par un enfant de 7 ans.\n- Mots simples et courants, phrases courtes, une seule idée par phrase.\n- Aucun mot plus difficile que le terme expliqué ; ni jargon, ni tournure savante, ni abréviation.\n- Pas de définition « en cascade » qui renvoie à un autre mot compliqué (interdit : « pusillanime : qui manque de magnanimité »).\n- Les exemples montrent une scène concrète de la vie de tous les jours, qu\'un enfant peut imaginer.\n- Même pour un mot rare ou littéraire, c\'est le MOT qui est difficile, jamais son explication.\n  Exemple attendu — « pusillanime » : « Qui a peur de tout et n\'ose rien faire. » ; exemple : « Trop pusillanime, Léo n\'a jamais osé lever la main en classe. »\n\nRègles de qualité :\n1. Définition : courte, exacte, qui ne répète JAMAIS le terme ni un mot de sa famille. Va à l\'essentiel.\n2. Exemples : 2 phrase(s) naturelle(s), courte(s) et variée(s), qui MONTRENT le sens en contexte. Le terme y figure TEL QUEL ou correctement conjugué/accordé (au moins un exemple contient le terme exactement sous sa forme de base, pour un exercice « phrase à trou »). Interdit : phrases creuses du type « Ce mot est difficile » ou « Il a utilisé le mot X ».\n3. Expression idiomatique : donner le sens FIGURÉ (jamais la lecture littérale) et un exemple d\'emploi réel.\n4. "pos" : classe grammaticale abrégée à la française (ex. « nom masc. », « adj. », « verbe », « loc. verb. », « loc. adv. »).\n5. "distractors" : exactement 3 FAUSSES définitions plausibles, écrites aussi simplement que la vraie (même longueur, même ton), pour que la bonne réponse ne se repère pas à sa simplicité. Ni absurdes, ni trop proches de la vérité : aucune ne doit pouvoir être jugée correcte. Elles ne contiennent pas le terme.\n6. "termDistractors" : exactement 3 mots ou expressions français RÉELS, de même nature et de forme ou de niveau voisins, qui pourraient tromper, mais dont le sens ne correspond PAS à la définition. Jamais un synonyme du terme.\n7. "synonyms" : jusqu\'à 5 vrais synonymes dans le sens de la définition (pour une expression : expressions ou mots équivalents), du plus proche au plus lointain. "antonyms" : jusqu\'à 5 vrais contraires, du plus net au plus lointain ; liste plus courte, voire vide, s\'il n\'en existe pas. Jamais de mot approximatif pour remplir.\n8. N\'invente jamais un mot ni un sens. Ne donne ni registre ni étymologie.\n\nLongueurs MAXIMALES à respecter strictement (espaces compris) :\n- terme : 50 caractères ;\n- définition : 140 caractères ;\n- chaque exemple : 120 caractères, et exactement 2 exemple(s) ;\n- synonymes ("synonyms") : 5 au plus, seulement de vrais synonymes, du plus proche au plus lointain ;\n- contraires ("antonyms") : 5 au plus, seulement de vrais contraires (liste plus courte, voire vide, s\'il n\'en existe pas) ;\n- chaque fausse définition (distractors) : 140 caractères, de longueur proche de la vraie ;\n- chaque mot piège (termDistractors) : 50 caractères.\nPréfère toujours la formulation la plus courte et la plus claire.\n\nSchéma JSON exact attendu :\n{\n  "cards": [\n    {\n      "kind": "mot" | "expression",\n      "term": "string",\n      "pos": "string",\n      "level": "courant" | "soutenu" | "litteraire" | "rare",\n      "definition": "string",\n      "examples": ["string", "string"],\n      "synonyms": ["string"],\n      "antonyms": ["string"],\n      "distractors": ["string", "string", "string"],\n      "termDistractors": ["string", "string", "string"]\n    }\n  ]\n}',
    temperature: 0.95,
    maxTokens: 9000,
  },
  r2: {
    system:
      "Tu es un lexicographe francophone et un professeur d'élégance verbale : tu aides à remplacer les mots de tous les jours, familiers, argotiques ou vulgaires, par des façons plus soignées et plus élégantes de dire la même chose.\nLes mots vulgaires ou grossiers sont un sujet d'étude : tu les traites calmement, sans jugement ni censure, pour proposer mieux. Tu n'ajoutes jamais d'insulte visant une personne ou un groupe.\nTu écris un français impeccable, précis et naturel.\nTu réponds TOUJOURS par un unique objet JSON valide, sans texte avant ni après, sans bloc de code.",
    user: 'Propose 12 carte(s) « Mieux dire » : pour chaque carte, un mot ou une phrase de tous les jours (le terme de départ) et des façons plus élégantes de dire la même chose.\n\nTypes de terme de départ acceptés : mots de tous les jours (un seul mot, ex. « manger », « bosser », « truc ») ; phrases et tournures de tous les jours (plusieurs mots, ex. « j’en ai marre », « ça me saoule », « se casser ») ; pièges du français (cartes "piege" : une faute courante à éviter, voir les règles des cartes « piège »). Varie les types.\nRegistres de départ acceptés : courant, familier, argot, vulgaire (les pièges sont toujours "courant").\nThème libre : varie les situations de la vie (travail, émotions, repas, argent, fatigue, disputes…).\n\nChoisis des termes de départ VRAIMENT employés au quotidien, ceux qu\'on a envie de remplacer pour mieux s\'exprimer (à l\'écrit, au travail, en public).\nTermes de départ DÉJÀ connus, à ne JAMAIS reproposer (ni variante) :\n__RHETOR_CONNUS__\n\nCLARTÉ (règle prioritaire) : le sens ("definition") et les exemples se comprennent immédiatement.\n- Mots simples, phrases courtes, une seule idée par phrase, scènes concrètes de la vie de tous les jours.\n- C\'est la façon de dire qui s\'élève, jamais l\'explication.\n\nRègles de qualité :\n1. "term" : le mot ou la phrase de TOUS LES JOURS, tel qu\'on le dit vraiment (verbe à l\'infinitif, phrase à la première personne si c\'en est une, ex. « j\'en ai marre »). Minuscule initiale.\n2. "level" : registre de ce mot de départ.\nRegistre du MOT DE DÉPART ("level") :\n- "courant" : mot de tous les jours, neutre mais plat (ex. « manger », « dire », « beaucoup »).\n- "familier" : relâché, oral (ex. « bosser », « un truc », « j\'en ai marre »).\n- "argot" : argot ou verlan (ex. « bouffer », « un keum », « se barrer »).\n- "vulgaire" : grossier ou cru (ex. « chier », « foutre le camp »).\n3. "definition" : le SENS, en une phrase courte et neutre, qui ne répète pas le terme (ex. « manger » → « Prendre de la nourriture. »).\n4. "synonyms" : les MOTS ÉLÉGANTS qui disent la même chose (un mot chacun, ou un mot composé / verbe pronominal comme « se sustenter »). Plus soignés que le terme, réellement employés à l\'écrit soigné ou à l\'oral soutenu, du plus usuel au plus recherché. Même sens, même nature grammaticale (un verbe → des verbes à l\'infinitif). Jamais plus familier que le terme, jamais un mot inventé ou ridicule de préciosité. Si une nuance compte, choisis le sens le plus courant du terme.\n5. "expressions" : des EXPRESSIONS ÉLÉGANTES de plusieurs mots qui disent la même chose (ex. « manger » → « passer à table », « prendre son repas », « se mettre à table »). Différentes des mots élégants, naturelles, jamais vulgaires.\n6. "examples" : 2 phrase(s) courte(s) qui montrent la version élégante EN SITUATION : chacune emploie UN des mots ou expressions élégants, tel quel ou correctement conjugué/accordé. Le premier exemple contient le PREMIER mot élégant exactement sous la forme donnée dans "synonyms" (pour un exercice « phrase à compléter »). N\'y mets jamais le terme de départ.\n7. "pos" : classe grammaticale abrégée à la française du terme (ex. « verbe », « nom masc. », « adj. », « loc. verb. », « phrase »).\n8. "distractors" : exactement 3 FAUX SENS plausibles, écrits aussi simplement que le vrai (même longueur, même ton). Aucun ne doit pouvoir être jugé correct. Ils ne contiennent pas le terme.\n9. "termDistractors" : exactement 3 mots ou expressions ÉLÉGANTS et RÉELS, de même nature que les mots élégants, qui pourraient tromper mais ne veulent PAS dire la même chose que le terme (ex. pour « manger » : « s\'enquérir », « se prélasser », « deviser »). Jamais un synonyme du terme.\n10. "masked" : SEULEMENT si "level" vaut "vulgaire" : le terme recopié avec les lettres intérieures du ou des mots grossiers remplacées par des astérisques, première et dernière lettre gardées (ex. « foutre le camp » → « f****e le camp »). Sinon, omets ce champ.\n11. N\'invente jamais un mot ni un sens.\n\nCARTES « PIÈGE » ("kind": "piege") : une faute de français courante et remarquée, à éviter. Les champs changent de sens :\n- "category" : "pleonasme" (idée répétée : « monter en haut »), "anglicisme" (calque de l\'anglais : « faire du sens »), "accord" (accord ou conjugaison fautifs : « si j\'aurais su », « les fleurs que j\'ai cueilli »), "confusion" (formes confondues : « près / prêt », « quand / quant »), "tournure" (construction fautive : « malgré que », « se rappeler de », « pallier à »).\n- "term" : la forme À ÉVITER, telle qu\'on l\'entend vraiment (ex. « Si j\'aurais su… », « au jour d\'aujourd\'hui »).\n- "synonyms" : la ou les formes CORRECTES à dire à la place (1 à 3, la plus naturelle d\'abord ; ex. « si j\'avais su », « aujourd\'hui », « à ce jour »).\n- "expressions" : liste vide.\n- "definition" : LE TRUC POUR RETENIR, en une phrase très courte et concrète (ex. « Pas de conditionnel après « si ». », « « Aujourd\'hui » contient déjà le jour. »).\n- "examples" : phrases courtes et CORRECTES ; le premier contient le premier élément de "synonyms" exactement.\n- "distractors" : 3 FAUX trucs plausibles (mauvaises explications de la règle).\n- "termDistractors" : 3 autres formes FAUTIVES ou maladroites, proches de la bonne, qui pourraient tromper (jamais correctes).\n- "level" : "courant" ; "pos" : la catégorie en clair (ex. « pléonasme ») ; pas de "masked".\nStyle : bref et net, comme une fiche mémo. Uniquement des fautes réellement fréquentes, avec une correction sûre.\n\nLongueurs MAXIMALES à respecter strictement (espaces compris) :\n- terme : 50 caractères ;\n- définition : 140 caractères ;\n- chaque exemple : 120 caractères, et exactement 2 exemple(s) ;\n- mots élégants (synonyms) : exactement 4 ;\n- expressions élégantes (expressions) : exactement 3, de 60 caractères au plus chacune ;\n- chaque faux sens (distractors) : 140 caractères, de longueur proche du vrai ;\n- chaque mot piège (termDistractors) : 50 caractères.\nPréfère toujours la formulation la plus courte et la plus claire.\n\nSchéma JSON exact attendu :\n{\n  "cards": [\n    {\n      "kind": "mot" | "expression" | "piege",\n      "category": "pleonasme" | "anglicisme" | "accord" | "confusion" | "tournure" (seulement si piege),\n      "term": "string",\n      "pos": "string",\n      "level": "courant" | "familier" | "argot" | "vulgaire",\n      "definition": "string",\n      "synonyms": ["string", "string", "string", "string"],\n      "expressions": ["string", "string", "string"],\n      "examples": ["string", "string"],\n      "distractors": ["string", "string", "string"],\n      "termDistractors": ["string", "string", "string"],\n      "masked": "string (seulement si vulgaire)"\n    }\n  ]\n}',
    temperature: 0.95,
    maxTokens: 9000,
  },
  r3: {
    system:
      "Tu es un spécialiste de l'art oratoire et de la langue française : professeur de rhétorique, plume de discours et grand lecteur.\nTu connais les citations célèbres, leurs vrais auteurs, les œuvres d'où elles viennent et les grands discours où elles ont servi, ainsi que les connecteurs et tournures qui structurent un discours.\nTu es rigoureux sur les sources : tu préfères dire que l'auteur est incertain plutôt que d'inventer.\nTu écris un français impeccable, précis et naturel.\nTu réponds TOUJOURS par un unique objet JSON valide, sans texte avant ni après, sans bloc de code.",
    user: 'Propose 12 carte(s) pour enrichir un discours en français.\n\nTypes acceptés : formules sans auteur : connecteurs logiques, tournures et locutions utiles à l’oral (ex. « en dépit de », « au gré de », « à l’instar de ») ; citations réelles et attestées (auteurs, livres, discours célèbres). Varie les types.\n- "citation" : une phrase d\'un auteur, d\'un livre, d\'un discours ou d\'un personnage historique, connue et réellement attestée.\n- "formule" : une tournure, un connecteur logique ou une locution utile dans un discours (« en dépit de », « au gré de », « à l\'instar de », « aux grands maux les grands remèdes »…). Pas d\'auteur.\n- "technique" : une capsule mémo de prise de parole, pour réagir dans une situation précise (voir les règles des cartes « technique »). Pas d\'auteur.\nTons acceptés : courant, soutenu, solennel, litteraire.\n- "courant" : se dit dans presque tous les discours, même simples.\n- "soutenu" : discours soigné, réunion, présentation professionnelle.\n- "solennel" : cérémonie, hommage, discours officiel.\n- "litteraire" : tournure ou citation savante, d\'allure écrite.\nLe ton décrit la PHRASE, jamais son explication : l\'explication reste simple.\nThème libre : varie les moments du discours (ouvrir, enchaîner, contredire, conclure…) et les occasions.\n\nChoisis des phrases VRAIMENT UTILES à l\'oral, belles et percutantes, que l\'on peut placer naturellement dans un vrai discours. Évite les banalités.\nPhrases DÉJÀ connues, à ne JAMAIS proposer (ni variante) :\n__RHETOR_CONNUS__\n\nVÉRITÉ DES SOURCES (règle absolue) :\n- Ne donne QUE des citations réellement attestées, recopiées fidèlement. N\'invente jamais une citation, ni une variante « plus jolie ».\n- "author" : le vrai auteur, seulement si l\'attribution est sûre et reconnue. Si la citation est attribuée à plusieurs personnes, d\'origine populaire ou douteuse, écris exactement « Auteur inédit ». N\'attribue jamais une phrase à une célébrité par facilité.\n- "work" : l\'œuvre, le discours ou la source précise (avec l\'année si tu la connais), UNIQUEMENT si tu en es sûr. Sinon, n\'écris pas ce champ.\n- "anecdote" : seulement un fait historique réel et connu (qui, où, quand, pourquoi la phrase a marqué). Jamais d\'anecdote inventée ou embellie. S\'il n\'y en a pas de sûre, n\'écris pas ce champ.\n- Une formule n\'a ni "author" ni "work".\n- En cas de doute sur un fait, abstiens-toi : un champ vide vaut mieux qu\'une erreur.\n\nCLARTÉ ET BRIÈVETÉ (style fiche mémo) : le sens, le contexte et les exemples sont compris par tout le monde et se lisent d\'un coup d\'œil.\n- Mots simples, phrases courtes, une seule idée par phrase ; ni jargon ni abréviation, aucun remplissage.\n- Va à l\'essentiel : la phrase la plus courte qui dit tout.\n- C\'est la phrase à retenir qui peut être savante, jamais son explication.\n\nRègles de qualité :\n1. "term" : la phrase à retenir, exactement comme on la dit (la citation entre guillemets français « » ; une formule sans guillemets).\n2. "definition" (le sens) : ce que la phrase veut dire et l\'idée qu\'elle fait passer, en une ou deux phrases. Pour une formule : son sens et sa nuance (ex. « en dépit de » : malgré, avec une idée d\'obstacle surmonté).\n3. "context" : quand et dans quel type de discours l\'employer (ex. « Pour ouvrir un discours de remise de diplômes, quand on veut parler d\'avenir. »).\n4. "examples" : 2 phrase(s) de discours naturelle(s) et concrète(s), où la phrase est employée TELLE QUELLE (pour une citation : introduite comme on le ferait à l\'oral, ex. « Comme le disait Saint-Exupéry, … »). Au moins un exemple contient la phrase exactement, pour un exercice « phrase à trou ». Interdit : exemples creux.\n5. "functions" : 1 à 3 moments du discours où la phrase sert, parmi :\n- "ouvrir" : ouvrir un discours, capter l’attention, poser le sujet\n- "presenter" : présenter quelqu’un, lui rendre hommage, faire son portrait\n- "enchainer" : enchaîner deux idées, faire une transition\n- "illustrer" : illustrer une idée par une image ou un exemple\n- "renforcer" : aller dans le même sens, appuyer un argument\n- "nuancer" : nuancer, concéder, apporter une réserve\n- "contredire" : contredire, objecter, réfuter avec tact\n- "emouvoir" : émouvoir, toucher, inspirer\n- "conclure" : conclure, résumer, laisser une phrase qui marque\n6. "synonyms" : variantes ou formules proches de même sens (facultatif ; vide pour une citation).\n7. "distractors" : exactement 3 FAUX sens plausibles, de même longueur et de même ton que le vrai, ni absurdes ni trop proches : aucun ne doit pouvoir être jugé correct.\n8. "termDistractors" : exactement 3 AUTRES phrases réelles du même genre (autres citations ou formules de même allure), dont le sens ne correspond PAS au sens donné. Jamais une variante de la bonne réponse.\n\nCARTES « TECHNIQUE » ("kind": "technique") : une capsule mémo de prise de parole, très brève. Les champs changent de sens :\n- "term" : la SITUATION, vécue à la première personne, en quelques mots (ex. « Parler à l\'improviste », « Un mot m\'échappe », « On me pique », « Faire un reproche », « Me présenter en 30 s », « Mes idées s\'enchaînent mal », « Je remplis les silences »).\n- "reflex" : le RÉFLEXE en un seul verbe à l\'infinitif (ex. « Structurer », « Contourner », « Retourner », « Cadrer », « Intriguer », « Relier », « Épurer »).\n- "definition" : la CLÉ, une formule courte et mémorisable de 2 à 6 mots (ex. « Avis, raison, exemple », « Le définir sans le nommer », « Reprendre son mot en question », « Fait, impact, attente », « Base, relief, moteur », « Une pause plutôt qu\'un tic »).\n- "examples" : 2 à 3 exemples TRÈS courts qui appliquent la clé, chacun préfixé par l\'étape quand la clé en a (ex. « Avis : « Je suis plutôt favorable au télétravail. » », « Raison : « Ça me rend plus productif. » ») ou sous la forme « réplique → réponse » (ex. « « Tu manques d\'ambition. » → « Depuis quand être réaliste, c\'est manquer d\'ambition ? » »).\n- "context" : une phrase courte qui dit quand s\'en servir.\n- "functions" : 1 à 2 moments du discours concernés.\n- "distractors" : 3 FAUSSES clés plausibles, de même forme et de même longueur que la vraie.\n- "termDistractors" : 3 AUTRES situations de prise de parole, de même forme, auxquelles cette clé ne répond pas.\n- Ni "author", ni "work", ni "anecdote", ni "synonyms". "level" : "courant" ou "soutenu".\nDes techniques concrètes, éprouvées et applicables tout de suite, comme dans une fiche de formateur en prise de parole.\n\nLongueurs MAXIMALES à respecter strictement (espaces compris) :\n- phrase (term) : 180 caractères ;\n- sens (definition) : 200 caractères ;\n- contexte (context) : 200 caractères ;\n- anecdote : 400 caractères ;\n- chaque exemple : 180 caractères, et exactement 2 exemple(s) (technique : 2 ou 3, une par étape de la clé) ;\n- variantes (synonyms) : 2 au plus ;\n- chaque faux sens (distractors) : 200 caractères, de longueur proche de la vraie ;\n- chaque phrase piège (termDistractors) : 180 caractères.\nPréfère toujours la formulation la plus courte et la plus claire.\n\nSchéma JSON exact attendu :\n{\n  "cards": [\n    {\n      "kind": "citation" | "formule" | "technique",\n      "reflex": "string (seulement si technique)",\n      "term": "string",\n      "level": "courant" | "soutenu" | "solennel" | "litteraire",\n      "definition": "string",\n      "context": "string",\n      "examples": ["string", "string"],\n      "functions": ["ouvrir" | "presenter" | "enchainer" | "illustrer" | "renforcer" | "nuancer" | "contredire" | "emouvoir" | "conclure"],\n      "author": "string (citations : vrai auteur, ou « Auteur inédit »)",\n      "work": "string (seulement si sûr)",\n      "anecdote": "string (seulement si fait réel et sûr)",\n      "synonyms": ["string"],\n      "distractors": ["string", "string", "string"],\n      "termDistractors": ["string", "string", "string"]\n    }\n  ]\n}',
    temperature: 0.8,
    maxTokens: 10000,
  },
};

const normTerm = (t) =>
  String(t ?? "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim();

/** Champs de contenu seulement (rien de personnel : ni révisions, ni dossiers…). */
const PRIVATE_FIELDS = [
  "id",
  "srs",
  "stats",
  "createdAt",
  "updatedAt",
  "favorite",
  "tags",
  "folderId",
  "pendingCompletion",
  "builtin",
  "videoRef",
  "source",
  "dailyKey",
];
function contentOf(card) {
  const out = {};
  for (const [k, v] of Object.entries(card ?? {}))
    if (!PRIVATE_FIELDS.includes(k)) out[k] = v;
  return out;
}

async function chatJSON(env, system, user, maxTokens = 12_000) {
  let last = "IA indisponible";
  for (const u of chatUpstreams(env)) {
    try {
      const res = await fetch(u.url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${u.key}`,
        },
        body: JSON.stringify({
          model: u.model,
          messages: [
            { role: "system", content: system },
            { role: "user", content: user },
          ],
          temperature: 0.9,
          max_tokens: maxTokens,
          response_format: { type: "json_object" },
          ...(u.gemini
            ? {}
            : /gpt-oss/.test(u.model)
              ? { reasoning_effort: "low" }
              : {}),
        }),
        signal: AbortSignal.timeout(28_000),
      });
      if (!res.ok) {
        last = `${u.model} ${res.status}`;
        continue;
      }
      const data = await res.json();
      const text = String(data.choices?.[0]?.message?.content ?? "")
        .replace(/^\s*```(?:json)?/i, "")
        .replace(/```\s*$/, "")
        .trim();
      return JSON.parse(text);
    } catch (e) {
      last = String(e?.message ?? e);
    }
  }
  throw new Error(last);
}

/** L'IA prépare des cartes nouvelles (jamais envoyées) et les place dans la file. */
async function fillDailyQueue(env, app, minCount = 12) {
  const db = env.DB;
  const lockKey = `daily_fill_${app}`;
  const now = Date.now();
  const lock = Number(
    (await db.prepare(`SELECT v FROM meta WHERE k=?`).bind(lockKey).first())
      ?.v ?? 0,
  );
  if (now - lock < 50_000) return 0;
  await db
    .prepare(`INSERT OR REPLACE INTO meta (k, v) VALUES (?, ?)`)
    .bind(lockKey, String(now))
    .run();
  try {
    const tpl = DAILY_PROMPTS[app];
    const known = (
      await db
        .prepare(
          `SELECT term FROM daily_terms WHERE app=? ORDER BY rowid DESC LIMIT 400`,
        )
        .bind(app)
        .all()
    ).results.map((r) => r.term);
    const user = tpl.user
      .replace(
        /Propose \d+ carte\(s\)/,
        `Propose ${Math.max(minCount, 10)} carte(s)`,
      )
      .replace(
        "__RHETOR_CONNUS__",
        known.length ? known.join(" | ") : "(aucun)",
      );
    const data = await chatJSON(env, tpl.system, user, tpl.maxTokens ?? 12_000);
    const cards = Array.isArray(data?.cards) ? data.cards : [];
    let added = 0;
    for (const c of cards) {
      const term = normTerm(c?.term);
      if (!term || typeof c?.definition !== "string" || !c.definition.trim())
        continue;
      const ins = await db
        .prepare(`INSERT OR IGNORE INTO daily_terms (app, term) VALUES (?, ?)`)
        .bind(app, term)
        .run();
      if (ins.meta.changes !== 1) continue;
      await db
        .prepare(
          `INSERT INTO daily_queue (app, term, card, source, added_at, added_by) VALUES (?, ?, ?, 'ia', ?, 'IA')`,
        )
        .bind(app, term, JSON.stringify(contentOf(c)), Date.now())
        .run();
      added += 1;
    }
    return added;
  } finally {
    await db.prepare(`DELETE FROM meta WHERE k=?`).bind(lockKey).run();
  }
}

const QUEUE_ORDER = `ORDER BY CASE source WHEN 'equipe' THEN 0 ELSE 1 END, id`;

async function queueCount(db, app) {
  const r = await db
    .prepare(
      `SELECT COUNT(*) AS n, COALESCE(SUM(source='equipe'), 0) AS team FROM daily_queue WHERE app=?`,
    )
    .bind(app)
    .first();
  return { n: r?.n ?? 0, team: r?.team ?? 0 };
}

/** Les 10 cartes du jour d'une app : prises dans la file (équipe d'abord), sinon préparées par l'IA. */
async function dailyCards(ctx, app, day) {
  const db = ctx.env.DB;
  const sent = await db
    .prepare(`SELECT cards FROM daily_sent WHERE day=? AND app=?`)
    .bind(day, app)
    .first();
  if (sent) return JSON.parse(sent.cards);
  let rows = (
    await db
      .prepare(
        `SELECT id, card, source FROM daily_queue WHERE app=? ${QUEUE_ORDER} LIMIT ?`,
      )
      .bind(app, DAILY_COUNT)
      .all()
  ).results;
  if (rows.length < DAILY_COUNT) {
    await fillDailyQueue(ctx.env, app, DAILY_COUNT + 2).catch(() => 0);
    rows = (
      await db
        .prepare(
          `SELECT id, card, source FROM daily_queue WHERE app=? ${QUEUE_ORDER} LIMIT ?`,
        )
        .bind(app, DAILY_COUNT)
        .all()
    ).results;
  }
  if (!rows.length) return [];
  const cards = rows.map((r) => ({ ...JSON.parse(r.card), origin: r.source }));
  const team = rows.filter((r) => r.source === "equipe").length;
  const ins = await db
    .prepare(
      `INSERT OR IGNORE INTO daily_sent (day, app, cards, team, ia, sent_at) VALUES (?, ?, ?, ?, ?, ?)`,
    )
    .bind(day, app, JSON.stringify(cards), team, rows.length - team, Date.now())
    .run();
  if (ins.meta.changes === 1)
    await db
      .prepare(
        `DELETE FROM daily_queue WHERE id IN (${rows.map(() => "?").join(",")})`,
      )
      .bind(...rows.map((r) => r.id))
      .run();
  else
    return JSON.parse(
      (
        await db
          .prepare(`SELECT cards FROM daily_sent WHERE day=? AND app=?`)
          .bind(day, app)
          .first()
      ).cards,
    );
  // La file s'amenuise : l'IA prépare la suite en arrière-plan.
  if ((await queueCount(db, app)).n < DAILY_LOW)
    ctx.waitUntil(fillDailyQueue(ctx.env, app).catch(() => 0));
  return cards;
}

// ─── Routes ─────────────────────────────────────────────────────────────────

async function body(request) {
  try {
    return await request.json();
  } catch {
    throw new HttpError(400, "Requête illisible.");
  }
}

function appOf(v) {
  if (!APPS.includes(v)) throw new HttpError(400, "App inconnue.");
  return v;
}

function cleanName(v) {
  const name = String(v ?? "")
    .normalize("NFC")
    .replace(/\s+/g, " ")
    .trim();
  if (name.length < 2 || name.length > 24)
    throw new HttpError(400, "Le nom doit compter de 2 à 24 caractères.");
  if (!/^[\p{L}\p{N}][\p{L}\p{N} .'’_-]*$/u.test(name))
    throw new HttpError(
      400,
      "Lettres, chiffres, espaces, points, tirets et apostrophes seulement.",
    );
  return name;
}

async function playerOf(db, uid) {
  return db.prepare(`SELECT name FROM players WHERE uid=?`).bind(uid).first();
}

// ─── Erreurs, messages, annonces ────────────────────────────────────────────

const clip = (v, n) => String(v ?? "").slice(0, n);

async function sha1Hex(text) {
  const d = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(text));
  return [...new Uint8Array(d)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

const annOf = (r) => ({
  id: r.id,
  apps: String(r.apps).split(","),
  title: r.title,
  body: r.body,
  url: r.url || "",
  banner: !!r.banner,
  push: !!r.push,
  until: r.until ?? null,
  createdAt: r.created_at,
  createdBy: r.created_by ?? "",
  pushTotal: r.push_total ?? 0,
  pushSent: r.push_sent ?? 0,
  pushDone: r.push_cursor === "done",
});

/** Le service worker demande quoi afficher : une annonce pas encore vue, sinon le rappel. */
async function pushNext(ctx, qs) {
  const db = ctx.env.DB;
  const endpoint = String(qs.get("endpoint") ?? "");
  if (!endpoint) return {};
  const sub = await db
    .prepare(`SELECT app, last_ann FROM push_subs WHERE endpoint=?`)
    .bind(endpoint)
    .first();
  if (!sub) return {};
  const r = await db
    .prepare(
      `SELECT * FROM announcements WHERE push=1 AND id > ? AND (',' || apps || ',') LIKE ? AND created_at > ? AND (until IS NULL OR until > ?) ORDER BY id LIMIT 1`,
    )
    .bind(
      sub.last_ann ?? 0,
      `%,${sub.app},%`,
      Date.now() - 3 * 86_400_000,
      Date.now(),
    )
    .first();
  if (!r) return {};
  await db
    .prepare(`UPDATE push_subs SET last_ann=? WHERE endpoint=?`)
    .bind(r.id, endpoint)
    .run();
  return { title: r.title, body: r.body, url: r.url || "/" };
}

// ─── Défis entre amis ───────────────────────────────────────────────────────

const CHALLENGE_TIME = 20_000;
const CHALLENGE_DAYS = 30;

function randomCode() {
  const abc = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const r = crypto.getRandomValues(new Uint8Array(6));
  return [...r].map((x) => abc[x % abc.length]).join("");
}

function cleanChallenge(list) {
  if (!Array.isArray(list) || list.length < 5 || list.length > 15)
    throw new HttpError(400, "Un défi compte de 5 à 15 questions.");
  return list.map((q) => {
    const options = Array.isArray(q?.options)
      ? q.options.map((o) => clip(o, 400))
      : [];
    const answer = Number(q?.answer);
    if (
      options.length !== 4 ||
      options.some((o) => !o.trim()) ||
      !(answer >= 0 && answer < 4)
    )
      throw new HttpError(400, "Question de défi invalide.");
    const blank =
      q?.blank && typeof q.blank === "object"
        ? { before: clip(q.blank.before, 400), after: clip(q.blank.after, 400) }
        : null;
    return {
      ask: clip(q?.ask, 120),
      prompt: clip(q?.prompt, 600),
      blank,
      options,
      answer,
    };
  });
}

async function challengeOf(db, code) {
  const row = await db
    .prepare(`SELECT * FROM challenges WHERE code=?`)
    .bind(
      String(code ?? "")
        .toUpperCase()
        .replace(/[^A-Z0-9]/g, ""),
    )
    .first();
  if (!row) throw new HttpError(404, "Ce défi n’existe pas ou a expiré.");
  if (row.created_at < Date.now() - CHALLENGE_DAYS * 86_400_000)
    throw new HttpError(410, "Ce défi a expiré.");
  return { ...row, questions: JSON.parse(row.data) };
}

async function displayName(db, user) {
  const p = await playerOf(db, user.uid);
  return p?.name ?? (String(user.name ?? "").split(" ")[0] || "Joueur");
}

const routes = {
  /** Rappel quotidien : abonner cet appareil (heure locale convertie en minute UTC). */
  "POST push/subscribe": async (ctx, user, request) => {
    const b = await body(request);
    const app = appOf(b.app);
    const endpoint = String(b.endpoint ?? "");
    const minute = Number(b.minute);
    if (!/^https:\/\//.test(endpoint) || endpoint.length > 1000)
      throw new HttpError(400, "Abonnement invalide.");
    if (!Number.isInteger(minute) || minute < 0 || minute >= 1440)
      throw new HttpError(400, "Heure invalide.");
    await ctx.env.DB.prepare(
      `INSERT INTO push_subs (endpoint, uid, app, minute, created_at) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(endpoint) DO UPDATE SET uid=excluded.uid, app=excluded.app, minute=excluded.minute`,
    )
      .bind(endpoint, user.uid, app, minute, Date.now())
      .run();
    return { ok: true };
  },

  "POST push/unsubscribe": async (ctx, user, request) => {
    const endpoint = String((await body(request)).endpoint ?? "");
    await ctx.env.DB.prepare(`DELETE FROM push_subs WHERE endpoint=? AND uid=?`)
      .bind(endpoint, user.uid)
      .run();
    return { ok: true };
  },

  /** Essai de 7 jours, une seule fois par compte, à la première connexion. */
  "POST trial/start": async (ctx, user) => {
    const db = ctx.env.DB;
    if (
      await db
        .prepare(`SELECT 1 FROM trials WHERE uid=?`)
        .bind(user.uid)
        .first()
    )
      return { ok: false, used: true };
    const cur = await readAccess(ctx.env, user.uid);
    if (cur && (cur.active || cur.until)) {
      await db
        .prepare(`INSERT OR IGNORE INTO trials (uid, created_at) VALUES (?, ?)`)
        .bind(user.uid, Date.now())
        .run();
      return { ok: false, used: true };
    }
    const ins = await db
      .prepare(`INSERT OR IGNORE INTO trials (uid, created_at) VALUES (?, ?)`)
      .bind(user.uid, Date.now())
      .run();
    if (ins.meta.changes !== 1) return { ok: false, used: true };
    const until = Date.now() + 7 * DAY_MS;
    await writeAccess(ctx.env, user.uid, {
      active: true,
      until,
      trial: true,
      email: user.email,
      name: user.name,
      updatedAt: Date.now(),
    });
    return { ok: true, until };
  },

  /** Payer l'accès (1 an). En bêta (par défaut), l'activation est offerte. */
  "POST pay/start": async (ctx, user) => {
    const mode = ctx.env.PAYMENT_MODE || "beta";
    if (mode !== "beta")
      throw new HttpError(
        501,
        "Le paiement Mobile Money arrive bientôt : écris-nous sur WhatsApp en attendant.",
      );
    const until = await extendAccess(ctx.env, user.uid, 365, {
      trial: false,
      beta: true,
      email: user.email,
      name: user.name,
    });
    const id = crypto.randomUUID();
    await ctx.env.DB.prepare(
      `INSERT INTO payments (id, uid, amount, mode, until, created_at) VALUES (?, ?, ?, 'beta', ?, ?)`,
    )
      .bind(id, user.uid, 0, until, Date.now())
      .run();
    const rewarded = await rewardReferral(ctx.env, user.uid).catch(() => false);
    return {
      ok: true,
      mode,
      until: rewarded
        ? ((await readAccess(ctx.env, user.uid))?.until ?? until)
        : until,
      receipt: { id, amount: 0, price: PRICE_FCFA, date: Date.now() },
      referralBonus: rewarded,
    };
  },

  /** Utiliser un code promo : l'accès est prolongé de la durée du code, sans payer. */
  "POST promo/redeem": async (ctx, user, request) => {
    const code = promoCode((await body(request)).code);
    if (!code) throw new HttpError(400, "Écris ton code promo.");
    const db = ctx.env.DB;
    const p = await db
      .prepare(`SELECT * FROM promo_codes WHERE code=?`)
      .bind(code)
      .first();
    if (!p) throw new HttpError(404, "Ce code promo n’existe pas.");
    if (!p.active) throw new HttpError(410, "Ce code promo n’est plus actif.");
    if (p.ends_at && p.ends_at < Date.now())
      throw new HttpError(410, "Ce code promo a expiré.");
    if (p.used >= p.max_uses)
      throw new HttpError(
        410,
        "Ce code promo a déjà été utilisé le nombre maximum de fois.",
      );
    const ins = await db
      .prepare(
        `INSERT OR IGNORE INTO promo_uses (code, uid, email, name, at) VALUES (?, ?, ?, ?, ?)`,
      )
      .bind(code, user.uid, user.email, user.name, Date.now())
      .run();
    if (ins.meta.changes !== 1)
      throw new HttpError(409, "Tu as déjà utilisé ce code.");
    const upd = await db
      .prepare(
        `UPDATE promo_codes SET used = used + 1 WHERE code=? AND used < max_uses`,
      )
      .bind(code)
      .run();
    const undo = () =>
      db
        .prepare(`DELETE FROM promo_uses WHERE code=? AND uid=?`)
        .bind(code, user.uid)
        .run();
    if (upd.meta.changes !== 1) {
      await undo();
      throw new HttpError(410, "Ce code promo vient d’atteindre son maximum.");
    }
    try {
      const until = await extendAccess(ctx.env, user.uid, p.days, {
        trial: false,
        promo: code,
        email: user.email,
        name: user.name,
      });
      await db
        .prepare(`UPDATE promo_uses SET until=? WHERE code=? AND uid=?`)
        .bind(until, code, user.uid)
        .run();
      return { ok: true, until, days: p.days };
    } catch (e) {
      await undo();
      await db
        .prepare(`UPDATE promo_codes SET used = used - 1 WHERE code=?`)
        .bind(code)
        .run();
      throw e;
    }
  },

  /** Équipe (droit « accès ») : les codes promo et leurs utilisations. */
  "GET admin/promo": async (ctx, user) => {
    requireAccessRight(user);
    const db = ctx.env.DB;
    const [codes, uses] = await Promise.all([
      db
        .prepare(`SELECT * FROM promo_codes ORDER BY created_at DESC LIMIT 300`)
        .all(),
      db.prepare(`SELECT * FROM promo_uses ORDER BY at DESC LIMIT 1000`).all(),
    ]);
    const byCode = new Map();
    for (const u of uses.results ?? []) {
      const list = byCode.get(u.code) ?? [];
      list.push({ email: u.email, name: u.name, at: u.at, until: u.until });
      byCode.set(u.code, list);
    }
    return {
      codes: (codes.results ?? []).map((c) => ({
        code: c.code,
        days: c.days,
        max: c.max_uses,
        used: c.used,
        endsAt: c.ends_at ?? null,
        active: !!c.active,
        note: c.note ?? "",
        createdAt: c.created_at,
        createdBy: c.created_by ?? "",
        uses: byCode.get(c.code) ?? [],
      })),
    };
  },

  /** Créer un code promo : durée d'accès offerte, nombre maximum d'utilisations, date de fin. */
  "POST admin/promo": async (ctx, user, request) => {
    requireAccessRight(user);
    const b = await body(request);
    const code = promoCode(b.code) || randomPromo();
    if (code.length < 3)
      throw new HttpError(400, "Le code doit faire au moins 3 caractères.");
    const days = Math.round(Number(b.days));
    const max = Math.round(Number(b.max));
    const endsAt =
      b.endsAt == null || b.endsAt === "" ? null : Number(b.endsAt);
    if (!(days >= 1 && days <= 3650))
      throw new HttpError(400, "Durée d’accès invalide (1 à 3 650 jours).");
    if (!(max >= 1 && max <= 100000))
      throw new HttpError(400, "Nombre maximum invalide (1 à 100 000).");
    if (endsAt !== null && !(endsAt > Date.now()))
      throw new HttpError(400, "La date de fin doit être dans le futur.");
    const ins = await ctx.env.DB.prepare(
      `INSERT OR IGNORE INTO promo_codes (code, days, max_uses, used, ends_at, active, note, created_at, created_by) VALUES (?, ?, ?, 0, ?, 1, ?, ?, ?)`,
    )
      .bind(
        code,
        days,
        max,
        endsAt,
        String(b.note ?? "").slice(0, 120),
        Date.now(),
        user.email,
      )
      .run();
    if (ins.meta.changes !== 1)
      throw new HttpError(409, "Ce code existe déjà : choisis-en un autre.");
    return { ok: true, code };
  },

  /** Activer ou désactiver un code promo. */
  "POST admin/promo/toggle": async (ctx, user, request) => {
    requireAccessRight(user);
    const b = await body(request);
    await ctx.env.DB.prepare(`UPDATE promo_codes SET active=? WHERE code=?`)
      .bind(b.active ? 1 : 0, promoCode(b.code))
      .run();
    return { ok: true };
  },

  /** Supprimer un code promo (les accès déjà donnés restent). */
  "POST admin/promo/delete": async (ctx, user, request) => {
    requireAccessRight(user);
    const code = promoCode((await body(request)).code);
    await ctx.env.DB.batch([
      ctx.env.DB.prepare(`DELETE FROM promo_codes WHERE code=?`).bind(code),
      ctx.env.DB.prepare(`DELETE FROM promo_uses WHERE code=?`).bind(code),
    ]);
    return { ok: true };
  },

  /** Erreur d'une app (dédoublonnée : même message au même endroit = un compteur). */
  "POST errors/report": async (ctx, user, request) => {
    const b = await body(request);
    const app = appOf(b.app);
    const message = clip(b.message, 500).trim();
    if (!message) return { ok: true };
    const stack = clip(b.stack, 3000);
    const where = stack.split("\n").find((l) => /\.(js|ts)/.test(l)) ?? "";
    const fp = await sha1Hex(
      `${app}|${message.replace(/\d+/g, "#")}|${where.replace(/[?#].*$/, "").replace(/:\d+:\d+/g, "")}`,
    );
    const now = Date.now();
    await ctx.env.DB.prepare(
      `INSERT INTO errors (fp, app, message, stack, page, ua, version, count, first_at, last_at, last_email) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
       ON CONFLICT(fp) DO UPDATE SET count = count + 1, last_at = excluded.last_at, page = excluded.page, ua = excluded.ua, version = excluded.version, last_email = COALESCE(excluded.last_email, last_email)`,
    )
      .bind(
        fp,
        app,
        message,
        stack,
        clip(b.page, 200),
        clip(b.ua, 300),
        clip(b.version, 80),
        now,
        now,
        user?.email ?? null,
      )
      .run();
    return { ok: true };
  },

  "GET admin/errors": async (ctx, user) => {
    requireStats(user);
    const rows = await ctx.env.DB.prepare(
      `SELECT * FROM errors ORDER BY last_at DESC LIMIT 200`,
    ).all();
    return {
      errors: (rows.results ?? []).map((r) => ({
        fp: r.fp,
        app: r.app,
        message: r.message,
        stack: r.stack ?? "",
        page: r.page ?? "",
        ua: r.ua ?? "",
        version: r.version ?? "",
        count: r.count,
        firstAt: r.first_at,
        lastAt: r.last_at,
        lastEmail: r.last_email ?? "",
      })),
    };
  },

  /** Effacer une erreur corrigée (ou toutes). */
  "POST admin/errors/clear": async (ctx, user, request) => {
    requireStats(user);
    const fp = String((await body(request)).fp ?? "");
    if (fp === "*") await ctx.env.DB.prepare(`DELETE FROM errors`).run();
    else
      await ctx.env.DB.prepare(`DELETE FROM errors WHERE fp=?`).bind(fp).run();
    return { ok: true };
  },

  /** Aide / signaler un problème / proposer une idée. */
  "POST feedback": async (ctx, user, request) => {
    const b = await body(request);
    const app = appOf(b.app);
    const message = clip(b.message, 3000).trim();
    if (message.length < 3) throw new HttpError(400, "Écris ton message.");
    const kind = ["probleme", "idee", "question"].includes(b.kind)
      ? b.kind
      : "probleme";
    const recent = await ctx.env.DB.prepare(
      `SELECT COUNT(*) AS n FROM feedback WHERE uid=? AND at > ?`,
    )
      .bind(user.uid, Date.now() - 86_400_000)
      .first();
    if ((recent?.n ?? 0) >= 10)
      throw new HttpError(
        429,
        "Tu as déjà envoyé beaucoup de messages aujourd’hui. Réessaie demain.",
      );
    await ctx.env.DB.prepare(
      `INSERT INTO feedback (app, uid, email, name, kind, message, page, ua, version, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        app,
        user.uid,
        user.email,
        user.name ?? "",
        kind,
        message,
        clip(b.page, 200),
        clip(b.ua, 300),
        clip(b.version, 80),
        Date.now(),
      )
      .run();
    return { ok: true };
  },

  "GET admin/feedback": async (ctx, user) => {
    requireStats(user);
    const rows = await ctx.env.DB.prepare(
      `SELECT * FROM feedback ORDER BY done, at DESC LIMIT 300`,
    ).all();
    return {
      messages: (rows.results ?? []).map((r) => ({
        id: r.id,
        app: r.app,
        email: r.email ?? "",
        name: r.name ?? "",
        kind: r.kind,
        message: r.message,
        page: r.page ?? "",
        ua: r.ua ?? "",
        version: r.version ?? "",
        at: r.at,
        done: !!r.done,
      })),
    };
  },

  "POST admin/feedback/done": async (ctx, user, request) => {
    requireStats(user);
    const b = await body(request);
    await ctx.env.DB.prepare(`UPDATE feedback SET done=? WHERE id=?`)
      .bind(b.done ? 1 : 0, Number(b.id))
      .run();
    return { ok: true };
  },

  /** Annonces en cours pour cette app (bandeau dans l'app). */
  "GET announce": async (ctx, user, request) => {
    const app = appOf(new URL(request.url).searchParams.get("app"));
    const rows = await ctx.env.DB.prepare(
      `SELECT * FROM announcements WHERE banner=1 AND (',' || apps || ',') LIKE ? AND (until IS NULL OR until > ?) ORDER BY id DESC LIMIT 3`,
    )
      .bind(`%,${app},%`, Date.now())
      .all();
    return {
      items: (rows.results ?? []).map((r) => ({
        id: r.id,
        title: r.title,
        body: r.body,
        url: r.url || "",
      })),
    };
  },

  "GET admin/announce": async (ctx, user) => {
    requireEditor(user);
    const rows = await ctx.env.DB.prepare(
      `SELECT * FROM announcements ORDER BY id DESC LIMIT 50`,
    ).all();
    return { items: (rows.results ?? []).map(annOf) };
  },

  /** Envoyer un message à tous : bandeau dans l'app et/ou notification sur le téléphone. */
  "POST admin/announce": async (ctx, user, request) => {
    requireEditor(user);
    const b = await body(request);
    const apps = (Array.isArray(b.apps) ? b.apps : []).filter((a) =>
      APPS.includes(a),
    );
    const title = clip(b.title, 80).trim();
    const text = clip(b.body, 500).trim();
    const url = clip(b.url, 200).trim();
    const days = Math.round(Number(b.days ?? 7));
    if (!apps.length) throw new HttpError(400, "Choisis au moins une app.");
    if (!title || !text)
      throw new HttpError(400, "Écris un titre et un message.");
    if (url && !/^\/[\w\-/?=&#%.]*$/.test(url))
      throw new HttpError(
        400,
        "Le lien doit être une page de l’app, par exemple /concours.",
      );
    if (!b.banner && !b.push)
      throw new HttpError(400, "Choisis bandeau, notification ou les deux.");
    if (!(days >= 1 && days <= 60))
      throw new HttpError(400, "Durée invalide (1 à 60 jours).");
    const marks = apps.map(() => "?").join(",");
    const total = b.push
      ? ((
          await ctx.env.DB.prepare(
            `SELECT COUNT(*) AS n FROM push_subs WHERE app IN (${marks})`,
          )
            .bind(...apps)
            .first()
        )?.n ?? 0)
      : 0;
    const now = Date.now();
    await ctx.env.DB.prepare(
      `INSERT INTO announcements (apps, title, body, url, banner, push, until, created_at, created_by, push_total, push_cursor) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        apps.join(","),
        title,
        text,
        url,
        b.banner ? 1 : 0,
        b.push ? 1 : 0,
        now + days * 86_400_000,
        now,
        user.email,
        total,
        b.push ? "" : "done",
      )
      .run();
    if (b.push) ctx.waitUntil(pushTick(ctx.env).catch(() => 0));
    return { ok: true, pushTotal: total };
  },

  /** Arrêter une annonce : le bandeau disparaît et les notifications restantes ne partent pas. */
  "POST admin/announce/stop": async (ctx, user, request) => {
    requireEditor(user);
    const id = Number((await body(request)).id);
    await ctx.env.DB.prepare(
      `UPDATE announcements SET until=?, push_cursor='done' WHERE id=?`,
    )
      .bind(Date.now(), id)
      .run();
    return { ok: true };
  },

  /** Créer un défi : les questions viennent de l'app (cartes du joueur ou cartes Rhetor). */
  "POST challenge/create": async (ctx, user, request) => {
    const b = await body(request);
    const app = appOf(b.app);
    const questions = cleanChallenge(b.questions);
    const db = ctx.env.DB;
    const recent = await db
      .prepare(
        `SELECT COUNT(*) AS n FROM challenges WHERE uid=? AND created_at > ?`,
      )
      .bind(user.uid, Date.now() - 86_400_000)
      .first();
    if ((recent?.n ?? 0) >= 20)
      throw new HttpError(
        429,
        "Tu as déjà créé 20 défis aujourd’hui. Réessaie demain.",
      );
    for (let i = 0; i < 5; i++) {
      const code = randomCode();
      const ins = await db
        .prepare(
          `INSERT OR IGNORE INTO challenges (code, app, uid, data, created_at) VALUES (?, ?, ?, ?, ?)`,
        )
        .bind(code, app, user.uid, JSON.stringify(questions), Date.now())
        .run();
      if (ins.meta.changes === 1) return { code };
    }
    throw new HttpError(500, "Création du défi impossible. Réessaie.");
  },

  /** Un défi : questions (sans les réponses), ma partie et le classement. */
  "GET challenge": async (ctx, user, request) => {
    const db = ctx.env.DB;
    const c = await challengeOf(
      db,
      new URL(request.url).searchParams.get("code"),
    );
    const [by, plays] = await Promise.all([
      displayName(db, { uid: c.uid, name: "" }),
      db
        .prepare(
          `SELECT * FROM challenge_plays WHERE code=? ORDER BY (done_at IS NULL), correct DESC, ms ASC LIMIT 100`,
        )
        .bind(c.code)
        .all(),
    ]);
    const mine = (plays.results ?? []).find((p) => p.uid === user.uid);
    const answers = mine ? JSON.parse(mine.answers) : [];
    return {
      code: c.code,
      app: c.app,
      by,
      mineCreated: c.uid === user.uid,
      createdAt: c.created_at,
      expiresAt: c.created_at + CHALLENGE_DAYS * 86_400_000,
      timeMs: CHALLENGE_TIME,
      questions: c.questions.map((q, i) => ({
        ask: q.ask,
        prompt: q.prompt,
        blank: q.blank,
        options: q.options,
        // La bonne réponse n'est donnée qu'une fois la question jouée.
        ...(i < answers.length ? { answer: q.answer } : {}),
      })),
      me: mine
        ? {
            cur: mine.cur,
            answers,
            correct: mine.correct,
            ms: mine.ms,
            done: !!mine.done_at,
          }
        : null,
      board: (plays.results ?? [])
        .filter((p) => p.done_at)
        .map((p) => ({
          name: p.name,
          correct: p.correct,
          ms: p.ms,
          me: p.uid === user.uid,
        })),
    };
  },

  /** Commencer (ou reprendre) un défi : le chrono de la question en cours part du serveur. */
  "POST challenge/start": async (ctx, user, request) => {
    const db = ctx.env.DB;
    const c = await challengeOf(db, (await body(request)).code);
    const now = Date.now();
    await db
      .prepare(
        `INSERT INTO challenge_plays (code, uid, name, cur, q_at, created_at) VALUES (?, ?, ?, 0, ?, ?)
         ON CONFLICT(code, uid) DO UPDATE SET q_at = CASE WHEN done_at IS NULL THEN ? ELSE q_at END`,
      )
      .bind(c.code, user.uid, await displayName(db, user), now, now, now)
      .run();
    return { ok: true };
  },

  /** Répondre à la question en cours (au-delà du temps, la réponse compte fausse). */
  "POST challenge/answer": async (ctx, user, request) => {
    const db = ctx.env.DB;
    const b = await body(request);
    const c = await challengeOf(db, b.code);
    const play = await db
      .prepare(`SELECT * FROM challenge_plays WHERE code=? AND uid=?`)
      .bind(c.code, user.uid)
      .first();
    if (!play) throw new HttpError(409, "Commence d’abord le défi.");
    if (play.done_at) throw new HttpError(409, "Tu as déjà joué ce défi.");
    const idx = Number(b.idx);
    if (idx !== play.cur)
      throw new HttpError(409, "Cette question a déjà été jouée.");
    const q = c.questions[idx];
    const now = Date.now();
    const spent = Math.min(
      CHALLENGE_TIME,
      Math.max(0, now - (play.q_at ?? now)),
    );
    const choice = Number(b.choice);
    const late = now - (play.q_at ?? now) > CHALLENGE_TIME + 2500;
    const ok = !late && choice === q.answer;
    const answers = [
      ...JSON.parse(play.answers),
      late || !(choice >= 0 && choice < 4) ? -1 : choice,
    ];
    const done = answers.length >= c.questions.length;
    await db
      .prepare(
        `UPDATE challenge_plays SET cur=?, q_at=?, answers=?, correct=correct+?, ms=ms+?, done_at=? WHERE code=? AND uid=?`,
      )
      .bind(
        idx + 1,
        now,
        JSON.stringify(answers),
        ok ? 1 : 0,
        spent,
        done ? now : null,
        c.code,
        user.uid,
      )
      .run();
    return { correct: ok, answer: q.answer, late, done };
  },

  /** Mes défis récents : créés et joués. */
  "GET challenge/mine": async (ctx, user) => {
    const db = ctx.env.DB;
    const since = Date.now() - CHALLENGE_DAYS * 86_400_000;
    const [made, played] = await Promise.all([
      db
        .prepare(
          `SELECT c.code, c.app, c.created_at, (SELECT COUNT(*) FROM challenge_plays p WHERE p.code=c.code AND p.done_at IS NOT NULL) AS players
           FROM challenges c WHERE c.uid=? AND c.created_at > ? ORDER BY c.created_at DESC LIMIT 20`,
        )
        .bind(user.uid, since)
        .all(),
      db
        .prepare(
          `SELECT p.code, c.app, p.correct, p.done_at FROM challenge_plays p JOIN challenges c ON c.code=p.code
           WHERE p.uid=? AND c.uid <> ? AND c.created_at > ? ORDER BY p.created_at DESC LIMIT 20`,
        )
        .bind(user.uid, user.uid, since)
        .all(),
    ]);
    return {
      made: (made.results ?? []).map((r) => ({
        code: r.code,
        app: r.app,
        createdAt: r.created_at,
        players: r.players,
      })),
      played: (played.results ?? []).map((r) => ({
        code: r.code,
        app: r.app,
        correct: r.correct,
        done: !!r.done_at,
      })),
    };
  },

  /** Mon code de parrainage et mes filleuls. */
  "GET referral/me": async (ctx, user) => {
    const db = ctx.env.DB;
    const code = await referralCode(db, user.uid);
    const counts = await db
      .prepare(
        `SELECT COUNT(*) AS n, COALESCE(SUM(rewarded), 0) AS paid FROM referrals WHERE referrer=?`,
      )
      .bind(user.uid)
      .first();
    return { code, invited: counts?.n ?? 0, rewarded: counts?.paid ?? 0 };
  },

  /** Rattacher ce compte à un parrain (avant son premier paiement). */
  "POST referral/claim": async (ctx, user, request) => {
    const code = String((await body(request)).code ?? "")
      .trim()
      .toUpperCase();
    const db = ctx.env.DB;
    const owner = await db
      .prepare(`SELECT uid FROM referral_codes WHERE code=?`)
      .bind(code)
      .first();
    if (!owner) throw new HttpError(404, "Code de parrainage inconnu.");
    if (owner.uid === user.uid)
      throw new HttpError(400, "C’est ton propre code.");
    if (
      await db
        .prepare(`SELECT 1 FROM payments WHERE uid=? LIMIT 1`)
        .bind(user.uid)
        .first()
    )
      return { ok: false, reason: "already-paid" };
    await db
      .prepare(
        `INSERT OR IGNORE INTO referrals (referee, referrer, created_at) VALUES (?, ?, ?)`,
      )
      .bind(user.uid, owner.uid, Date.now())
      .run();
    return { ok: true };
  },

  /** Mon quota d'IA du jour (IA de l'équipe). */
  "GET ai/quota": async (ctx, user) => {
    const used = await quotaUsed(ctx.env.DB, user.uid, dayKey());
    const show = ["cards", "oral", "useit"];
    return {
      premium: !!user.active,
      quota: Object.fromEntries(
        show.map((k) => [k, { used: used[k] ?? 0, limit: AI_LIMITS[k] }]),
      ),
    };
  },

  /** Les 10 cartes du jour de l'app (les mêmes pour tout le monde, sans IA côté appareil). */
  "GET daily": async (ctx, user, request) => {
    const app = appOf(new URL(request.url).searchParams.get("app"));
    const day = dayKey();
    return { day, cards: await dailyCards(ctx, app, day) };
  },

  /** Équipe : file d'attente, historique et alertes des cartes du jour. */
  "GET admin/daily": async (ctx, user, request) => {
    requireEditor(user);
    const app = appOf(new URL(request.url).searchParams.get("app"));
    const db = ctx.env.DB;
    const today = dayKey();
    const [queue, history, sentToday] = await Promise.all([
      db
        .prepare(
          `SELECT id, card, source, added_at, added_by FROM daily_queue WHERE app=? ${QUEUE_ORDER} LIMIT 500`,
        )
        .bind(app)
        .all(),
      db
        .prepare(
          `SELECT day, cards, team, ia, sent_at FROM daily_sent WHERE app=? ORDER BY day DESC LIMIT 60`,
        )
        .bind(app)
        .all(),
      db
        .prepare(`SELECT 1 FROM daily_sent WHERE app=? AND day=?`)
        .bind(app, today)
        .first(),
    ]);
    const { n, team } = await queueCount(db, app);
    const last = history.results[0];
    return {
      today,
      sentToday: !!sentToday,
      count: n,
      team,
      daysLeft: Math.floor(n / DAILY_COUNT),
      teamDaysLeft: Math.floor(team / DAILY_COUNT),
      relay: !!last && last.ia > 0,
      queue: queue.results.map((q) => ({
        id: q.id,
        card: JSON.parse(q.card),
        source: q.source,
        addedAt: q.added_at,
        addedBy: q.added_by,
      })),
      history: history.results.map((h) => ({
        day: h.day,
        team: h.team,
        ia: h.ia,
        cards: JSON.parse(h.cards),
      })),
    };
  },

  /** Équipe : ajouter des cartes à la file (à la suite des cartes de l'équipe). */
  "POST admin/daily/add": async (ctx, user, request) => {
    requireEditor(user);
    const b = await body(request);
    const app = appOf(b.app);
    const cards = Array.isArray(b.cards) ? b.cards.slice(0, 300) : [];
    const db = ctx.env.DB;
    let added = 0;
    const skipped = [];
    for (const c of cards) {
      const term = normTerm(c?.term);
      if (!term || typeof c?.definition !== "string") continue;
      const ins = await db
        .prepare(`INSERT OR IGNORE INTO daily_terms (app, term) VALUES (?, ?)`)
        .bind(app, term)
        .run();
      if (ins.meta.changes !== 1) {
        skipped.push(String(c.term));
        continue;
      }
      await db
        .prepare(
          `INSERT INTO daily_queue (app, term, card, source, added_at, added_by) VALUES (?, ?, ?, 'equipe', ?, ?)`,
        )
        .bind(
          app,
          term,
          JSON.stringify(contentOf(c)),
          Date.now(),
          user.email || user.name || "équipe",
        )
        .run();
      added += 1;
    }
    return { added, skipped };
  },

  /** Équipe : retirer des cartes de la file (le mot pourra revenir plus tard). */
  "POST admin/daily/remove": async (ctx, user, request) => {
    requireEditor(user);
    const b = await body(request);
    const app = appOf(b.app);
    const ids = (Array.isArray(b.ids) ? b.ids : [])
      .map(Number)
      .filter(Number.isInteger)
      .slice(0, 500);
    if (!ids.length) return { removed: 0 };
    const db = ctx.env.DB;
    const marks = ids.map(() => "?").join(",");
    const rows = (
      await db
        .prepare(
          `SELECT term FROM daily_queue WHERE app=? AND id IN (${marks})`,
        )
        .bind(app, ...ids)
        .all()
    ).results;
    await db
      .prepare(`DELETE FROM daily_queue WHERE app=? AND id IN (${marks})`)
      .bind(app, ...ids)
      .run();
    for (const r of rows)
      await db
        .prepare(`DELETE FROM daily_terms WHERE app=? AND term=?`)
        .bind(app, r.term)
        .run();
    return { removed: rows.length };
  },

  /** Équipe : corriger une carte de la file avant son envoi. */
  "POST admin/daily/update": async (ctx, user, request) => {
    requireEditor(user);
    const b = await body(request);
    const app = appOf(b.app);
    const id = Number(b.id);
    if (!Number.isInteger(id) || typeof b.card?.term !== "string")
      throw new HttpError(400, "Carte invalide.");
    await ctx.env.DB.prepare(
      `UPDATE daily_queue SET card=? WHERE app=? AND id=?`,
    )
      .bind(JSON.stringify(contentOf(b.card)), app, id)
      .run();
    return { ok: true };
  },

  /** Équipe : demander à l'IA de préparer 10 cartes de plus dans la file. */
  "POST admin/daily/generate": async (ctx, user, request) => {
    requireEditor(user);
    const app = appOf((await body(request)).app);
    return { added: await fillDailyQueue(ctx.env, app, 12) };
  },

  /** Mon nom de joueur, l'état de mes examens du jour et le compte à rebours. */
  "GET me": async (ctx, user) => {
    const db = ctx.env.DB;
    const day = dayKey();
    const player = await playerOf(db, user.uid);
    const atts = await db
      .prepare(
        `SELECT app, cur, submitted_at, score, correct FROM attempts WHERE day=? AND uid=?`,
      )
      .bind(day, user.uid)
      .all();
    const today = {};
    const free = {};
    if (!user.active)
      for (const app of APPS)
        free[app] = await freeUsedOn(db, user.uid, app, day);
    for (const a of atts.results)
      today[a.app] = a.submitted_at
        ? { done: true, score: a.score, correct: a.correct }
        : { done: false, started: true };
    return {
      day,
      nextDayInMs: dayStart(addDays(day, 1)) - Date.now(),
      player: player ? { name: player.name } : null,
      premium: user.active,
      editor: !!user.editor,
      // Version gratuite : jour déjà utilisé cette semaine (par app) et fin de la semaine.
      freeUsed: user.active ? null : free,
      nextWeekInMs: nextWeekInMs(day),
      suggestedName: (user.name || "").split(/\s+/)[0] || "",
      today,
      rules: {
        count: COUNT,
        timeMs: TIME_MS,
        basePoints: BASE_POINTS,
        speedPoints: SPEED_POINTS,
      },
    };
  },

  /** Choisir ou changer son nom affiché dans les classements. */
  "POST name": async (ctx, user, request) => {
    const name = cleanName((await body(request)).name);
    const now = Date.now();
    await ctx.env.DB.prepare(
      `INSERT INTO players (uid, name, created_at, updated_at) VALUES (?, ?, ?, ?)
       ON CONFLICT(uid) DO UPDATE SET name=excluded.name, updated_at=excluded.updated_at`,
    )
      .bind(user.uid, name, now, now)
      .run();
    return { name };
  },

  /** L'examen du jour est-il prêt ? (le prépare au besoin) */
  "GET exam": async (ctx, user, request) => {
    const app = appOf(new URL(request.url).searchParams.get("app"));
    const day = dayKey();
    const exam = await examOf(ctx, day, app);
    if (exam.status === "ready") await prepareAhead(ctx, addDays(day, 1), app);
    const att = await ctx.env.DB.prepare(
      `SELECT * FROM attempts WHERE day=? AND app=? AND uid=?`,
    )
      .bind(day, app, user.uid)
      .first();
    return {
      day,
      status: exam.status,
      attempt: att && exam.questions ? summary(att, exam.questions) : null,
    };
  },

  /** Commencer (ou reprendre) l'examen : renvoie la question en cours, sans sa réponse. */
  "POST start": async (ctx, user, request) => {
    const app = appOf((await body(request)).app);
    const db = ctx.env.DB;
    if (!(await playerOf(db, user.uid)))
      throw new HttpError(409, "Choisis d’abord ton nom de joueur.", {
        needName: true,
      });
    const day = dayKey();
    const exam = await examOf(ctx, day, app);
    if (exam.status !== "ready")
      throw new HttpError(425, "L’examen du jour se prépare…", {
        preparing: true,
      });
    if (!user.active) {
      const used = await freeUsedOn(db, user.uid, app, day);
      if (used)
        throw new HttpError(
          402,
          "Version gratuite : un examen par semaine. Active ton compte pour jouer tous les jours.",
          { needPremium: true, usedOn: used, nextWeekInMs: nextWeekInMs(day) },
        );
    }
    const now = Date.now();
    await db
      .prepare(
        `INSERT OR IGNORE INTO attempts (day, app, uid, started_at, q_at) VALUES (?, ?, ?, ?, ?)`,
      )
      .bind(day, app, user.uid, now, now)
      .run();
    let att = await db
      .prepare(`SELECT * FROM attempts WHERE day=? AND app=? AND uid=?`)
      .bind(day, app, user.uid)
      .first();
    if (att.submitted_at) return { finished: summary(att, exam.questions) };
    const s = catchUp(att, now);
    if (s.cur >= COUNT) {
      await finish(db, day, app, user.uid, s);
      att = await db
        .prepare(`SELECT * FROM attempts WHERE day=? AND app=? AND uid=?`)
        .bind(day, app, user.uid)
        .first();
      return { finished: summary(att, exam.questions) };
    }
    if (s.cur !== att.cur)
      await db
        .prepare(
          `UPDATE attempts SET cur=?, q_at=?, answers=?, duration=? WHERE day=? AND app=? AND uid=?`,
        )
        .bind(
          s.cur,
          s.q_at,
          JSON.stringify(s.answers),
          s.duration,
          day,
          app,
          user.uid,
        )
        .run();
    const startsIn = Math.max(0, s.q_at - now);
    return {
      question: publicQuestion(exam.questions, s.cur),
      count: COUNT,
      startsInMs: startsIn,
      leftMs: Math.min(TIME_MS, TIME_MS - Math.max(0, now - s.q_at)),
      score: s.answers.reduce((t, a) => t + (a?.p ?? 0), 0),
    };
  },

  /** Répondre à la question en cours (choice = null si le temps est écoulé). */
  "POST answer": async (ctx, user, request) => {
    const b = await body(request);
    const app = appOf(b.app);
    const index = Number(b.index);
    const choice = b.choice === null ? null : Number(b.choice);
    const db = ctx.env.DB;
    const day = dayKey();
    const exam = await examOf(ctx, day, app);
    if (exam.status !== "ready")
      throw new HttpError(409, "Examen indisponible.");
    const att = await db
      .prepare(`SELECT * FROM attempts WHERE day=? AND app=? AND uid=?`)
      .bind(day, app, user.uid)
      .first();
    if (!att) throw new HttpError(409, "Examen non commencé.");
    if (att.submitted_at) return { finished: summary(att, exam.questions) };
    const now = Date.now();
    const s = catchUp(att, now);
    if (s.cur !== index || s.cur >= COUNT) {
      // Question déjà passée (temps écoulé) : on renvoie l'état réel.
      if (s.cur >= COUNT) {
        await finish(db, day, app, user.uid, s);
        const done = await db
          .prepare(`SELECT * FROM attempts WHERE day=? AND app=? AND uid=?`)
          .bind(day, app, user.uid)
          .first();
        return { late: true, finished: summary(done, exam.questions) };
      }
      return { late: true, resync: true };
    }
    const q = exam.questions[index];
    const ms = Math.min(TIME_MS, Math.max(0, now - s.q_at));
    const valid = Number.isInteger(choice) && choice >= 0 && choice <= 3;
    const ok = valid && choice === q.answer && !q.canceled;
    const p = pointsFor(ok, ms);
    s.answers[index] = { c: valid ? choice : null, ok, ms, p };
    s.duration += ms;
    s.cur = index + 1;
    s.q_at = now + REVEAL_MS;
    const reveal = { correct: ok, answer: q.answer, why: q.why, points: p };
    const score = s.answers.reduce((t, a) => t + (a?.p ?? 0), 0);
    if (s.cur >= COUNT) {
      await finish(db, day, app, user.uid, s);
      const done = await db
        .prepare(`SELECT * FROM attempts WHERE day=? AND app=? AND uid=?`)
        .bind(day, app, user.uid)
        .first();
      const rows = await ranking(ctx, app, day, day);
      const me = rows.find((r) => r.uid === user.uid);
      return {
        reveal,
        score,
        finished: summary(done, exam.questions),
        rank: me?.rank ?? null,
        participants: rows.length,
      };
    }
    const upd = await db
      .prepare(
        `UPDATE attempts SET cur=?, q_at=?, answers=?, duration=? WHERE day=? AND app=? AND uid=? AND cur=?`,
      )
      .bind(
        s.cur,
        s.q_at,
        JSON.stringify(s.answers),
        s.duration,
        day,
        app,
        user.uid,
        att.cur,
      )
      .run();
    if (upd.meta.changes !== 1) return { late: true, resync: true };
    return {
      reveal,
      score,
      next: publicQuestion(exam.questions, s.cur),
      startsInMs: REVEAL_MS,
      leftMs: TIME_MS,
    };
  },

  /** Classement : scope r1 | r2 | r3 | all ; period day | week | month | all. */
  "GET board": async (ctx, user, request) => {
    const p = new URL(request.url).searchParams;
    const scope = SCOPES.includes(p.get("scope")) ? p.get("scope") : "all";
    const period = ["day", "week", "month", "all"].includes(p.get("period"))
      ? p.get("period")
      : "day";
    const day = /^\d{4}-\d{2}-\d{2}$/.test(p.get("day") ?? "")
      ? p.get("day")
      : dayKey();
    const [from, to] = periodRange(period, day);
    const rows = await ranking(ctx, scope, from, to);
    const strip = (r) => ({
      rank: r.rank,
      name: r.name,
      total: r.total,
      correct: r.correct,
      n: r.n,
      me: r.uid === user.uid || undefined,
    });
    const me = rows.find((r) => r.uid === user.uid);
    return {
      scope,
      period,
      from,
      to,
      live: to >= dayKey(),
      participants: rows.length,
      top: rows.slice(0, 100).map(strip),
      me: me ? strip(me) : null,
    };
  },

  /** Signaler une question de l'examen du jour (après l'avoir jouée). */
  "POST report": async (ctx, user, request) => {
    const b = await body(request);
    const app = appOf(b.app);
    const idx = Number(b.index);
    const day = dayKey();
    if (!Number.isInteger(idx) || idx < 0 || idx >= COUNT)
      throw new HttpError(400, "Question inconnue.");
    const att = await ctx.env.DB.prepare(
      `SELECT cur, submitted_at FROM attempts WHERE day=? AND app=? AND uid=?`,
    )
      .bind(day, app, user.uid)
      .first();
    if (!att || (att.submitted_at == null && att.cur <= idx))
      throw new HttpError(
        409,
        "Tu pourras signaler cette question après y avoir répondu.",
      );
    await ctx.env.DB.prepare(
      `INSERT OR REPLACE INTO reports (day, app, idx, uid, note, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        day,
        app,
        idx,
        user.uid,
        String(b.note ?? "")
          .trim()
          .slice(0, 500),
        Date.now(),
      )
      .run();
    return { ok: true };
  },

  /** Équipe : état des branchements du serveur (sans rien modifier). */
  "GET admin/health": async (ctx, user) => {
    requireEditor(user);
    const out = {
      gemini: keysOf(ctx.env.GEMINI_KEYS ?? ctx.env.GEMINI_KEY).length,
      groq: keysOf(ctx.env.GROQ_KEYS ?? ctx.env.GROQ_KEY).length,
      firebase: false,
      paymentMode: ctx.env.PAYMENT_MODE || "beta",
    };
    try {
      await readAccess(ctx.env, user.uid);
      out.firebase = true;
    } catch (e) {
      out.firebaseError = e?.message ?? String(e);
    }
    return out;
  },

  /** Équipe : examens d'une période (avec les réponses), signalements et participants. */
  "GET admin/exams": async (ctx, user, request) => {
    requireEditor(user);
    const p = new URL(request.url).searchParams;
    const app = appOf(p.get("app"));
    const today = dayKey();
    const from = /^\d{4}-\d{2}-\d{2}$/.test(p.get("from") ?? "")
      ? p.get("from")
      : addDays(today, -7);
    const to = /^\d{4}-\d{2}-\d{2}$/.test(p.get("to") ?? "")
      ? p.get("to")
      : addDays(today, 14);
    const db = ctx.env.DB;
    const [exams, counts, reports] = await Promise.all([
      db
        .prepare(
          `SELECT day, status, data, error, source FROM exams WHERE app=? AND day BETWEEN ? AND ?`,
        )
        .bind(app, from, to)
        .all(),
      db
        .prepare(
          `SELECT day, COUNT(*) AS n FROM attempts WHERE app=? AND day BETWEEN ? AND ? GROUP BY day`,
        )
        .bind(app, from, to)
        .all(),
      db
        .prepare(
          `SELECT day, idx, note, created_at FROM reports WHERE app=? AND day BETWEEN ? AND ? ORDER BY created_at DESC`,
        )
        .bind(app, from, to)
        .all(),
    ]);
    const n = Object.fromEntries(counts.results.map((c) => [c.day, c.n]));
    return {
      today,
      exams: exams.results.map((e) => ({
        day: e.day,
        status: e.status,
        source: e.source ?? "ia",
        error: e.status === "failed" ? e.error : undefined,
        questions: e.data ? JSON.parse(e.data) : null,
        players: n[e.day] ?? 0,
      })),
      reports: reports.results,
    };
  },

  /** Équipe : écrire ou remplacer l'examen d'un jour (pas encore commencé par quelqu'un). */
  "POST admin/exam": async (ctx, user, request) => {
    requireEditor(user);
    const b = await body(request);
    const app = appOf(b.app);
    const day = String(b.day ?? "");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || day < dayKey())
      throw new HttpError(400, "Choisis aujourd’hui ou un jour à venir.");
    if (await attemptsCount(ctx.env.DB, day, app))
      throw new HttpError(
        409,
        "Des joueurs ont déjà commencé cet examen : on ne peut plus le changer (annule plutôt une question).",
      );
    const questions = cleanTeamExam(b.questions);
    await ctx.env.DB.prepare(
      `INSERT INTO exams (day, app, status, data, source, created_at) VALUES (?, ?, 'ready', ?, 'equipe', ?)
       ON CONFLICT(day, app) DO UPDATE SET status='ready', data=excluded.data, source='equipe', error=NULL, created_at=excluded.created_at`,
    )
      .bind(day, app, JSON.stringify(questions), Date.now())
      .run();
    return { ok: true };
  },

  /** Équipe : rendre un jour à l'IA (supprime l'examen ; l'IA le refait) ou le régénérer. */
  "POST admin/auto": async (ctx, user, request) => {
    requireEditor(user);
    const b = await body(request);
    const app = appOf(b.app);
    const day = String(b.day ?? "");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || day < dayKey())
      throw new HttpError(400, "Choisis aujourd’hui ou un jour à venir.");
    if (await attemptsCount(ctx.env.DB, day, app))
      throw new HttpError(409, "Des joueurs ont déjà commencé cet examen.");
    await ctx.env.DB.prepare(`DELETE FROM exams WHERE day=? AND app=?`)
      .bind(day, app)
      .run();
    await prepareAhead(ctx, day, app);
    return { ok: true };
  },

  /** Équipe : annuler une question (points retirés à tous pour cette question). */
  "POST admin/cancel": async (ctx, user, request) => {
    requireEditor(user);
    const b = await body(request);
    const app = appOf(b.app);
    const day = String(b.day ?? "");
    const idx = Number(b.index);
    const db = ctx.env.DB;
    const row = await db
      .prepare(`SELECT data FROM exams WHERE day=? AND app=?`)
      .bind(day, app)
      .first();
    if (!row?.data) throw new HttpError(404, "Examen introuvable.");
    const questions = JSON.parse(row.data);
    if (!questions[idx]) throw new HttpError(400, "Question inconnue.");
    if (questions[idx].canceled) return { ok: true };
    questions[idx].canceled = true;
    const atts = await db
      .prepare(`SELECT uid, answers FROM attempts WHERE day=? AND app=?`)
      .bind(day, app)
      .all();
    const stmts = [
      db
        .prepare(`UPDATE exams SET data=? WHERE day=? AND app=?`)
        .bind(JSON.stringify(questions), day, app),
    ];
    for (const a of atts.results) {
      const answers = JSON.parse(a.answers || "[]");
      if (answers[idx])
        answers[idx] = { ...answers[idx], ok: false, p: 0, canceled: true };
      const correct = answers.filter((x) => x?.ok).length;
      const score = answers.reduce((t, x) => t + (x?.p ?? 0), 0);
      stmts.push(
        db
          .prepare(
            `UPDATE attempts SET answers=?, correct=?, score=? WHERE day=? AND app=? AND uid=?`,
          )
          .bind(JSON.stringify(answers), correct, score, day, app, a.uid),
      );
    }
    // Places déjà gravées pour ce jour : on les refera.
    stmts.push(db.prepare(`DELETE FROM awards WHERE day=?`).bind(day));
    stmts.push(
      db
        .prepare(`UPDATE meta SET v=? WHERE k='awarded_through' AND v >= ?`)
        .bind(addDays(day, -1), day),
    );
    await db.batch(stmts);
    for (const scope of [app, "all"])
      ctx.waitUntil(
        caches.default.delete(
          new Request(`https://cache.rhetor/rank/${scope}/${day}/${day}`),
        ),
      );
    return { ok: true, players: atts.results.length };
  },

  /** Mes distinctions : 1res places, podiums, top 10, titres, historique. */
  "GET profile": async (ctx, user) => {
    const db = ctx.env.DB;
    await finalizeDays(ctx);
    const aw = await db
      .prepare(
        `SELECT scope, SUM(rank=1) AS firsts, SUM(rank<=3) AS top3, SUM(rank<=10) AS top10, MIN(rank) AS best
           FROM awards WHERE uid=? GROUP BY scope`,
      )
      .bind(user.uid)
      .all();
    const byScope = Object.fromEntries(
      SCOPES.map((s) => [s, { firsts: 0, top3: 0, top10: 0, best: null }]),
    );
    for (const r of aw.results)
      byScope[r.scope] = {
        firsts: r.firsts,
        top3: r.top3,
        top10: r.top10,
        best: r.best,
      };
    const hist = await db
      .prepare(
        `SELECT a.day, a.app, a.score, a.correct, w.rank
           FROM attempts a LEFT JOIN awards w ON w.day = a.day AND w.scope = a.app AND w.uid = a.uid
          WHERE a.uid=? AND a.submitted_at IS NOT NULL ORDER BY a.day DESC LIMIT 60`,
      )
      .bind(user.uid)
      .all();
    const totals = await db
      .prepare(
        `SELECT COUNT(*) AS played, COUNT(DISTINCT day) AS days, COALESCE(SUM(score),0) AS points,
                COALESCE(AVG(correct),0) AS avgCorrect
           FROM attempts WHERE uid=? AND submitted_at IS NOT NULL`,
      )
      .bind(user.uid)
      .first();
    // Série : jours consécutifs avec au moins un examen (aujourd'hui ou hier compris).
    const days = [...new Set(hist.results.map((h) => h.day))];
    let streak = 0;
    let cursor = dayKey();
    if (days[0] !== cursor) cursor = addDays(cursor, -1);
    for (const d of days) {
      if (d !== cursor) break;
      streak += 1;
      cursor = addDays(cursor, -1);
    }
    const all = byScope.all;
    const sum = (k) => APPS.reduce((t, a) => t + (byScope[a][k] ?? 0), 0);
    const combined = {
      firsts: sum("firsts") + all.firsts,
      top3: sum("top3") + all.top3,
      top10: sum("top10") + all.top10,
    };
    return {
      player: (await playerOf(db, user.uid)) ?? null,
      scopes: byScope,
      totals: {
        ...totals,
        avgCorrect: Math.round((totals?.avgCorrect ?? 0) * 10) / 10,
        streak,
      },
      titles: titlesOf(combined, totals?.played ?? 0, streak),
      history: hist.results,
    };
  },
};

export async function onRequest(ctx) {
  const { request, params } = ctx;
  if (request.method === "OPTIONS")
    return new Response(null, { status: 204, headers: corsHeaders(request) });
  try {
    if (!ctx.env.DB)
      throw new HttpError(
        503,
        "Le concours n’est pas encore installé (base D1).",
      );
    const path = Array.isArray(params.path)
      ? params.path.join("/")
      : String(params.path ?? "");
    const handler = routes[`${request.method} ${path}`];
    if (
      !handler &&
      path !== "push/key" &&
      path !== "push/tick" &&
      path !== "push/next" &&
      !path.startsWith("ai/")
    )
      throw new HttpError(404, "Introuvable.");
    await ensureSchema(ctx.env.DB);
    if (path === "push/key")
      return json(request, { key: (await vapidKeys(ctx.env.DB)).pub });
    if (path === "push/tick")
      return json(request, { sent: await pushTick(ctx.env) });
    if (path === "push/next")
      return json(
        request,
        await pushNext(ctx, new URL(request.url).searchParams),
      );
    ctx.waitUntil(maybeTick(ctx).catch(() => undefined));
    // Une erreur peut arriver avant la connexion : le signalement reste possible.
    const user =
      path === "errors/report"
        ? await authenticate(request).catch(() => null)
        : await authenticate(request);
    // ai/v1[/k/<type>/<coût>]/chat/completions : le type et le coût servent au quota du jour.
    const chat = /^ai\/v1(?:\/k\/(\w+)\/(\d+))?\/chat\/completions$/.exec(path);
    if (chat && request.method === "POST")
      return await aiChat(
        ctx,
        user,
        request,
        chat[1] ?? "bg",
        Number(chat[2] ?? 1),
      );
    const gem = /^ai\/gemini\/([\w.-]+)$/.exec(path);
    if (gem && request.method === "POST") {
      const qs = new URL(request.url).searchParams;
      return await aiGemini(
        ctx,
        user,
        request,
        gem[1],
        qs.get("k") ?? "video",
        Number(qs.get("c") ?? 1),
      );
    }
    if (!handler) throw new HttpError(404, "Introuvable.");
    return json(request, await handler(ctx, user, request));
  } catch (e) {
    if (e instanceof HttpError)
      return json(request, { error: e.message, ...(e.extra ?? {}) }, e.status);
    console.error("contest", e?.message ?? e);
    return json(
      request,
      { error: "Erreur du serveur. Réessaie dans un instant." },
      500,
    );
  }
}
