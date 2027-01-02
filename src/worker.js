import { connect } from 'cloudflare:sockets';
import html from './index.html';
import css from './app.css.txt';
import js from './app.js.txt';
import sw from './sw.js.txt';
import manifest from './manifest.txt';
import i180 from './i180.bin';
import i192 from './i192.bin';
import i512 from './i512.bin';

const FILES = {
  '/': [html, 'text/html; charset=utf-8'], '/app.css': [css, 'text/css; charset=utf-8'], '/app.js': [js, 'text/javascript; charset=utf-8'],
  '/sw.js': [sw, 'text/javascript; charset=utf-8'], '/manifest.webmanifest': [manifest, 'application/manifest+json; charset=utf-8'],
  '/icon-180.png': [i180, 'image/png'], '/icon-192.png': [i192, 'image/png'], '/icon-512.png': [i512, 'image/png']
};
const SAFE = {
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; manifest-src 'self'; worker-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  'Strict-Transport-Security': 'max-age=31536000', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-cache'
};
const CAS = 'https://cas.univ-lyon1.fr/cas/login';
const TOMUSS = 'https://tomuss.univ-lyon1.fr';
const MOODLE = 'https://moodle.univ-lyon1.fr';
const MASCOL = 'https://mascol.univ-lyon1.fr';
const UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 MaDoua/2.0';
const enc = new TextEncoder(), dec = new TextDecoder();

class Fail extends Error {
  constructor(status, message, code) { super(message); this.status = status; this.code = code || 'error'; }
}
const allowed = u => u.protocol === 'https:' && !u.port && !u.username && !u.password && u.hostname.endsWith('.univ-lyon1.fr');

// ---------- Session chiffrée, gardée dans un cookie illisible par la page ----------
const b64 = b => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const aes = env => crypto.subtle.importKey('raw', unb64(env.SEAL), 'AES-GCM', false, ['encrypt', 'decrypt']);
async function seal(env, kind, data) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const c = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(kind) }, await aes(env), enc.encode(JSON.stringify(data))));
  return b64(iv) + '.' + b64(c);
}
// SEAL_OLD, facultatif : ancienne clé encore acceptée en lecture pendant un changement de clé.
async function unseal(env, kind, text) {
  for (const k of [env.SEAL, env.SEAL_OLD]) {
    if (!k) continue;
    try {
      const [iv, c] = text.split('.').map(unb64);
      const d = JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(kind) }, await aes({ SEAL: k }), c)));
      if (k !== env.SEAL && d && typeof d === 'object') d.t = 0;
      return d;
    } catch {}
  }
  return null;
}
const ID = '__Host-md-id', JAR = '__Host-md-jar';
const cookie = (name, value, age) => name + '=' + value + '; Path=/; Max-Age=' + age + '; HttpOnly; Secure; SameSite=Strict';
function readCookies(request) {
  const out = {};
  for (const c of (request.headers.get('Cookie') || '').split(/; */)) { const i = c.indexOf('='); if (i > 0) out[c.slice(0, i)] = c.slice(i + 1); }
  return out;
}
const MONTH = 2592000, WEEK = 6048e5;
// Un cookie par service : une page lourde n'en efface plus une autre, et chaque réponse n'écrit que ce qu'elle a changé.
const JARS = { c: ['cas.univ-lyon1.fr'], t: ['tomuss.univ-lyon1.fr'], m: ['moodle.univ-lyon1.fr', '#moodle'], s: ['mascol.univ-lyon1.fr'], o: [] };
const splitJar = jar => { const o = {}; for (const [h, v] of Object.entries(jar)) { const k = Object.keys(JARS).find(x => JARS[x].includes(h)) || 'o'; (o[k] = o[k] || {})[h] = v; } return o; };
async function openSession(request, env) {
  const c = readCookies(request), id = c[ID] && await unseal(env, 'id', c[ID]);
  if (!id || !id.u) return null;
  const g = id.g || '', jar = {};
  for (const k of Object.keys(JARS)) { const d = c[JAR + '-' + k] && await unseal(env, 'jar-' + k, c[JAR + '-' + k]); if (d && d.g === g) Object.assign(jar, d.d); }
  const before = JSON.stringify(splitJar(jar)), old = c[JAR] && !g && await unseal(env, 'jar', c[JAR]);
  if (old) for (const h of Object.keys(old)) if (h !== 't' && !jar[h]) jar[h] = old[h];
  return { u: id.u, p: id.p, g, t: id.t || 0, jar, before, legacy: !!c[JAR] };
}
async function setSession(env, s, headers) {
  // Le cookie d'identifiants n'est réécrit qu'une fois par semaine : une réponse en retard ne peut plus le remettre.
  if (Date.now() - (s.t || 0) > WEEK) headers.append('Set-Cookie', cookie(ID, await seal(env, 'id', { u: s.u, p: s.p, g: s.g, t: Date.now() }), MONTH));
  const now = splitJar(s.jar), was = JSON.parse(s.before || '{}');
  for (const k of Object.keys(JARS)) {
    if (JSON.stringify(now[k] || {}) === JSON.stringify(was[k] || {})) continue;
    const v = await seal(env, 'jar-' + k, { g: s.g, d: now[k] || {} });
    if (v.length > 3900) console.warn('cookie trop long', k, v.length);
    headers.append('Set-Cookie', v.length > 3900 ? cookie(JAR + '-' + k, '', 0) : cookie(JAR + '-' + k, v, k === 'm' ? 604800 : 86400));
  }
  if (s.legacy) headers.append('Set-Cookie', cookie(JAR, '', 0));
}
function clearSession(headers, all) { for (const n of [ID, JAR, ...Object.keys(JARS).map(k => JAR + '-' + k), ...(all ? [AIKEY, AIKEY2] : [])]) headers.append('Set-Cookie', cookie(n, '', 0)); }
// Lit un texte en vérifiant la taille au fur et à mesure, même si le serveur ne l'annonce pas.
async function readText(from, max, why) {
  const big = () => new Fail(413, why || 'Réponse trop volumineuse.');
  if (Number(from.headers.get('Content-Length')) > max) throw big();
  if (!from.body) return '';
  const r = from.body.getReader(), td = new TextDecoder(); let out = '', n = 0;
  for (;;) {
    const { done, value } = await r.read(); if (done) return out + td.decode();
    n += value.length; if (n > max) { r.cancel().catch(() => {}); throw big(); }
    out += td.decode(value, { stream: true });
  }
}

// ---------- Navigation sur les sites de Lyon 1 ----------
function keep(jar, host, res) {
  for (const line of res.headers.getSetCookie()) {
    const pair = line.split(';')[0], i = pair.indexOf('='), name = pair.slice(0, i).trim(), value = pair.slice(i + 1);
    if (i < 1 || name.includes('LOCALE')) continue;
    const age = /max-age=(-?\d+)/i.exec(line), exp = /expires=([^;]+)/i.exec(line);
    const gone = !value || value === '""' || (age ? +age[1] <= 0 : exp && Date.parse(exp[1]) < Date.now());
    jar[host] = jar[host] || {};
    if (gone) delete jar[host][name]; else jar[host][name] = value;
  }
}
async function browse(s, start, init) {
  let url = new URL(start), opt = init || {};
  const signal = AbortSignal.timeout(25000);
  for (let hop = 0; hop < 12; hop++) {
    if (url.protocol === 'http:') url.protocol = 'https:';
    if (!allowed(url)) throw new Fail(502, 'Le service redirige hors de Lyon 1.');
    const cookies = Object.entries(s.jar[url.hostname] || {}).map(c => c.join('=')).join('; ');
    const headers = { 'User-Agent': UA, 'Accept-Language': 'fr-FR,fr;q=0.9', Accept: 'text/html,application/json,*/*', ...(opt.headers || {}) };
    if (cookies) headers.Cookie = cookies;
    let res;
    try { res = await fetch(url, { method: opt.method || 'GET', body: opt.body, headers, redirect: 'manual', signal }); }
    catch { throw new Fail(504, url.hostname + ' ne répond pas.'); }
    keep(s.jar, url.hostname, res);
    const to = res.headers.get('Location');
    if (res.status >= 300 && res.status < 400 && to) {
      const next = new URL(to, url); if (res.body) res.body.cancel().catch(() => {});
      // 307 et 308 gardent la méthode et le contenu, mais jamais vers un autre serveur (le mot de passe peut être dedans).
      if (res.status !== 307 && res.status !== 308) opt = {};
      else if (opt.body && next.hostname !== url.hostname) throw new Fail(502, 'Redirection refusée par sécurité.');
      url = next; continue;
    }
    // Un document reste un flux intact, même si c'est un .html, un .json ou un .ipynb.
    const file = !/html|json/.test(res.headers.get('Content-Type') || 'html') || /^\s*attachment/i.test(res.headers.get('Content-Disposition') || '') || (res.status === 200 && url.pathname.startsWith('/pluginfile.php/'));
    let text = '';
    if (!file) { try { text = await readText(res, 8e6); } catch (e) { if (e instanceof Fail) throw e; throw new Fail(504, url.hostname + ' ne répond pas.'); } }
    return { url, status: res.status, res, text, file };
  }
  throw new Fail(502, 'Trop de redirections.');
}
const execution = r => r.url.hostname === 'cas.univ-lyon1.fr' && (/name="execution"\s+value="([^"]+)"/.exec(r.text) || [])[1];
async function authenticate(s, page) {
  const token = execution(page);
  if (!token) throw new Fail(502, 'La page de connexion Lyon 1 a changé.');
  const r = await browse(s, page.url, {
    method: 'POST',
    headers: { Origin: 'https://cas.univ-lyon1.fr', Referer: page.url.href, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ username: s.u, password: s.p, execution: token, _eventId: 'submit', geolocation: '' }).toString()
  });
  if (r.status === 401) throw new Fail(401, 'Identifiant ou mot de passe refusé par Lyon 1.', 'login');
  if (r.status === 423 || r.status === 429) throw new Fail(429, 'Lyon 1 bloque temporairement la connexion. Attends quelques minutes.', 'blocked');
  if (r.url.hostname === 'cas.univ-lyon1.fr') {
    if (/name="token"|mfa-|authn?-?webauthn|double authentification/i.test(r.text) && execution(r)) throw new Fail(409, 'Lyon 1 demande une double authentification, que l’appli ne gère pas.', 'mfa');
    if (execution(r) && /name="password"/.test(r.text)) throw new Fail(401, 'Identifiant ou mot de passe refusé par Lyon 1.', 'login');
  }
  return r;
}
async function open(s, url) {
  let r = await browse(s, url);
  if (execution(r)) r = await authenticate(s, r);
  if (r.url.hostname === 'cas.univ-lyon1.fr') throw new Fail(403, 'Lyon 1 n’autorise pas l’accès à ce service avec ton compte.');
  if (r.status >= 400) throw new Fail(502, r.url.hostname + ' a répondu avec l’erreur ' + r.status + '.');
  return r;
}

// ---------- Services ----------
async function grades(s, body) {
  const [y, m] = new Date().toLocaleDateString('sv-SE', { timeZone: 'Europe/Paris' }).split('-').map(Number);
  let sem = m >= 9 ? y + '/Automne' : m === 1 ? (y - 1) + '/Automne' : y + '/Printemps';
  if (body.sem) { if (!/^\d{4}\/[A-Za-zÀ-ÿ]{3,20}$/.test(body.sem)) throw new Fail(400, 'Semestre inconnu.'); sem = body.sem; }
  const r = await open(s, TOMUSS + '/S/' + sem);
  const m2 = /display_update\((\[.*?),\s*"Top"/.exec(r.text);
  if (m2) return { sem, raw: m2[1] };
  const t = /id=["']?t["']?[^>]*>\s*([\d.]+)/.exec(r.text);
  if (t || (r.text.length < 6000 && /patient|attend|trop (?:de|souvent|vite)|secondes?\b/i.test(r.text))) return { sem, wait: Math.min(60, Math.ceil(t ? +t[1] : 15) + 2) };
  throw new Fail(502, 'Tomuss a répondu, mais sa page n’a pas le format attendu.', 'format');
}
const inMoodle = r => r.url.hostname === 'moodle.univ-lyon1.fr' && r.text.includes('login/logout.php');
async function moodlePage(s) {
  let r = await browse(s, MOODLE + '/my/');
  if (!inMoodle(r)) {
    r = await open(s, CAS + '?service=' + encodeURIComponent(MOODLE + '/login/index.php?authCAS=CAS'));
    if (!inMoodle(r)) r = await browse(s, MOODLE + '/my/');
  }
  if (!inMoodle(r)) throw new Fail(502, 'Moodle n’a pas accepté la connexion.');
  const k = /"sesskey":"(\w+)"/.exec(r.text);
  if (!k) throw new Fail(502, 'La page Moodle n’a pas le format attendu.', 'format');
  s.jar['#moodle'] = { k: k[1] };
  return k[1];
}
async function ajax(s, key, calls) {
  const r = await browse(s, MOODLE + '/lib/ajax/service.php?sesskey=' + key, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
    body: JSON.stringify(calls.map((c, index) => ({ index, methodname: c[0], args: c[1] })))
  });
  let j; try { j = JSON.parse(r.text); } catch { throw new Fail(502, 'Réponse Moodle illisible.', 'format'); }
  if (!Array.isArray(j)) throw new Fail(502, 'Moodle a refusé la demande.');
  if (j.some(x => x && x.error && /login|sesskey/i.test((x.exception && x.exception.errorcode) || ''))) throw new Fail(502, 'La session Moodle a expiré.');
  return calls.map((_, i) => j[i] && !j[i].error ? j[i].data : null);
}
// Réutilise la clé de session Moodle connue ; la page n'est relue que si Moodle la refuse.
async function moodleAsk(s, calls) {
  const k = (s.jar['#moodle'] || {}).k;
  if (k) { try { return await ajax(s, k, calls); } catch (e) { if (!(e instanceof Fail) || e.status === 504) throw e; } }
  return ajax(s, await moodlePage(s), calls);
}
async function moodle(s) {
  const from = Math.floor(Date.now() / 1000) - 30 * 86400, STEP = 50;
  const due = after => ['core_calendar_get_action_events_by_timesort', { limitnum: STEP, timesortfrom: from, ...(after ? { aftereventid: after } : {}) }];
  const [c, e] = await moodleAsk(s, [['core_course_get_enrolled_courses_by_timeline_classification', { offset: 0, limit: 0, classification: 'all', sort: 'fullname' }], due(0)]);
  if (!c || !Array.isArray(c.courses)) throw new Fail(502, 'Moodle ne donne pas la liste des cours.');
  const all = [...((e && e.events) || [])]; let full = !!e, last = all.length;
  for (let i = 0; i < 4 && last === STEP; i++) {
    const [n] = await moodleAsk(s, [due(all[all.length - 1].id)]); if (!n) { full = false; break; }
    last = n.events.length; all.push(...n.events);
  }
  return {
    due: full && last < STEP,
    courses: c.courses.map(x => ({ id: x.id, name: x.fullname, cat: x.coursecategory || '', progress: x.hasprogress ? x.progress : null, fav: !!x.isfavourite, end: x.enddate || 0 })),
    events: [...new Map(all.map(x => [x.id, x])).values()].map(x => ({ name: x.activityname || x.name, course: x.course ? x.course.fullname : '', at: x.timesort * 1000, url: x.url }))
  };
}
const number = v => { const n = Number(v); if (!Number.isInteger(n) || n < 1) throw new Fail(400, 'Demande invalide.'); return n; };
async function course(s, body) {
  const id = number(body.id);
  const [state] = await moodleAsk(s, [['core_courseformat_get_state', { courseid: id }]]);
  if (!state) throw new Fail(502, 'Ce cours ne peut pas être affiché ici.');
  let d; try { d = typeof state === 'string' ? JSON.parse(state) : state; } catch { throw new Fail(502, 'Le sommaire de ce cours est illisible.', 'format'); }
  const by = {};
  for (const c of d.cm || []) by[c.id] = { id: +c.id, name: c.name, url: c.url || '', kind: (/\/mod\/(\w+)\//.exec(c.url || '') || [])[1] || c.module || '' };
  return { sections: (d.section || []).map(x => ({ title: x.title || '', items: (x.cmlist || []).map(i => by[i]).filter(Boolean) })) };
}
// Ouvre une adresse Moodle, en se reconnectant si la session a expiré.
async function moodleGet(s, url) {
  let r = await browse(s, url);
  if (r.text && !inMoodle(r)) { await moodlePage(s); r = await browse(s, url); }
  return r;
}
// Pages d'activité consultables. Aucune action (dépôt, tentative, réponse) n'est possible par ici.
const ACTIVITY = /^\/mod\/(?:(?:assign|attendance|book|checklist|choice|choicegroup|data|feedback|folder|forum|glossary|h5pactivity|hvp|journal|lesson|organizer|page|questionnaire|quiz|scheduler|survey|url|wiki|workshop)\/view\.php\?id=\d+(?:&chapterid=\d+)?|forum\/discuss\.php\?d=\d+)$/;
async function activity(s, body) {
  const path = String(body.path || '');
  if (!ACTIVITY.test(path)) throw new Fail(400, 'Cette page s’ouvre seulement sur le site Moodle.');
  const r = await moodleGet(s, MOODLE + path + (path.startsWith('/mod/url/') ? '&forceview=1' : ''));
  if (!inMoodle(r) || r.status >= 400 || !r.url.pathname.startsWith('/mod/')) throw new Fail(502, 'Cette page s’ouvre seulement sur le site Moodle.');
  const at = r.text.indexOf('id="region-main"'), html = at < 0 ? r.text : r.text.slice(r.text.lastIndexOf('<', at));
  return { html: html.replace(/<(script|style|svg|noscript)\b[\s\S]*?<\/\1>/gi, '').slice(0, 600000) };
}
function fileName(r) {
  const cd = r.res.headers.get('Content-Disposition') || '', type = (r.res.headers.get('Content-Type') || '').split(';')[0];
  let n = (/filename\*=(?:UTF-8'')?"?([^";]+)/i.exec(cd) || /filename="?([^";]+)/i.exec(cd) || [])[1] || r.url.pathname.split('/').pop() || 'document';
  try { n = decodeURIComponent(n); } catch {}
  return /\.\w{1,5}$/.test(n) || !/pdf/i.test(type) ? n : n + '.pdf';
}
function sendFile(r) {
  if (r.status !== 200 || !r.file) throw new Fail(502, 'Ce document ne peut pas être ouvert ici.');
  return new Response(r.res.body, { headers: { 'Content-Type': 'application/octet-stream', 'X-Type': (r.res.headers.get('Content-Type') || '').split(';')[0], 'X-Name': encodeURIComponent(fileName(r)) } });
}
async function moodleDoc(s, body) {
  const path = String(body.path || ''), url = path.startsWith('/pluginfile.php/') ? new URL(MOODLE + path) : null;
  if (!url || url.origin !== MOODLE || !url.pathname.startsWith('/pluginfile.php/')) throw new Fail(400, 'Document inconnu.');
  return sendFile(await moodleGet(s, url.href));
}
async function moodleFile(s, body) {
  const url = MOODLE + '/mod/resource/view.php?redirect=1&id=' + number(body.id);
  let r = await browse(s, url);
  if (r.url.hostname === 'cas.univ-lyon1.fr' || r.url.pathname.startsWith('/login') || r.url.pathname.startsWith('/enrol')) { await moodlePage(s); r = await browse(s, url); }
  if (r.text) {
    const link = /(?:https:\/\/moodle\.univ-lyon1\.fr)?\/pluginfile\.php\/[^"'<>\s]+/.exec(r.text);
    if (!link) throw new Fail(502, 'Ce document ne peut pas être ouvert ici.');
    r = await browse(s, new URL(link[0].replace(/&amp;/g, '&'), MOODLE).href);
  }
  return sendFile(r);
}
// Mots d'action entiers dans l'adresse : « /validations » se consulte, « /valider » est refusé.
const DOES = /^(logout|deconnexion|deconnecter|supprimer|suppression|delete|remove|valider|validate|annuler|cancel|confirmer|confirm|submit|soumettre|save|enregistrer|modifier|edit|update|ajouter|add|create|creer|payer|inscrire|desinscrire|envoyer|send)$/;
const acts = p => p.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase().split(/[^a-z]+/).some(w => DOES.test(w));
// Retire des blocs même imbriqués les uns dans les autres.
function cutOut(html, names) {
  let rest = '', taken = '', depth = 0, at = 0, from = 0;
  for (const m of html.matchAll(new RegExp('<(/?)(?:' + names + ')\\b[^>]*>', 'gi'))) {
    if (!m[1]) { if (depth++ === 0) { rest += html.slice(at, m.index); from = m.index; } }
    else if (depth && --depth === 0) { at = m.index + m[0].length; taken += html.slice(from, at); }
  }
  return { rest: rest + html.slice(depth ? from : at), taken };
}
async function mascol(s, body) {
  const path = String(body.path || '/etu');
  if (!/^\/[\w\/.~%-]*(\?[\w=&%.+~:;,\/-]*)?$/.test(path) || path.startsWith('//') || path.includes('..') || acts(path)) throw new Fail(400, 'Cette page s’ouvre seulement sur le site Mascol.');
  const r = await open(s, MASCOL + path);
  if (r.url.origin !== MASCOL) throw new Fail(502, 'Cette page s’ouvre seulement sur le site Mascol.');
  if (r.file) return sendFile(r);
  const page = r.text.replace(/<(script|style|svg|noscript)\b[\s\S]*?<\/\1>/gi, ''), main = /<main[\s\S]*<\/main>/i.exec(page), all = main || /<body[\s\S]*<\/body>/i.exec(page);
  const html = cutOut(all ? all[0] : page, 'nav|aside').rest.replace(main ? /$^/ : /<footer\b[\s\S]*?<\/footer>/gi, '');
  return { path: r.url.pathname + r.url.search, html: html.slice(0, 400000), menu: cutOut(page, 'nav|aside').taken.slice(0, 100000) };
}

// ---------- Mails : IMAP en lecture seule (EXAMINE et BODY.PEEK ne modifient rien) ----------
function lat(b) { let o = ''; for (let i = 0; i < b.length; i += 8192) o += String.fromCharCode.apply(null, b.subarray(i, i + 8192)); return o; }
const MAILHOSTS = ['accesbv.univ-lyon1.fr'];
class Imap {
  constructor(host) {
    this.s = connect({ hostname: host, port: 993 }, { secureTransport: 'on', allowHalfOpen: false });
    this.s.closed.catch(() => {});
    this.r = this.s.readable.getReader(); this.w = this.s.writable.getWriter();
    this.b = new Uint8Array(0); this.n = 0;
    this.ms = 7000;
  }
  async bye() { try { await Promise.race([this.send('LOGOUT'), new Promise(r => setTimeout(r, 800))]); } catch {} this.end(); }
  end() { try { this.s.close().catch(() => {}); } catch {} }
  async more() {
    let t;
    const late = new Promise((_, no) => { t = setTimeout(() => no(new Fail(504, 'délai dépassé')), this.ms); });
    const { value, done } = await Promise.race([this.r.read(), late]).finally(() => clearTimeout(t));
    if (done) throw new Fail(504, 'connexion coupée');
    const n = new Uint8Array(this.b.length + value.length); n.set(this.b); n.set(value, this.b.length); this.b = n;
  }
  async line() {
    let i, from = 0;
    while ((i = this.b.indexOf(10, from)) < 0) { from = this.b.length; await this.more(); }
    const l = lat(this.b.subarray(0, i)).replace(/\r$/, ''); this.b = this.b.subarray(i + 1); return l;
  }
  async take(n) { while (this.b.length < n) await this.more(); const x = this.b.subarray(0, n); this.b = this.b.subarray(n); return x; }
  async reply() {
    const out = [];
    for (;;) {
      const l = await this.line(), m = /\{(\d+)\}$/.exec(l);
      if (!m) { out.push(l); return out; }
      out.push(l.slice(0, m.index), lat(await this.take(+m[1])));
    }
  }
  async login(u, p) {
    const caps = (await this.cmd('CAPABILITY')).map(x => x.join(' ')).join(' '), n = v => enc.encode(v).length;
    if (/LITERAL\+/i.test(caps)) return this.cmd('LOGIN {' + n(u) + '+}\r\n' + u + ' {' + n(p) + '+}\r\n' + p);
    const tag = 'a' + ++this.n + ' ', put = v => this.w.write(enc.encode(v)), no = l => { const e = new Fail(502, 'connexion refusée'); e.no = true; return e; };
    const ready = async () => { const l = await this.line(); if (!l.startsWith('+')) throw no(l); };
    await put(tag + 'LOGIN {' + n(u) + '}\r\n'); await ready(); await put(u + ' {' + n(p) + '}\r\n'); await ready(); await put(p + '\r\n');
    for (;;) { const r = await this.reply(); if (r[0].startsWith(tag)) { if (!r[0].startsWith(tag + 'OK')) throw no(r[0]); return; } }
  }
  send(c) { this.n++; return this.w.write(enc.encode('a' + this.n + ' ' + c + '\r\n')); }
  async cmd(c, soft) {
    await this.send(c); const all = [], tag = 'a' + this.n + ' ';
    for (;;) {
      const r = await this.reply();
      if (r[0].startsWith(tag)) { if (!r[0].startsWith(tag + 'OK')) { if (soft && all.length) { all.cut = true; return all; } const e = new Fail(502, 'Le serveur de mails a refusé la demande (' + r[0].slice(tag.length, tag.length + 90) + ').'); e.no = true; throw e; } return all; }
      all.push(r);
    }
  }
}
function tree(parts) {
  const root = [], stack = [root]; const put = v => stack[stack.length - 1].push(v);
  parts.forEach((p, k) => {
    if (k % 2) return put(p);
    for (let i = 0; i < p.length;) {
      const c = p[i];
      if (c === ' ') i++;
      else if (c === '(') { const a = []; put(a); stack.push(a); i++; }
      else if (c === ')') { if (stack.length > 1) stack.pop(); i++; }
      else if (c === '"') { let v = ''; i++; while (i < p.length && p[i] !== '"') { if (p[i] === '\\' && i + 1 < p.length) i++; v += p[i++]; } i++; put(v); }
      else { let j = i; while (j < p.length && !' ()"'.includes(p[j])) j++; const v = p.slice(i, j); put(v === 'NIL' ? null : v); i = j; }
    }
  });
  return root;
}
const fields = r => { const l = tree(r)[3] || [], o = {}; for (let i = 0; i + 1 < l.length; i += 2) o[String(l[i]).toUpperCase()] = l[i + 1]; return o; };
async function mailbox(s, work) {
  const begin = Date.now();
  let last;
  for (const host of MAILHOSTS) {
    let im, step = 'connexion';
    try {
      im = new Imap(host); await im.line();
      step = 'identification'; im.ms = 20000;
      try { await im.login(s.u, s.p); }
      catch (e) { if (e.no) throw new Fail(403, 'Le serveur de mails refuse ton identifiant ou ton mot de passe.', 'mail'); throw e; }
      step = 'lecture'; im.ms = 12000;
      return await work(im);
    } catch (e) {
      if (im) im.end();
      if (e instanceof Fail && e.status !== 504) throw e;
      const why = String((e && e.message) || e).slice(0, 80);
      console.error('mails', step, host, why);
      last = new Fail(504, 'Le serveur de mails ne répond pas (étape : ' + step + ', ' + why + ').');
      if (Date.now() - begin > 22000) break;
    }
  }
  throw last;
}
const PAGE = 100;
const mails = (s, from) => mailbox(s, async im => {
  const st = await im.cmd('STATUS INBOX (MESSAGES UNSEEN)');
  const line = st.map(x => x.join('')).join(' '), unseen = +(/UNSEEN (\d+)/.exec(line) || [0, 0])[1];
  let total = +(/MESSAGES (\d+)/.exec(line) || [0, 0])[1], partial = false;
  const list = [], begin = Date.now();
  if (total) {
    const ex = /\* (\d+) EXISTS/.exec((await im.cmd('EXAMINE INBOX')).map(x => x.join('')).join('\n'));
    if (ex) total = +ex[1];
    // Par paquets de 10, du plus récent au plus ancien : un paquet lent ou abîmé ne fait pas perdre les autres.
    const high = total - from, low = Math.max(1, high - PAGE + 1);
    for (let hi = high; hi >= low; hi -= 10) {
      if (Date.now() - begin > 25000) { partial = true; break; }
      let rows;
      try { rows = await im.cmd('FETCH ' + Math.max(low, hi - 9) + ':' + hi + ' (UID FLAGS INTERNALDATE ENVELOPE)', true); }
      catch (e) { partial = true; if (e.no) continue; if (!list.length) throw e; break; }
      if (rows.cut) partial = true;
      list.push(...rows.filter(r => /^\* \d+ FETCH/.test(r[0])).map(r => {
        try {
          const f = fields(r); if (!f.UID || !f.ENVELOPE) return null;
          const who = (f.ENVELOPE[2] || [])[0] || [];
          return { uid: +f.UID, seen: (f.FLAGS || []).includes('\\Seen'), date: f.INTERNALDATE, sent: String(f.ENVELOPE[0] || ''), subject: String(f.ENVELOPE[1] || ''), name: String(who[0] || ''), mail: who[2] ? who[2] + '@' + who[3] : '' };
        } catch { partial = true; return null; }
      }).filter(Boolean).reverse());
    }
  }
  await im.bye(); return { unseen, total, partial, list };
});
function parts(node, path, out) {
  if (Array.isArray(node[0])) { node.filter(Array.isArray).every((c, i) => { if (!(Array.isArray(c[0]) || (typeof c[0] === 'string' && typeof c[1] === 'string' && c.length >= 7))) return false; parts(c, path ? path + '.' + (i + 1) : String(i + 1), out); return true; }); return out; }
  // Noms de fichiers découpés en plusieurs morceaux (RFC 2231).
  const pairs = a => {
    const o = {}, seg = {};
    for (let i = 0; Array.isArray(a) && i + 1 < a.length; i += 2) { const k = String(a[i]).toLowerCase(), v = String(a[i + 1] === null ? '' : a[i + 1]), m = /^([^*]+)\*(\d+)?(\*)?$/.exec(k); if (m) (seg[m[1]] = seg[m[1]] || []).push([+(m[2] || 0), v, m[2] === undefined || !!m[3]]); else o[k] = v; }
    for (const k of Object.keys(seg)) {
      let cs = 'utf-8', b = '';
      seg[k].sort((x, y) => x[0] - y[0]).forEach(([, v, pct], i) => { const q = !i && pct && /^([^']*)'[^']*'([\s\S]*)$/.exec(v); if (q) { cs = q[1] || cs; v = q[2]; } b += pct ? v.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))) : v; });
      try { o[k] = lat(enc.encode(new TextDecoder(cs).decode(Uint8Array.from(b, x => x.charCodeAt(0) & 255)))); } catch { o[k] = b; }
    }
    return o;
  };
  const disp = node.slice(7).find(x => Array.isArray(x) && /^(attachment|inline)$/i.test(x[0]));
  const p = pairs(node[2]), d = disp ? pairs(disp[1]) : {};
  out.push({ part: path || '1', type: (node[0] + '/' + node[1]).toLowerCase(), charset: p.charset || 'utf-8', enc: String(node[5] || '7bit').toLowerCase(), size: +node[6] || 0, name: d.filename || p.name || (/^message$/i.test(node[0]) ? 'Message joint.eml' : ''), attached: !!disp && /^attachment$/i.test(disp[0]) });
  return out;
}
const mail = (s, body) => mailbox(s, async im => {
  const uid = number(body.uid);
  await im.cmd('EXAMINE INBOX');
  const r = (await im.cmd('UID FETCH ' + uid + ' (UID BODYSTRUCTURE)')).find(x => /FETCH/.test(x[0]));
  if (!r) throw new Fail(404, 'Ce mail n’est plus dans la boîte de réception.');
  const all = parts(fields(r).BODYSTRUCTURE, '', []);
  const text = all.find(p => p.type === 'text/html' && !p.attached) || all.find(p => p.type === 'text/plain' && !p.attached);
  let raw = '';
  if (text) {
    const b = (await im.cmd('UID FETCH ' + uid + ' (UID BODY.PEEK[' + text.part + ']<0.400000>)')).find(x => /FETCH/.test(x[0]));
    if (b) raw = b.length > 1 ? b[1] : (Object.entries(fields(b)).find(f => f[0].startsWith('BODY['))||[])[1] || '';
  }
  await im.bye();
  return { text: text ? { ...text, raw } : null, files: all.filter(p => p !== text && (p.attached || (p.name && !p.type.startsWith('text/')))) };
});
const mailFile = (s, body) => mailbox(s, async im => {
  const uid = number(body.uid), part = String(body.part);
  if (!/^\d+(\.\d+){0,8}$/.test(part)) throw new Fail(400, 'Pièce jointe inconnue.');
  await im.cmd('EXAMINE INBOX');
  await im.send('UID FETCH ' + uid + ' (BODY.PEEK[' + part + '])');
  let l, m; do { l = await im.line(); if (/^a\d+ /.test(l)) throw new Fail(404, 'Pièce jointe introuvable.'); m = /\{(\d+)\}$/.exec(l); } while (!m);
  let left = +m[1];
  if (left > 3e7) throw new Fail(413, 'Cette pièce jointe est trop lourde pour l’appli.');
  return new Response(new ReadableStream({
    async pull(c) {
      try {
        if (!im.b.length && left) await im.more();
        const x = im.b.subarray(0, left); im.b = im.b.subarray(x.length); left -= x.length;
        if (x.length) c.enqueue(x);
        if (!left) { c.close(); im.end(); }
      } catch (e) { im.end(); c.error(e); }
    }, cancel() { im.end(); }
  }), { headers: { 'Content-Type': 'application/octet-stream' } });
});

// ---------- Mails par EWS (service web officiel d'Exchange), en lecture seule ----------
function md4(m) {
  const n = m.length, w = new Uint8Array((((n + 8) >> 6) + 1) * 64), v = new DataView(w.buffer); w.set(m); w[n] = 128; v.setUint32(w.length - 8, n * 8, true);
  const order = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15], [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]];
  const turn = [[3, 7, 11, 19], [3, 5, 9, 13], [3, 9, 11, 15]], plus = [0, 0x5a827999, 0x6ed9eba1];
  const h = [0x67452301, 0xefcdab89 | 0, 0x98badcfe | 0, 0x10325476];
  for (let o = 0; o < w.length; o += 64) {
    let [a, b, c, d] = h;
    for (let r = 0; r < 3; r++) for (let i = 0; i < 16; i++) {
      const f = r === 0 ? (b & c) | (~b & d) : r === 1 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
      const x = (a + f + v.getInt32(o + order[r][i] * 4, true) + plus[r]) | 0, s = turn[r][i % 4];
      a = d; d = c; c = b; b = (x << s) | (x >>> (32 - s));
    }
    [a, b, c, d].forEach((x, i) => { h[i] = (h[i] + x) | 0; });
  }
  const out = new Uint8Array(16), y = new DataView(out.buffer); h.forEach((x, i) => y.setInt32(i * 4, x, true)); return out;
}
const join = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const wide = s => { const o = new Uint8Array(s.length * 2), v = new DataView(o.buffer); for (let i = 0; i < s.length; i++) v.setUint16(i * 2, s.charCodeAt(i), true); return o; };
const md5 = async x => new Uint8Array(await crypto.subtle.digest('MD5', x));
async function hmac5(key, msg) { const k = new Uint8Array(64); k.set(key); return md5(join(k.map(x => x ^ 0x5c), await md5(join(k.map(x => x ^ 0x36), msg)))); }
const ntowf = (u, p, dom) => hmac5(md4(wide(p)), wide(u.toUpperCase() + dom));
const plain64 = x => btoa(lat(x));
const HELLO = plain64(join(enc.encode('NTLMSSP\0'), new Uint8Array([1, 0, 0, 0, 5, 0x82, 0x88, 0xa0]), new Uint8Array(16)));
async function ntlm(challenge, u, p) {
  const c = Uint8Array.from(atob(challenge), x => x.charCodeAt(0)), v = new DataView(c.buffer);
  const info = c.slice(v.getUint32(44, true), v.getUint32(44, true) + v.getUint16(40, true)), iv = new DataView(info.buffer);
  let dom = '', time = null;
  for (let i = 0; i + 4 <= info.length;) { const id = iv.getUint16(i, true), n = iv.getUint16(i + 2, true), x = info.slice(i + 4, i + 4 + n); if (!id) break; if (id === 2) dom = new TextDecoder('utf-16le').decode(x); if (id === 7) time = x; i += 4 + n; }
  const stamp = time || (() => { const o = new Uint8Array(8); new DataView(o.buffer).setBigUint64(0, (BigInt(Date.now()) + 11644473600000n) * 10000n, true); return o; })();
  const key = await ntowf(u, p, dom), server = c.slice(24, 32), mine = crypto.getRandomValues(new Uint8Array(8));
  const blob = join(new Uint8Array([1, 1, 0, 0, 0, 0, 0, 0]), stamp, mine, new Uint8Array(4), info, new Uint8Array(4));
  const nt = join(await hmac5(key, join(server, blob)), blob);
  const lm = time ? new Uint8Array(24) : join(await hmac5(key, join(server, mine)), mine);
  const body = [lm, nt, wide(dom), wide(u), wide('MADOUA'), new Uint8Array(0)], head = new Uint8Array(64), hv = new DataView(head.buffer);
  head.set(enc.encode('NTLMSSP\0')); hv.setUint32(8, 3, true);
  let at = 64; body.forEach((x, i) => { hv.setUint16(12 + i * 8, x.length, true); hv.setUint16(14 + i * 8, x.length, true); hv.setUint32(16 + i * 8, at, true); at += x.length; });
  hv.setUint32(60, (v.getUint32(20, true) & 0xa0888205) >>> 0, true);
  return plain64(join(head, ...body));
}
const EWSHOST = 'mail.univ-lyon1.fr';
class Ews {
  constructor(s) {
    this.u = s.u; this.p = s.p; this.b = new Uint8Array(0); this.ms = 12000; this.max = 12e6;
    this.s = connect({ hostname: EWSHOST, port: 443 }, { secureTransport: 'on', allowHalfOpen: false });
    this.s.closed.catch(() => {}); this.r = this.s.readable.getReader(); this.w = this.s.writable.getWriter();
  }
  end() { try { this.s.close().catch(() => {}); } catch {} }
  async chunk() {
    let t; const late = new Promise((_, no) => { t = setTimeout(() => no(new Fail(504, 'délai dépassé')), this.ms); });
    const { value, done } = await Promise.race([this.r.read(), late]).finally(() => clearTimeout(t));
    if (done) throw new Fail(504, 'connexion coupée'); return value;
  }
  async line() { let i; while ((i = this.b.indexOf(10)) < 0) this.b = join(this.b, await this.chunk()); const l = lat(this.b.subarray(0, i)).replace(/\r$/, ''); this.b = this.b.subarray(i + 1); return l; }
  async take(n, out) { while (n > 0) { if (!this.b.length) this.b = await this.chunk(); const x = this.b.subarray(0, n); this.b = this.b.subarray(x.length); n -= x.length; if (out) this.push(out, x); } }
  push(out, x) { this.got += x.length; if (this.got > this.max) throw new Fail(413, 'contenu trop lourd pour l’appli'); out.push(x); }
  async post(auth, xml) {
    const body = enc.encode(xml);
    await this.w.write(join(enc.encode('POST /EWS/Exchange.asmx HTTP/1.1\r\nHost: ' + EWSHOST + '\r\nUser-Agent: MaDoua/2.0\r\nAccept: text/xml\r\nContent-Type: text/xml; charset=utf-8\r\nConnection: Keep-Alive\r\n' + (auth ? 'Authorization: NTLM ' + auth + '\r\n' : '') + 'Content-Length: ' + body.length + '\r\n\r\n'), body));
    let status, h; this.got = 0;
    do { status = +(/^HTTP\/1\.\d (\d+)/.exec(await this.line()) || [])[1]; h = []; for (let l; (l = await this.line());) h.push(l); } while (status === 100);
    const get = n => (h.find(l => l.toLowerCase().startsWith(n + ':')) || '').slice(n.length + 1).trim(), out = [];
    if (/chunked/i.test(get('transfer-encoding'))) {
      for (;;) { const l = await this.line(), n = /^\s*[0-9a-f]+/i.test(l) ? parseInt(l, 16) : NaN; if (Number.isNaN(n)) throw new Fail(502, 'réponse mal découpée'); if (!n) break; await this.take(n, out); await this.line(); }
      while (await this.line());
    } else if (get('content-length')) await this.take(+get('content-length') || 0, out);
    else if (status !== 204 && status !== 304) {
      // Ni taille ni découpage : la réponse va jusqu'à la fermeture de la connexion.
      if (this.b.length) this.push(out, this.b); this.b = new Uint8Array(0); this.in = false;
      for (;;) { let x; try { x = await this.chunk(); } catch (e) { if (e.message === 'connexion coupée') break; throw e; } this.push(out, x); }
    }
    const td = new TextDecoder(); let text = ''; for (const x of out) text += td.decode(x, { stream: true }); text += td.decode();
    return { status, text, ntlm: (h.map(l => /^www-authenticate:\s*NTLM\s+(\S+)/i.exec(l)).find(Boolean) || [])[1] };
  }
  async call(xml) {
    const all = '<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types" xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"><s:Header><t:RequestServerVersion Version="Exchange2013"/></s:Header><s:Body>' + xml + '</s:Body></s:Envelope>';
    let r = this.in ? await this.post('', all) : { status: 401 };
    if (r.status === 401) {
      const c = await this.post(HELLO, '');
      if (!c.ntlm) throw new Fail(502, 'négociation refusée, erreur ' + c.status);
      r = await this.post(await ntlm(c.ntlm, this.u, this.p), all);
      if (r.status === 401) throw new Fail(403, 'identification refusée', 'mail');
      this.in = true;
    }
    const why = tagOf(r.text, 'm:MessageText') || tagOf(r.text, 'faultstring');
    if (r.status !== 200 || /ResponseClass="Error"/.test(r.text)) throw new Fail(502, 'erreur ' + r.status + (why ? ', ' + why.slice(0, 120) : ''));
    return r.text;
  }
}
const unxml = s => s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (_, e) => { if (e[0] !== '#') return { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" }[e.toLowerCase()]; const n = /^#x/i.test(e) ? parseInt(e.slice(2), 16) : +e.slice(1); return n <= 0x10ffff ? String.fromCodePoint(n) : ''; });
function tagOf(x, name) { let i = -1; do i = x.indexOf('<' + name, i + 1); while (i >= 0 && !/[\s>\/]/.test(x[i + name.length + 1] || '')); if (i < 0) return ''; const a = x.indexOf('>', i); if (x[a - 1] === '/') return ''; const z = x.indexOf('</' + name + '>', a); return z < 0 ? '' : unxml(x.slice(a + 1, z)); }
const idOf = (x, name) => (new RegExp('<t:' + name + ' Id="([^"]+)"').exec(x) || [])[1] || '';
const isEws = id => typeof id === 'string' && /^[A-Za-z0-9+\/=_-]{20,1500}$/.test(id) && !/^\d+$/.test(id);
async function viaEws(s, work) {
  let c;
  try { c = new Ews(s); return await work(c); }
  catch (e) { if (e instanceof Fail) throw e; throw new Fail(504, 'connexion impossible (' + String((e && e.message) || e).slice(0, 60) + ')'); }
  finally { if (c) c.end(); }
}
// Date d'un mail : réception, sinon envoi ou création, sinon n'importe quelle date de l'élément.
function stampOf(v) {
  const m = /(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d)(?::(\d\d))?[.\d]*(Z|[+-]\d\d:?\d\d)?/.exec(v); if (!m || +m[1] < 1990) return 0;
  const z = /([+-])(\d\d):?(\d\d)/.exec(m[7] || '');
  return Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0)) - (z ? (z[1] + '1') * (z[2] * 60 + +z[3]) * 60000 : 0);
}
const DATES = ['t:DateTimeReceived', 't:DateTimeSent', 't:DateTimeCreated'];
const whenOf = x => DATES.reduce((at, n) => at || stampOf(tagOf(x, n)), 0);
const anyDate = x => whenOf(x) || stampOf(x.replace(/<t:Subject>[\s\S]*?<\/t:Subject>/, ''));
function readList(folder, items) {
  return {
    ews: true, partial: false, unseen: +tagOf(folder, 't:UnreadCount') || 0, total: +tagOf(folder, 't:TotalCount') || 0,
    list: items.split(/(?=<t:ItemId )/).slice(1).map(x => { const from = tagOf(x, 't:From') ? x.slice(x.indexOf('<t:From>'), x.indexOf('</t:From>')) : ''; return { uid: idOf(x, 'ItemId'), seen: { true: true, false: false }[tagOf(x, 't:IsRead')] ?? null, at: anyDate(x), subject: tagOf(x, 't:Subject'), name: tagOf(from, 't:Name'), mail: (tagOf(from, 't:EmailAddress').match(/^[^\s@\/]+@\S+$/) || [''])[0] }; })
  };
}
function readMail(x) {
  // Les pièces jointes sont mises à part : un message joint a son propre contenu et ses propres dates.
  const own = x.replace(/<t:Attachments>[\s\S]*?<\/t:Attachments>/g, ''), type = (/<t:Body [^>]*BodyType="(\w+)"/.exec(own) || [])[1], raw = tagOf(own, 't:Body').slice(0, 400000);
  return {
    ews: true, at: whenOf(own), text: raw ? { type: type === 'HTML' ? 'text/html' : 'text/plain', raw } : null,
    notes: x.split('<t:ItemAttachment>').slice(1).map(f => tagOf(f.split('</t:ItemAttachment>')[0], 't:Name') || 'Message joint'),
    files: x.split('<t:FileAttachment>').slice(1).map(f => f.split('</t:FileAttachment>')[0]).filter(f => tagOf(f, 't:IsInline') !== 'true').map(f => ({ part: idOf(f, 'AttachmentId'), name: tagOf(f, 't:Name'), type: tagOf(f, 't:ContentType'), size: +tagOf(f, 't:Size') || 0, enc: 'base64' }))
  };
}
const uri = f => '<t:FieldURI FieldURI="' + f + '"/>', INBOX = '<t:DistinguishedFolderId Id="inbox"/>';
const ewsMails = (s, from) => viaEws(s, async c => readList(
  await c.call('<m:GetFolder><m:FolderShape><t:BaseShape>Default</t:BaseShape></m:FolderShape><m:FolderIds>' + INBOX + '</m:FolderIds></m:GetFolder>'),
  await c.call('<m:FindItem Traversal="Shallow"><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape><t:AdditionalProperties>' + ['item:Subject', 'item:DateTimeReceived', 'item:DateTimeSent', 'item:DateTimeCreated', 'message:IsRead', 'message:From'].map(uri).join('') + '<t:ExtendedFieldURI PropertyTag="0x0E06" PropertyType="SystemTime"/></t:AdditionalProperties></m:ItemShape><m:IndexedPageItemView MaxEntriesReturned="' + PAGE + '" Offset="' + from + '" BasePoint="Beginning"/><m:SortOrder><t:FieldOrder Order="Descending">' + uri('item:DateTimeReceived') + '</t:FieldOrder></m:SortOrder><m:ParentFolderIds>' + INBOX + '</m:ParentFolderIds></m:FindItem>')));
const plainly = p => p.catch(e => { throw new Fail(e.status === 403 ? 502 : e.status, 'Le serveur de mails n’a pas donné ce contenu (' + e.message + ').'); });
const ewsMail = (s, id) => plainly(viaEws(s, async c => readMail(await c.call('<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape><t:BodyType>Best</t:BodyType><t:AdditionalProperties>' + uri('item:Attachments') + uri('item:Body') + uri('item:DateTimeReceived') + uri('item:DateTimeSent') + '</t:AdditionalProperties></m:ItemShape><m:ItemIds><t:ItemId Id="' + id + '"/></m:ItemIds></m:GetItem>'))));
const ewsFile = (s, id) => plainly(viaEws(s, async c => {
  c.ms = 25000; c.max = 28e6; const x = await c.call('<m:GetAttachment><m:AttachmentIds><t:AttachmentId Id="' + id + '"/></m:AttachmentIds></m:GetAttachment>');
  const i = x.indexOf('<t:Content>'), z = x.indexOf('</t:Content>', i); if (i < 0 || z < 0) throw new Fail(404, 'pièce jointe introuvable');
  return new Response(x.slice(i + 11, z), { headers: { 'Content-Type': 'application/octet-stream' } });
}));
// EWS d'abord ; IMAP seulement si EWS échoue.
async function anyMails(s, body) {
  const from = body.from ? number(body.from) : 0;
  let first;
  try { return await ewsMails(s, from); } catch (e) { first = e; console.error('ews', e.status, e.message); }
  // Mot de passe refusé : on n'insiste pas par un autre chemin, pour ne pas bloquer le compte.
  if (first.status === 403) throw new Fail(403, 'Le serveur de mails refuse ton identifiant ou ton mot de passe.', 'mail');
  try { return await mails(s, from); }
  catch (e) { throw new Fail(502, 'Mails indisponibles. Accès web : ' + first.message + '. IMAP : ' + e.message, first.status === 403 || e.status === 403 ? 'mail' : 'error'); }
}
const anyMail = (s, body) => isEws(body.uid) ? ewsMail(s, body.uid) : mail(s, body);
const anyFile = (s, body) => isEws(body.part) ? ewsFile(s, body.part) : mailFile(s, body);

// ---------- Emploi du temps ----------
async function calendar(body) {
  let url;
  try { url = new URL(String(body.url).trim().replace(/^(webcals?|http):/i, 'https:')); } catch { throw new Fail(400, 'Ce lien n’est pas valide.'); }
  if (!allowed(url)) throw new Fail(400, 'Seuls les liens univ-lyon1.fr sont acceptés.');
  try {
    const signal = AbortSignal.timeout(15000);
    for (let hop = 0; hop < 4; hop++) {
      if (url.hostname === 'cas.univ-lyon1.fr') throw new Fail(422, 'Cette page demande une connexion : il faut le lien iCal généré par l’export.');
      const r = await fetch(url, { redirect: 'manual', signal, cache: 'no-store', headers: { Accept: 'text/calendar,*/*' } });
      const to = r.headers.get('Location');
      if (r.status >= 300 && r.status < 400 && to) {
        url = new URL(to, url); if (url.protocol === 'http:') url.protocol = 'https:';
        if (!allowed(url)) throw new Fail(422, 'Le lien redirige hors de Lyon 1.');
        continue;
      }
      if (!r.ok) throw new Fail(502, 'Le serveur de Lyon 1 a répondu avec l’erreur ' + r.status + '.');
      const text = (await readText(r, 4e6, 'Calendrier trop volumineux.')).replace(/^\uFEFF/, '').trimStart();
      if (!text.startsWith('BEGIN:VCALENDAR')) throw new Fail(422, 'Ce lien ouvre une page, pas un calendrier iCal.');
      return new Response(text, { headers: { 'Content-Type': 'text/calendar; charset=utf-8' } });
    }
    throw new Fail(422, 'Trop de redirections.');
  } catch (e) { if (e instanceof Fail) throw e; throw new Fail(504, 'Le serveur de Lyon 1 ne répond pas.'); }
}

// ---------- Assistant IA : la clé est chiffrée dans un cookie illisible par la page ----------
const AIS = { gemini: 'https://generativelanguage.googleapis.com/v1beta/openai', mistral: 'https://api.mistral.ai/v1', groq: 'https://api.groq.com/openai/v1', openrouter: 'https://openrouter.ai/api/v1', openai: 'https://api.openai.com/v1', anthropic: 'https://api.anthropic.com/v1' };
const AIKEY = '__Host-md-ai', AIKEY2 = '__Host-md-ai2', AIPATHS = ['ai', 'ai-key', 'ai-off'];
const BEST = { gemini: [/^gemini-[\d.]+-flash$/, /flash-latest$/, /flash/], mistral: [/^mistral-medium-latest$/, /^mistral-large-latest$/, /^mistral-small-latest$/], groq: [/gpt-oss-120b/, /llama.*70b/], openrouter: [/:free$/], openai: [/^gpt-[\d.]+-mini$/, /^gpt-[\d.]+$/], anthropic: [/sonnet/, /haiku/] };
const NOCHAT = /embed|tts|image|audio|whisper|moderation|live|realtime|veo|imagen|guard|ocr|transcri|aqa|robotics|computer|dall|sora|instruct|speech|voxtral|lyria|banana|babbage|davinci|omni-mod/i;
// ---------- Suivi des limites des IA : seulement des compteurs par jour, jamais le contenu ni la clé ----------
const NEURONS = { '@cf/openai/gpt-oss-120b': [31818, 68182], '@cf/openai/gpt-oss-20b': [18182, 27273], '@cf/baai/bge-m3': [1075, 0] };
const zoneOf = v => v === 'gemini' ? 'America/Los_Angeles' : 'UTC';
const dayIn = (zone, t) => new Intl.DateTimeFormat('en-CA', { timeZone: zone, year: 'numeric', month: '2-digit', day: '2-digit' }).format(t);
function nextDay(zone, t) { const d = dayIn(zone, t); let x = Math.floor(t / 36e5) * 36e5 + 36e5; while (dayIn(zone, x) === d) x += 36e5; return x; }
const keyOwner = (env, who) => ownerOf(env, 'ia|' + who.v + '|' + who.k);
// Un compteur en panne ne doit jamais bloquer une réponse de l'IA.
async function addUse(env, owner, zone, model, o) {
  if (!env.MEM) return;
  try {
    const now = Date.now();
    await env.MEM.prepare('INSERT INTO aiuse(owner,day,model,n,x,top,rest,hit,at) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(owner,day,model) DO UPDATE SET n=n+excluded.n, x=x+excluded.x, top=CASE WHEN excluded.top>=0 THEN excluded.top ELSE top END, rest=CASE WHEN excluded.rest>=0 THEN excluded.rest ELSE rest END, hit=MAX(hit,excluded.hit), at=excluded.at')
      .bind(owner, dayIn(zone, now), String(model).slice(0, 120), o.n || 0, o.x || 0, o.top >= 0 ? o.top : -1, o.rest >= 0 ? o.rest : -1, o.hit ? now : 0, now).run();
  } catch (e) { console.error('suivi ia', String((e && e.message) || e).slice(0, 120)); }
}
async function noteCall(env, who, model, r, j) {
  if (!r.ok && r.status !== 429) return;
  const o = { n: r.ok ? 1 : 0, top: -1, rest: -1, hit: false }, num = h => { const v = r.headers.get(h); return v !== null && /^\d+$/.test(v) ? +v : -1; };
  // Groq donne le quota officiel de demandes par jour dans chaque réponse.
  if (who.v === 'groq') { o.top = num('x-ratelimit-limit-requests'); o.rest = num('x-ratelimit-remaining-requests'); }
  if (r.status === 429) {
    const e = ((Array.isArray(j) ? j[0] : j) || {}).error || {}, l = Array.isArray(e.details) ? e.details.flatMap(d => (d && d.violations) || []) : [], q = l.find(x => /PerDay/i.test(x.quotaId || ''));
    o.hit = !!q || o.rest === 0 || /per day/i.test(String(e.message || ''));
    if (q && /^\d+$/.test(q.quotaValue || '') && /request/i.test(q.quotaId)) o.top = +q.quotaValue;
    if (!o.hit) return;
  }
  await addUse(env, await keyOwner(env, who), zoneOf(who.v), model, o);
}
async function cfRun(env, model, input) {
  let j;
  try { j = await env.AI.run(model, input); }
  catch (e) { if (/neuron|4006|allocation/i.test(String((e && e.message) || e))) await addUse(env, 'cf', 'UTC', model, { hit: true }); throw e; }
  const u = (j && j.usage) || {}, p = NEURONS[model] || [0, 0], guess = s => Math.ceil(JSON.stringify(s || '').length / 3.5);
  const a = u.prompt_tokens >= 0 ? u.prompt_tokens : guess(input.messages || input.text), b = u.completion_tokens >= 0 ? u.completion_tokens : p[1] ? guess(j && (j.choices || j.response)) : 0;
  await addUse(env, 'cf', 'UTC', model, { n: 1, x: u.neurons >= 0 ? u.neurons : (a * p[0] + b * p[1]) / 1e6 }); return j;
}
async function usage(env, cookies) {
  if (!env.MEM) throw new Fail(503, 'Le suivi n’est pas installé.', 'mem');
  const now = Date.now(), read = async (owner, zone) => (await env.MEM.prepare('SELECT model,n,x,top,rest,hit,at FROM aiuse WHERE owner=? AND day=? ORDER BY n DESC LIMIT 12').bind(owner, dayIn(zone, now)).all()).results;
  try {
    await env.MEM.prepare('DELETE FROM aiuse WHERE at<?').bind(now - 2592e5).run();
    const cf = await read('cf', 'UTC'), keys = [], had = new Set();
    for (const name of [AIKEY, AIKEY2]) {
      const who = cookies[name] && await unseal(env, 'ai', cookies[name]); if (!who || !Object.hasOwn(AIS, who.v)) continue;
      const id = await keyOwner(env, who); if (had.has(id)) continue; had.add(id);
      keys.push({ v: who.v, reset: nextDay(zoneOf(who.v), now), models: await read(id, zoneOf(who.v)) });
    }
    return { cf: { n: cf.reduce((s, r) => s + r.n, 0), x: Math.round(cf.reduce((s, r) => s + r.x, 0)), top: 10000, hit: Math.max(0, ...cf.map(r => r.hit)), reset: nextDay('UTC', now) }, keys };
  } catch (e) { console.error('suivi ia', String((e && e.message) || e).slice(0, 120)); throw new Fail(503, 'Le suivi ne répond pas. Réessaie dans un instant.', 'mem'); }
}
async function aiCall(who, path, body, ms, env) {
  const headers = { 'Content-Type': 'application/json' };
  if (who.v === 'anthropic' && !body) { headers['x-api-key'] = who.k; headers['anthropic-version'] = '2023-06-01'; } else headers.Authorization = 'Bearer ' + who.k;
  let r, t, j;
  try { r = await fetch(AIS[who.v] + path, { method: body ? 'POST' : 'GET', headers, body: body && JSON.stringify(body), signal: AbortSignal.timeout(ms || 75000) }); t = await r.text(); }
  catch { throw new Fail(504, 'L’IA ne répond pas. Réessaie dans un instant.'); }
  try { j = JSON.parse(t); } catch {}
  if (body && env) await noteCall(env, who, body.model, r, j);
  if (r.ok && j) return j;
  const e = (Array.isArray(j) ? j[0] : j) || {}, m = (e.error && (e.error.message || e.error)) || e.message || e.detail || '', why = (typeof m === 'string' ? m : JSON.stringify(m)).split(who.k).join('•••').replace(/\s+/g, ' ').slice(0, 220);
  if (r.status === 401 || ((r.status === 400 || r.status === 403) && /api.?key|credential/i.test(why))) throw new Fail(403, 'Clé refusée par ce service. Vérifie qu’elle est complète et active.', 'ai-key');
  if (r.status === 402) throw new Fail(502, 'Plus de crédit sur ce compte IA.', 'ai');
  if (r.status === 429) throw new Fail(429, 'Limite d’utilisation de l’IA atteinte. Attends un peu ou choisis un autre modèle dans Réglages.', 'ai-limit');
  if (r.status >= 500) throw new Fail(502, 'Le service d’IA est surchargé (erreur ' + r.status + '). Réessaie dans un instant.', 'ai');
  throw new Fail(502, 'L’IA a refusé la demande (erreur ' + r.status + (why ? ' : ' + why : '') + ').', 'ai');
}
async function aiConnect(who, env) {
  const j = await aiCall(who, '/models' + (who.v === 'anthropic' ? '?limit=100' : '')), all = Array.isArray(j) ? j : j.data || [];
  const ids = [...new Set(all.filter(m => m && m.id && !(m.capabilities && (m.capabilities.completion_chat === false || m.capabilities.function_calling === false)) && !(m.supported_parameters && !m.supported_parameters.includes('tools'))).map(m => String(m.id).replace(/^models\//, '')))].filter(m => !NOCHAT.test(m)).sort((a, b) => b.localeCompare(a, 'en', { numeric: true }));
  const first = [...new Set([...BEST[who.v].flatMap(x => ids.filter(m => x.test(m))), ...ids])];
  if (!first.length) throw new Fail(502, 'Aucun modèle utilisable avec cette clé.', 'ai');
  // Dans l'ordre de préférence, avec un vrai appel d'outil : sans outils, l'assistant ne sait rien faire dans l'appli.
  const tools = [{ type: 'function', function: { name: 'ping', description: 'Vérifie que les outils marchent.', parameters: { type: 'object', properties: { mot: { type: 'string', description: 'Écrire pong' } }, required: ['mot'] } } }];
  const pack = model => ({ model, models: [...new Set([model, ...first])].slice(0, 80) }); let last, weak = '';
  for (const model of first.slice(0, 4)) {
    try {
      const r = await aiCall(who, '/chat/completions', { model, messages: [{ role: 'user', content: 'Appelle l’outil ping avec mot = pong. Ne réponds pas en texte.' }], tools, ...(who.v === 'anthropic' ? { max_tokens: 300 } : {}) }, 25000, env);
      const m = r.choices && r.choices[0] && r.choices[0].message; if (m && m.tool_calls && m.tool_calls.length) return pack(model);
      weak = weak || model;
    } catch (e) { last = e; if (e.code === 'ai-key') throw e; }
  }
  if (weak) return { ...pack(weak), weak: true };
  throw last;
}
const goodTalk = l => Array.isArray(l) && l.length > 0 && l.length <= 80 && l.every(m => m && /^(system|user|assistant|tool)$/.test(m.role) && (m.content === null || m.content === undefined || typeof m.content === 'string'));
const goodTools = l => l === undefined || (Array.isArray(l) && l.length <= 40 && l.every(t => t && t.type === 'function' && t.function && /^[a-z_]{3,40}$/.test(t.function.name)));
async function assistant(request, env, name, body, headers) {
  const slot = body.slot === 2 ? AIKEY2 : AIKEY;
  if (name === 'ai-off') { headers.append('Set-Cookie', cookie(slot, '', 0)); return { ok: true }; }
  if (name === 'ai-key') {
    const { success } = await env.LIMIT.limit({ key: 'ia ' + ipOf(request) });
    if (!success) throw new Fail(429, 'Trop d’essais. Attends une minute.', 'blocked');
    const who = { v: String(body.v), k: String(body.k || '').trim() };
    if (!Object.hasOwn(AIS, who.v) || !/^[\x21-\x7e]{8,500}$/.test(who.k)) throw new Fail(400, 'Cette clé n’a pas un format valide.');
    const out = await aiConnect(who, env); headers.append('Set-Cookie', cookie(slot, await seal(env, 'ai', { ...who, t: Date.now() }), MONTH)); return out;
  }
  const c = readCookies(request)[AIKEY], who = c && await unseal(env, 'ai', c);
  if (!who || !Object.hasOwn(AIS, who.v)) throw new Fail(403, 'Ta clé n’est plus sur cet appareil. Ajoute-la de nouveau.', 'ai-key');
  if (!/^[\w.:\/@~-]{2,120}$/.test(body.model || '') || !goodTalk(body.messages) || !goodTools(body.tools)) throw new Fail(400, 'Demande invalide.');
  await quota(env, 'ai|' + c.slice(-40));
  const j = await aiCall(who, '/chat/completions', { model: body.model, messages: body.messages, ...(Array.isArray(body.tools) && body.tools.length ? { tools: body.tools } : {}), ...(who.v === 'anthropic' ? { max_tokens: 4096 } : {}) }, 0, env);
  const m = j.choices && j.choices[0] && j.choices[0].message;
  if (!m) throw new Fail(502, 'L’IA a renvoyé une réponse vide. Réessaie.', 'ai');
  if (Date.now() - (who.t || 0) > WEEK) headers.append('Set-Cookie', cookie(AIKEY, await seal(env, 'ai', { v: who.v, k: who.k, t: Date.now() }), MONTH));
  return { message: { content: m.content || '', tool_calls: m.tool_calls || [] } };
}

// ---------- Mémoire de l'IA : base D1. Chaque souvenir est chiffré avec SEAL avant d'être écrit ----------
const MEMS = ['mem', 'mem-put', 'mem-claim', 'mem-done', 'mem-state', 'mem-clear', 'mem-ai', 'mem-vec', 'mem-use'];
// Le propriétaire est une empreinte : l'identifiant Lyon 1 n'est pas écrit dans la base.
async function ownerOf(env, u) {
  const k = await crypto.subtle.importKey('raw', unb64(env.SEAL), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64(new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode('mem|' + u.toLowerCase())))).slice(0, 32);
}
const memKeys = v => { if (!Array.isArray(v) || !v.length || v.length > 60 || !v.every(k => /^[a-z0-9]{4,40}$/.test(k))) throw new Fail(400, 'Demande invalide.'); return [...new Set(v)]; };
async function memory(env, u, name, body, cookies) {
  if (name === 'mem-ai') return analyst(env, body, cookies);
  if (name === 'mem-vec') return vectors(env, body);
  if (name === 'mem-use') return usage(env, cookies);
  if (!env.MEM) throw new Fail(503, 'La mémoire n’est pas installée.', 'mem');
  const db = env.MEM, me = await ownerOf(env, u), now = Date.now(), q = (sql, ...v) => db.prepare(sql).bind(...v);
  try {
    if (name === 'mem') {
      const [st, l] = await db.batch([q('SELECT active,last,epoch FROM memstate WHERE owner=?', me), q('SELECT id,upd,blob FROM mem WHERE owner=? AND upd>? ORDER BY upd LIMIT 60', me, Math.max(0, Number(body.since) || 0))]);
      const s = st.results[0] || { active: 0, last: 0, epoch: 0 }, key = await aes(env), rows = [];
      for (const x of l.results) {
        let data = null;
        if (x.blob) { const [iv, c] = x.blob.split('.').map(unb64); try { data = JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('mem|' + me + '|' + x.id) }, key, c))); } catch { continue; } }
        rows.push({ id: x.id, data });
      }
      const n = l.results.length;
      return { on: !!s.active, last: s.last, epoch: s.epoch, rows, cur: n ? l.results[n - 1].upd : 0, more: n === 60 };
    }
    if (name === 'mem-put') {
      const rows = body.rows;
      if (!Array.isArray(rows) || !rows.length || rows.length > 30) throw new Fail(400, 'Demande invalide.');
      memKeys(rows.map(r => r && r.id));
      const key = await aes(env), todo = [];
      for (const [i, r] of rows.entries()) {
        let blob = '';
        if (r.data) {
          const text = JSON.stringify(r.data); if (text.length > 12000) throw new Fail(413, 'Souvenir trop long.');
          const iv = crypto.getRandomValues(new Uint8Array(12)), c = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('mem|' + me + '|' + r.id) }, key, enc.encode(text)));
          blob = b64(iv) + '.' + b64(c);
        }
        todo.push(q('INSERT INTO mem(owner,id,upd,blob) VALUES(?,?,?,?) ON CONFLICT(owner,id) DO UPDATE SET upd=excluded.upd, blob=excluded.blob', me, r.id, now * 100 + i, blob));
      }
      await db.batch(todo); return { ok: true };
    }
    // Un mail n'est analysé qu'une fois, même si l'iPhone et le PC sont ouverts ensemble.
    if (name === 'mem-claim') {
      const keys = memKeys(body.keys);
      const got = await db.batch(keys.map(k => q('INSERT INTO seen(owner,k,done,at) VALUES(?,?,0,?) ON CONFLICT(owner,k) DO UPDATE SET at=excluded.at WHERE done=0 AND at<? RETURNING k', me, k, now, now - 600000)));
      const mine = got.flatMap(r => r.results.map(x => x.k)), rest = keys.filter(k => !mine.includes(k));
      const done = rest.length ? (await db.batch(rest.map(k => q('SELECT k FROM seen WHERE owner=? AND k=? AND done=1', me, k)))).flatMap(r => r.results.map(x => x.k)) : [];
      return { mine, done };
    }
    if (name === 'mem-done') { await db.batch(memKeys(body.keys).map(k => body.ok ? q('UPDATE seen SET done=1, at=? WHERE owner=? AND k=?', now, me, k) : q('DELETE FROM seen WHERE owner=? AND k=? AND done=0', me, k))); return { ok: true }; }
    if (name === 'mem-state') {
      if (typeof body.on === 'boolean') await q('INSERT INTO memstate(owner,active) VALUES(?,?) ON CONFLICT(owner) DO UPDATE SET active=excluded.active', me, +body.on).run();
      else await q('UPDATE memstate SET last=? WHERE owner=?', now, me).run();
      return { ok: true, last: now };
    }
    // Vider : les lignes sont vraiment supprimées. Le numéro d'époque fait effacer la copie des autres appareils.
    await db.batch([q('DELETE FROM mem WHERE owner=?', me), q('DELETE FROM seen WHERE owner=?', me), q('INSERT INTO memstate(owner,active,last,epoch) VALUES(?,0,0,?) ON CONFLICT(owner) DO UPDATE SET active=0, last=0, epoch=excluded.epoch', me, now)]);
    return { ok: true, epoch: now };
  } catch (e) {
    if (e instanceof Fail) throw e;
    const why = String((e && e.message) || e); console.error('mem', name, why.slice(0, 200));
    throw new Fail(503, /daily/i.test(why) ? 'Limite gratuite de la mémoire atteinte pour aujourd’hui.' : 'La mémoire ne répond pas. Réessaie dans un instant.', 'mem');
  }
}
const cfFail = e => { const why = String((e && e.message) || e); console.error('workers ai', why.slice(0, 200)); return /neuron|4006|quota|allocation|429|capacity/i.test(why) ? new Fail(429, 'Limite gratuite de l’analyse atteinte pour aujourd’hui.', 'ai-limit') : new Fail(502, 'L’analyse ne répond pas. Réessaie dans un instant.', 'ai'); };
// Deuxième IA : celle de la clé n° 2, sinon Cloudflare Workers AI, sans clé.
async function analyst(env, body, cookies) {
  const messages = body.messages;
  if (!Array.isArray(messages) || !messages.length || messages.length > 6 || !messages.every(m => m && /^(system|user|assistant)$/.test(m.role) && typeof m.content === 'string') || JSON.stringify(messages).length > 60000) throw new Fail(400, 'Demande invalide.');
  const who = cookies[AIKEY2] && await unseal(env, 'ai', cookies[AIKEY2]);
  let j;
  if (body.model && who && Object.hasOwn(AIS, who.v)) {
    if (!/^[\w.:\/@~-]{2,120}$/.test(body.model)) throw new Fail(400, 'Demande invalide.');
    j = await aiCall(who, '/chat/completions', { model: body.model, messages, ...(who.v === 'anthropic' ? { max_tokens: 4096 } : {}) }, 0, env);
  } else {
    if (!env.AI) throw new Fail(503, 'L’analyse n’est pas installée.', 'ai');
    try { j = await cfRun(env, body.fast ? '@cf/openai/gpt-oss-20b' : '@cf/openai/gpt-oss-120b', { messages, max_tokens: 6000, reasoning_effort: body.fast ? 'low' : 'medium' }); } catch (e) { throw cfFail(e); }
  }
  const m = j.choices && j.choices[0] && j.choices[0].message, c = m ? m.content : j.response;
  const text = Array.isArray(c) ? c.map(x => (x && x.text) || '').join('') : String(c || '');
  if (!text) throw new Fail(502, 'L’analyse a renvoyé une réponse vide.', 'ai');
  return { text };
}
// Empreintes de sens (1024 nombres réduits à 1 octet) pour chercher par similarité.
async function vectors(env, body) {
  const texts = body.texts;
  if (!Array.isArray(texts) || !texts.length || texts.length > 20 || !texts.every(t => typeof t === 'string' && t.length <= 1000)) throw new Fail(400, 'Demande invalide.');
  if (!env.AI) throw new Fail(503, 'L’analyse n’est pas installée.', 'ai');
  let j; try { j = await cfRun(env, '@cf/baai/bge-m3', { text: texts }); } catch (e) { throw cfFail(e); }
  return { v: j.data.map(d => { let top = 1e-9; for (const x of d) top = Math.max(top, Math.abs(x)); return b64(new Uint8Array(Int8Array.from(d, x => Math.round(x / top * 127)).buffer)); }) };
}

// ---------- Notifications : chaque appareil a une ligne chiffrée avec SEAL (abonnement, lien iCal, prochains cours) ----------
const PUSHES = ['push-key', 'push-save', 'push-off', 'push-test'];
const PUSHID = /^[\w-]{32}$/, PUSHHOST = /(^|\.)push\.apple\.com$|^fcm\.googleapis\.com$|(^|\.)push\.services\.mozilla\.com$|(^|\.)notify\.windows\.com$/;
// Heure de Paris par simple calcul : dernier dimanche de mars et d'octobre, à 1 h UTC.
const parisOff = t => { const y = new Date(t).getUTCFullYear(), last = m => { const d = Date.UTC(y, m + 1, 0, 1); return d - new Date(d).getUTCDay() * 864e5; }; return t >= last(2) && t < last(9) ? 72e5 : 36e5; };
const paris = t => new Date(t + parisOff(t)), fromParis = u => u - parisOff(u - 36e5);
const parisDay = t => { const p = paris(t); return Date.UTC(p.getUTCFullYear(), p.getUTCMonth(), p.getUTCDate()); };
const clock = t => paris(t).toISOString().slice(11, 16);
const dayName = (t, now) => { const n = Math.round((parisDay(t) - parisDay(now)) / 864e5), p = paris(t); return n === 0 ? 'aujourd’hui' : n === 1 ? 'demain' : ['dim.', 'lun.', 'mar.', 'mer.', 'jeu.', 'ven.', 'sam.'][p.getUTCDay()] + ' ' + p.getUTCDate() + '/' + String(p.getUTCMonth() + 1).padStart(2, '0'); };
const nextCheck = now => { const t = now + 18e5, h = paris(t).getUTCHours(); return h >= 6 && h < 22 ? t : fromParis(parisDay(t) + (h >= 22 ? 864e5 : 0) + 216e5); };
const mornAt = (d, t) => fromParis(parisDay(t) + d.morn * 6e4);
function nextDue(d, now, chk) {
  const at = [now + 864e5];
  if (d.lead) for (const e of d.ev) { const x = e.s - d.lead * 6e4; if (x > now) at.push(x); }
  if (d.morn >= 0) { const x = mornAt(d, now); at.push(x > now ? x : mornAt(d, now + 864e5)); }
  if ((d.ical && d.chg) || d.note) at.push(Math.max(chk, now + 3e4));
  return Math.min(...at);
}
// Clés d'envoi : créées une seule fois, puis gardées chiffrées dans la base.
async function pushKeys(env) {
  const get = async () => { const r = await env.MEM.prepare('SELECT blob FROM pushkey WHERE id=1').first(); return r && unseal(env, 'pushkey', r.blob); };
  let k = await get();
  if (!k) {
    const p = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const made = { pub: b64(new Uint8Array(await crypto.subtle.exportKey('raw', p.publicKey))), jwk: await crypto.subtle.exportKey('jwk', p.privateKey) };
    await env.MEM.prepare('INSERT OR IGNORE INTO pushkey(id,blob) VALUES(1,?)').bind(await seal(env, 'pushkey', made)).run(); k = await get();
  }
  if (!k) throw new Fail(503, 'Les notifications ne sont pas disponibles.', 'push');
  return k;
}
// Contenu chiffré pour l'appareil (RFC 8291) : le service d'Apple ou de Google ne peut pas le lire.
async function pushCrypt(sub, text, fixed) {
  const ua = unb64(sub.p256dh), auth = unb64(sub.auth), ec = { name: 'ECDH', namedCurve: 'P-256' }, me = fixed ? fixed.keys : await crypto.subtle.generateKey(ec, true, ['deriveBits']), salt = fixed ? fixed.salt : crypto.getRandomValues(new Uint8Array(16));
  const mine = new Uint8Array(await crypto.subtle.exportKey('raw', me.publicKey)), shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: await crypto.subtle.importKey('raw', ua, ec, false, []) }, me.privateKey, 256);
  const hk = async (ikm, s, info, n) => new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: s, info }, await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']), n * 8));
  const ikm = await hk(shared, auth, join(enc.encode('WebPush: info\0'), ua, mine), 32), cek = await hk(ikm, salt, enc.encode('Content-Encoding: aes128gcm\0'), 16), iv = await hk(ikm, salt, enc.encode('Content-Encoding: nonce\0'), 12);
  const body = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']), join(enc.encode(text), new Uint8Array([2]))));
  return join(salt, new Uint8Array([0, 0, 16, 0, 65]), mine, body);
}
async function pushPost(env, sub, msg) {
  const k = await pushKeys(env), part = o => b64(enc.encode(JSON.stringify(o)));
  const head = part({ typ: 'JWT', alg: 'ES256' }) + '.' + part({ aud: new URL(sub.endpoint).origin, exp: Math.floor(Date.now() / 1000) + 43200, sub: 'https://ma-doua.yayou.workers.dev' });
  const key = await crypto.subtle.importKey('jwk', k.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']), sign = b64(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(head))));
  const body = await pushCrypt(sub, JSON.stringify(msg));
  for (let i = 0; ; i++) {
    let st = 0; try { const r = await fetch(sub.endpoint, { method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(8000), headers: { Authorization: 'vapid t=' + head + '.' + sign + ', k=' + k.pub, 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: msg.keep ? '86400' : '3600', Urgency: 'high' }, body }); st = r.status; if (r.body) r.body.cancel().catch(() => {}); } catch {}
    if (i || (st && st < 500)) { if (st < 200 || st > 299) console.error('push', st); return st; }
  }
}
async function pushDrop(env, id) { if (!env.MEM || !PUSHID.test(id || '')) return; try { await env.MEM.prepare('DELETE FROM push WHERE id=?').bind(id).run(); } catch (e) { console.error('push drop'); } }
const calUrl = u => String(u || '').trim().replace(/^(webcals?|http):/i, 'https:');
// ---------- Alerte « nouvelle note » : flux RSS personnel de Tomuss, lu sans mot de passe ----------
const plainKey = s => String(s ?? '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
function noteClean(body, txt) {
  const rss = /^[\w-]{8,80}$/.test(body.rss || '') ? body.rss : '';
  if (!rss || body.note !== true) return { note: false };
  const ue = Array.isArray(body.ue) ? body.ue.slice(0, 40).filter(Array.isArray).map(x => [txt(x[0], 80), txt(x[1], 80)]) : [];
  return { note: true, rss, ue, kn: Array.isArray(body.kn) ? body.kn.slice(0, 300).map(k => txt(k, 200)) : [] };
}
// En février, mars et avril, des notes d'automne peuvent encore tomber : les deux semestres sont suivis.
const noteSems = now => { const p = paris(now), y = p.getUTCFullYear(), m = p.getUTCMonth() + 1; return m >= 9 ? [y + '/Automne'] : m === 1 ? [y - 1 + '/Automne'] : m < 5 ? [y + '/Printemps', y - 1 + '/Automne'] : [y + '/Printemps']; };
// Chaque entrée s'écrit « UE:épreuve:note ». La valeur sert à reconnaître une note, puis elle est oubliée.
function noteItems(xml, ue) {
  if (!/<\/rss>\s*$/.test(xml) || /droit de regarder/i.test(xml)) return null;
  const out = new Map();
  for (const m of xml.matchAll(/<item\b[^>]*>([\s\S]*?)<\/item>/g)) {
    const t = /<title>([\s\S]*?)<\/title>/.exec(m[1]); if (!t) continue;
    const l = unxml(t[1].replace(/<!\[CDATA\[|\]\]>/g, '')).split(':').map(x => x.trim());
    let i = l.length - 1, kind = ''; for (; i > 1; i--) { kind = /^-?\d+(?:[.,]\d+)?\s*(?:$|\/|\(|\[-?[\d.]+;-?[\d.]+\])/.test(l[i]) ? 'n' : /^(?:ABI|ABJ|ABINJ|ABJUS)$/i.test(l[i]) ? 's' : ''; if (kind) break; }
    const name = l.slice(1, i).join(' '); if (!kind || /^(?:id|groupe|grp|s[ée]q(?:uence)?)$/i.test(name)) continue;
    const p = plainKey(l[0]), u = ue.find(x => [x[0], x[1]].some(v => plainKey(v) === p)) || ue.find(x => [x[0], x[1]].some(v => { const k = plainKey(v); return k.length > 3 && (p.includes(k) || (p.length > 4 && k.includes(p))); }));
    const k = (u ? plainKey(u[0]) : p) + '|' + plainKey(name).slice(0, 80) + '|' + kind; out.set(k, { k, ue: u ? u[1] || u[0] : '' });
  }
  return [...out.values()];
}
// d.gk : épreuves déjà connues, par semestre. La toute première lecture remplit cette liste sans alerter.
async function pushNotes(d, now) {
  const was = d.gk || {}, gk = {}, add = []; let ok = 0, n = 0;
  for (const sem of noteSems(now)) {
    if (was[sem]) gk[sem] = was[sem];
    let list = null; try { const r = await fetch(TOMUSS + '/S/' + sem + '/rss/' + d.rss, { headers: { 'User-Agent': UA }, redirect: 'manual', signal: AbortSignal.timeout(9000) }); if (r.status === 200) list = noteItems(await readText(r, 1e6), d.ue); else if (r.body) r.body.cancel().catch(() => {}); } catch {}
    if (!list) continue; ok++; n += list.length;
    const old = new Set([...(was[sem] || []), ...d.kn.filter(k => k.startsWith(sem + '|')).map(k => k.slice(sem.length + 1))]);
    if (was[sem]) add.push(...list.filter(x => !old.has(x.k)));
    gk[sem] = [...new Set([...(was[sem] || []), ...list.map(x => x.k)])].slice(-400);
  }
  if (!ok) throw new Error('flux notes');
  d.gk = gk; d.gn = n; if (!add.length) return [];
  const us = [...new Set(add.map(x => x.ue).filter(Boolean))];
  return [{ title: add.length > 1 ? add.length + ' nouvelles notes' : 'Nouvelle note', body: us.length ? us.slice(0, 3).join(', ') + (us.length > 3 ? '…' : '') : 'Ouvre Ma Doua pour la voir.', tag: 'note' + now, tab: 'grades', keep: 1 }];
}
function pushClean(body) {
  const bad = () => new Fail(400, 'Demande invalide.'), s = body.sub || {}; let u, p, a;
  try { u = new URL(s.endpoint); p = unb64(s.p256dh); a = unb64(s.auth); } catch { throw bad(); }
  if (u.protocol !== 'https:' || u.port || u.username || !PUSHHOST.test(u.hostname) || u.href.length > 1000 || p.length !== 65 || p[0] !== 4 || a.length !== 16) throw new Fail(400, 'Ce navigateur n’est pas pris en charge pour les notifications.');
  const ical = calUrl(body.ical); if (ical) { let c; try { c = new URL(ical); } catch { throw bad(); } if (!allowed(c) || ical.length > 2000) throw bad(); }
  if (!Array.isArray(body.ev) || body.ev.length > 250 || !Array.isArray(body.hide) || body.hide.length > 200) throw bad();
  const txt = (v, n) => String(v ?? '').slice(0, n), ev = body.ev.map(e => { if (!e || !Number.isFinite(e.s) || !Number.isFinite(e.e)) throw bad(); return { k: txt(e.k, 300), t: txt(e.t, 100), p: txt(e.p, 80), s: e.s, e: e.e, ...(e.m ? { m: 1 } : {}) }; });
  return { to: ev.length < 220 ? Date.now() + 21 * 864e5 : Math.max(...ev.map(e => e.s)), sub: { endpoint: u.href, p256dh: s.p256dh, auth: s.auth }, ...noteClean(body, txt), ical, lead: [5, 10, 15, 30, 60].includes(body.lead) ? body.lead : 0, chg: body.chg === true, morn: Number.isInteger(body.morn) && body.morn >= 0 && body.morn < 1440 ? body.morn : -1, ev, hide: body.hide.map(h => txt(h, 300)) };
}
async function pushApi(env, u, name, body) {
  if (!env.MEM) throw new Fail(503, 'Les notifications ne sont pas installées.', 'push');
  const db = env.MEM, me = await ownerOf(env, u), now = Date.now();
  try {
    if (name === 'push-key') return { key: (await pushKeys(env)).pub };
    if (name === 'push-save') {
      const d = pushClean(body), id = b64(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(me + '|' + d.sub.endpoint)))).slice(0, 32);
      const old = await db.prepare('SELECT last,chk,blob FROM push WHERE id=?').bind(id).first(), last = old ? old.last : now, chk = old ? old.chk : now + 18e5;
      if (d.note) {
        const p = old && await unseal(env, 'push|' + id, old.blob); if (p && p.rss === d.rss && p.gk) { d.gk = p.gk; d.gn = p.gn; }
        if (!d.gk) try { await pushNotes(d, now); } catch {}
      }
      if (!old && (await db.prepare('SELECT COUNT(*) n FROM push WHERE owner=?').bind(me).first()).n >= 8) await db.prepare('DELETE FROM push WHERE id=(SELECT id FROM push WHERE owner=? ORDER BY upd LIMIT 1)').bind(me).run();
      await db.prepare('INSERT INTO push(id,owner,due,last,chk,upd,blob) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET due=excluded.due, upd=excluded.upd, blob=excluded.blob').bind(id, me, nextDue(d, last, chk), last, chk, now, await seal(env, 'push|' + id, d)).run();
      return { id, ...(d.note ? { notes: d.gk ? d.gn : -1 } : {}) };
    }
    if (!PUSHID.test(body.id || '')) throw new Fail(400, 'Demande invalide.');
    if (name === 'push-off') { await db.prepare('DELETE FROM push WHERE id=? AND owner=?').bind(body.id, me).run(); return { ok: true }; }
    const r = await db.prepare('SELECT blob FROM push WHERE id=? AND owner=?').bind(body.id, me).first(), d = r && await unseal(env, 'push|' + body.id, r.blob);
    if (!d) throw new Fail(404, 'Notifications à réactiver dans Réglages.', 'push');
    const st = await pushPost(env, d.sub, { title: 'Ma Doua', body: 'Les notifications fonctionnent.', tag: 'test', tab: 'settings' });
    if (st === 404 || st === 410) { await pushDrop(env, body.id); throw new Fail(404, 'Cet appareil n’accepte plus les notifications. Désactive-les puis réactive-les.', 'push'); }
    if (st < 200 || st > 299) throw new Fail(502, 'Le service de notifications a refusé l’envoi (erreur ' + st + ').', 'push');
    return { ok: true };
  } catch (e) { if (e instanceof Fail) throw e; console.error('push', name, String((e && e.message) || e).slice(0, 160)); throw new Fail(503, 'Les notifications ne répondent pas. Réessaie dans un instant.', 'push'); }
}
// Jours d'une règle de répétition (norme RFC 5545). Même fonction dans worker.js et app.js.txt : à modifier ensemble.
function ruleDays(r, first, end) {
  if (!/^(DAILY|WEEKLY|MONTHLY|YEARLY)$/.test(r.FREQ) || r.BYWEEKNO || r.BYYEARDAY || r.BYHOUR || r.BYMINUTE || r.BYSECOND) return [];
  const DAY = 864e5, WD = ['SU', 'MO', 'TU', 'WE', 'TH', 'FR', 'SA'], ints = v => String(v || '').split(',').map(Number).filter(n => Number.isInteger(n) && n), dow = u => new Date(u).getUTCDay();
  const by = String(r.BYDAY || '').split(',').map(x => /^([+-]?\d{1,2})?(SU|MO|TU|WE|TH|FR|SA)$/.exec(x.trim())).filter(Boolean).map(m => [+(m[1] || 0), WD.indexOf(m[2])]);
  const md = ints(r.BYMONTHDAY), mo = ints(r.BYMONTH), pos = ints(r.BYSETPOS), step = Math.max(1, Math.floor(+r.INTERVAL) || 1), max = r.COUNT === undefined ? 750 : Math.min(750, Math.max(1, +r.COUNT || 1));
  const f = new Date(first), y = f.getUTCFullYear(), m = f.getUTCMonth(), d = f.getUTCDate(), wk = Math.max(0, r.WKST ? WD.indexOf(r.WKST) : 1), out = [];
  const span = (a, z) => { const l = []; for (let u = a; u <= z; u += DAY) l.push(u); return l; }, onDay = u => !by.length || by.some(b => b[1] === dow(u)), onMonth = u => !mo.length || mo.includes(new Date(u).getUTCMonth() + 1);
  const size = u => { const x = new Date(u); return new Date(Date.UTC(x.getUTCFullYear(), x.getUTCMonth() + 1, 0)).getUTCDate(); }, onDate = u => { const n = new Date(u).getUTCDate(); return !md.length || md.includes(n) || md.includes(n - size(u) - 1); };
  const ranked = (a, z) => by.flatMap(([n, w]) => { const l = span(a, z).filter(u => dow(u) === w); return n ? l.slice(n > 0 ? n - 1 : n, n > 0 ? n : n + 1 || undefined) : l; });
  const month = (yy, mm) => { const a = Date.UTC(yy, mm, 1), z = a + (size(a) - 1) * DAY; return md.length ? span(a, z).filter(u => onDate(u) && onDay(u)) : by.length ? ranked(a, z) : d <= size(a) ? [a + (d - 1) * DAY] : []; };
  for (let i = 0; i < 4000 && out.length < max; i++) {
    let a, l;
    if (r.FREQ === 'DAILY') { a = first + i * step * DAY; l = [a].filter(u => onDay(u) && onDate(u) && onMonth(u)); }
    else if (r.FREQ === 'WEEKLY') { a = first - ((dow(first) - wk + 7) % 7) * DAY + i * step * 7 * DAY; l = span(a, a + 6 * DAY).filter(u => (by.length ? onDay(u) : dow(u) === dow(first)) && onMonth(u)); }
    else if (r.FREQ === 'MONTHLY') { a = Date.UTC(y, m + i * step, 1); l = onMonth(a) ? month(y, m + i * step) : []; }
    else { const yy = y + i * step; a = Date.UTC(yy, 0, 1); l = !mo.length && !md.length && by.length ? ranked(a, Date.UTC(yy, 11, 31)) : (mo.length ? mo.map(x => x - 1) : md.length ? [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11] : [m]).flatMap(x => month(yy, x)); }
    if (a > end) break;
    l = [...new Set(l)].sort((p, q) => p - q); if (pos.length) l = l.filter((_, k) => pos.includes(k + 1) || pos.includes(k - l.length));
    for (const v of l) if (v >= first && v <= end && out.length < max) out.push(v);
  }
  return out;
}
const ruleOf = t => Object.fromEntries(t.toUpperCase().split(';').map(x => x.split('=')));
// Lecture rapide du calendrier : seuls les cours de la période sont analysés, pour rester dans l'offre gratuite.
function nearEvents(text, from, to) {
  const DAY = 864e5, out = [], series = [], apart = new Set(), ymd = t => new Date(t).toISOString().slice(0, 10).replace(/-/g, ''), lo = ymd(from - DAY), hi = ymd(to + DAY);
  const when = l => { const m = l && /^([^:]*):(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)?(Z)?/.exec(l); if (!m) return 0; const u = Date.UTC(+m[2], m[3] - 1, +m[4], +m[5], +m[6], +(m[7] || 0)); return m[8] ? u : /TZID/i.test(m[1]) && !/Europe\/Paris/i.test(m[1]) ? 0 : fromParis(u); };
  for (let i = 0; (i = text.indexOf('BEGIN:VEVENT', i)) >= 0;) {
    const z = text.indexOf('END:VEVENT', i); if (z < 0) break; const raw = text.slice(i, z); i = z;
    const d = /DTSTART[^:\r\n]*:(\d{8})/.exec(raw), lone = raw.includes('RECURRENCE-ID'), many = !lone && /^(?:RRULE|RDATE)[:;]/m.test(raw); if (!d || (!lone && (d[1] > hi || (!many && d[1] < lo)))) continue;
    const b = raw.replace(/\r?\n[ \t]/g, '');
    const get = n => (new RegExp('^' + n + '((?:;[^:\\r\\n]*)?:[^\\r\\n]*)', 'm').exec(b) || [])[1], val = n => { const l = get(n); return l ? l.slice(l.indexOf(':') + 1).replace(/\\([nN,;\\])/g, (_, c) => c === 'n' || c === 'N' ? '\n' : c).trim() : ''; };
    const uid = val('UID'), rid = lone ? when(get('RECURRENCE-ID')) : 0; if (lone) { if (!rid) continue; apart.add(uid + '|' + rid); }
    if (/^STATUS:CANCELLED/m.test(b)) continue;
    const s = when(get('DTSTART')), len = Math.max(0, (when(get('DTEND')) || s + 36e5) - s), x = { t: val('SUMMARY') || 'Cours', p: val('LOCATION').slice(0, 80) }; if (!s) continue;
    if (many) { series.push({ uid, s, len, x, b, utc: /Z\s*$/.test(get('DTSTART')), rule: val('RRULE') }); continue; }
    if (s + len > from && s < to) out.push({ u: 'u|' + uid + (lone ? '|' + rid : ''), ...x, s, e: s + len });
  }
  // Cours répétés : une ligne par date, avec le même identifiant que dans l'application (UID + date).
  for (const c of series) {
    const all = n => c.b.split(/\r?\n/).filter(l => l.startsWith(n)).flatMap(l => { const k = l.indexOf(':'); return l.slice(k + 1).split(',').map(v => when(l.slice(0, k + 1) + v.split('/')[0])).filter(Boolean); });
    const wall = c.utc ? c.s : c.s + parisOff(c.s), first = Math.floor(wall / DAY) * DAY, real = u => c.utc ? u : fromParis(u); let starts = [c.s];
    if (c.rule) {
      const r = ruleOf(c.rule), m = /^(\d{4})(\d\d)(\d\d)(?:T(\d\d)(\d\d)(\d\d)?(Z)?)?/.exec(r.UNTIL || ''), v = m && Date.UTC(+m[1], m[2] - 1, +m[3], +(m[4] || 0), +(m[5] || 0), +(m[6] || 0)), lim = !m ? c.s + 730 * DAY : m[7] ? v : m[4] ? real(v) : fromParis(v) + DAY - 1;
      const l = ruleDays(r, first, Math.min(lim, to) + DAY).map(u => real(u + wall - first)).filter(t => t <= lim); if (l.length) starts = l;
    }
    const ex = new Set(all('EXDATE'));
    for (const t of new Set([...starts, ...all('RDATE')])) if (!ex.has(t) && !apart.has(c.uid + '|' + t) && t + c.len > from && t < to) out.push({ u: c.uid ? 'u|' + c.uid + '|' + t : 'u|', ...c.x, s: t, e: t + c.len });
  }
  return out;
}
// Compare le calendrier de la fac au dernier état connu, met cet état à jour et renvoie les messages utiles.
function pushDiff(d, list, now, to) {
  const uid = new Map(list.map(x => [x.u, x])), key = new Map(list.map(x => [x.s + '|' + x.t, x])), known = new Set(d.hide), used = new Set(), keep = [], gone = [], msgs = []; let looked = 0;
  const moved = (e, m) => ['Cours déplacé', e.t + ' : ' + dayName(m.s, now) + ' à ' + clock(m.s) + (m.p ? ', ' + m.p : '') + ' (avant : ' + dayName(e.s, now) + ' à ' + clock(e.s) + ')'];
  for (const e of d.ev) {
    known.add(e.k); known.add(e.s + '|' + e.t); if (e.e <= now) continue;
    const m = uid.get(e.k) || key.get(e.k) || (e.k && key.get(e.s + '|' + e.t)); if (m) used.add(m);
    if (e.m || e.s <= now || e.s >= to) { keep.push(e); continue; }
    looked++; if (!m) { gone.push(e); continue; }
    if (m.s !== e.s) msgs.push(moved(e, m));
    else if (m.p !== e.p && m.p) msgs.push([e.p ? 'Salle changée' : 'Salle indiquée', e.t + ', ' + dayName(e.s, now) + ' à ' + clock(e.s) + ' : ' + m.p + (e.p ? ' (avant : ' + e.p + ')' : '')]);
    keep.push({ ...e, s: m.s, e: m.e, p: m.p });
  }
  // Une série qui change d'heure : chaque date est rapprochée de la nouvelle date la plus proche de la même série.
  const base = k => (/^(u\|.+)\|\d{9,}$/.exec(k) || [])[1];
  for (const e of gone.slice()) {
    const k = base(e.k); if (!k) continue;
    const m = list.filter(x => base(x.u) === k && !used.has(x) && !known.has(x.u) && x.s > now && Math.abs(x.s - e.s) < 3024e5).sort((a, b) => Math.abs(a.s - e.s) - Math.abs(b.s - e.s))[0]; if (!m) continue;
    used.add(m); gone.splice(gone.indexOf(e), 1); keep.push({ ...e, k: m.u, s: m.s, e: m.e, p: m.p }); msgs.push(moved(e, m));
  }
  // Beaucoup de cours disparus d'un coup : plutôt un calendrier incomplet, donc on garde tout sans alerter.
  if (gone.length > 3 && gone.length > looked / 2) keep.push(...gone);
  else for (const e of gone) msgs.push(['Cours retiré', e.t + ', ' + dayName(e.s, now) + ' à ' + clock(e.s) + ', n’est plus dans l’emploi du temps.']);
  for (const x of list) if (!used.has(x) && x.s > now && !known.has(x.u) && !known.has(x.s + '|' + x.t)) { keep.push({ k: x.u, t: x.t.slice(0, 100), p: x.p, s: x.s, e: x.e }); if (x.s < d.to) msgs.push(['Cours ajouté', x.t.slice(0, 100) + ', ' + dayName(x.s, now) + ' à ' + clock(x.s) + (x.p ? ', ' + x.p : '')]); }
  // d.to : date jusqu'où les cours étaient déjà connus. Au-delà, un cours qui entre dans la période n'est pas un ajout.
  d.to = Math.max(d.to, to); d.ev = keep.sort((a, b) => a.s - b.s).slice(0, 250);
  return msgs.length > 1 ? [{ title: msgs.length + ' changements dans ton emploi du temps', body: msgs.slice(0, 3).map(m => m.join(' : ')).join('\n'), tag: 'edt' + now }] : msgs.map(m => ({ title: m[0], body: m[1], tag: 'edt' + now }));
}
async function pushChanges(d, now, upd) {
  d.to = d.to || upd + 21 * 864e5;
  const text = await (await calendar({ url: d.ical })).text(), to = now + 14 * 864e5; if (!/END:VCALENDAR\s*$/.test(text.slice(-200))) return [];
  const list = nearEvents(text, now, to), count = new Map();
  // Sans identifiant unique, un cours est reconnu par son heure et son titre.
  for (const x of list) count.set(x.u, (count.get(x.u) || 0) + 1);
  for (const x of list) if (x.u === 'u|' || count.get(x.u) > 1) x.u = x.s + '|' + x.t;
  return list.length ? pushDiff(d, list, now, to) : [];
}
function pushTimed(d, last, now) {
  const out = [];
  if (d.lead) for (const e of d.ev) { const at = e.s - d.lead * 6e4; if (at > last && at <= now && e.s > now - 6e4) { const n = Math.max(0, Math.round((e.s - now) / 6e4)); out.push({ title: (n ? 'Dans ' + (n === 60 ? '1 h' : n + ' min') : 'Maintenant') + ' : ' + e.t, body: (e.p ? e.p + ' · ' : '') + clock(e.s) + ' – ' + clock(e.e), tag: 'c' + e.s }); } }
  if (d.morn >= 0) { const at = mornAt(d, now), l = d.ev.filter(e => parisDay(e.s) === parisDay(now) && e.e > now); if (at > last && at <= now && now - at < 72e5 && l.length) out.push({ title: 'Ta journée : ' + l.length + ' cours', body: 'De ' + clock(l[0].s) + ' à ' + clock(Math.max(...l.map(e => e.e))) + '. Premier cours : ' + l[0].t + (l[0].p ? ', ' + l[0].p : '') + '.', tag: 'jour', tab: 'home' }); }
  return out.slice(0, 5);
}
// Chaque minute : seules les lignes dont l'heure est venue sont lues. La ligne est réservée avant l'envoi, donc jamais de doublon.
async function pushTick(env, now) {
  if (!env.MEM) return; const db = env.MEM; let read = false;
  const rows = (await db.prepare('SELECT id,last,chk,upd,blob FROM push WHERE due<=? ORDER BY due LIMIT 4').bind(now).all()).results;
  for (const r of rows) {
    try {
      const d = await unseal(env, 'push|' + r.id, r.blob); if (!d) { await pushDrop(env, r.id); continue; }
      let out = [], chk = r.chk, blob = r.blob;
      if (((d.ical && d.chg) || d.note) && chk <= now && !read) {
        read = true; chk = nextCheck(now);
        if (d.ical && d.chg) try { out = (await pushChanges(d, now, r.upd)).map(m => ({ ...m, keep: 1 })); } catch (e) { console.error('push edt', String((e && e.message) || e).slice(0, 80)); }
        if (d.note) try { out.push(...await pushNotes(d, now)); } catch (e) { console.error('push notes', String((e && e.message) || e).slice(0, 80)); }
        blob = await seal(env, 'push|' + r.id, d);
      }
      out.push(...pushTimed(d, r.last, now));
      const ok = await db.prepare('UPDATE push SET last=?, chk=?, due=?, blob=? WHERE id=? AND upd=? AND last=?').bind(now, chk, nextDue(d, now, chk), blob, r.id, r.upd, r.last).run(); if (!ok.meta.changes) continue;
      for (const m of out) { const st = await pushPost(env, d.sub, m); if (st === 404 || st === 410) { await pushDrop(env, r.id); break; } }
    } catch (e) { console.error('push tick', String((e && e.message) || e).slice(0, 120)); }
  }
}

// ---------- Entrée ----------
const SERVICES = { grades, moodle, course, activity, file: moodleFile, doc: moodleDoc, mascol, mails: anyMails, mail: anyMail, part: anyFile };
const ipOf = r => r.headers.get('CF-Connecting-IP') || 'x';
// Limite large, comptée par session et par type de demande : le Wi-Fi partagé de la fac ne pénalise personne.
async function quota(env, key) { if (!env.LIMIT2) return; const { success } = await env.LIMIT2.limit({ key }); if (!success) throw new Fail(429, 'Trop de demandes. Attends une minute.', 'busy'); }
async function api(request, env, name) {
  const headers = new Headers({ ...SAFE, 'Cache-Control': 'no-store' }); let live = null;
  try {
    if (request.method !== 'POST') throw new Fail(405, 'Méthode refusée.');
    if (request.headers.get('Origin') !== new URL(request.url).origin) throw new Fail(403, 'Origine refusée.');
    const raw = await readText(request, name === 'ai' || name.startsWith('mem') ? 600000 : name.startsWith('push') ? 150000 : 8000, 'Demande trop longue.');
    let body; try { body = JSON.parse(raw || '{}') || {}; } catch { throw new Fail(400, 'Demande invalide.'); }
    let out;
    if (name === 'calendar') { await quota(env, 'calendar|' + ipOf(request)); out = await calendar(body); }
    else if (AIPATHS.includes(name)) out = await assistant(request, env, name, body, headers);
    else if (name === 'logout') { clearSession(headers, body.all === true); await pushDrop(env, body.push); out = { ok: true }; }
    else if (name === 'login') {
      const s = { u: String(body.u || '').trim(), p: String(body.p || ''), g: b64(crypto.getRandomValues(new Uint8Array(12))), t: 0, jar: {}, before: '{}' };
      await quota(env, 'login|' + ipOf(request));
      const { success } = await env.LIMIT.limit({ key: ipOf(request) + '|' + s.u.toLowerCase().slice(0, 80) });
      if (!success) throw new Fail(429, 'Trop d’essais. Attends une minute.', 'blocked');
      if (!/^[\w.-]{3,80}$/.test(s.u) || !s.p || s.p.length > 300) throw new Fail(400, 'Remplis ton identifiant et ton mot de passe.');
      await authenticate(s, await browse(s, CAS));
      if (!(s.jar['cas.univ-lyon1.fr'] || {})['TGC-CAS']) throw new Fail(502, 'Lyon 1 n’a pas ouvert de session. Vérifie ton compte sur le site de la fac.');
      await setSession(env, s, headers); out = { ok: true };
    } else if (Object.hasOwn(SERVICES, name)) {
      const s = await openSession(request, env);
      if (!s) throw new Fail(401, 'Connecte-toi à ton compte Lyon 1.', 'login');
      await quota(env, name + '|' + s.g + '|' + s.u);
      live = s; out = await SERVICES[name](s, body);
      await setSession(env, s, headers);
    } else if (MEMS.includes(name)) {
      const s = await openSession(request, env);
      if (!s) throw new Fail(401, 'Connecte-toi à ton compte Lyon 1.', 'login');
      await quota(env, name + '|' + s.g + '|' + s.u);
      out = await memory(env, s.u, name, body, readCookies(request));
    } else if (PUSHES.includes(name)) {
      const s = await openSession(request, env);
      if (!s) throw new Fail(401, 'Connecte-toi à ton compte Lyon 1.', 'login');
      await quota(env, name + '|' + s.g + '|' + s.u);
      out = await pushApi(env, s.u, name, body);
    } else throw new Fail(404, 'Introuvable.');
    if (out instanceof Response) { for (const [k, v] of out.headers) headers.set(k, v); return new Response(out.body, { headers }); }
    return Response.json(out, { headers });
  } catch (e) {
    const f = e instanceof Fail ? e : new Fail(500, 'Erreur inattendue du relais.');
    if (f !== e) console.error(name, e && e.name);
    if (f.status === 401) clearSession(headers);
    // Une session ouverte reste gardée même si la suite échoue : sinon Moodle se reconnecterait et renverrait un mail d'alerte.
    else if (live) { try { await setSession(env, live, headers); } catch {} }
    return Response.json({ error: f.message, code: f.code }, { status: f.status, headers });
  }
}
export default {
  async scheduled(event, env) { await pushTick(env, Date.now()); },
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (path.startsWith('/api/')) return api(request, env, path.slice(5));
    const f = FILES[path];
    if (!f) return new Response('Page introuvable', { status: 404, headers: SAFE });
    if (request.method !== 'GET' && request.method !== 'HEAD') return new Response(null, { status: 405, headers: SAFE });
    return new Response(request.method === 'HEAD' ? null : f[0], { headers: { ...SAFE, 'Content-Type': f[1] } });
  }
};


