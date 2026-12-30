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
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-cache'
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
async function unseal(env, kind, text) {
  try {
    const [iv, c] = text.split('.').map(unb64);
    return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(kind) }, await aes(env), c)));
  } catch { return null; }
}
const ID = '__Host-md-id', JAR = '__Host-md-jar';
const cookie = (name, value, age) => name + '=' + value + '; Path=/; Max-Age=' + age + '; HttpOnly; Secure; SameSite=Strict';
function readCookies(request) {
  const out = {};
  for (const c of (request.headers.get('Cookie') || '').split(/; */)) { const i = c.indexOf('='); if (i > 0) out[c.slice(0, i)] = c.slice(i + 1); }
  return out;
}
async function setSession(env, s, headers) {
  headers.append('Set-Cookie', cookie(ID, await seal(env, 'id', { u: s.u, p: s.p }), 34560000));
  const now = JSON.stringify(s.jar);
  if (now === s.before) return;
  let v = await seal(env, 'jar', s.jar);
  if (v.length > 3800) v = await seal(env, 'jar', { 'cas.univ-lyon1.fr': s.jar['cas.univ-lyon1.fr'] || {} });
  if (v.length <= 3800) headers.append('Set-Cookie', cookie(JAR, v, 86400));
}
function clearSession(headers) { headers.append('Set-Cookie', cookie(ID, '', 0)); headers.append('Set-Cookie', cookie(JAR, '', 0)); }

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
    if (res.status >= 300 && res.status < 400 && to) { url = new URL(to, url); opt = {}; continue; }
    const text = /html|json/.test(res.headers.get('Content-Type') || 'html') ? await res.text() : '';
    return { url, status: res.status, res, text };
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
  const d = new Date(), y = d.getUTCFullYear(), m = d.getUTCMonth() + 1;
  let sem = m >= 9 ? y + '/Automne' : m === 1 ? (y - 1) + '/Automne' : y + '/Printemps';
  if (body.sem) { if (!/^\d{4}\/[A-Za-zÀ-ÿ]{3,20}$/.test(body.sem)) throw new Fail(400, 'Semestre inconnu.'); sem = body.sem; }
  const r = await open(s, TOMUSS + '/S/' + sem);
  const m2 = /display_update\((\[.*?),\s*"Top"/.exec(r.text);
  if (m2) return { sem, raw: m2[1] };
  if (r.text.length < 3000) { const t = /id=["']?t["']?[^>]*>\s*([\d.]+)/.exec(r.text); return { sem, wait: Math.min(60, Math.ceil(t ? +t[1] : 15) + 2) }; }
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
  return k[1];
}
async function ajax(s, key, calls) {
  const r = await browse(s, MOODLE + '/lib/ajax/service.php?sesskey=' + key, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
    body: JSON.stringify(calls.map((c, index) => ({ index, methodname: c[0], args: c[1] })))
  });
  let j; try { j = JSON.parse(r.text); } catch { throw new Fail(502, 'Réponse Moodle illisible.', 'format'); }
  if (!Array.isArray(j)) throw new Fail(502, 'Moodle a refusé la demande.');
  return calls.map((_, i) => j[i] && !j[i].error ? j[i].data : null);
}
async function moodle(s) {
  const key = await moodlePage(s);
  const [c, e] = await ajax(s, key, [
    ['core_course_get_enrolled_courses_by_timeline_classification', { offset: 0, limit: 0, classification: 'all', sort: 'fullname' }],
    ['core_calendar_get_action_events_by_timesort', { limitnum: 30, timesortfrom: Math.floor(Date.now() / 1000) - 86400 }]
  ]);
  if (!c) throw new Fail(502, 'Moodle ne donne pas la liste des cours.');
  return {
    courses: c.courses.map(x => ({ id: x.id, name: x.fullname, cat: x.coursecategory || '', progress: x.hasprogress ? x.progress : null, fav: !!x.isfavourite, end: x.enddate || 0 })),
    events: ((e && e.events) || []).map(x => ({ name: x.activityname || x.name, course: x.course ? x.course.fullname : '', at: x.timesort * 1000, url: x.url }))
  };
}
const number = v => { const n = Number(v); if (!Number.isInteger(n) || n < 1) throw new Fail(400, 'Demande invalide.'); return n; };
async function course(s, body) {
  const id = number(body.id);
  const [state] = await ajax(s, await moodlePage(s), [['core_courseformat_get_state', { courseid: id }]]);
  if (!state) throw new Fail(502, 'Ce cours ne peut pas être affiché ici.');
  const d = JSON.parse(state), by = {};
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
const ACTIVITY = /^\/mod\/(?:(?:assign|attendance|book|choice|choicegroup|data|feedback|folder|forum|glossary|page|questionnaire|quiz|scheduler|url|wiki|workshop)\/view\.php\?id=\d+(?:&chapterid=\d+)?|forum\/discuss\.php\?d=\d+)$/;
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
  if (r.status !== 200 || r.text) throw new Fail(502, 'Ce document ne peut pas être ouvert ici.');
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
  if (r.url.pathname.startsWith('/login') || r.url.pathname.startsWith('/enrol')) { await moodlePage(s); r = await browse(s, url); }
  if (r.text) {
    const link = /https:\/\/moodle\.univ-lyon1\.fr\/pluginfile\.php\/[^"'<>\s]+/.exec(r.text);
    if (!link) throw new Fail(502, 'Ce document ne peut pas être ouvert ici.');
    r = await browse(s, link[0].replace(/&amp;/g, '&'));
  }
  return sendFile(r);
}
async function mascol(s, body) {
  const path = String(body.path || '/etu');
  if (!/^\/[\w\/.~%-]*(\?[\w=&%.+~:;,\/-]*)?$/.test(path) || path.startsWith('//') || path.includes('..') || /logout|deconn|suppr|delete|remove|valid|annul|confirm|submit|save/i.test(path)) throw new Fail(400, 'Cette page s’ouvre seulement sur le site Mascol.');
  const r = await open(s, MASCOL + path);
  if (r.url.origin !== MASCOL) throw new Fail(502, 'Cette page s’ouvre seulement sur le site Mascol.');
  if (!r.text && !/html|json/.test(r.res.headers.get('Content-Type') || 'html')) return sendFile(r);
  const page = r.text.replace(/<(script|style|svg|noscript)\b[\s\S]*?<\/\1>/gi, ''), main = /<main[\s\S]*<\/main>/i.exec(page), all = main || /<body[\s\S]*<\/body>/i.exec(page);
  const html = (all ? all[0] : page).replace(/<(nav|aside)\b[\s\S]*?<\/\1>/gi, '').replace(main ? /$^/ : /<footer\b[\s\S]*?<\/footer>/gi, '');
  return { path: r.url.pathname + r.url.search, html: html.slice(0, 400000), menu: (page.match(/<(nav|aside)\b[\s\S]*?<\/\1>/gi) || []).join('').slice(0, 100000) };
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
      else if (c === '"') { let v = ''; i++; while (i < p.length && p[i] !== '"') { if (p[i] === '\\') i++; v += p[i++]; } i++; put(v); }
      else { let j = i; while (j < p.length && !' ()"'.includes(p[j])) j++; const v = p.slice(i, j); put(v === 'NIL' ? null : v); i = j; }
    }
  });
  return root;
}
const fields = r => { const l = tree(r)[3] || [], o = {}; for (let i = 0; i + 1 < l.length; i += 2) o[String(l[i]).toUpperCase()] = l[i + 1]; return o; };
async function mailbox(s, work) {
  const begin = Date.now(), lit = v => '{' + enc.encode(v).length + '+}\r\n' + v;
  let last;
  for (const host of MAILHOSTS) {
    let im, step = 'connexion';
    try {
      im = new Imap(host); await im.line();
      step = 'identification'; im.ms = 20000;
      try { await im.cmd('LOGIN ' + lit(s.u) + ' ' + lit(s.p)); }
      catch (e) { if (e.no) throw new Fail(403, 'Le serveur de mails refuse ton identifiant ou ton mot de passe.', 'mail'); throw e; }
      step = 'lecture';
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
  const pairs = a => { const o = {}; for (let i = 0; Array.isArray(a) && i + 1 < a.length; i += 2) o[String(a[i]).toLowerCase().replace(/\*.*$/, '')] = a[i + 1]; return o; };
  const disp = node.slice(7).find(x => Array.isArray(x) && /^(attachment|inline)$/i.test(x[0]));
  const p = pairs(node[2]), d = disp ? pairs(disp[1]) : {};
  out.push({ part: path || '1', type: (node[0] + '/' + node[1]).toLowerCase(), charset: p.charset || 'utf-8', enc: String(node[5] || '7bit').toLowerCase(), size: +node[6] || 0, name: d.filename || p.name || '', attached: !!disp && /^attachment$/i.test(disp[0]) });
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
    this.u = s.u; this.p = s.p; this.b = new Uint8Array(0); this.ms = 12000;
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
  async take(n, out) { while (n > 0) { if (!this.b.length) this.b = await this.chunk(); const x = this.b.subarray(0, n); this.b = this.b.subarray(x.length); n -= x.length; if (out) out.push(x); } }
  async post(auth, xml) {
    const body = enc.encode(xml);
    await this.w.write(join(enc.encode('POST /EWS/Exchange.asmx HTTP/1.1\r\nHost: ' + EWSHOST + '\r\nUser-Agent: MaDoua/2.0\r\nAccept: text/xml\r\nContent-Type: text/xml; charset=utf-8\r\nConnection: Keep-Alive\r\n' + (auth ? 'Authorization: NTLM ' + auth + '\r\n' : '') + 'Content-Length: ' + body.length + '\r\n\r\n'), body));
    let status, h;
    do { status = +(/^HTTP\/1\.\d (\d+)/.exec(await this.line()) || [])[1]; h = []; for (let l; (l = await this.line());) h.push(l); } while (status === 100);
    const get = n => (h.find(l => l.toLowerCase().startsWith(n + ':')) || '').slice(n.length + 1).trim(), out = [];
    if (/chunked/i.test(get('transfer-encoding'))) { for (let n; (n = parseInt(await this.line(), 16));) { await this.take(n, out); await this.line(); } while (await this.line()); }
    else await this.take(+get('content-length') || 0, out);
    const td = new TextDecoder(); let text = ''; for (const x of out) text += td.decode(x, { stream: true });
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
function tagOf(x, name) { const i = x.indexOf('<' + name); if (i < 0) return ''; const a = x.indexOf('>', i); if (x[a - 1] === '/') return ''; const z = x.indexOf('</' + name + '>', a); return z < 0 ? '' : unxml(x.slice(a + 1, z)); }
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
  const odd = items.split(/(?=<t:ItemId )/).slice(1).find(x => !anyDate(x));
  return {
    ews: true, partial: false, odd: odd ? [...new Set([...odd.matchAll(/<(t:\w+)/g)].map(m => m[1]))].join(' ').slice(0, 300) + ' | ' + tagOf(odd, DATES[0]).slice(0, 40) : '', unseen: +tagOf(folder, 't:UnreadCount') || 0, total: +tagOf(folder, 't:TotalCount') || 0,
    list: items.split(/(?=<t:ItemId )/).slice(1).map(x => { const from = tagOf(x, 't:From') ? x.slice(x.indexOf('<t:From>'), x.indexOf('</t:From>')) : ''; return { uid: idOf(x, 'ItemId'), seen: tagOf(x, 't:IsRead') !== 'false', at: anyDate(x), subject: tagOf(x, 't:Subject'), name: tagOf(from, 't:Name'), mail: (tagOf(from, 't:EmailAddress').match(/^[^\s@\/]+@\S+$/) || [''])[0] }; })
  };
}
function readMail(x) {
  const type = (/<t:Body [^>]*BodyType="(\w+)"/.exec(x) || [])[1], raw = tagOf(x, 't:Body').slice(0, 400000);
  return {
    ews: true, at: whenOf(x.slice(0, x.indexOf('<t:Body')) + x.slice(x.indexOf('</t:Body>'))), text: raw ? { type: type === 'HTML' ? 'text/html' : 'text/plain', raw } : null,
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
  c.ms = 25000; const x = await c.call('<m:GetAttachment><m:AttachmentIds><t:AttachmentId Id="' + id + '"/></m:AttachmentIds></m:GetAttachment>');
  const i = x.indexOf('<t:Content>'), z = x.indexOf('</t:Content>', i); if (i < 0 || z < 0) throw new Fail(404, 'pièce jointe introuvable');
  return new Response(x.slice(i + 11, z), { headers: { 'Content-Type': 'application/octet-stream' } });
}));
// EWS d'abord ; IMAP seulement si EWS échoue.
async function anyMails(s, body) {
  const from = body.from ? number(body.from) : 0;
  let first;
  try { return await ewsMails(s, from); } catch (e) { first = e; console.error('ews', e.status, e.message); }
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
      if (Number(r.headers.get('Content-Length')) > 4e6) throw new Fail(413, 'Calendrier trop volumineux.');
      const text = (await r.text()).trimStart();
      if (!text.startsWith('BEGIN:VCALENDAR')) throw new Fail(422, 'Ce lien ouvre une page, pas un calendrier iCal.');
      return new Response(text, { headers: { 'Content-Type': 'text/calendar; charset=utf-8' } });
    }
    throw new Fail(422, 'Trop de redirections.');
  } catch (e) { if (e instanceof Fail) throw e; throw new Fail(504, 'Le serveur de Lyon 1 ne répond pas.'); }
}

// ---------- Entrée ----------
const SERVICES = { grades, moodle, course, activity, file: moodleFile, doc: moodleDoc, mascol, mails: anyMails, mail: anyMail, part: anyFile };
async function api(request, env, name) {
  const headers = new Headers({ ...SAFE, 'Cache-Control': 'no-store' });
  try {
    if (request.method !== 'POST') throw new Fail(405, 'Méthode refusée.');
    if (request.headers.get('Origin') !== new URL(request.url).origin) throw new Fail(403, 'Origine refusée.');
    const raw = await request.text();
    if (raw.length > 8000) throw new Fail(413, 'Demande trop longue.');
    let body; try { body = JSON.parse(raw || '{}') || {}; } catch { throw new Fail(400, 'Demande invalide.'); }
    let out;
    if (name === 'calendar') out = await calendar(body);
    else if (name === 'logout') { clearSession(headers); out = { ok: true }; }
    else if (name === 'login') {
      const { success } = await env.LIMIT.limit({ key: request.headers.get('CF-Connecting-IP') || 'x' });
      if (!success) throw new Fail(429, 'Trop d’essais. Attends une minute.', 'blocked');
      const s = { u: String(body.u || '').trim(), p: String(body.p || ''), jar: {}, before: '' };
      if (!/^[\w.-]{3,80}$/.test(s.u) || !s.p || s.p.length > 300) throw new Fail(400, 'Remplis ton identifiant et ton mot de passe.');
      await authenticate(s, await browse(s, CAS));
      if (!(s.jar['cas.univ-lyon1.fr'] || {})['TGC-CAS']) throw new Fail(502, 'Lyon 1 n’a pas ouvert de session. Vérifie ton compte sur le site de la fac.');
      await setSession(env, s, headers); out = { ok: true };
    } else if (Object.hasOwn(SERVICES, name)) {
      const c = readCookies(request), id = c[ID] && await unseal(env, 'id', c[ID]);
      if (!id) throw new Fail(401, 'Connecte-toi à ton compte Lyon 1.', 'login');
      const jar = (c[JAR] && await unseal(env, 'jar', c[JAR])) || {};
      const s = { u: id.u, p: id.p, jar, before: JSON.stringify(jar) };
      out = await SERVICES[name](s, body);
      await setSession(env, s, headers);
    } else throw new Fail(404, 'Introuvable.');
    if (out instanceof Response) { for (const [k, v] of out.headers) headers.set(k, v); return new Response(out.body, { headers }); }
    return Response.json(out, { headers });
  } catch (e) {
    const f = e instanceof Fail ? e : new Fail(500, 'Erreur inattendue du relais.');
    if (f !== e) console.error(name, e && e.name);
    if (f.status === 401) clearSession(headers);
    return Response.json({ error: f.message, code: f.code }, { status: f.status, headers });
  }
}
export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (path.startsWith('/api/')) return api(request, env, path.slice(5));
    const f = FILES[path];
    if (!f) return new Response('Page introuvable', { status: 404, headers: SAFE });
    if (request.method !== 'GET' && request.method !== 'HEAD') return new Response(null, { status: 405, headers: SAFE });
    return new Response(request.method === 'HEAD' ? null : f[0], { headers: { ...SAFE, 'Content-Type': f[1] } });
  }
};
