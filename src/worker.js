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
    courses: c.courses.map(x => ({ id: x.id, name: x.fullname, cat: x.coursecategory || '', progress: x.hasprogress ? x.progress : null })),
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
async function moodleFile(s, body) {
  const url = MOODLE + '/mod/resource/view.php?redirect=1&id=' + number(body.id);
  let r = await browse(s, url);
  if (r.url.pathname.startsWith('/login') || r.url.pathname.startsWith('/enrol')) { await moodlePage(s); r = await browse(s, url); }
  if (r.text) {
    const link = /https:\/\/moodle\.univ-lyon1\.fr\/pluginfile\.php\/[^"'<>\s]+/.exec(r.text);
    if (!link) throw new Fail(502, 'Ce document ne peut pas être ouvert ici.');
    r = await browse(s, link[0].replace(/&amp;/g, '&'));
  }
  if (r.status !== 200 || r.text) throw new Fail(502, 'Ce document ne peut pas être ouvert ici.');
  return new Response(r.res.body, { headers: { 'Content-Type': 'application/octet-stream', 'X-Type': (r.res.headers.get('Content-Type') || '').split(';')[0], 'X-Name': encodeURIComponent(decodeURIComponent(r.url.pathname.split('/').pop())) } });
}
async function mascol(s, body) {
  const path = String(body.path || '/etu');
  if (!/^\/etu(\/[\w\/.-]*)?(\?[\w=&%.-]*)?$/.test(path) || path.includes('..') || /logout|deconn|suppr|delete|remove|valid|annul|confirm|submit|save/i.test(path)) throw new Fail(400, 'Cette page s’ouvre seulement sur le site Mascol.');
  const r = await open(s, MASCOL + path);
  const main = /<main[\s\S]*<\/main>/i.exec(r.text) || /<body[\s\S]*<\/body>/i.exec(r.text);
  return { path: r.url.pathname + r.url.search, html: (main ? main[0] : r.text).replace(/<(script|style|svg|nav|noscript)\b[\s\S]*?<\/\1>/gi, '').slice(0, 400000) };
}

// ---------- Mails : IMAP en lecture seule (EXAMINE et BODY.PEEK ne modifient rien) ----------
function lat(b) { let o = ''; for (let i = 0; i < b.length; i += 8192) o += String.fromCharCode.apply(null, b.subarray(i, i + 8192)); return o; }
class Imap {
  constructor() {
    this.s = connect({ hostname: 'accesbv.univ-lyon1.fr', port: 993 }, { secureTransport: 'on', allowHalfOpen: false });
    this.s.closed.catch(() => {});
    this.r = this.s.readable.getReader(); this.w = this.s.writable.getWriter();
    this.b = new Uint8Array(0); this.n = 0;
    this.t = setTimeout(() => this.end(), 25000);
  }
  end() { clearTimeout(this.t); try { this.s.close().catch(() => {}); } catch {} }
  async more() {
    const { value, done } = await this.r.read();
    if (done) throw new Fail(504, 'Le serveur de mails a coupé la connexion.');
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
  async cmd(c) {
    await this.send(c); const all = [], tag = 'a' + this.n + ' ';
    for (;;) {
      const r = await this.reply();
      if (r[0].startsWith(tag)) { if (!r[0].startsWith(tag + 'OK')) { const e = new Fail(502, 'Le serveur de mails a refusé la demande.'); e.no = true; throw e; } return all; }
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
  let im;
  try {
    im = new Imap(); await im.line();
    const lit = v => '{' + enc.encode(v).length + '+}\r\n' + v;
    try { await im.cmd('LOGIN ' + lit(s.u) + ' ' + lit(s.p)); }
    catch (e) { if (e.no) throw new Fail(403, 'Le serveur de mails refuse ton identifiant ou ton mot de passe.', 'mail'); throw e; }
    return await work(im);
  } catch (e) { if (im) im.end(); if (e instanceof Fail) throw e; throw new Fail(504, 'Le serveur de mails ne répond pas.'); }
}
const mails = s => mailbox(s, async im => {
  const st = await im.cmd('STATUS INBOX (MESSAGES UNSEEN)');
  const line = st.map(x => x.join('')).join(' '), total = +(/MESSAGES (\d+)/.exec(line) || [0, 0])[1], unseen = +(/UNSEEN (\d+)/.exec(line) || [0, 0])[1];
  let list = [];
  if (total) {
    await im.cmd('EXAMINE INBOX');
    list = (await im.cmd('FETCH ' + Math.max(1, total - 39) + ':* (UID FLAGS INTERNALDATE ENVELOPE)')).filter(r => /^\* \d+ FETCH/.test(r[0])).map(fields).filter(f => f.UID && f.ENVELOPE).map(f => {
      const from = (f.ENVELOPE[2] || [])[0] || [];
      return { uid: +f.UID, seen: (f.FLAGS || []).includes('\\Seen'), date: f.INTERNALDATE, subject: f.ENVELOPE[1] || '', name: from[0] || '', mail: from[2] ? from[2] + '@' + from[3] : '' };
    }).reverse();
  }
  im.end(); return { unseen, total, list };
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
  im.end();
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
  clearTimeout(im.t);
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

// ---------- Emploi du temps ----------
async function calendar(body) {
  let url;
  try { url = new URL(String(body.url).trim().replace(/^(webcals?|http):/i, 'https:')); } catch { throw new Fail(400, 'Ce lien n’est pas valide.'); }
  if (!allowed(url)) throw new Fail(400, 'Seuls les liens univ-lyon1.fr sont acceptés.');
  try {
    const signal = AbortSignal.timeout(15000);
    for (let hop = 0; hop < 4; hop++) {
      if (url.hostname === 'cas.univ-lyon1.fr') throw new Fail(422, 'Cette page demande une connexion : il faut le lien iCal généré par l’export.');
      const r = await fetch(url, { redirect: 'manual', signal, headers: { Accept: 'text/calendar,*/*' } });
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
const SERVICES = { grades, moodle, course, file: moodleFile, mascol, mails, mail, part: mailFile };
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
