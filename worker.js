// Мої уроки: сервер. Віддає застосунок, зберігає дані в D1, щохвилини надсилає пуші про найближчі уроки.
import APP from './app.html';
import ICON from './icon.png';

const enc = new TextEncoder();
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const sha = async s => b64(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const json = (d, status = 200, headers = {}) => new Response(typeof d === 'string' ? d : JSON.stringify(d), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });

/* ---------- база ---------- */
let ready;
const init = env => ready ??= env.DB.batch([
  'CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v)',
  'CREATE TABLE IF NOT EXISTS docs(path TEXT PRIMARY KEY, data TEXT, start INTEGER, rev INTEGER NOT NULL)',
  'CREATE INDEX IF NOT EXISTS docs_rev ON docs(rev)',
  'CREATE INDEX IF NOT EXISTS docs_start ON docs(start)',
  'CREATE TABLE IF NOT EXISTS hist(path TEXT, data TEXT, at INTEGER)', // попередня версія кожного зміненого запису
  'CREATE INDEX IF NOT EXISTS hist_at ON hist(at)',
  'CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, at INTEGER)',
  'CREATE TABLE IF NOT EXISTS subs(endpoint TEXT PRIMARY KEY, p256dh TEXT, auth TEXT, at INTEGER)',
  'CREATE TABLE IF NOT EXISTS sent(path TEXT, start INTEGER, at INTEGER, PRIMARY KEY(path, start))',
  'CREATE TABLE IF NOT EXISTS tries(ip TEXT PRIMARY KEY, n INTEGER, at INTEGER)',
  "INSERT OR IGNORE INTO kv VALUES('rev', 0)",
].map(q => env.DB.prepare(q))).catch(e => { ready = null; throw e; });
const get = async (env, k) => (await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind(k).first())?.v;

const PATH = /^(lessons|students|settings)\/[\w-]{1,64}$/;
const write = async (env, ops) => {
  const rows = ops.map(({ path, data }) => {
    if (!PATH.test(path) || (data !== null && (typeof data !== 'object' || Array.isArray(data)))) throw new Error('bad');
    const plan = path.startsWith('lessons/') && data && !data.del && !data.noTime && (data.status || 'plan') === 'plan' && Number.isFinite(data.start);
    return { path, data: data && JSON.stringify(data), start: plan ? data.start : null };
  });
  const j = JSON.stringify(rows);
  const r = await env.DB.batch([
    env.DB.prepare("UPDATE kv SET v=v+1 WHERE k='rev'"),
    env.DB.prepare("INSERT INTO hist SELECT d.path, d.data, ?2 FROM json_each(?1) j JOIN docs d ON d.path=json_extract(j.value,'$.path') WHERE d.data IS NOT NULL").bind(j, Date.now()),
    env.DB.prepare("INSERT INTO docs(path,data,start,rev) SELECT json_extract(value,'$.path'), json_extract(value,'$.data'), json_extract(value,'$.start'), (SELECT v FROM kv WHERE k='rev') FROM json_each(?1) WHERE true ON CONFLICT(path) DO UPDATE SET data=excluded.data, start=excluded.start, rev=excluded.rev").bind(j),
    env.DB.prepare("SELECT v FROM kv WHERE k='rev'"),
  ]);
  return r[3].results[0].v;
};

/* ---------- вхід за кодом ---------- */
const hash = async (code, salt) => {
  const k = await crypto.subtle.importKey('raw', enc.encode(code), 'PBKDF2', false, ['deriveBits']);
  return b64(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(salt), iterations: 20000 }, k, 256));
};
const session = async env => {
  const t = b64(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare('INSERT INTO sessions VALUES(?,?)').bind(await sha(t), Date.now()).run();
  return `s=${t}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=34560000`;
};
const authed = async (req, env) => {
  const t = /(?:^|;\s*)s=([\w-]{43})/.exec(req.headers.get('cookie') || '')?.[1];
  return !!t && !!(await env.DB.prepare('SELECT 1 FROM sessions WHERE id=?').bind(await sha(t)).first());
};

/* ---------- Web Push (RFC 8291 + VAPID), без сторонніх бібліотек ---------- */
const EC = { name: 'ECDH', namedCurve: 'P-256' }, ES = { name: 'ECDSA', namedCurve: 'P-256' };
export const vapid = async env => {
  let v = await get(env, 'vapid');
  if (!v) {
    const k = await crypto.subtle.generateKey(ES, true, ['sign', 'verify']);
    v = JSON.stringify({ pub: b64(await crypto.subtle.exportKey('raw', k.publicKey)), jwk: await crypto.subtle.exportKey('jwk', k.privateKey) });
    await env.DB.prepare("INSERT OR IGNORE INTO kv VALUES('vapid', ?)").bind(v).run();
    v = await get(env, 'vapid');
  }
  return JSON.parse(v);
};
const hkdf = async (salt, ikm, info, len) => {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, len * 8));
};
export const encrypt = async (sub, text) => {
  const ua = unb64(sub.p256dh), me = await crypto.subtle.generateKey(EC, true, ['deriveBits']);
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', me.publicKey));
  const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: await crypto.subtle.importKey('raw', ua, EC, false, []) }, me.privateKey, 256));
  const ikm = await hkdf(unb64(sub.auth), secret, cat(enc.encode('WebPush: info\0'), ua, pub), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', await hkdf(salt, ikm, enc.encode('Content-Encoding: aes128gcm\0'), 16), 'AES-GCM', false, ['encrypt']);
  const body = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: await hkdf(salt, ikm, enc.encode('Content-Encoding: nonce\0'), 12) }, key, cat(enc.encode(text), new Uint8Array([2]))));
  return cat(salt, new Uint8Array([0, 0, 16, 0, 65]), pub, body);
};
const push = async (env, sub, msg) => {
  const v = await vapid(env), url = new URL(sub.endpoint);
  const part = o => b64(enc.encode(JSON.stringify(o)));
  const head = part({ typ: 'JWT', alg: 'ES256' }) + '.' + part({ aud: url.origin, exp: Math.floor(Date.now() / 1000) + 43200, sub: (await get(env, 'origin')) || 'https://example.com' });
  const key = await crypto.subtle.importKey('jwk', v.jwk, ES, false, ['sign']);
  const sig = b64(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(head)));
  const r = await fetch(sub.endpoint, { method: 'POST', body: await encrypt(sub, JSON.stringify(msg)), headers: { authorization: `vapid t=${head}.${sig}, k=${v.pub}`, 'content-encoding': 'aes128gcm', 'content-type': 'application/octet-stream', ttl: '1800', urgency: 'high' } });
  if (r.status === 404 || r.status === 410) await env.DB.prepare('DELETE FROM subs WHERE endpoint=?').bind(sub.endpoint).run();
  if (!r.ok) console.log('push', url.host, r.status, (await r.text()).slice(0, 200));
  return r.status;
};
const pushAll = async (env, msg) => {
  const subs = (await env.DB.prepare('SELECT * FROM subs ORDER BY at DESC LIMIT 8').all()).results;
  return Promise.all(subs.map(s => push(env, s, msg).catch(e => { console.log('push', String(e)); return 0; })));
};

/* ---------- щохвилини: чи не час нагадати ---------- */
const hm = (t, tz) => new Intl.DateTimeFormat('uk-UA', { timeZone: tz, hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(t);
export const tick = async (env, now = Date.now()) => {
  await init(env);
  const set = JSON.parse((await env.DB.prepare("SELECT data FROM docs WHERE path='settings/main'").first())?.data || '{}');
  const rem = Number.isFinite(set.rem) ? set.rem : 30;
  if (rem > 0) {
    const due = (await env.DB.prepare('SELECT d.path, d.data FROM docs d LEFT JOIN sent s ON s.path=d.path AND s.start=d.start WHERE d.start>? AND d.start<=? AND s.path IS NULL ORDER BY d.start LIMIT 5').bind(now, now + rem * 6e4 + 2e4).all()).results;
    for (const row of due) {
      const l = JSON.parse(row.data), s = JSON.parse((await env.DB.prepare('SELECT data FROM docs WHERE path=?').bind('students/' + l.sid).first())?.data || '{}');
      const me = set.myTz || 'Asia/Tbilisi', name = (s.kind === 'own' || s.kind === 'trial') && l.note ? l.note : s.name || 'Урок', m = Math.max(1, Math.round((l.start - now) / 6e4));
      const body = `${hm(l.start, me)}–${hm(l.start + l.dur * 6e4, me)}` + (s.tz && s.tz !== me && !s.kind ? `, в учня ${hm(l.start, s.tz)}` : '');
      const st = await pushAll(env, { title: `Через ${m} хв: ${name}`, body, tag: row.path });
      // якщо жоден телефон не прийняв через збій, спробуємо за хвилину ще раз
      if (!st.length || st.some(x => x >= 200 && x < 300)) await env.DB.prepare('INSERT OR IGNORE INTO sent VALUES(?,?,?)').bind(row.path, l.start, now).run();
    }
  }
  const d = new Date(now);
  if (d.getUTCHours() === 2 && d.getUTCMinutes() === 7) await env.DB.batch([
    env.DB.prepare('DELETE FROM hist WHERE at<?').bind(now - 180 * 864e5),
    env.DB.prepare('DELETE FROM sent WHERE at<?').bind(now - 30 * 864e5),
    env.DB.prepare('DELETE FROM tries WHERE at<?').bind(now - 864e5),
  ]);
};

/* ---------- API ---------- */
const api = async (req, env, url) => {
  const p = url.pathname.slice(5), post = req.method === 'POST';
  if (post && (req.headers.get('origin') !== url.origin || !(req.headers.get('content-type') || '').startsWith('application/json'))) return json({ error: 'origin' }, 403);
  await init(env);
  const has = await get(env, 'code');
  if (p === 'state') return json({ setup: !has, authed: !!has && await authed(req, env) });
  if (p === 'enter' && post) {
    const code = String((await req.json()).code || '').trim(), ip = req.headers.get('cf-connecting-ip') || '-', now = Date.now();
    if (!has) {
      if (code.length < 6 || code.length > 100) return json({ error: 'short' }, 400);
      const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
      const r = await env.DB.prepare("INSERT OR IGNORE INTO kv VALUES('code', ?)").bind(salt + '.' + await hash(code, salt)).run();
      if (!r.meta.changes) return json({ error: 'exists' }, 409);
      await env.DB.prepare("INSERT OR REPLACE INTO kv VALUES('origin', ?)").bind(url.origin).run();
      return json({ ok: 1 }, 200, { 'set-cookie': await session(env) });
    }
    const t = await env.DB.prepare('SELECT n, at FROM tries WHERE ip=?').bind(ip).first();
    if (t && t.n >= 6 && now - t.at < 9e5) return json({ error: 'wait' }, 429);
    const [salt, h] = has.split('.');
    if (code.length > 100 || await hash(code, salt) !== h) {
      await env.DB.prepare('INSERT INTO tries VALUES(?1,1,?2) ON CONFLICT(ip) DO UPDATE SET n=CASE WHEN ?2-at>900000 THEN 1 ELSE n+1 END, at=?2').bind(ip, now).run();
      return json({ error: 'code' }, 403);
    }
    await env.DB.prepare('DELETE FROM tries WHERE ip=?').bind(ip).run();
    return json({ ok: 1 }, 200, { 'set-cookie': await session(env) });
  }
  if (!has || !await authed(req, env)) return json({ error: 'auth' }, 401);
  if (p === 'recode' && post) { // новий пароль: лише одразу після підтвердження теперішнього
    const code = String((await req.json()).code || '').trim(), id = await sha(/(?:^|;\s*)s=([\w-]{43})/.exec(req.headers.get('cookie'))[1]);
    if (code.length < 6 || code.length > 100) return json({ error: 'short' }, 400);
    if (!await env.DB.prepare('SELECT 1 FROM sessions WHERE id=? AND at>?').bind(id, Date.now() - 12e4).first()) return json({ error: 'old' }, 403);
    const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
    await env.DB.batch([
      env.DB.prepare("UPDATE kv SET v=? WHERE k='code'").bind(salt + '.' + await hash(code, salt)),
      env.DB.prepare('DELETE FROM sessions WHERE id<>?').bind(id),
      env.DB.prepare('DELETE FROM subs'), // цей пристрій підпишеться знову сам, решта після входу
    ]);
    return json({ ok: 1 });
  }
  if (p === 'all') {
    const since = +url.searchParams.get('since') || 0, rev = await get(env, 'rev');
    if (rev === since) return json({ rev, docs: [] });
    const rows = (await env.DB.prepare('SELECT path, data FROM docs WHERE rev>? AND rev<=?').bind(since, rev).all()).results;
    return json(`{"rev":${rev},"docs":[${rows.map(r => `[${JSON.stringify(r.path)},${r.data || 'null'}]`).join(',')}]}`);
  }
  if (p === 'write' && post) {
    const { ops } = await req.json();
    if (!Array.isArray(ops) || !ops.length || ops.length > 200) return json({ error: 'bad' }, 400);
    try { return json({ rev: await write(env, ops) }); } catch (e) { if (e.message === 'bad') return json({ error: 'bad' }, 400); throw e; }
  }
  if (p === 'key') return json({ key: (await vapid(env)).pub });
  if (p === 'sub' && post) {
    const { endpoint, keys } = await req.json();
    if (!/^https:\/\//.test(endpoint || '') && !env.TEST || unb64(keys?.p256dh || '').length !== 65 || unb64(keys?.auth || '').length !== 16) return json({ error: 'bad' }, 400);
    await env.DB.prepare('INSERT OR REPLACE INTO subs VALUES(?,?,?,?)').bind(endpoint, keys.p256dh, keys.auth, Date.now()).run();
    return json({ ok: 1 });
  }
  if (p === 'test' && post) return json({ status: await pushAll(env, { title: 'Сповіщення працюють', body: 'Так виглядатиме нагадування перед уроком.', tag: 'test' }) });
  if (p === 'out' && post) {
    const t = /(?:^|;\s*)s=([\w-]{43})/.exec(req.headers.get('cookie'))[1];
    await env.DB.prepare('DELETE FROM sessions WHERE id=?').bind(await sha(t)).run();
    return json({ ok: 1 }, 200, { 'set-cookie': 's=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0' });
  }
  return json({ error: 'path' }, 404);
};

const SW = `
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('fetch',e=>{if(e.request.mode!=='navigate')return;
 e.respondWith(fetch(e.request).then(r=>{if(r.ok){const c=r.clone();e.waitUntil(caches.open('app').then(k=>k.put('/',c)))}return r}).catch(()=>caches.match('/')))});
self.addEventListener('push',e=>{let d={};try{d=e.data.json()}catch{}
 e.waitUntil(self.registration.showNotification(d.title||'Скоро урок',{body:d.body||'',tag:d.tag,icon:'/icon.png'}))});
self.addEventListener('notificationclick',e=>{e.notification.close();
 e.waitUntil(self.clients.matchAll({type:'window'}).then(c=>c[0]?c[0].focus():self.clients.openWindow('/')))});
`;
const MANIFEST = { id: '/', name: 'Мої уроки', short_name: 'Мої уроки', lang: 'uk', start_url: '/', scope: '/', display: 'standalone', background_color: '#14233c', theme_color: '#14233c', icons: [{ src: '/icon.png', sizes: '512x512', type: 'image/png', purpose: 'any' }] };
const SAFE = {
  'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY', 'x-robots-tag': 'noindex',
  'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
};

export default {
  async fetch(req, env) {
    const url = new URL(req.url), type = t => ({ headers: { ...SAFE, 'content-type': t, 'cache-control': 'no-cache' } });
    try {
      if (url.pathname.startsWith('/api/')) return await api(req, env, url);
      if (url.pathname === '/') return new Response(APP, type('text/html; charset=utf-8'));
      if (url.pathname === '/sw.js') return new Response(SW, type('text/javascript; charset=utf-8'));
      if (url.pathname === '/manifest.webmanifest') return new Response(JSON.stringify(MANIFEST), type('application/manifest+json'));
      if (url.pathname === '/icon.png') return new Response(ICON, type('image/png'));
      return new Response('Немає такої сторінки', { status: 404 });
    } catch (e) { console.error(e.stack || String(e)); return json({ error: 'server' }, 500); }
  },
  async scheduled(ev, env, ctx) { ctx.waitUntil(tick(env)); },
};
