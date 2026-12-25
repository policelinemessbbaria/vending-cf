// Vending machine server (Cloudflare Worker + D1). Step 1: board polls every ~1.5 s.
// Secrets (Cloudflare dashboard -> Settings -> Variables and Secrets): DEVICE_KEY, ADMIN_PASSWORD
import { DurableObject } from 'cloudflare:workers';

const enc = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
async function hmac(key, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}
function eq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
async function same(a, b) {
  return eq(await hmac('cmp', a || ''), await hmac('cmp', b || ''));
}

const TTL = { GO: 60000, RB: 120000, RF: 600000 };
const ONLINE_MS = 25000;
const SEEN_STEP = 10000;
let ready = false;

async function init(env) {
  if (ready) return;
  const d = env.DB;
  await d.batch([
    d.prepare('CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY, stock TEXT NOT NULL DEFAULT \'\', seen INTEGER NOT NULL DEFAULT 0, last_push INTEGER NOT NULL DEFAULT 0)'),
    d.prepare('CREATE TABLE IF NOT EXISTS cmds (id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, at INTEGER NOT NULL)'),
    d.prepare('CREATE TABLE IF NOT EXISTS log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, kind TEXT NOT NULL)'),
    d.prepare('CREATE INDEX IF NOT EXISTS log_ts ON log (ts)'),
    d.prepare('CREATE TABLE IF NOT EXISTS auth_ip (ip TEXT PRIMARY KEY, fails INTEGER NOT NULL DEFAULT 0, locked INTEGER NOT NULL DEFAULT 0, ts INTEGER NOT NULL DEFAULT 0)'),
    d.prepare('CREATE TABLE IF NOT EXISTS acks (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, ok INTEGER NOT NULL)'),
    d.prepare('INSERT OR IGNORE INTO state (id) VALUES (1)'),
  ]);
  ready = true;
}

// ---------- WebSocket hub (Durable Object); polling still works as fallback ----------
function hub(env) {
  return env.HUB ? env.HUB.get(env.HUB.idFromName('main')) : null;
}
async function hubAlive(env) {
  try {
    const h = hub(env);
    return h ? await h.alive() : false;
  } catch (e) {
    return false;
  }
}
async function hubSend(env, m) {
  try {
    const h = hub(env);
    return h ? await h.send(m) : false;
  } catch (e) {
    return false;
  }
}

export class Hub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }
  async fetch(req) {
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    for (const w of this.ctx.getWebSockets()) {
      try {
        w.close(1000, 'replaced');
      } catch (e) {}
    }
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({ t: Date.now() });
    return new Response(null, { status: 101, webSocket: client });
  }
  live() {
    const now = Date.now();
    const out = [];
    for (const w of this.ctx.getWebSockets()) {
      let last = 0;
      try {
        const a = w.deserializeAttachment();
        last = (a && a.t) || 0;
      } catch (e) {}
      try {
        const ts = this.ctx.getWebSocketAutoResponseTimestamp(w);
        if (ts) last = Math.max(last, ts.getTime());
      } catch (e) {}
      if (now - last < 40000) out.push(w);
    }
    return out;
  }
  async alive() {
    return this.live().length > 0;
  }
  async send(m) {
    let ok = false;
    for (const w of this.live()) {
      try {
        w.send(m);
        ok = true;
      } catch (e) {}
    }
    return ok;
  }
  async webSocketMessage(ws, msg) {
    if (typeof msg !== 'string') return;
    const d = this.env.DB;
    if (msg.startsWith('s:')) {
      const v = msg.slice(2);
      if (/^[01]{1,40}$/.test(v)) await d.prepare('UPDATE state SET stock=?1 WHERE id=1 AND stock<>?1').bind(v).run();
    } else if (/^[af]:\d{1,12}$/.test(msg)) {
      await recordAck(this.env, Number(msg.slice(2)), msg[0] === 'a');
    } else if (msg === 'l') {
      await d.prepare("INSERT INTO log (ts, kind) VALUES (?1, 'local')").bind(Date.now()).run();
    }
  }
  async webSocketClose(ws, code) {
    try {
      ws.close(code >= 1000 && code < 5000 && code !== 1005 && code !== 1006 && code !== 1015 ? code : 1000, 'bye');
    } catch (e) {}
  }
  async webSocketError(ws) {
    try {
      ws.close(1011, 'error');
    } catch (e) {}
  }
}

const HDR = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
};
const json = (o, s = 200, extra = {}) =>
  new Response(JSON.stringify(o), { status: s, headers: { ...HDR, 'Content-Type': 'application/json; charset=utf-8', ...extra } });
const html = (h, s = 200) => new Response(h, { status: s, headers: { ...HDR, 'Content-Type': 'text/html; charset=utf-8' } });
const text = (t, s = 200) => new Response(t, { status: s, headers: { ...HDR, 'Content-Type': 'text/plain; charset=utf-8' } });

function cookie(req, name) {
  const c = req.headers.get('Cookie') || '';
  for (const p of c.split(';')) {
    const i = p.indexOf('=');
    if (i > 0 && p.slice(0, i).trim() === name) return p.slice(i + 1).trim();
  }
  return '';
}
async function token(env, exp) {
  return exp + '.' + (await hmac(env.ADMIN_PASSWORD + '|vend', String(exp)));
}
async function isAdmin(req, env) {
  if (!env.ADMIN_PASSWORD) return false;
  const t = cookie(req, 'vs');
  const i = t.indexOf('.');
  if (i < 1) return false;
  const exp = Number(t.slice(0, i));
  if (!exp || exp < Date.now()) return false;
  return eq(t, await token(env, exp));
}
function sameOrigin(req, url) {
  const o = req.headers.get('Origin');
  return !o || o === url.origin;
}

export default {
  async fetch(req, env) {
    try {
      return await route(req, env);
    } catch (e) {
      return json({ ok: false, msg: 'সার্ভারে সমস্যা' }, 500);
    }
  },
};

async function route(req, env) {
  const url = new URL(req.url);
  const p = url.pathname;
  const m = req.method;
  if (!env.DB) return text('DB binding missing', 500);
  await init(env);

  if (m === 'GET' && p === '/') return html(PUBLIC);
  if (m === 'GET' && p === '/api/status') return json(await publicStatus(env));
  if (m === 'POST' && p === '/api/push') return push(env);

  if (p === '/d/poll' || p === '/d/log' || p === '/d/ws' || p === '/d/ack') {
    if (!env.DEVICE_KEY || !(await same(req.headers.get('X-Key'), env.DEVICE_KEY))) return text('DENY', 403);
    if (p === '/d/ws') {
      if ((req.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') return text('Expected websocket', 426);
      const h = hub(env);
      return h ? h.fetch(req) : text('No hub', 501);
    }
    if (p === '/d/ack') return recordAck(env, Number(url.searchParams.get('id')), url.searchParams.get('r') === '1');
    return p === '/d/poll' ? poll(env, url) : devLog(env);
  }

  if (p === '/admin' && m === 'GET') return html((await isAdmin(req, env)) ? ADMIN : LOGIN());
  if (p === '/admin/login' && m === 'POST') return login(req, env, url);
  if (p.startsWith('/admin/')) {
    if (m !== 'GET' && !sameOrigin(req, url)) return json({ ok: false, msg: 'অনুমোদন নেই' }, 403);
    if (!(await isAdmin(req, env))) return json({ ok: false, msg: 'লগইন করুন' }, 401);
    if (p === '/admin/logout' && m === 'POST')
      return json({ ok: true }, 200, { 'Set-Cookie': 'vs=; Path=/admin; Max-Age=0; HttpOnly; Secure; SameSite=Strict' });
    if (p === '/admin/api/state' && m === 'GET') return adminState(env);
    if (p === '/admin/api/refill' && m === 'POST') return adminCmd(env, 'RF', 'refill', 'রিফিল অনুরোধ পাঠানো হয়েছে। ১০ সেকেন্ড পর রিফ্রেশ করে স্টক দেখুন।');
    if (p === '/admin/api/reboot' && m === 'POST') return adminCmd(env, 'RB', 'reboot', 'রিবুট পাঠানো হয়েছে। বোর্ড ফিরতে ~১ মিনিট লাগতে পারে।');
  }
  return text('Not found', 404);
}

// ---------- public ----------
async function getState(env) {
  return env.DB.prepare('SELECT stock, seen, last_push FROM state WHERE id=1').first();
}
function cooldown(env) {
  return Number(env.COOLDOWN_MS) > 0 ? Number(env.COOLDOWN_MS) : 5000;
}
async function publicStatus(env) {
  const s = await getState(env);
  const now = Date.now();
  const online = (s.seen > 0 && now - s.seen < ONLINE_MS) || (await hubAlive(env));
  const soldout = s.stock.length > 0 && !s.stock.includes('1');
  return { online, soldout };
}
async function push(env) {
  const now = Date.now();
  const cd = cooldown(env);
  const d = env.DB;
  const alive = await hubAlive(env);
  const r = await d.batch([
    d.prepare("UPDATE state SET last_push=?1 WHERE id=1 AND last_push<=?2 AND seen>=?3 AND instr(stock,'1')>0").bind(now, now - cd, alive ? 0 : now - ONLINE_MS),
    d.prepare("INSERT INTO cmds (type, at) SELECT 'GO', ?1 WHERE changes()=1").bind(now),
  ]);
  if (r[0].meta.changes === 1) {
    const oid = r[1].meta.last_row_id;
    if (await hubSend(env, 'GO:' + oid)) await d.prepare('DELETE FROM cmds WHERE id=?1').bind(oid).run();
    return json({ ok: true, msg: 'প্যাকেট আসছে! কয়েক সেকেন্ড অপেক্ষা করুন।', wait: Math.ceil(cd / 1000) });
  }
  const s = await getState(env);
  if (!alive && !(s.seen > 0 && now - s.seen < ONLINE_MS)) return json({ ok: false, msg: 'মেশিন এখন সংযুক্ত নেই। একটু পরে চেষ্টা করুন।' }, 503);
  if (!s.stock.includes('1')) return json({ ok: false, msg: 'দুঃখিত, প্যাকেট শেষ।' }, 503);
  const wait = Math.max(1, Math.ceil((s.last_push + cd - now) / 1000));
  return json({ ok: false, msg: 'একটু অপেক্ষা করুন (' + wait + ' সেকেন্ড)।', wait }, 429);
}

// ---------- device ----------
async function poll(env, url) {
  const now = Date.now();
  const s = url.searchParams.get('s') || '';
  const d = env.DB;
  const st = [];
  if (/^[01]{1,40}$/.test(s)) st.push(d.prepare('UPDATE state SET stock=?1 WHERE id=1 AND stock<>?1').bind(s));
  st.push(d.prepare('UPDATE state SET seen=?1 WHERE id=1 AND seen<?2').bind(now, now - SEEN_STEP));
  st.push(
    d.prepare("DELETE FROM cmds WHERE id=(SELECT id FROM cmds ORDER BY CASE type WHEN 'RB' THEN 0 WHEN 'RF' THEN 1 ELSE 2 END, id LIMIT 1) RETURNING id, type, at")
  );
  const res = await d.batch(st);
  const row = (res[res.length - 1].results || [])[0];
  if (!row) return text('NO');
  if (now - row.at > (TTL[row.type] || 60000)) return text('NO');
  if (row.type === 'RB') await d.prepare("DELETE FROM cmds WHERE type='GO'").run();
  return text(row.type === 'GO' ? 'GO:' + row.id : row.type);
}
async function recordAck(env, id, ok) {
  if (!Number.isInteger(id) || id < 1) return text('BAD', 400);
  const now = Date.now();
  const d = env.DB;
  await d.batch([
    d.prepare('INSERT OR IGNORE INTO acks (id, ts, ok) VALUES (?1, ?2, ?3)').bind(id, now, ok ? 1 : 0),
    d.prepare('INSERT INTO log (ts, kind) SELECT ?1, ?2 WHERE changes()=1').bind(now, ok ? 'remote' : 'fail'),
    d.prepare('DELETE FROM acks WHERE ts<?1').bind(now - 90 * 86400000),
  ]);
  return text('OK');
}
async function devLog(env) {
  await env.DB.prepare("INSERT INTO log (ts, kind) VALUES (?1, 'local')").bind(Date.now()).run();
  return text('OK');
}

// ---------- admin ----------
async function login(req, env, url) {
  if (!sameOrigin(req, url)) return json({ ok: false, msg: 'অনুমোদন নেই' }, 403);
  if (!env.ADMIN_PASSWORD) return json({ ok: false, msg: 'পাসওয়ার্ড সেট করা নেই' }, 500);
  const now = Date.now();
  const d = env.DB;
  const ip = (req.headers.get('CF-Connecting-IP') || 'unknown').slice(0, 64);
  const a = (await d.prepare('SELECT fails, locked FROM auth_ip WHERE ip=?1').bind(ip).first()) || { fails: 0, locked: 0 };
  if (a.locked > now) return json({ ok: false, msg: 'অনেকবার ভুল। ' + Math.ceil((a.locked - now) / 60000) + ' মিনিট পরে চেষ্টা করুন।' }, 429);
  let pw = '';
  try {
    pw = ((await req.formData()).get('password') || '').toString();
  } catch (e) {}
  if (!(await same(pw, env.ADMIN_PASSWORD))) {
    const lock = a.fails + 1 >= 5;
    await d.batch([
      d.prepare('INSERT INTO auth_ip (ip, fails, locked, ts) VALUES (?1, ?2, ?3, ?4) ON CONFLICT(ip) DO UPDATE SET fails=?2, locked=?3, ts=?4').bind(ip, lock ? 0 : a.fails + 1, lock ? now + 15 * 60000 : 0, now),
      d.prepare('DELETE FROM auth_ip WHERE ts<?1').bind(now - 86400000),
    ]);
    return json({ ok: false, msg: 'ভুল পাসওয়ার্ড' }, 401);
  }
  if (a.fails) await d.prepare('DELETE FROM auth_ip WHERE ip=?1').bind(ip).run();
  const exp = now + 7 * 86400000;
  return json({ ok: true }, 200, {
    'Set-Cookie': 'vs=' + (await token(env, exp)) + '; Path=/admin; Max-Age=604800; HttpOnly; Secure; SameSite=Strict',
  });
}
async function adminState(env) {
  const now = Date.now();
  const tz = (Number(env.TZ_H) || 0) * 3600000;
  const day0 = Math.floor((now + tz) / 86400000) * 86400000 - tz;
  const d = env.DB;
  const r = await d.batch([
    d.prepare('SELECT stock, seen FROM state WHERE id=1'),
    d.prepare("SELECT kind, COUNT(*) AS c FROM log WHERE ts>=?1 AND kind IN ('remote','local') GROUP BY kind").bind(day0),
    d.prepare('SELECT ts, kind FROM log ORDER BY id DESC LIMIT 12'),
    d.prepare('DELETE FROM log WHERE ts<?1').bind(now - 90 * 86400000),
  ]);
  const s = r[0].results[0];
  const ws = await hubAlive(env);
  const today = { remote: 0, local: 0 };
  for (const x of r[1].results) today[x.kind] = x.c;
  return json({
    ok: true,
    stock: s.stock,
    online: ws || (s.seen > 0 && now - s.seen < ONLINE_MS),
    ws,
    age: s.seen ? Math.round((now - s.seen) / 1000) : null,
    today,
    log: r[2].results,
  });
}
async function adminCmd(env, type, kind, msg) {
  const now = Date.now();
  const d = env.DB;
  await d.batch([
    d.prepare('INSERT INTO cmds (type, at) VALUES (?1, ?2)').bind(type, now),
    d.prepare('INSERT INTO log (ts, kind) VALUES (?1, ?2)').bind(now, kind),
  ]);
  if (await hubSend(env, type)) {
    await d.prepare('DELETE FROM cmds WHERE type=?1 AND at=?2').bind(type, now).run();
    if (type === 'RB') await d.prepare("DELETE FROM cmds WHERE type='GO'").run();
  }
  return json({ ok: true, msg });
}

// ---------- pages ----------
const STYLE =
  '<meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><style>' +
  'body{font-family:sans-serif;text-align:center;margin:0;padding:16px;font-size:20px;background:#f6f7f9;color:#111}' +
  'button{font-size:26px;padding:18px 28px;border:0;border-radius:14px;background:#0a7;color:#fff;margin:8px}' +
  'button:disabled{background:#999}.r{background:#c33}.c{background:#fff;border-radius:12px;padding:12px;margin:12px auto;max-width:420px;text-align:left}' +
  'input{font-size:22px;padding:10px;width:80%;margin:8px}</style>';

const PUBLIC =
  '<!doctype html><title>ভেন্ডিং মেশিন</title>' + STYLE +
  '<h2>ভেন্ডিং মেশিন</h2><button id=b>প্যাকেট দাও</button><p id=m></p><script>' +
  'var L="প্যাকেট দাও",b=document.getElementById("b"),m=document.getElementById("m");' +
  'fetch("/api/status").then(function(r){return r.json()}).then(function(j){' +
  'if(!j.online)m.textContent="মেশিন এখন সংযুক্ত নেই";else if(j.soldout)m.textContent="প্যাকেট শেষ"}).catch(function(){});' +
  'function cd(n){b.disabled=true;var t=n;var i=setInterval(function(){t--;if(t<=0){clearInterval(i);b.disabled=false;b.textContent=L}else b.textContent=L+" ("+t+")"},1000)}' +
  'b.onclick=function(){b.disabled=true;m.textContent="পাঠানো হচ্ছে...";' +
  'fetch("/api/push",{method:"POST"}).then(function(r){return r.json()}).then(function(j){m.textContent=j.msg;' +
  'if(j.wait)cd(j.wait);else b.disabled=false}).catch(function(){m.textContent="সংযোগ সমস্যা, আবার চেষ্টা করুন";b.disabled=false})};' +
  '</script>';

const LOGIN = () =>
  '<!doctype html><title>অ্যাডমিন</title>' + STYLE +
  '<h2>অ্যাডমিন লগইন</h2><form id=f><input type=password name=password placeholder="পাসওয়ার্ড" autocomplete=current-password><br>' +
  '<button>প্রবেশ</button></form><p id=m></p><script>' +
  'f.onsubmit=function(e){e.preventDefault();fetch("/admin/login",{method:"POST",body:new FormData(f)})' +
  '.then(function(r){return r.json()}).then(function(j){if(j.ok)location.reload();else m.textContent=j.msg})' +
  '.catch(function(){m.textContent="সংযোগ সমস্যা"})};</script>';

const ADMIN =
  '<!doctype html><title>অ্যাডমিন</title>' + STYLE +
  '<h2>অ্যাডমিন</h2><div class=c id=s>লোড হচ্ছে...</div><div id=bt>' +
  '<button class="b" data-u="/admin/api/refill" data-t="রিফিল (সব)">রিফিল (সব)</button>' +
  '<button class="b r" data-u="/admin/api/reboot" data-t="রিবুট">রিবুট</button></div><p id=m></p>' +
  '<button id=rf style="font-size:18px;padding:10px 16px;background:#555">রিফ্রেশ</button> ' +
  '<button id=lo style="font-size:18px;padding:10px 16px;background:#555">লগআউট</button><script>' +
  'var K={remote:"দূর",local:"লোকাল",refill:"রিফিল",reboot:"রিবুট",fail:"ব্যর্থ"};var cur=null,n=0;' +
  'function ld(){fetch("/admin/api/state").then(function(r){if(r.status==401){location.reload();return}return r.json()}).then(function(j){' +
  'if(!j)return;var h="<b>স্টক</b><br>";for(var i=0;i<j.stock.length;i+=2)h+="মোটর "+(i/2+1)+": সামনে "+(j.stock[i]=="1"?"আছে":"নেই")+", পেছনে "+(j.stock[i+1]=="1"?"আছে":"নেই")+"<br>";' +
  'if(!j.stock)h+="এখনো তথ্য আসেনি<br>";' +
  'h+="<br><b>বোর্ড:</b> "+(j.ws?"সংযুক্ত (লাইভ)":j.online?"সংযুক্ত (পোলিং)":"বিচ্ছিন্ন")+(!j.ws&&j.age!==null?" (শেষ "+j.age+" সেকেন্ড আগে)":"")+"<br>";' +
  'h+="<b>আজকের বিক্রি:</b> "+(j.today.remote+j.today.local)+" (দূর "+j.today.remote+", লোকাল "+j.today.local+")<br><br><b>শেষ ঘটনা</b><br>";' +
  'j.log.forEach(function(x){h+=new Date(x.ts).toLocaleString("bn-BD")+" — "+(K[x.kind]||x.kind)+"<br>"});s.innerHTML=h}).catch(function(){s.textContent="লোড হয়নি"})}' +
  'ld();setInterval(function(){if(!document.hidden&&n++<40)ld()},15000);rf.onclick=ld;' +
  'lo.onclick=function(){fetch("/admin/logout",{method:"POST"}).then(function(){location.reload()})};' +
  'var bs=document.querySelectorAll(".b");bs.forEach(function(b){b.onclick=function(){' +
  'if(cur!==b){bs.forEach(function(x){x.textContent=x.dataset.t});cur=b;b.textContent="নিশ্চিত? আবার চাপুন";return}' +
  'b.disabled=true;fetch(b.dataset.u,{method:"POST"}).then(function(r){return r.json()}).then(function(j){m.textContent=j.msg;' +
  'b.disabled=false;b.textContent=b.dataset.t;cur=null;setTimeout(ld,12000)}).catch(function(){m.textContent="সংযোগ সমস্যা";b.disabled=false;cur=null})}});' +
  '</script>';
