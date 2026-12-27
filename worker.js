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
    d.prepare("CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL)"),
    d.prepare("CREATE TABLE IF NOT EXISTS cust (id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT NOT NULL UNIQUE, name TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '', type TEXT NOT NULL DEFAULT 'adv', lim INTEGER NOT NULL DEFAULT 0, used INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active', created INTEGER NOT NULL)"),
    d.prepare("CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, cust_id INTEGER NOT NULL, price INTEGER NOT NULL, ts INTEGER NOT NULL, state TEXT NOT NULL DEFAULT 'sent')"),
    d.prepare('CREATE INDEX IF NOT EXISTS orders_c ON orders (cust_id, state)'),
    d.prepare("CREATE TABLE IF NOT EXISTS pay (id INTEGER PRIMARY KEY AUTOINCREMENT, cust_id INTEGER NOT NULL, ts INTEGER NOT NULL, amount INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '')"),
    d.prepare('CREATE INDEX IF NOT EXISTS pay_c ON pay (cust_id)'),
    d.prepare('CREATE TABLE IF NOT EXISTS tfail (ip TEXT PRIMARY KEY, n INTEGER NOT NULL DEFAULT 0, until INTEGER NOT NULL DEFAULT 0, ts INTEGER NOT NULL DEFAULT 0)'),
    d.prepare("CREATE TABLE IF NOT EXISTS disc (id INTEGER PRIMARY KEY AUTOINCREMENT, cust_id INTEGER NOT NULL, ts INTEGER NOT NULL, amount INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '')"),
    d.prepare('CREATE INDEX IF NOT EXISTS disc_c ON disc (cust_id)'),
    // ছাড়ওয়ালা দফা: প্যাকেট নম্বর (upto-n, upto]। used >= upto হলে সেই দফার ছাড় স্থায়ী।
    d.prepare('CREATE TABLE IF NOT EXISTS lot (id INTEGER PRIMARY KEY AUTOINCREMENT, cust_id INTEGER NOT NULL, ts INTEGER NOT NULL, upto INTEGER NOT NULL, n INTEGER NOT NULL, amount INTEGER NOT NULL)'),
    d.prepare('CREATE INDEX IF NOT EXISTS lot_c ON lot (cust_id)'),
    d.prepare('CREATE TABLE IF NOT EXISTS tbad (id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, ts INTEGER NOT NULL, bad INTEGER NOT NULL DEFAULT 0)'),
    d.prepare('CREATE INDEX IF NOT EXISTS tbad_ip ON tbad (ip, ts)'),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('ck', ?1)").bind(hex(crypto.getRandomValues(new Uint8Array(32)))),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('price', '0')"),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('wa', '8801614962727')"),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('low', '5')"),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('sales', '1')"),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('tg', '0')"),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('tl', '0')"),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('to', '0')"),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('alive', '0')"),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('slow', '1')"),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('notice', '')"),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('noticeon', '0')"),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('shop', '')"),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('logo', '')"),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('img', '')"),
    d.prepare('INSERT OR IGNORE INTO state (id) VALUES (1)'),
  ]);
  try {
    await d.prepare('ALTER TABLE log ADD COLUMN info TEXT').run();
  } catch (e) {}
  try {
    await d.prepare('ALTER TABLE cust ADD COLUMN given_at INTEGER').run();
  } catch (e) {}
  await migrateLots(d);
  ready = true;
}

// আগের তথ্য/পুরনো ব্যাকআপ থেকে দফা বের করা: শেষ বাতিলের পরের অগ্রিম জমা ও ছাড় (একই সময় = এক দফা), নতুন থেকে পুরনো
function deriveLots(cust, pay, disc, price) {
  const out = [];
  if (!(price > 0)) return out;
  for (const c of cust) {
    const mine = (a) => a.filter((x) => x.cust_id === c.id);
    const P = mine(pay), D = mine(disc);
    const cut = Math.max(0, ...P.concat(D).filter((x) => x.amount < 0).map((x) => x.ts));
    const ev = new Map();
    const add = (x, isDisc) => {
      const e = ev.get(x.ts) || { total: 0, disc: 0 };
      e.total += x.amount;
      if (isDisc) e.disc += x.amount;
      ev.set(x.ts, e);
    };
    for (const x of P) if (x.ts > cut && x.amount > 0 && String(x.note).startsWith('অগ্রিম')) add(x, false);
    for (const x of D) if (x.ts > cut && x.amount > 0) add(x, true);
    let upto = c.lim;
    for (const [ts, e] of [...ev].sort((a, b) => b[0] - a[0])) {
      const n = Math.max(1, Math.round(e.total / price));
      if (e.disc > 0 && upto > 0) out.push({ id: out.length + 1, cust_id: c.id, ts, upto, n, amount: e.disc });
      upto -= n;
    }
  }
  return out;
}

async function migrateLots(d) {
  if (await d.prepare("SELECT 1 AS x FROM settings WHERE k='lotv'").first()) return;
  const r = await d.batch([
    d.prepare('SELECT id, lim FROM cust WHERE id IN (SELECT cust_id FROM disc)'),
    d.prepare('SELECT cust_id, ts, amount, note FROM pay WHERE cust_id IN (SELECT cust_id FROM disc)'),
    d.prepare('SELECT cust_id, ts, amount FROM disc'),
    d.prepare("SELECT v FROM settings WHERE k='price'"),
  ]);
  const lots = deriveLots(r[0].results, r[1].results, r[2].results, Number(r[3].results[0]?.v));
  await d.batch([
    d.prepare("INSERT INTO lot (cust_id, ts, upto, n, amount) SELECT json_extract(value,'$.cust_id'), json_extract(value,'$.ts'), json_extract(value,'$.upto'), json_extract(value,'$.n'), json_extract(value,'$.amount') FROM json_each(?1) WHERE NOT EXISTS (SELECT 1 FROM settings WHERE k='lotv')").bind(JSON.stringify(lots)),
    d.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('lotv', '1')"),
  ]);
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
async function hubLast(env) {
  try {
    const h = hub(env);
    return h ? await h.lastSeen() : 0;
  } catch (e) {
    return 0;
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

// WebSocket-এ বোর্ড শেষ কখন সাড়া দিয়েছে (শুধু "কতক্ষণ বিচ্ছিন্ন" দেখানোর জন্য; অনলাইন কিনা এতে ঠিক হয় না)
async function saveWsAt(env, t) {
  if (!t) return;
  try {
    await env.DB.prepare("INSERT INTO settings (k, v) VALUES ('wsat', ?1) ON CONFLICT(k) DO UPDATE SET v=?1 WHERE CAST(v AS INTEGER) < CAST(?1 AS INTEGER)").bind(String(t)).run();
  } catch (e) {}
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
    await saveWsAt(this.env, Date.now());
    return new Response(null, { status: 101, webSocket: client });
  }
  seenAt(w) {
    let last = 0;
    try {
      const a = w.deserializeAttachment();
      last = (a && a.t) || 0;
    } catch (e) {}
    try {
      const ts = this.ctx.getWebSocketAutoResponseTimestamp(w);
      if (ts) last = Math.max(last, ts.getTime());
    } catch (e) {}
    return last;
  }
  live() {
    const now = Date.now();
    return this.ctx.getWebSockets().filter((w) => now - this.seenAt(w) < 40000);
  }
  async lastSeen() {
    return this.ctx.getWebSockets().reduce((m, w) => Math.max(m, this.seenAt(w)), 0);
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
    await saveWsAt(this.env, Date.now());
    if (msg.startsWith('s:')) {
      const v = msg.slice(2);
      if (/^[01]{1,40}$/.test(v)) {
        const r0 = await d.prepare('UPDATE state SET stock=?1 WHERE id=1 AND stock<>?1').bind(v).run();
        if (r0.meta.changes > 0) await tgWatch(this.env, v);
      }
    } else if (/^[af]:\d{1,12}$/.test(msg)) {
      const rr = await recordAck(this.env, Number(msg.slice(2)), msg[0] === 'a');
      if (rr.ok) {
        try {
          ws.send('k:' + msg.slice(2));
        } catch (e) {}
      }
    } else if (msg === 'l') {
      await d.prepare("INSERT INTO log (ts, kind) VALUES (?1, 'local')").bind(Date.now()).run();
    }
  }
  async webSocketClose(ws, code) {
    await saveWsAt(this.env, this.seenAt(ws));
    try {
      ws.close(code >= 1000 && code < 5000 && code !== 1005 && code !== 1006 && code !== 1015 ? code : 1000, 'bye');
    } catch (e) {}
  }
  async webSocketError(ws) {
    await saveWsAt(this.env, this.seenAt(ws));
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

function withCookie(res, c) {
  if (c) res.headers.append('Set-Cookie', c);
  return res;
}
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
  async scheduled(event, env, ctx) {
    try {
      await cronCheck(env);
    } catch (e) {}
  },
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

  if (m === 'GET' && p === '/') return withCookie(html(PUBLIC), await deviceCookie(req, env));
  if (m === 'GET' && p === '/api/status')
    return withCookie(json({ ...(await publicStatus(env)), wait: await lockWait(env, req) }), await deviceCookie(req, env));
  if (m === 'POST' && (p === '/api/token' || p === '/api/push')) {
    const ctx = {};
    const res = await (p === '/api/token' ? apiToken : pushTok)(req, env, ctx);
    return withCookie(res, ctx.cookie);
  }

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
    if (p === '/admin/api/customers' && m === 'GET') return adminCustomers(env, url);
    if (p === '/admin/api/ready' && m === 'GET') return adminReady(env);
    if (p === '/admin/api/notice/preview' && m === 'POST') return json({ ok: true, html: cleanHtml(String((await body(req)).html || '').slice(0, 4000)) });
    if (p === '/admin/api/backup' && m === 'GET') return adminBackup(env);
    if (p === '/admin/api/restore' && m === 'POST') return adminRestore(req, env);
    if (p === '/admin/api/export' && m === 'GET') return adminExport(env, url.searchParams.get('what'));
    if (p === '/admin/api/customer' && m === 'GET') return adminCustomer(env, Number(url.searchParams.get('id')));
    if (m === 'POST' && p.startsWith('/admin/api/c/')) return adminCustAction(req, env, p.slice(13));
    if (p === '/admin/api/settings' && m === 'POST') return adminSettings(req, env);
    if (p === '/admin/api/refill' && m === 'POST') {
      const mm = url.searchParams.get('m');
      if (mm === null) return adminCmd(env, 'RF', 'refill', 'রিফিল অনুরোধ পাঠানো হয়েছে। ১০ সেকেন্ড পর রিফ্রেশ করে স্টক দেখুন।');
      const n = Number(mm);
      const stk = (await getState(env)).stock;
      if (!Number.isInteger(n) || n < 1 || n > 9 || n > stk.length / 2) return json({ ok: false, msg: 'মোটর নম্বর ঠিক নয়' }, 400);
      return adminCmd(env, 'RF' + n, 'refill', 'মোটর ' + n + '-এর রিফিল অনুরোধ পাঠানো হয়েছে। ১০ সেকেন্ড পর স্টক দেখুন।');
    }
    if (p === '/admin/api/tgtest' && m === 'POST') {
      if (!env.TG_TOKEN || !env.TG_CHAT) return json({ ok: false, msg: 'টেলিগ্রাম সেট করা নেই (Cloudflare Secret TG_TOKEN ও TG_CHAT দিন)' }, 400);
      return (await tgSend(env, 'ভেন্ডিং মেশিন: টেলিগ্রাম পরীক্ষা সফল')) ? json({ ok: true, msg: 'বার্তা পাঠানো হয়েছে' }) : json({ ok: false, msg: 'পাঠানো যায়নি। টোকেন/চ্যাট আইডি ঠিক আছে কিনা দেখুন' }, 502);
    }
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
async function setting(env, k) {
  const r = await env.DB.prepare('SELECT v FROM settings WHERE k=?1').bind(k).first();
  return r ? r.v : '';
}
// নিচের বারের তথ্য: মেশিন চালু কিনা, বিক্রি খোলা কিনা, কয়টি প্যাকেট (বোর্ড না জানালে null)
async function machineState(env) {
  const s = await getState(env);
  const online = (s.seen > 0 && Date.now() - s.seen < ONLINE_MS) || (await hubAlive(env));
  const count = s.stock.length > 0 ? s.stock.split('1').length - 1 : null;
  return { online, open: (await setting(env, 'sales')) !== '0', count };
}
async function publicStatus(env) {
  const st = await machineState(env);
  const soldout = st.count === 0;
  return { ...st, soldout, wa: await setting(env, 'wa'), shop: await setting(env, 'shop'), logo: await setting(env, 'logo'), img: await setting(env, 'img'), notice: (await setting(env, 'noticeon')) === '1' ? cleanHtml(await setting(env, 'notice')) : '' };
}


// ---------- notice board: HTML sanitizer (allow-list; no scripts) ----------
const NT_TAGS = {
  div: ['style'], span: ['style'], p: ['style'], br: [], hr: ['style'], b: ['style'], strong: ['style'], i: ['style'], em: ['style'], u: ['style'], s: ['style'], small: ['style'],
  h2: ['style'], h3: ['style'], h4: ['style'], ul: ['style'], ol: ['style'], li: ['style'], center: [],
  a: ['href', 'style'], img: ['src', 'alt', 'width', 'height', 'style'],
};
const NT_VOID = new Set(['br', 'hr', 'img']);
const NT_DROP = new Set(['script', 'style', 'iframe', 'object', 'embed', 'svg', 'math', 'template', 'noscript', 'textarea', 'title', 'head', 'xmp', 'plaintext', 'select', 'button', 'form', 'frame', 'frameset', 'applet', 'audio', 'video', 'canvas', 'link', 'meta', 'base']);
const NT_PROPS = new Set(['color', 'background', 'background-color', 'font-size', 'font-weight', 'font-style', 'text-align', 'text-decoration', 'line-height', 'letter-spacing', 'padding', 'padding-top', 'padding-bottom', 'padding-left', 'padding-right', 'margin', 'margin-top', 'margin-bottom', 'margin-left', 'margin-right', 'border', 'border-top', 'border-bottom', 'border-left', 'border-right', 'border-radius', 'border-color', 'border-width', 'border-style', 'width', 'max-width']);
const escT = (x) => x.replace(/&(?!#?[a-zA-Z0-9]{1,10};)/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const escA = (x) => x.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/'/g, '&#39;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
function cleanStyle(v) {
  const out = [];
  for (const part of String(v).split(';')) {
    const k = part.indexOf(':');
    if (k < 1) continue;
    const prop = part.slice(0, k).trim().toLowerCase();
    const val = part.slice(k + 1).trim();
    if (!NT_PROPS.has(prop) || !val || val.length > 100) continue;
    if (!/^[\w\s#%.,()+\-!]*$/.test(val)) continue;
    if (/url|expression|javascript|import|var\(|attr\(|env\(|image|calc|behavior|binding/i.test(val)) continue;
    out.push(prop + ':' + val);
  }
  return out.join(';');
}
function cleanHtml(src) {
  src = String(src || '').slice(0, 8000);
  const n = src.length;
  const tagRe = /<(\/?)([a-zA-Z][a-zA-Z0-9]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/y;
  const attrRe = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  const stack = [];
  let out = '';
  let i = 0;
  while (i < n) {
    const lt = src.indexOf('<', i);
    if (lt < 0) {
      out += escT(src.slice(i));
      break;
    }
    out += escT(src.slice(i, lt));
    if (src.startsWith('<!--', lt)) {
      const e = src.indexOf('-->', lt + 4);
      i = e < 0 ? n : e + 3;
      continue;
    }
    tagRe.lastIndex = lt;
    const m = tagRe.exec(src);
    if (!m) {
      out += '&lt;';
      i = lt + 1;
      continue;
    }
    i = lt + m[0].length;
    const close = m[1] === '/';
    const name = m[2].toLowerCase();
    if (NT_DROP.has(name)) {
      if (!close) {
        const mm = new RegExp('</' + name + '\\s*>', 'i').exec(src.slice(i));
        i = mm ? i + mm.index + mm[0].length : n;
      }
      continue;
    }
    if (!Object.prototype.hasOwnProperty.call(NT_TAGS, name)) continue;
    if (close) {
      const k = stack.lastIndexOf(name);
      if (k < 0) continue;
      while (stack.length > k) out += '</' + stack.pop() + '>';
      continue;
    }
    if (stack.length >= 30 && !NT_VOID.has(name)) continue;
    const allow = NT_TAGS[name];
    const seen = new Set();
    let at = '';
    let am;
    attrRe.lastIndex = 0;
    while ((am = attrRe.exec(m[3])) !== null) {
      const an = am[1].toLowerCase();
      if (!allow.includes(an) || seen.has(an)) continue;
      const av = am[2] !== undefined ? am[2] : am[3] !== undefined ? am[3] : am[4] !== undefined ? am[4] : '';
      const t = av.replace(/[\u0000-\u001f\u007f]/g, '').trim();
      if (an === 'href') {
        if (!/^(https:\/\/|tel:\+?[\d-]{5,20}$)/i.test(t) || t.length > 500 || t.includes('\\')) continue;
        at += ' href="' + escA(t) + '"';
      } else if (an === 'src') {
        if (!/^https:\/\//i.test(t) || t.length > 500 || t.includes('\\')) continue;
        at += ' src="' + escA(t) + '"';
      } else if (an === 'alt') {
        at += ' alt="' + escA(t.slice(0, 100)) + '"';
      } else if (an === 'width' || an === 'height') {
        if (!/^\d{1,4}%?$/.test(t)) continue;
        at += ' ' + an + '="' + t + '"';
      } else if (an === 'style') {
        const cs = cleanStyle(t);
        if (!cs) continue;
        at += ' style="' + escA(cs) + '"';
      }
      seen.add(an);
    }
    if (name === 'a') at += ' target="_blank" rel="noopener noreferrer"';
    if (name === 'img') at += ' loading="lazy"';
    out += '<' + name + at + '>';
    if (!NT_VOID.has(name)) stack.push(name);
  }
  while (stack.length) out += '</' + stack.pop() + '>';
  return out.slice(0, 12000);
}

// ---------- tokens ----------
const PEND_MS = 300000;
const LOCKS = [60, 120, 300];
const GUARD = 2000;
function human(sec) {
  sec = Math.max(0, Math.ceil(sec));
  const p = (x) => (x < 10 ? '0' : '') + x;
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return h > 0 ? h + ':' + p(m) + ':' + p(sec % 60) : p(m) + ':' + p(sec % 60);
}
function clientIp(req) {
  return (req.headers.get('CF-Connecting-IP') || 'unknown').slice(0, 64);
}
async function body(req) {
  try {
    return (await req.json()) || {};
  } catch (e) {
    return {};
  }
}
// ---------- token lock ----------
// tfail-এর কী: c:<ক্রেতা> (বিশ্বস্ত ফোন), d:<ফোন> (নতুন ফোন), x:<IP> (ফোনের পরিচয়-কুকি নেই), b:<IP> (IP ব্লক)
const DAY = 86400000;
const IP_MAX = 20;
const IP_LOCK = 43200;
const sign = async (env, msg) => hmac(await setting(env, 'ck'), msg);
async function deviceId(req, env) {
  const [id, sig] = cookie(req, 'dv').split('.');
  return id && sig && eq(sig, await sign(env, 'dv|' + id)) ? id : '';
}
async function deviceCookie(req, env) {
  if (await deviceId(req, env)) return '';
  const id = hex(crypto.getRandomValues(new Uint8Array(12)));
  return 'dv=' + id + '.' + (await sign(env, 'dv|' + id)) + '; Path=/; Max-Age=31536000; HttpOnly; Secure; SameSite=Lax';
}
// সঠিক টোকেনের পর ফোনে রাখা স্বাক্ষরিত কুকি। টোকেন বদলালে বা বন্ধ করলে আর বিশ্বস্ত থাকে না।
async function trustCookie(env, cid, token) {
  const exp = Date.now() + 180 * DAY;
  return 'tc=' + cid + '.' + exp + '.' + (await sign(env, 'tc|' + cid + '|' + token + '|' + exp)) + '; Path=/api; Max-Age=15552000; HttpOnly; Secure; SameSite=Lax';
}
async function trustedCust(req, env) {
  const [cid, exp, sig] = cookie(req, 'tc').split('.');
  if (!sig || !/^\d+$/.test(cid) || !(Number(exp) > Date.now())) return 0;
  const c = await env.DB.prepare("SELECT token FROM cust WHERE id=?1 AND status='active'").bind(Number(cid)).first();
  return c && eq(sig, await sign(env, 'tc|' + cid + '|' + c.token + '|' + exp)) ? Number(cid) : 0;
}
async function who(req, env) {
  const ip = clientIp(req);
  const cid = await trustedCust(req, env);
  if (cid) return { ip, key: 'c:' + cid, trusted: true };
  const dv = await deviceId(req, env);
  return { ip, key: dv ? 'd:' + dv : 'x:' + ip, trusted: false };
}
// আর কত সেকেন্ড লক (n=0 মানে শুধু যাচাইয়ের ক্ষণিক দাবি, লক নয়)
async function lockWait(env, req) {
  const w = await who(req, env);
  const t = await env.DB
    .prepare('SELECT MAX(until) AS until FROM tfail WHERE (ip=?1 OR ip=?2) AND n>0')
    .bind(w.key, w.trusted ? w.key : 'b:' + w.ip)
    .first();
  return t && t.until ? Math.max(0, Math.ceil((t.until - Date.now()) / 1000)) : 0;
}
const tooMany = (w) => json({ ok: false, msg: 'অনেকবার ভুল টোকেন। ' + human(w) + ' পরে চেষ্টা করুন।', wait: w }, 429);
const holdOn = (w) => json({ ok: false, msg: 'একটু অপেক্ষা করুন (' + human(w) + ')।', wait: w }, 429);
const netBlocked = (w, s) => json({ ok: false, msg: 'এই নেটওয়ার্ক থেকে অনেক ভুল টোকেন এসেছে। ' + human(w) + ' পরে চেষ্টা করুন।', wait: w }, s);
async function release(d, key) {
  await d.batch([d.prepare('UPDATE tfail SET until=0 WHERE ip=?1').bind(key), d.prepare('DELETE FROM tfail WHERE ip=?1 AND n=0').bind(key)]);
}
async function tokenGate(req, env, tok, ctx) {
  const d = env.DB;
  const { ip, key, trusted } = await who(req, env);
  const now = Date.now();
  if (!trusted) {
    const b = await d.prepare('SELECT until FROM tfail WHERE ip=?1 AND until>?2').bind('b:' + ip, now).first();
    if (b) return { err: netBlocked(Math.ceil((b.until - now) / 1000), 429) };
  }
  // এক সময়ে একটি যাচাই: দাবি (claim) পরমাণবিক। ts শুধু ভুল হলে বদলায় (২৪ ঘণ্টা গোনার জন্য)।
  const cl = await d
    .prepare('INSERT INTO tfail (ip, n, until, ts) VALUES (?1, 0, ?2, ?3) ON CONFLICT(ip) DO UPDATE SET until=?2 WHERE until<=?3')
    .bind(key, now + GUARD, now)
    .run();
  if (cl.meta.changes !== 1) {
    const t0 = await d.prepare('SELECT until FROM tfail WHERE ip=?1').bind(key).first();
    const w = Math.max(1, Math.ceil(((t0 ? t0.until : now + GUARD) - now) / 1000));
    return { err: w > GUARD / 1000 ? tooMany(w) : holdOn(w) };
  }
  // নতুন ফোনের ক্ষেত্রে যাচাইয়ের আগেই IP-র ২০টির একটি ঘর পরমাণবিকভাবে ধরা হয়
  let slot = 0;
  if (!trusted) {
    const r = await d
      .prepare('INSERT INTO tbad (ip, ts, bad) SELECT ?1, ?2, 0 WHERE (SELECT COUNT(*) FROM tbad WHERE ip=?1 AND ts>?3 AND (bad=1 OR ts>?4)) < ?5 AND NOT EXISTS (SELECT 1 FROM tfail WHERE ip=?6 AND until>?2)')
      .bind(ip, now, now - DAY, now - 10000, IP_MAX, 'b:' + ip)
      .run();
    if (r.meta.changes !== 1) {
      await release(d, key);
      return { err: holdOn(GUARD / 1000) };
    }
    slot = r.meta.last_row_id;
  }
  const c = await d.prepare("SELECT id, name, phone, type, lim, used FROM cust WHERE token=?1 AND status='active'").bind(tok).first();
  if (c) {
    await release(d, key);
    if (slot) await d.prepare('DELETE FROM tbad WHERE id=?1').bind(slot).run();
    ctx.cookie = await trustCookie(env, c.id, tok);
    return { c };
  }
  const t = await d.prepare('SELECT n, ts FROM tfail WHERE ip=?1').bind(key).first();
  const n = (t && now - t.ts < DAY ? t.n : 0) + 1;
  const secs = n <= 3 ? LOCKS[n - 1] : 43200;
  const st = [
    d.prepare('UPDATE tfail SET n=?2, until=?3, ts=?4 WHERE ip=?1').bind(key, n, now + secs * 1000, now),
    d.prepare('DELETE FROM tfail WHERE ts<?1').bind(now - 30 * DAY),
    d.prepare('DELETE FROM tbad WHERE ts<?1').bind(now - DAY),
  ];
  if (slot) st.push(d.prepare('UPDATE tbad SET bad=1 WHERE id=?1').bind(slot));
  await d.batch(st);
  if (slot) {
    const x = await d.prepare('SELECT COUNT(*) AS n FROM tbad WHERE ip=?1 AND bad=1 AND ts>?2').bind(ip, now - DAY).first();
    if (x.n >= IP_MAX) {
      await d.batch([
        d.prepare('INSERT OR REPLACE INTO tfail (ip, n, until, ts) VALUES (?1, 1, ?2, ?3)').bind('b:' + ip, now + IP_LOCK * 1000, now),
        d.prepare('DELETE FROM tbad WHERE ip=?1').bind(ip),
      ]);
      return { err: netBlocked(IP_LOCK, 401) };
    }
  }
  return { err: json({ ok: false, msg: 'ভুল টোকেন। ' + human(secs) + ' পরে আবার চেষ্টা করুন।', wait: secs }, 401) };
}
// বাতিল করলে ফেরত (kept = রেখে দেওয়া ছাড়)। বাতিল বোতাম, ক্রেতার পাতা ও অ্যাডমিন একই সূত্র।
const refundOf = (paid, cost, kept = 0) => Math.max(0, paid - cost + kept);
// সাধারণ বাতিল: স্থায়ী (শেষ হওয়া দফার) ছাড় থাকে, বাকি দফার ছাড় যায়। disc = বাতিলের পর যে ছাড় থাকবে।
function voidCalc(paid, cost, disc, open) {
  const perm = Math.max(0, disc - open);
  const newDisc = Math.min(disc, Math.max(perm, cost - paid));
  return { perm, refund: refundOf(paid, cost, perm), disc: newDisc, lose: disc - newDisc };
}
const OPEN_SQL = 'SELECT COALESCE(SUM(amount),0) AS dopen FROM lot WHERE cust_id=?1 AND upto>(SELECT used FROM cust WHERE id=?1)';
async function pendingOf(env, cid, now) {
  const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM orders WHERE cust_id=?1 AND state='sent' AND ts>?2").bind(cid, now - PEND_MS).first();
  return r.n;
}
const CLOSED = { ok: false, msg: 'বিক্রি এখন বন্ধ আছে। পরে চেষ্টা করুন।', closed: true };
async function apiToken(req, env, ctx) {
  if ((await setting(env, 'sales')) === '0') return json(CLOSED, 503);
  const b = await body(req);
  const tok = String(b.token || '').trim();
  if (!/^\d{6}$/.test(tok)) return json({ ok: false, msg: '৬ সংখ্যার টোকেন দিন' }, 400);
  const g = await tokenGate(req, env, tok, ctx);
  if (g.err) return g.err;
  const left = g.c.lim - g.c.used - (await pendingOf(env, g.c.id, Date.now()));
  const d = env.DB;
  const r = await d.batch([
    d.prepare("SELECT COALESCE(SUM(price),0) AS cost FROM orders WHERE cust_id=?1 AND state='done'").bind(g.c.id),
    d.prepare('SELECT COALESCE(SUM(amount),0) AS paid FROM pay WHERE cust_id=?1').bind(g.c.id),
    d.prepare("SELECT ts, state FROM orders WHERE cust_id=?1 AND state IN ('done','refund') ORDER BY ts DESC LIMIT 30").bind(g.c.id),
    d.prepare('SELECT COALESCE(SUM(amount),0) AS disc FROM disc WHERE cust_id=?1').bind(g.c.id),
    d.prepare('SELECT COALESCE(-SUM(amount),0) AS back FROM pay WHERE cust_id=?1 AND amount<0').bind(g.c.id),
    d.prepare(OPEN_SQL).bind(g.c.id),
  ]);
  const vc = voidCalc(r[1].results[0].paid, r[0].results[0].cost, r[3].results[0].disc, r[5].results[0].dopen);
  const price = Number(await setting(env, 'price'));
  return json({
    ok: true,
    name: g.c.name,
    left: Math.max(0, left),
    price,
    remain: Math.max(0, g.c.lim - g.c.used) * price,
    refund: vc.refund,
    lose: vc.lose,
    lim: g.c.lim,
    used: g.c.used,
    type: g.c.type,
    cost: r[0].results[0].cost,
    paid: r[1].results[0].paid,
    disc: r[3].results[0].disc,
    back: r[4].results[0].back,
    hist: r[2].results.map((o) => ({ ts: o.ts, s: o.state })),
    bar: await machineState(env),
  });
}
async function pushTok(req, env, ctx) {
  if ((await setting(env, 'sales')) === '0') return json(CLOSED, 503);
  const b = await body(req);
  const tok = String(b.token || '').trim();
  if (!/^\d{6}$/.test(tok)) return json({ ok: false, msg: 'টোকেন ছাড়া প্যাকেট নেওয়া যায় না। ৬ সংখ্যার টোকেন দিন।' }, 400);
  const g = await tokenGate(req, env, tok, ctx);
  if (g.err) return g.err;
  const c = g.c;
  const now = Date.now();
  const cd = cooldown(env);
  const d = env.DB;
  let left = c.lim - c.used - (await pendingOf(env, c.id, now));
  if (left <= 0) return json({ ok: false, msg: 'আপনার প্যাকেটের সীমা শেষ।', left: 0 }, 403);
  const alive = await hubAlive(env);
  const price = Number(await setting(env, 'price')) || 0;
  const r = await d.batch([
    d.prepare(
      "UPDATE state SET last_push=?1 WHERE id=1 AND last_push<=?2 AND seen>=?3 AND instr(stock,'1')>0 AND (SELECT lim-used FROM cust WHERE id=?4) > (SELECT COUNT(*) FROM orders WHERE cust_id=?4 AND state='sent' AND ts>?5)"
    ).bind(now, now - cd, alive ? 0 : now - ONLINE_MS, c.id, now - PEND_MS),
    d.prepare("INSERT INTO cmds (type, at) SELECT 'GO', ?1 WHERE changes()=1").bind(now),
    d.prepare("INSERT INTO orders (id, cust_id, price, ts) SELECT (SELECT id FROM cmds WHERE type='GO' AND at=?1 ORDER BY id DESC LIMIT 1), ?2, ?3, ?1 WHERE changes()=1").bind(now, c.id, price),
  ]);
  if (r[0].meta.changes === 1) {
    const oid = r[1].meta.last_row_id;
    if (await hubSend(env, 'GO:' + oid)) await d.prepare('DELETE FROM cmds WHERE id=?1').bind(oid).run();
    return json({ ok: true, msg: 'প্যাকেট আসছে! কয়েক সেকেন্ড অপেক্ষা করুন।', wait: Math.ceil(cd / 1000), left: left - 1 });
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
  const hasS = /^[01]{1,40}$/.test(s);
  if (hasS) st.push(d.prepare('UPDATE state SET stock=?1 WHERE id=1 AND stock<>?1').bind(s));
  st.push(d.prepare('UPDATE state SET seen=?1 WHERE id=1 AND seen<?2').bind(now, now - SEEN_STEP));
  st.push(
    d.prepare("DELETE FROM cmds WHERE id=(SELECT id FROM cmds ORDER BY CASE WHEN type='RB' THEN 0 WHEN type LIKE 'RF%' THEN 1 ELSE 2 END, id LIMIT 1) RETURNING id, type, at")
  );
  const res = await d.batch(st);
  if (hasS && res[0].meta.changes > 0) await tgWatch(env, s);
  const row = (res[res.length - 1].results || [])[0];
  if (!row) return text('NO');
  if (now - row.at > (TTL[row.type.slice(0, 2)] || 60000)) return text('NO');
  if (row.type === 'RB') await d.prepare("DELETE FROM cmds WHERE type='GO'").run();
  return text(row.type === 'GO' ? 'GO:' + row.id : row.type);
}
async function tgSend(env, msg) {
  if (!env.TG_TOKEN || !env.TG_CHAT) return false;
  try {
    const r = await fetch('https://api.telegram.org/bot' + env.TG_TOKEN + '/sendMessage', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: env.TG_CHAT, text: msg }),
      signal: AbortSignal.timeout(4000),
    });
    return r.ok;
  } catch (e) {
    return false;
  }
}
async function tgOnce(env, key, msg) {
  const d = env.DB;
  const r = await d.prepare("UPDATE settings SET v='1' WHERE k=?1 AND v<>'1'").bind(key).run();
  if (r.meta.changes !== 1) return;
  const ok = await tgSend(env, msg);
  if (!ok && env.TG_TOKEN && env.TG_CHAT) await d.prepare("UPDATE settings SET v='0' WHERE k=?1").bind(key).run();
}
async function tgWatch(env, stock) {
  try {
    const d = env.DB;
    const ones = (stock.match(/1/g) || []).length;
    const slow = Number(await setting(env, 'slow')) || 0;
    if (ones === 0) {
      await d.prepare("UPDATE settings SET v='1' WHERE k='tl'").run();
      await tgOnce(env, 'tg', 'ভেন্ডিং মেশিনের সব প্যাকেট শেষ। রিফিল করুন।');
    } else {
      await d.prepare("UPDATE settings SET v='0' WHERE k='tg' AND v<>'0'").run();
      if (slow > 0 && ones <= slow) await tgOnce(env, 'tl', 'ভেন্ডিং মেশিনের প্যাকেট কমে এসেছে: মাত্র ' + ones + 'টি স্লটে প্যাকেট আছে।');
      else await d.prepare("UPDATE settings SET v='0' WHERE k='tl' AND v<>'0'").run();
    }
  } catch (e) {}
}
const OFFLINE_ALERT_MS = 600000;
async function cronCheck(env) {
  await init(env);
  const d = env.DB;
  const now = Date.now();
  const s = await getState(env);
  const online = (s.seen > 0 && now - s.seen < ONLINE_MS) || (await hubAlive(env));
  const alive = Number(await setting(env, 'alive')) || 0;
  if (online) {
    await d.prepare("UPDATE settings SET v=?1 WHERE k='alive'").bind(String(now)).run();
    const r = await d.prepare("UPDATE settings SET v='0' WHERE k='to' AND v='1'").run();
    if (r.meta.changes === 1) await tgSend(env, 'ভেন্ডিং মেশিন আবার যুক্ত হয়েছে' + (alive ? ' (প্রায় ' + Math.round((now - alive) / 60000) + ' মিনিট বিচ্ছিন্ন ছিল)।' : '।'));
  } else if (alive > 0 && now - alive >= OFFLINE_ALERT_MS) {
    await tgOnce(env, 'to', 'ভেন্ডিং মেশিন প্রায় ' + Math.round((now - alive) / 60000) + ' মিনিট ধরে বিচ্ছিন্ন। পাওয়ার/ইন্টারনেট দেখুন।');
  }
}
async function recordAck(env, id, ok) {
  if (!Number.isInteger(id) || id < 1) return text('BAD', 400);
  const now = Date.now();
  const d = env.DB;
  await d.batch([
    d.prepare('INSERT OR IGNORE INTO acks (id, ts, ok) VALUES (?1, ?2, ?3)').bind(id, now, ok ? 1 : 0),
    d.prepare("INSERT INTO log (ts, kind, info) SELECT ?1, ?2, COALESCE((SELECT c.name FROM orders o JOIN cust c ON c.id=o.cust_id WHERE o.id=?3), '') WHERE changes()=1").bind(now, ok ? 'remote' : 'fail', id),
    d.prepare("UPDATE orders SET state=?2 WHERE id=?1 AND state='sent' AND changes()=1").bind(id, ok ? 'done' : 'fail'),
    d.prepare("UPDATE cust SET used=used+1 WHERE ?2=1 AND changes()=1 AND id=(SELECT cust_id FROM orders WHERE id=?1)").bind(id, ok ? 1 : 0),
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
  const cl = await d
    .prepare('INSERT INTO auth_ip (ip, fails, locked, ts) VALUES (?1, 0, ?2, ?3) ON CONFLICT(ip) DO UPDATE SET locked=?2, ts=?3 WHERE locked<=?3')
    .bind(ip, now + GUARD, now)
    .run();
  if (cl.meta.changes !== 1) {
    const a0 = await d.prepare('SELECT locked FROM auth_ip WHERE ip=?1').bind(ip).first();
    const w = Math.max(1, Math.ceil(((a0 ? a0.locked : now + GUARD) - now) / 1000));
    return json({ ok: false, msg: w > GUARD / 1000 ? 'অনেকবার ভুল। ' + human(w) + ' পরে চেষ্টা করুন।' : 'একটু অপেক্ষা করুন।', wait: w }, 429);
  }
  const a = (await d.prepare('SELECT fails FROM auth_ip WHERE ip=?1').bind(ip).first()) || { fails: 0 };
  let pw = '';
  try {
    pw = ((await req.formData()).get('password') || '').toString();
  } catch (e) {}
  if (!(await same(pw, env.ADMIN_PASSWORD))) {
    const lock = a.fails + 1 >= 5;
    await d.batch([
      d.prepare('UPDATE auth_ip SET fails=?2, locked=?3, ts=?4 WHERE ip=?1').bind(ip, lock ? 0 : a.fails + 1, lock ? now + 15 * 60000 : 0, now),
      d.prepare('DELETE FROM auth_ip WHERE ts<?1').bind(now - 86400000),
    ]);
    return json({ ok: false, msg: 'ভুল পাসওয়ার্ড' }, 401);
  }
  await d.prepare('DELETE FROM auth_ip WHERE ip=?1').bind(ip).run();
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
    d.prepare("SELECT kind, COUNT(*) AS c FROM log WHERE ts>=?1 AND kind IN ('remote','local','refund') GROUP BY kind").bind(day0),
    d.prepare('SELECT ts, kind, info FROM log ORDER BY id DESC LIMIT 12'),
    d.prepare('DELETE FROM log WHERE ts<?1').bind(now - 90 * 86400000),
  ]);
  const s = r[0].results[0];
  const ws = await hubAlive(env);
  // সংকেত বন্ধ হওয়া সংযোগ এখনো তালিকায় থাকলে তার শেষ সময়ও রেখে দিই
  await saveWsAt(env, await hubLast(env));
  const lastAt = Math.max(s.seen, Number(await setting(env, 'wsat')) || 0);
  const today = { remote: 0, local: 0, refund: 0 };
  for (const x of r[1].results) today[x.kind] = x.c;
  return json({
    ok: true,
    stock: s.stock,
    online: ws || (s.seen > 0 && now - s.seen < ONLINE_MS),
    ws,
    price: Number(await setting(env, 'price')),
    sales: (await setting(env, 'sales')) !== '0',
    tg: !!(env.TG_TOKEN && env.TG_CHAT),
    notice: await setting(env, 'notice'),
    noticeon: (await setting(env, 'noticeon')) === '1',
    shop: await setting(env, 'shop'),
    logo: await setting(env, 'logo'),
    img: await setting(env, 'img'),
    slow: Number(await setting(env, 'slow')) || 0,
    ready: (await env.DB.prepare("SELECT COUNT(*) AS n FROM cust WHERE status='ready'").first()).n,
    low: Number(await setting(env, 'low')),
    wa: await setting(env, 'wa'),
    age: lastAt ? Math.max(0, Math.round((now - lastAt) / 1000)) : null,
    today,
    log: r[2].results,
  });
}
// ---------- admin: customers ----------
const CUST_SQL =
  "SELECT c.id, c.token, c.name, c.phone, c.type, c.lim, c.used, c.status, c.created, " +
  "(SELECT COALESCE(SUM(price),0) FROM orders WHERE cust_id=c.id AND state='done') AS cost, " +
  "(SELECT COALESCE(SUM(amount),0) FROM lot WHERE cust_id=c.id AND upto>c.used) AS dopen, " +
  "(SELECT COALESCE(SUM(amount),0) FROM pay WHERE cust_id=c.id) AS paid, " +
  "(SELECT COALESCE(SUM(amount),0) FROM disc WHERE cust_id=c.id) AS disc, " +
  "(SELECT COUNT(*) FROM orders WHERE cust_id=c.id AND state='sent' AND ts>?1) AS pend FROM cust c ";
const PAGE = 50;
async function adminCustomers(env, url) {
  const view = url.searchParams.get('view') || 'all';
  const q = (url.searchParams.get('q') || '').trim().slice(0, 40);
  const off = Math.max(0, Math.min(100000, Number(url.searchParams.get('off')) || 0));
  const base = 'SELECT * FROM (' + CUST_SQL + "WHERE c.status<>'ready') x ";
  const pend = Date.now() - PEND_MS;
  const w = [];
  const bind = [pend];
  if (q) {
    w.push("(name LIKE ?2 ESCAPE '!' OR phone LIKE ?2 ESCAPE '!' OR token LIKE ?2 ESCAPE '!')");
    bind.push('%' + q.replace(/[!%_]/g, (c) => '!' + c) + '%');
  }
  let ord = 'id DESC';
  if (view === 'dues') {
    w.push('cost-paid-disc>0');
    ord = 'cost-paid-disc DESC, id DESC';
  } else if (view === 'run') {
    w.push("cost-paid-disc<=0 AND status='active' AND used<lim");
  } else if (view === 'done') {
    w.push("cost-paid-disc<=0 AND NOT (status='active' AND used<lim)");
  }
  const n = bind.length;
  const sql = base + (w.length ? 'WHERE ' + w.join(' AND ') : '') + ' ORDER BY ' + ord + ' LIMIT ?' + (n + 1) + ' OFFSET ?' + (n + 2);
  const d = env.DB;
  const r = await d.batch([
    d.prepare(sql).bind(...bind, PAGE + 1, off),
    d.prepare("SELECT COALESCE(SUM(cost-paid-disc),0) AS due, COUNT(*) AS n FROM (SELECT (SELECT COALESCE(SUM(price),0) FROM orders WHERE cust_id=c.id AND state='done') AS cost, (SELECT COALESCE(SUM(amount),0) FROM pay WHERE cust_id=c.id) AS paid, (SELECT COALESCE(SUM(amount),0) FROM disc WHERE cust_id=c.id) AS disc FROM cust c WHERE c.status<>'ready') WHERE cost-paid-disc>0"),
  ]);
  const rows = r[0].results;
  const more = rows.length > PAGE;
  return json({ ok: true, list: rows.slice(0, PAGE), more, due: r[1].results[0].due, debtors: r[1].results[0].n });
}
async function adminCustomer(env, id) {
  if (!Number.isInteger(id)) return json({ ok: false, msg: 'ভুল আইডি' }, 400);
  const d = env.DB;
  const r = await d.batch([
    d.prepare(CUST_SQL + 'WHERE c.id=?2').bind(Date.now() - PEND_MS, id),
    d.prepare("SELECT id, ts, price, state FROM orders WHERE cust_id=?1 AND state IN ('done','fail','refund') ORDER BY ts DESC LIMIT 100").bind(id),
    d.prepare('SELECT ts, amount, note FROM pay WHERE cust_id=?1 ORDER BY ts DESC LIMIT 100').bind(id),
    d.prepare('SELECT ts, amount FROM disc WHERE cust_id=?1 ORDER BY ts DESC LIMIT 100').bind(id),
  ]);
  if (!r[0].results.length) return json({ ok: false, msg: 'ক্রেতা নেই' }, 404);
  const c = r[0].results[0];
  c.remain = Math.max(0, c.lim - c.used) * (Number(await setting(env, 'price')) || 0);
  const vc = voidCalc(c.paid, c.cost, c.disc, c.dopen);
  c.refund = vc.refund;
  c.lose = vc.lose;
  c.perm = vc.perm;
  return json({ ok: true, c, orders: r[1].results, pays: r[2].results, discs: r[3].results });
}
function randTok() {
  const a = new Uint32Array(1);
  crypto.getRandomValues(a);
  return String(a[0] % 1000000).padStart(6, '0');
}
async function newToken(env, want) {
  if (want) return /^\d{6}$/.test(want) ? want : null;
  for (let i = 0; i < 20; i++) {
    const t = randTok();
    const e = await env.DB.prepare('SELECT 1 AS x FROM cust WHERE token=?1').bind(t).first();
    if (!e) return t;
  }
  return null;
}
const bad = (msg, s = 400) => json({ ok: false, msg }, s);
// অগ্রিমের হিসাব: নগদ (total-disc) pay-তে, ছাড় আলাদা disc-এ। ভুল হলে err।
function discount(b, total, type) {
  const v = b.disc === undefined || b.disc === null || b.disc === '' ? 0 : Number(b.disc);
  if (!Number.isInteger(v) || v < 0) return { err: 'ছাড় ০ বা তার বেশি পূর্ণ টাকা হতে হবে' };
  if (v > 0 && (type !== 'adv' || !b.paid)) return { err: 'ছাড় শুধু অগ্রিমে টাকা নেওয়ার সময় দেওয়া যায়' };
  if (v > total) return { err: 'ছাড় মোট দামের (৳' + total + ') বেশি হতে পারে না' };
  return { v };
}
async function adminCustAction(req, env, act) {
  const b = await body(req);
  const d = env.DB;
  const now = Date.now();
  const id = Number(b.id);
  if (act === 'new') {
    const type = b.type === 'credit' ? 'credit' : 'adv';
    const name = String(b.name || '').trim().slice(0, 60);
    const phone = String(b.phone || '').replace(/[\s-]/g, '').slice(0, 20);
    const lim = Number(b.lim);
    if (!Number.isInteger(lim) || lim < 1 || lim > 1000) return bad('প্যাকেট সংখ্যা ১–১০০০ হতে হবে');
    if (phone && !/^\+?\d{10,15}$/.test(phone)) return bad('ফোন নম্বর ঠিক নয়');
    if (type === 'credit' && !phone) return bad('বাকির ক্রেতার ফোন নম্বর দিতে হবে');
    const tok = await newToken(env, String(b.token || '').trim());
    if (!tok) return bad('টোকেন ৬ সংখ্যার হতে হবে');
    const dup = await d.prepare('SELECT 1 AS x FROM cust WHERE token=?1').bind(tok).first();
    if (dup) return bad('এই টোকেন আগে থেকেই আছে');
    const price = Number(await setting(env, 'price')) || 0;
    const dc = discount(b, price * lim, type);
    if (dc.err) return bad(dc.err);
    const st = [
      d.prepare('INSERT INTO cust (token, name, phone, type, lim, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6)').bind(tok, name, phone, type, lim, now),
    ];
    if (type === 'adv' && b.paid && price * lim > dc.v)
      st.push(d.prepare("INSERT INTO pay (cust_id, ts, amount, note) SELECT id, ?2, ?3, 'অগ্রিম' FROM cust WHERE token=?1").bind(tok, now, price * lim - dc.v));
    if (dc.v > 0)
      st.push(
        d.prepare("INSERT INTO disc (cust_id, ts, amount, note) SELECT id, ?2, ?3, 'অগ্রিম' FROM cust WHERE token=?1").bind(tok, now, dc.v),
        d.prepare('INSERT INTO lot (cust_id, ts, upto, n, amount) SELECT id, ?2, lim, lim, ?3 FROM cust WHERE token=?1').bind(tok, now, dc.v),
      );
    await d.batch(st);
    return json({ ok: true, token: tok });
  }
  if (act === 'gen') {
    const count = Number(b.count);
    const lim = Number(b.lim);
    if (!Number.isInteger(count) || count < 1 || count > 50) return bad('সংখ্যা ১–৫০ হতে হবে');
    if (!Number.isInteger(lim) || lim < 1 || lim > 1000) return bad('প্যাকেট সংখ্যা ১–১০০০ হতে হবে');
    const toks = new Set();
    for (let round = 0; round < 6 && toks.size < count; round++) {
      const cand = [];
      while (cand.length < count - toks.size) {
        const t = randTok();
        if (!toks.has(t) && !cand.includes(t)) cand.push(t);
      }
      const q = await d.prepare('SELECT token FROM cust WHERE token IN (' + cand.map((_, i) => '?' + (i + 1)).join(',') + ')').bind(...cand).all();
      const taken = new Set(q.results.map((x) => x.token));
      for (const t of cand) if (!taken.has(t)) toks.add(t);
    }
    if (toks.size < count) return bad('টোকেন বানানো যায়নি, আবার চেষ্টা করুন', 500);
    await d.batch([...toks].map((t) => d.prepare("INSERT INTO cust (token, lim, status, created) VALUES (?1, ?2, 'ready', ?3)").bind(t, lim, now)));
    return json({ ok: true, count });
  }
  if (act === 'unlock') {
    await d.batch([d.prepare('DELETE FROM tfail'), d.prepare('DELETE FROM tbad')]);
    return json({ ok: true });
  }
  if (!Number.isInteger(id) || id < 1) return bad('ভুল আইডি');
  const c = await d.prepare('SELECT id FROM cust WHERE id=?1').bind(id).first();
  if (!c) return bad('ক্রেতা নেই', 404);
  if (act === 'give') {
    const x = await d.prepare("SELECT id, token, lim FROM cust WHERE id=?1 AND status='ready'").bind(id).first();
    if (!x) return bad('টোকেনটি তৈরি-তালিকায় নেই', 404);
    const type = b.type === 'credit' ? 'credit' : 'adv';
    const name = String(b.name || '').trim().slice(0, 60);
    const phone = String(b.phone || '').replace(/[\s-]/g, '').slice(0, 20);
    if (phone && !/^\+?\d{10,15}$/.test(phone)) return bad('ফোন নম্বর ঠিক নয়');
    if (type === 'credit' && !phone) return bad('বাকির ক্রেতার ফোন নম্বর দিতে হবে');
    const price = Number(await setting(env, 'price')) || 0;
    const dc = discount(b, price * x.lim, type);
    if (dc.err) return bad(dc.err);
    const st = [d.prepare("UPDATE cust SET status='active', type=?2, name=?3, phone=?4, given_at=?5 WHERE id=?1 AND status='ready'").bind(id, type, name, phone, now)];
    // changes()=1: UPDATE (বা তার পরের ছাড়-সারি) সফল হলেই পরের সারি লেখা হয়
    if (dc.v > 0) st.push(d.prepare("INSERT INTO disc (cust_id, ts, amount, note) SELECT ?1, ?2, ?3, 'অগ্রিম' WHERE changes()=1").bind(id, now, dc.v));
    if (type === 'adv' && b.paid && price * x.lim > dc.v)
      st.push(d.prepare("INSERT INTO pay (cust_id, ts, amount, note) SELECT ?1, ?2, ?3, 'অগ্রিম' WHERE changes()=1").bind(id, now, price * x.lim - dc.v));
    // শর্ত: এই অনুরোধেরই ছাড়-সারি লেখা হয়ে থাকলে
    if (dc.v > 0) st.push(d.prepare("INSERT INTO lot (cust_id, ts, upto, n, amount) SELECT id, ?2, lim, lim, ?3 FROM cust WHERE id=?1 AND EXISTS (SELECT 1 FROM disc WHERE cust_id=?1 AND ts=?2)").bind(id, now, dc.v));
    await d.batch(st);
    return json({ ok: true, token: x.token, lim: x.lim });
  }
  if (act === 'back') {
    const x = await d
      .prepare("SELECT name, used, lim, status, given_at, (SELECT COALESCE(SUM(amount),0) FROM pay WHERE cust_id=c.id) AS paid, (SELECT COALESCE(SUM(amount),0) FROM disc WHERE cust_id=c.id) AS disc, (SELECT COUNT(*) FROM orders WHERE cust_id=c.id AND state IN ('done','refund')) AS taken, (SELECT COUNT(*) FROM orders WHERE cust_id=c.id AND state='sent' AND ts>?2) AS pend FROM cust c WHERE id=?1")
      .bind(id, now - PEND_MS)
      .first();
    if (!x || !x.given_at || x.status === 'ready') return bad('এই টোকেন ফেরানো যায় না');
    if (x.pend > 0) return bad('একটি প্যাকেট বের হচ্ছে। কয়েক মিনিট পরে চেষ্টা করুন');
    const off = async (msg) => {
      await d.prepare("UPDATE cust SET status='off' WHERE id=?1").bind(id).run();
      return json({ ok: true, state: 'off', msg });
    };
    if (x.used > 0 || x.taken > 0) return off('এই টোকেনে আগে প্যাকেট নেওয়া হয়েছে, তাই তৈরি-তালিকায় ফেরানো যায় না। টোকেনটি বন্ধ করা হলো।');
    if (x.lim < 1) return off('এই টোকেনে কোনো প্যাকেট নেই, তাই তৈরি-তালিকায় ফেরানো যায় না। টোকেনটি বন্ধ করা হলো।');
    // টাকা লেখা থাকলে আগে নিশ্চিত হতে হবে যে ক্রেতাকে ফেরত দেওয়া হয়েছে
    if (x.paid > 0 && b.refunded !== x.paid) return json({ ok: true, state: 'confirm', amount: x.paid });
    // পুরোনো নম্বর আগের লোক জানে, তাই নতুন নম্বর
    const tok = await newToken(env, '');
    if (!tok) return bad('নতুন টোকেন বানানো যায়নি, আবার চেষ্টা করুন', 500);
    const st = [
      d
        .prepare("UPDATE cust SET status='ready', token=?2, name='', phone='', type='adv', given_at=NULL WHERE id=?1 AND status<>'ready' AND used=0 AND (SELECT COALESCE(SUM(amount),0) FROM pay WHERE cust_id=?1)=?3 AND NOT EXISTS (SELECT 1 FROM orders WHERE cust_id=?1 AND (state IN ('done','refund') OR (state='sent' AND ts>?4)))")
        .bind(id, tok, x.paid, now - PEND_MS),
    ];
    if (x.paid > 0 || x.disc > 0)
      st.push(d.prepare("INSERT INTO log (ts, kind, info) SELECT ?1, 'back', ?2 WHERE changes()=1").bind(now, ((x.name || 'নামহীন') + ': ' + (x.paid > 0 ? 'ফেরত ৳' + x.paid : '') + (x.disc > 0 ? (x.paid > 0 ? ', ' : '') + 'ছাড় বাতিল ৳' + x.disc : '')).slice(0, 180)));
    // নতুন নম্বর বসলে তবেই আগের লোকের হিসাব মোছা হয়
    for (const t of ['pay', 'disc', 'lot', 'orders'])
      st.push(d.prepare('DELETE FROM ' + t + ' WHERE cust_id=?1 AND EXISTS (SELECT 1 FROM cust WHERE id=?1 AND token=?2)').bind(id, tok));
    st.push(d.prepare('DELETE FROM tfail WHERE ip=?1').bind('c:' + id));
    const res = await d.batch(st);
    return res[0].meta.changes === 1 ? json({ ok: true, state: 'ready', token: tok }) : bad('হিসাব বদলে গেছে, আবার চেষ্টা করুন');
  }
  if (act === 'del') {
    const r = await d.prepare("DELETE FROM cust WHERE id=?1 AND status='ready'").bind(id).run();
    return r.meta.changes ? json({ ok: true }) : bad('শুধু তৈরি-তালিকার টোকেন মোছা যায়');
  }
  if (act === 'refund') {
    const oid = Number(b.order);
    if (!Number.isInteger(oid) || oid < 1) return bad('ভুল অর্ডার');
    const r = await d.batch([
      d.prepare("UPDATE orders SET state='refund' WHERE id=?1 AND cust_id=?2 AND state='done'").bind(oid, id),
      d.prepare('UPDATE cust SET used=used-1 WHERE id=?1 AND used>0 AND changes()=1').bind(id),
      d.prepare("INSERT INTO log (ts, kind, info) SELECT ?1, 'refund', name FROM cust WHERE id=?2 AND changes()=1").bind(now, id),
    ]);
    return r[0].meta.changes === 1 ? json({ ok: true }) : bad('এই প্যাকেট ফেরত দেওয়া যায় না');
  }
  if (act === 'pay') {
    const amount = Number(b.amount);
    if (!Number.isInteger(amount) || amount < 1 || amount > 10000000) return bad('টাকার পরিমাণ ঠিক নয়');
    await d.prepare('INSERT INTO pay (cust_id, ts, amount, note) VALUES (?1, ?2, ?3, ?4)').bind(id, now, amount, String(b.note || '').slice(0, 60)).run();
    return json({ ok: true });
  }
  if (act === 'extend') {
    const add = Number(b.add);
    if (!Number.isInteger(add) || add < 1 || add > 1000) return bad('সংখ্যা ১–১০০০ হতে হবে');
    const x = await d.prepare('SELECT type FROM cust WHERE id=?1').bind(id).first();
    const price = Number(await setting(env, 'price')) || 0;
    const dc = discount(b, price * add, x.type);
    if (dc.err) return bad(dc.err);
    const st = [d.prepare('UPDATE cust SET lim=lim+?2 WHERE id=?1').bind(id, add)];
    if (x.type === 'adv' && b.paid && price * add > dc.v)
      st.push(d.prepare("INSERT INTO pay (cust_id, ts, amount, note) VALUES (?1, ?2, ?3, 'অগ্রিম (বাড়ানো)')").bind(id, now, price * add - dc.v));
    if (dc.v > 0)
      st.push(
        d.prepare("INSERT INTO disc (cust_id, ts, amount, note) VALUES (?1, ?2, ?3, 'অগ্রিম (বাড়ানো)')").bind(id, now, dc.v),
        d.prepare('INSERT INTO lot (cust_id, ts, upto, n, amount) SELECT id, ?2, lim, ?4, ?3 FROM cust WHERE id=?1').bind(id, now, dc.v, add),
      );
    await d.batch(st);
    return json({ ok: true });
  }
  if (act === 'cancel') {
    // বাকি সব প্যাকেট বাতিল। সাধারণ: ছাড় বাতিল, নেওয়া প্যাকেট পুরো দামে। keep: ছাড় আনুপাতিক হারে থাকে।
    const x = await d
      .prepare("SELECT type, lim, used, (SELECT COALESCE(SUM(price),0) FROM orders WHERE cust_id=c.id AND state='done') AS cost, (SELECT COALESCE(SUM(amount),0) FROM pay WHERE cust_id=c.id) AS paid, (SELECT COALESCE(SUM(amount),0) FROM disc WHERE cust_id=c.id) AS disc, (SELECT COUNT(*) FROM orders WHERE cust_id=c.id AND state='sent' AND ts>?2) AS pend, (SELECT COALESCE(SUM(amount),0) FROM lot WHERE cust_id=c.id AND upto>c.used) AS dopen FROM cust c WHERE id=?1")
      .bind(id, now - PEND_MS)
      .first();
    if (!x) return bad('ক্রেতা নেই', 404);
    if (x.type !== 'adv') return bad('বাতিল ও ফেরত শুধু অগ্রিম ক্রেতার জন্য');
    if (x.pend > 0) return bad('একটি প্যাকেট বের হচ্ছে। কয়েক মিনিট পরে চেষ্টা করুন');
    const n = x.lim - x.used;
    if (n <= 0) return bad('বাতিল করার মতো বাকি প্যাকেট নেই');
    const vc = voidCalc(x.paid, x.cost, x.disc, x.dopen);
    let kept = vc.perm;
    if (b.keep) {
      // ছাড় রেখে: অসম্পূর্ণ প্রতিটি দফা থেকে নেওয়া অংশের অনুপাতে
      const l = await d.prepare('SELECT upto, n, amount FROM lot WHERE cust_id=?1 AND upto>?2').bind(id, x.used).all();
      for (const q of l.results) kept += Math.round((q.amount * Math.min(q.n, Math.max(0, x.used - q.upto + q.n))) / q.n);
      kept = Math.min(x.disc, kept);
    }
    const refund = refundOf(x.paid, x.cost, kept);
    // ছাড়ের কারণে যেন বাকি না দাঁড়ায়
    const newDisc = Math.min(x.disc, Math.max(kept, x.cost - x.paid));
    const info = { ok: true, n, refund, disc: newDisc, wasDisc: x.disc, due: x.cost - (x.paid - refund) - newDisc };
    if (b.dry) return json(info);
    if (b.n !== n || b.refund !== refund) return bad('হিসাব বদলে গেছে, আবার দেখে নিন');
    const st = [
      d
        .prepare("UPDATE cust SET lim=used WHERE id=?1 AND lim=?2 AND used=?3 AND (SELECT COALESCE(SUM(price),0) FROM orders WHERE cust_id=?1 AND state='done')=?4 AND (SELECT COALESCE(SUM(amount),0) FROM pay WHERE cust_id=?1)=?5 AND (SELECT COALESCE(SUM(amount),0) FROM disc WHERE cust_id=?1)=?6 AND NOT EXISTS (SELECT 1 FROM orders WHERE cust_id=?1 AND state='sent' AND ts>?7)")
        .bind(id, x.lim, x.used, x.cost, x.paid, x.disc, now - PEND_MS),
    ];
    // changes()=1: UPDATE সফল হলেই পরের সারি লেখা হয়
    if (newDisc !== x.disc) st.push(d.prepare('INSERT INTO disc (cust_id, ts, amount, note) SELECT ?1, ?2, ?3, ?4 WHERE changes()=1').bind(id, now, newDisc - x.disc, 'বাতিল'));
    if (refund > 0) st.push(d.prepare('INSERT INTO pay (cust_id, ts, amount, note) SELECT ?1, ?2, ?3, ?4 WHERE changes()=1').bind(id, now, -refund, b.keep ? 'ছাড় রেখে' : 'বাতিল'));
    // অসম্পূর্ণ দফা বন্ধ; থেকে যাওয়া ছাড় এখন স্থায়ী (lim=used না হলে কিছু মোছে না)
    st.push(d.prepare('DELETE FROM lot WHERE cust_id=?1 AND upto>(SELECT used FROM cust WHERE id=?1 AND lim=used)').bind(id));
    const res = await d.batch(st);
    return res[0].meta.changes === 1 ? json(info) : bad('হিসাব বদলে গেছে, আবার দেখে নিন');
  }
  if (act === 'token') {
    const tok = await newToken(env, String(b.token || '').trim());
    if (!tok) return bad('টোকেন ৬ সংখ্যার হতে হবে');
    const dup = await d.prepare('SELECT 1 AS x FROM cust WHERE token=?1 AND id<>?2').bind(tok, id).first();
    if (dup) return bad('এই টোকেন আগে থেকেই আছে');
    await d.prepare('UPDATE cust SET token=?2 WHERE id=?1').bind(id, tok).run();
    return json({ ok: true, token: tok });
  }
  if (act === 'status') {
    const st = b.status === 'off' ? 'off' : 'active';
    await d.prepare('UPDATE cust SET status=?2 WHERE id=?1').bind(id, st).run();
    return json({ ok: true });
  }
  return bad('অজানা কাজ', 404);
}
function csvCell(v) {
  let x = String(v == null ? '' : v);
  if (/^[=+\-@\t\r]/.test(x) && !/^[+-]?\d+(\.\d+)?$/.test(x)) x = "'" + x;
  return '"' + x.replace(/"/g, '""') + '"';
}
function csvRow(a) {
  return a.map(csvCell).join(',');
}

// ---------- backup / restore ----------
const RUNTIME_KEYS = ['tg', 'tl', 'to', 'alive', 'ck', 'lotv', 'wsat'];
async function adminBackup(env) {
  const d = env.DB;
  const r = await d.batch([
    d.prepare('SELECT k, v FROM settings'),
    d.prepare('SELECT id, token, name, phone, type, lim, used, status, created, given_at FROM cust ORDER BY id'),
    d.prepare('SELECT id, cust_id, price, ts, state FROM orders ORDER BY id'),
    d.prepare('SELECT id, cust_id, ts, amount, note FROM pay ORDER BY id'),
    d.prepare('SELECT id, ts, kind, info FROM log ORDER BY id'),
    d.prepare('SELECT id, cust_id, ts, amount, note FROM disc ORDER BY id'),
    d.prepare('SELECT id, cust_id, ts, upto, n, amount FROM lot ORDER BY id'),
  ]);
  const data = {
    app: 'vending-cf',
    v: 1,
    ts: Date.now(),
    settings: r[0].results.filter((x) => !RUNTIME_KEYS.includes(x.k)),
    cust: r[1].results,
    orders: r[2].results,
    pay: r[3].results,
    log: r[4].results,
    disc: r[5].results,
    lot: r[6].results,
  };
  const tz = (Number(env.TZ_H) || 0) * 3600000;
  const dt = new Date(Date.now() + tz).toISOString().slice(0, 16).replace(/[-:]/g, '').replace('T', '-');
  return new Response(JSON.stringify(data), {
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Disposition': 'attachment; filename="vending-backup-' + dt + '.json"',
      'Cache-Control': 'no-store',
    },
  });
}
const isI = (x) => Number.isSafeInteger(x) && x >= 0;
const isS = (x, n) => typeof x === 'string' && x.length <= n;
function chunks(a, n) {
  const o = [];
  for (let i = 0; i < a.length; i += n) o.push(a.slice(i, i + n));
  return o;
}
async function adminRestore(req, env) {
  const txt = await req.text();
  if (txt.length > 3500000) return bad('ফাইল অনেক বড় (৩.৫ MB-এর বেশি)');
  let b;
  try {
    b = JSON.parse(txt);
  } catch (e) {
    return bad('ফাইলটি ব্যাকআপ ফাইল নয়');
  }
  if (!b || b.app !== 'vending-cf' || b.v !== 1 || b.confirm !== 'RESTORE') return bad('ব্যাকআপ ফাইল ঠিক নয় বা নিশ্চিতকরণ নেই');
  const A = (x) => (Array.isArray(x) ? x : null);
  const settings = A(b.settings), cust = A(b.cust), orders = A(b.orders), pay = A(b.pay), log = A(b.log);
  const disc = b.disc === undefined ? [] : A(b.disc); // পুরনো ব্যাকআপে ছাড় নেই
  const hasLot = b.lot !== undefined;
  let lot = hasLot ? A(b.lot) : [];
  if (!settings || !cust || !orders || !pay || !log || !disc || !lot) return bad('ব্যাকআপে কিছু অংশ নেই');
  const okSet = settings.every((x) => x && isS(x.k, 40) && isS(x.v, x.k === 'notice' ? 12000 : 2000) && !RUNTIME_KEYS.includes(x.k));
  const ids = new Set();
  const toks = new Set();
  let okC = true;
  for (const c of cust) {
    if (!c || !isI(c.id) || c.id < 1 || ids.has(c.id) || !isS(c.token, 6) || !/^\d{6}$/.test(c.token) || toks.has(c.token) || !isS(c.name, 60) || !isS(c.phone, 20) ||
      !['adv', 'credit'].includes(c.type) || !isI(c.lim) || !isI(c.used) || !['ready', 'active', 'off'].includes(c.status) || !isI(c.created) ||
      !(c.given_at === null || c.given_at === undefined || isI(c.given_at))) { okC = false; break; }
    ids.add(c.id);
    toks.add(c.token);
  }
  const okO = orders.every((o) => o && isI(o.id) && o.id >= 1 && ids.has(o.cust_id) && isI(o.price) && isI(o.ts) && ['sent', 'done', 'fail', 'refund'].includes(o.state));
  const okP = pay.every((p) => p && isI(p.id) && ids.has(p.cust_id) && Number.isSafeInteger(p.amount) && isI(p.ts) && isS(p.note, 200));
  const okL = log.every((l) => l && isI(l.id) && isI(l.ts) && isS(l.kind, 20) && (l.info === null || l.info === undefined || isS(l.info, 200)));
  const okD = disc.every((x) => x && isI(x.id) && ids.has(x.cust_id) && Number.isSafeInteger(x.amount) && isI(x.ts) && isS(x.note, 200));
  const ds = new Map(); // ছাড়ে ঋণাত্মক সমন্বয়-সারি থাকতে পারে, তবে কারও মোট ছাড় শূন্যের নিচে নয়
  if (okD) for (const x of disc) ds.set(x.cust_id, (ds.get(x.cust_id) || 0) + x.amount);
  if (!okSet || !okC || !okO || !okP || !okL || !okD || [...ds.values()].some((v) => v < 0)) return bad('ব্যাকআপের তথ্য ঠিক নয়, কিছুই বদলানো হয়নি');
  const okT = lot.every((x) => x && isI(x.id) && ids.has(x.cust_id) && isI(x.ts) && isI(x.upto) && isI(x.n) && x.n >= 1 && isI(x.amount));
  if (!okT) return bad('ব্যাকআপের তথ্য ঠিক নয়, কিছুই বদলানো হয়নি');
  if (!hasLot) {
    const sp = settings.find((x) => x.k === 'price');
    lot = deriveLots(cust, pay, disc, sp ? Number(sp.v) : Number(await setting(env, 'price')));
  }
  const parts = [
    ...chunks(cust, 800).map((x) => ['INSERT INTO cust (id, token, name, phone, type, lim, used, status, created, given_at) SELECT json_extract(value,\'$.id\'), json_extract(value,\'$.token\'), json_extract(value,\'$.name\'), json_extract(value,\'$.phone\'), json_extract(value,\'$.type\'), json_extract(value,\'$.lim\'), json_extract(value,\'$.used\'), json_extract(value,\'$.status\'), json_extract(value,\'$.created\'), json_extract(value,\'$.given_at\') FROM json_each(?1)', x]),
    ...chunks(orders, 1500).map((x) => ['INSERT INTO orders (id, cust_id, price, ts, state) SELECT json_extract(value,\'$.id\'), json_extract(value,\'$.cust_id\'), json_extract(value,\'$.price\'), json_extract(value,\'$.ts\'), json_extract(value,\'$.state\') FROM json_each(?1)', x]),
    ...chunks(pay, 1500).map((x) => ['INSERT INTO pay (id, cust_id, ts, amount, note) SELECT json_extract(value,\'$.id\'), json_extract(value,\'$.cust_id\'), json_extract(value,\'$.ts\'), json_extract(value,\'$.amount\'), json_extract(value,\'$.note\') FROM json_each(?1)', x]),
    ...chunks(disc, 1500).map((x) => ['INSERT INTO disc (id, cust_id, ts, amount, note) SELECT json_extract(value,\'$.id\'), json_extract(value,\'$.cust_id\'), json_extract(value,\'$.ts\'), json_extract(value,\'$.amount\'), json_extract(value,\'$.note\') FROM json_each(?1)', x]),
    ...chunks(lot, 1500).map((x) => ['INSERT INTO lot (id, cust_id, ts, upto, n, amount) SELECT json_extract(value,\'$.id\'), json_extract(value,\'$.cust_id\'), json_extract(value,\'$.ts\'), json_extract(value,\'$.upto\'), json_extract(value,\'$.n\'), json_extract(value,\'$.amount\') FROM json_each(?1)', x]),
    ...chunks(log, 2000).map((x) => ['INSERT INTO log (id, ts, kind, info) SELECT json_extract(value,\'$.id\'), json_extract(value,\'$.ts\'), json_extract(value,\'$.kind\'), json_extract(value,\'$.info\') FROM json_each(?1)', x]),
  ];
  if (parts.length > 35) return bad('ডেটা এত বড় যে এক ধাপে ফেরানো যাবে না, কিছুই বদলানো হয়নি');
  const d = env.DB;
  const st = [
    d.prepare('DELETE FROM orders'),
    d.prepare('DELETE FROM pay'),
    d.prepare('DELETE FROM disc'),
    d.prepare('DELETE FROM lot'),
    d.prepare('DELETE FROM cust'),
    d.prepare('DELETE FROM log'),
    d.prepare("DELETE FROM cmds WHERE type='GO'"),
    ...settings.map((x) => d.prepare('INSERT OR REPLACE INTO settings (k, v) VALUES (?1, ?2)').bind(x.k, x.v)),
    ...parts.map(([q, rows]) => d.prepare(q).bind(JSON.stringify(rows))),
    d.prepare("INSERT OR IGNORE INTO cmds (id, type, at) SELECT MAX(id), 'XX', 0 FROM orders WHERE id IS NOT NULL"),
    d.prepare("DELETE FROM cmds WHERE type='XX'"),
  ];
  if (st.length > 49) return bad('সেটিংস অনেক বেশি, কিছুই বদলানো হয়নি');
  await d.batch(st);
  return json({ ok: true, msg: 'ফেরানো হয়েছে: ক্রেতা ' + cust.length + ', বিক্রি ' + orders.length + ', জমা ' + pay.length });
}

async function adminExport(env, what) {
  const tz = (Number(env.TZ_H) || 0) * 3600000;
  const fmt = (t) => (t ? new Date(t + tz).toISOString().replace('T', ' ').slice(0, 19) : '');
  const d = env.DB;
  const rows = [];
  let name = '';
  if (what === 'customers') {
    name = 'customers';
    rows.push(csvRow(['আইডি', 'নাম', 'ফোন', 'টোকেন', 'ধরন', 'সীমা', 'নিয়েছেন', 'মোট দাম', 'জমা', 'ছাড়', 'পাওনা(+)/অগ্রিম(-)', 'অবস্থা', 'তৈরি', 'স্থায়ী ছাড়', 'বাতিলে ফেরত']));
    const r = await d.prepare(CUST_SQL + "WHERE c.status<>'ready' ORDER BY c.id").bind(Date.now() - PEND_MS).all();
    const vcs = (c) => voidCalc(c.paid, c.cost, c.disc, c.dopen);
    for (const c of r.results)
      rows.push(csvRow([c.id, c.name, c.phone, c.token, c.type === 'adv' ? 'অগ্রিম' : 'বাকি', c.lim, c.used, c.cost, c.paid, c.disc, c.cost - c.paid - c.disc, c.status === 'off' ? 'বন্ধ' : 'চালু', fmt(c.created), vcs(c).perm, c.type === 'adv' && c.lim > c.used ? vcs(c).refund : 0]));
  } else if (what === 'sales') {
    name = 'sales';
    rows.push(csvRow(['সময়', 'ধরন', 'ক্রেতা', 'ফোন', 'দাম']));
    const o = await d.prepare("SELECT o.ts, o.price, o.state, c.name, c.phone FROM orders o JOIN cust c ON c.id=o.cust_id WHERE o.state IN ('done','fail','refund') ORDER BY o.ts DESC LIMIT 20000").all();
    const l = await d.prepare("SELECT ts FROM log WHERE kind='local' ORDER BY ts DESC LIMIT 20000").all();
    const all = [];
    for (const x of o.results) all.push([x.ts, x.state === 'done' ? 'বিক্রি' : x.state === 'refund' ? 'ফেরত' : 'ব্যর্থ', x.name, x.phone, x.state === 'done' ? x.price : 0]);
    for (const x of l.results) all.push([x.ts, 'লোকাল', '', '', '']);
    all.sort((a, b) => b[0] - a[0]);
    for (const a of all) rows.push(csvRow([fmt(a[0]), a[1], a[2], a[3], a[4]]));
  } else return bad('ভুল ধরন');
  return new Response('\uFEFF' + rows.join('\r\n') + '\r\n', {
    headers: { ...HDR, 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="' + name + '.csv"' },
  });
}
async function adminReady(env) {
  const d = env.DB;
  const r = await d.batch([
    d.prepare("SELECT id, token, lim FROM cust WHERE status='ready' ORDER BY lim, id LIMIT 300"),
    d.prepare("SELECT id, token, name, phone, type, lim, used, status, given_at, (SELECT COALESCE(SUM(amount),0) FROM pay WHERE cust_id=cust.id) AS paid, (SELECT COUNT(*) FROM orders WHERE cust_id=cust.id AND state IN ('done','refund')) AS taken FROM cust WHERE given_at IS NOT NULL AND status<>'ready' ORDER BY given_at DESC LIMIT 40"),
  ]);
  return json({ ok: true, ready: r[0].results, given: r[1].results });
}
async function adminSettings(req, env) {
  const b = await body(req);
  const d = env.DB;
  if (b.price !== undefined) {
    const p = Number(b.price);
    if (!Number.isInteger(p) || p < 0 || p > 100000) return bad('দাম ঠিক নয়');
    await d.prepare("UPDATE settings SET v=?1 WHERE k='price'").bind(String(p)).run();
  }
  if (b.sales !== undefined) {
    if (typeof b.sales !== 'boolean') return json({ ok: false, msg: 'ভুল মান' }, 400);
    await d.prepare("UPDATE settings SET v=?1 WHERE k='sales'").bind(b.sales ? '1' : '0').run();
  }
  if (b.shop !== undefined) {
    const v = String(b.shop).trim();
    if (v.length > 40 || /[<>]/.test(v)) return bad('দোকানের নাম ৪০ অক্ষরের মধ্যে, < > ছাড়া');
    await d.prepare("UPDATE settings SET v=?1 WHERE k='shop'").bind(v).run();
  }
  for (const k of ['logo', 'img']) {
    if (b[k] !== undefined) {
      const v = String(b[k]).trim();
      if (v && (v.length > 500 || !/^https:\/\/[^\s"'<>()\\]+$/.test(v))) return bad('ছবির লিংক https:// দিয়ে শুরু, ফাঁকা বা বিশেষ চিহ্ন ছাড়া হতে হবে');
      await d.prepare('UPDATE settings SET v=?1 WHERE k=?2').bind(v, k).run();
    }
  }
  if (b.notice !== undefined) {
    const v = String(b.notice);
    if (v.length > 4000) return bad('নোটিশ ৪০০০ অক্ষরের বেশি');
    await d.prepare("UPDATE settings SET v=?1 WHERE k='notice'").bind(cleanHtml(v)).run();
  }
  if (b.noticeon !== undefined) {
    if (typeof b.noticeon !== 'boolean') return bad('ভুল মান');
    await d.prepare("UPDATE settings SET v=?1 WHERE k='noticeon'").bind(b.noticeon ? '1' : '0').run();
  }
  if (b.slow !== undefined) {
    const l = Number(b.slow);
    if (!Number.isInteger(l) || l < 0 || l > 40) return bad('সংখ্যা ঠিক নয়');
    await d.prepare("UPDATE settings SET v=?1 WHERE k='slow'").bind(String(l)).run();
  }
  if (b.low !== undefined) {
    const l = Number(b.low);
    if (!Number.isInteger(l) || l < 0 || l > 1000) return bad('সংখ্যা ঠিক নয়');
    await d.prepare("UPDATE settings SET v=?1 WHERE k='low'").bind(String(l)).run();
  }
  if (b.wa !== undefined) {
    const w = String(b.wa).replace(/[\s+-]/g, '');
    if (!/^\d{10,15}$/.test(w)) return bad('হোয়াটসঅ্যাপ নম্বর ঠিক নয় (৮৮০ সহ)');
    await d.prepare("UPDATE settings SET v=?1 WHERE k='wa'").bind(w).run();
  }
  return json({ ok: true });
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
  'body{font-family:sans-serif;text-align:center;margin:0;padding:14px;font-size:19px;background:#f6f7f9;color:#111}' +
  'button{font-size:22px;padding:14px 22px;border:0;border-radius:12px;background:#0a7;color:#fff;margin:6px}' +
  'button:disabled{background:#999}.r{background:#c33}.g{background:#555}.w{background:#25d366}' +
  '.c{background:#fff;border-radius:12px;padding:12px;margin:12px auto;max-width:460px;text-align:left}' +
  'input,select{font-size:20px;padding:9px;margin:5px 0;width:92%;box-sizing:border-box}' +
  '.k{border-top:1px solid #ddd;padding:8px 0}.s{font-size:15px;color:#555}.sm{font-size:16px;padding:8px 12px}</style>';

const SWAL = '<script src="https://cdnjs.cloudflare.com/ajax/libs/sweetalert2/11.10.4/sweetalert2.all.min.js"></script>';
const SWJS = `
function note(t,i){if(window.Swal)Swal.fire({text:String(t),icon:i||'info',confirmButtonText:'ঠিক আছে'});else window.__al(t)}
function toast(t){if(window.Swal)Swal.fire({toast:true,position:'top',text:String(t),icon:'success',showConfirmButton:false,timer:2500});else window.__al(t)}
function ask(t,yes){if(window.Swal)Swal.fire({text:String(t),icon:'question',showCancelButton:true,confirmButtonText:'হ্যাঁ',cancelButtonText:'না'}).then(function(r){if(r.isConfirmed)yes()});else if(window.__cf(t))yes()}
window.__al=window.alert.bind(window);window.__cf=window.confirm.bind(window);window.alert=function(t){note(t)};
`;
const PUBLIC = `<!doctype html><html lang="bn"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>টোকেন</title>
<link href="https://fonts.googleapis.com/css2?family=Hind+Siliguri:wght@400;500;600;700&family=Noto+Serif+Bengali:wght@500;700&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box}
body{margin:0;background:#2a1b14;color:#f6ebd9;font-family:'Hind Siliguri',sans-serif;font-size:18px}
.w{max-width:460px;margin:0 auto;padding:22px 22px calc(112px + env(safe-area-inset-bottom));display:flex;flex-direction:column;gap:14px}
.hd{font-family:'Noto Serif Bengali',serif}
#top{display:flex;align-items:center;justify-content:center;gap:12px;text-align:center}
#lg{display:none;flex:none;width:48px;height:48px;border-radius:50%;background:#3d2a1e;border:1px solid #e8b54d;align-items:center;justify-content:center;overflow:hidden;font-size:28px;color:#e8b54d}
#lg img{width:100%;height:100%;object-fit:cover}
#sn{font-size:26px;font-weight:700;line-height:1.2}
#nt{display:none;border-top:1px solid #e8b54d;border-bottom:1px solid #e8b54d;padding:10px 4px;font-size:16px;line-height:1.5;text-align:center}
#nt a{color:#e8b54d}
#nt img{max-width:100%;height:auto}
#pi{display:none;max-width:100%;height:auto;margin:0 auto}
.labrow{display:flex;align-items:center;justify-content:space-between;gap:8px;margin:-6px 0 2px}
.lab{font-size:19px;font-weight:500;color:#e8b54d}
.eye{flex:none;width:44px;height:44px;border:0;background:none;color:#e8b54d;padding:0;display:flex;align-items:center;justify-content:center}
.mask .cell{-webkit-text-security:disc}
.mask.nots .cell.f{color:transparent;caret-color:#f6ebd9;background:radial-gradient(circle,#f6ebd9 0 7px,#3d2a1e 8px)}
.mask.nots .cell::selection{color:transparent;background:transparent}
.cells{display:flex;gap:8px;justify-content:center}
.cell{width:46px;height:58px;border:2px solid #e8b54d;border-radius:8px;background:#3d2a1e;color:#f6ebd9;font-family:inherit;font-size:28px;font-weight:600;text-align:center;padding:0}
.cell:focus{outline:3px solid #f6d58a}
.row1{display:flex;align-items:center;justify-content:space-between;gap:10px;min-height:44px;color:#d9c3a1;font-size:16px;margin-top:6px}
.row1 label{display:flex;align-items:center;gap:10px;min-height:44px}
.row1 input{width:22px;height:22px;accent-color:#e8b54d}
.btn{width:100%;height:64px;border:0;border-radius:12px;background:#e8b54d;color:#2a1b14;font-family:inherit;font-size:24px;font-weight:700}
.btn:disabled{background:#a28a52}
.lk{background:none;border:0;color:#e8b54d;font-family:inherit;font-size:16px;min-height:44px;text-decoration:underline;padding:0 6px}
html{scroll-padding-bottom:96px}
#bar{position:fixed;left:0;right:0;bottom:0;margin:0 auto;max-width:460px;z-index:20;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px;padding:8px 8px calc(8px + env(safe-area-inset-bottom));background:#3d2a1e;border-top:1px solid #e8b54d}
#bar.hide{display:none}
.bc{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;min-height:64px;text-align:center;font-size:14px;line-height:1.3;white-space:nowrap}
.dot{width:14px;height:14px;border-radius:50%;background:#8d7b6a;margin-bottom:4px}
.dot.on{background:#4cd964}
.dot.off{background:#ff5a4d}
#cnt{font-size:28px;line-height:1.15;color:#e8b54d}
#wa{background:#d8f3d0;color:#14401f;border-radius:12px;text-decoration:none;font-weight:700;font-size:15px}
#wa:active{background:#bfe8b4}
#wa i{font-size:26px;color:#128c3e}
.card{background:#3d2a1e;border:1px solid #5a4030;border-radius:14px;padding:14px 18px}
.card h3{margin:0 0 4px;font-size:17px;font-weight:500;color:#e8b54d;font-family:'Noto Serif Bengali',serif}
.r2{display:flex;justify-content:space-between;gap:8px;padding:8px 0;border-top:1px solid #5a4030;font-size:16px}
.r2:first-of-type{border-top:0}
#m{margin:0;text-align:center;min-height:0}
#m:empty{display:none}
</style><link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/fontawesome.min.css"><link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.7.2/css/brands.min.css">${SWAL}</head><body><div class="w">
<div id="top"><div id="lg"></div><div id="sn" class="hd"></div></div>
<img id="pi" alt="">
<div id="a">
<div class="labrow"><div class="lab hd">আপনার ৬ অঙ্কের টোকেন দিন</div><button id="eye" type="button" class="eye" aria-label="টোকেন দেখুন" aria-pressed="false"><svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M2 12s3.6-6.5 10-6.5S22 12 22 12s-3.6 6.5-10 6.5S2 12 2 12z"/><circle cx="12" cy="12" r="2.8"/><path id="eyex" d="M4 20L20 4"/></svg></button></div>
<div class="cells mask" id="cells">
<input class="cell" id="c0" type="text" inputmode="numeric" autocomplete="off" autocorrect="off" spellcheck="false" aria-label="টোকেনের ১ম অঙ্ক">
<input class="cell" id="c1" type="text" inputmode="numeric" autocomplete="off" autocorrect="off" spellcheck="false" aria-label="টোকেনের ২য় অঙ্ক">
<input class="cell" id="c2" type="text" inputmode="numeric" autocomplete="off" autocorrect="off" spellcheck="false" aria-label="টোকেনের ৩য় অঙ্ক">
<input class="cell" id="c3" type="text" inputmode="numeric" autocomplete="off" autocorrect="off" spellcheck="false" aria-label="টোকেনের ৪র্থ অঙ্ক">
<input class="cell" id="c4" type="text" inputmode="numeric" autocomplete="off" autocorrect="off" spellcheck="false" aria-label="টোকেনের ৫ম অঙ্ক">
<input class="cell" id="c5" type="text" inputmode="numeric" autocomplete="off" autocorrect="off" spellcheck="false" aria-label="টোকেনের ৬ষ্ঠ অঙ্ক">
</div>
<div class="row1"><label><input id="rm" type="checkbox"> টোকেন মনে রাখুন</label><button id="fg" class="lk" style="display:none">মুছে ফেলুন</button></div>
<button id="go" class="btn" style="margin-top:12px">দেখুন</button>
</div>
<div id="b" style="display:none;flex-direction:column;gap:16px">
<div id="who" class="hd" style="font-size:23px;font-weight:500;color:#e8b54d"></div>
<div class="card" style="display:flex;align-items:center;justify-content:space-between;gap:10px">
<div><div style="font-size:16px;color:#d9c3a1">আপনার বাকি প্যাকেট</div><div id="left" class="hd" style="font-size:52px;font-weight:700;line-height:1.1;color:#e8b54d"></div></div>
<div id="inf" style="text-align:right;font-size:15px;color:#d9c3a1;line-height:1.5"></div>
</div>
<button id="get" class="btn" style="height:72px;font-size:26px">প্যাকেট নিন (১টি)</button>
<div class="card"><h3>আপনার হিসাব</h3><div id="hs"></div></div>
<div class="card"><h3>কবে কয়টি নিয়েছেন</h3><div id="hh"></div></div>
<div style="text-align:center"><button id="out" class="lk">অন্য টোকেন দিন</button></div>
</div>
<p id="m"></p>
<div id="nt"></div>
</div>
<nav id="bar" aria-label="মেশিনের তথ্য">
<div class="bc"><span id="dot" class="dot"></span><span id="mst">…</span></div>
<div class="bc"><b id="cnt" class="hd">—</b><span id="cnl">প্যাকেট</span></div>
<a class="bc" id="wa" href="#"><i class="fa-brands fa-whatsapp" aria-hidden="true"></i><span>টোকেন নিন</span></a>
</nav>
<script>
${SWJS}
function $(i){return document.getElementById(i)}
var T='',L='প্যাকেট নিন (১টি)',m=$('m'),RT=null;
var BN='০১২৩৪৫৬৭৮৯';
function bn(x){return String(x).replace(/[0-9]/g,function(d){return BN.charAt(Number(d))})}
function dg(s){var o='';s=String(s);for(var i=0;i<s.length;i++){var c=s.charAt(i),k=BN.indexOf(c);if(k>=0)c=String(k);if(c>='0'&&c<='9')o+=c}return o}
var cells=[];for(var q=0;q<6;q++)cells.push($('c'+q));
function getT(){return cells.map(function(c){return c.value}).join('')}
function paint(){cells.forEach(function(c){c.className='cell'+(c.value?' f':'')})}
function mask(on){$('cells').className='cells'+(on?' mask':'')+(window.CSS&&CSS.supports&&CSS.supports('-webkit-text-security','disc')?'':' nots');$('eyex').style.display=on?'':'none';$('eye').setAttribute('aria-pressed',on?'false':'true');$('eye').setAttribute('aria-label',on?'টোকেন দেখুন':'টোকেন লুকান')}
$('eye').onclick=function(){mask($('cells').className.indexOf('mask')<0)};
mask(true);
function setT(v){v=dg(v).slice(0,6);cells.forEach(function(c,i){c.value=v.charAt(i)||''});paint()}
function fillFrom(i,v){for(var k=0;k<v.length&&i+k<6;k++)cells[i+k].value=v.charAt(k);paint();cells[Math.min(5,i+v.length)].focus()}
cells.forEach(function(c,i){
 c.oninput=function(){var v=dg(c.value);if(v.length>1){fillFrom(i,v);return}c.value=v;paint();if(v&&i<5)cells[i+1].focus()};
 c.onkeydown=function(e){if(e.key=='Backspace'&&!c.value&&i>0){cells[i-1].focus();cells[i-1].value='';paint()}else if(e.key=='Enter')$('go').click()};
 c.onpaste=function(e){var t=(e.clipboardData||window.clipboardData).getData('text');e.preventDefault();fillFrom(i,dg(t))};
 c.onfocus=function(){try{c.select()}catch(x){}}});
function sv(){try{return localStorage.getItem('vt')||''}catch(e){return ''}}
function ss(v){try{if(v)localStorage.setItem('vt',v);else localStorage.removeItem('vt')}catch(e){}}
(function(){var v=sv();if(v){setT(v);$('rm').checked=true;$('fg').style.display='inline-block'}})();
$('fg').onclick=function(){ss('');setT('');$('rm').checked=false;$('fg').style.display='none';toast('মুছে ফেলা হয়েছে')};
function post(u,d,cb){fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)}).then(function(r){return r.json()}).then(cb).catch(function(){note('সংযোগ সমস্যা, আবার চেষ্টা করুন','error');$('go').disabled=false;$('get').disabled=false})}
var BS={online:false,open:true,count:null};
function rB(j){BS={online:!!j.online,open:!!j.open,count:typeof j.count=='number'?j.count:null};var off=!BS.open||!BS.online,n=off?null:BS.count;
 $('dot').className='dot '+(off?'off':'on');$('mst').textContent=!BS.open?'বিক্রি বন্ধ':!BS.online?'মেশিন বন্ধ':'মেশিন চালু';
 $('cnt').textContent=n===null?'—':bn(n)+'টি';$('cnl').textContent=n===null?'প্যাকেট':n>0?'প্যাকেট আছে':'প্যাকেট শেষ';gb()}
function gb(){var b=$('get');if(BS.open&&BS.online&&BS.count===0){if(CI.get){clearInterval(CI.get);CI.get=0}b.disabled=true;b.textContent='মেশিনে প্যাকেট শেষ'}else if(!CI.get){b.disabled=false;b.textContent=L}}
// লেখার সময় (কিবোর্ড খোলা) বার লুকানো, যাতে কোনো বোতাম না ঢাকে
document.addEventListener('focusin',function(e){if(cells.indexOf(e.target)>=0)$('bar').className='hide'});
document.addEventListener('focusout',function(){setTimeout(function(){if(cells.indexOf(document.activeElement)<0)$('bar').className=''},300)});
function setImg(url,ok){var im=new Image();im.onload=function(){ok(im)};im.alt='';im.src=url}
fetch('/api/status').then(function(r){return r.json()}).then(function(j){
 if(j.shop){$('sn').textContent=j.shop;document.title=j.shop}
 if(j.logo)setImg(j.logo,function(im){$('lg').appendChild(im);$('lg').style.display='flex'});
 if(j.img){var p=$('pi');p.onload=function(){p.style.display='block'};p.src=j.img}
 if(j.notice){$('nt').innerHTML=j.notice;$('nt').style.display='block'}
 if(j.wait)cd(j.wait,$('go'),'দেখুন');
 rB(j);
 $('wa').href='https://wa.me/'+j.wa+'?text='+encodeURIComponent('আসসালামু আলাইকুম, আমি ভেন্ডিং মেশিন থেকে প্যাকেট নিতে চাই। আমাকে একটি টোকেন দিন।')}).catch(function(){});
function p2(x){return (x<10?'0':'')+x}
function fmt(s){s=Math.max(0,Math.ceil(s));var h=Math.floor(s/3600),mm=Math.floor((s%3600)/60);return bn((h>0?h+':':'')+p2(mm)+':'+p2(s%60))}
var CI={};
function cd(n,b,lab){var end=Date.now()+n*1000;b.disabled=true;if(CI[b.id])clearInterval(CI[b.id]);
 function tick(){var r=(end-Date.now())/1000;if(r<=0){clearInterval(CI[b.id]);CI[b.id]=0;b.disabled=false;b.textContent=lab;if(b.id=='get')gb()}else b.textContent=lab+' ('+fmt(r)+')'}
 tick();CI[b.id]=setInterval(tick,500)}
var MN=['জানুয়ারি','ফেব্রুয়ারি','মার্চ','এপ্রিল','মে','জুন','জুলাই','আগস্ট','সেপ্টেম্বর','অক্টোবর','নভেম্বর','ডিসেম্বর'];
function dt(ts){try{var p={};new Intl.DateTimeFormat('en-GB',{timeZone:'Asia/Dhaka',day:'numeric',month:'numeric',hour:'numeric',minute:'numeric',hour12:false}).formatToParts(new Date(ts)).forEach(function(x){p[x.type]=x.value});var h=Number(p.hour)%24;var per=h<5?'রাত':h<12?'সকাল':h<15?'দুপুর':h<18?'বিকাল':h<20?'সন্ধ্যা':'রাত';return bn(Number(p.day))+' '+MN[Number(p.month)-1]+', '+per+' '+bn(h%12||12)+':'+bn(p2(Number(p.minute)))}catch(e){return bn(new Date(ts).toLocaleString())}}
function esc(x){return String(x).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')}
function show(j){mask(true);if(j.bar)rB(j.bar);$('a').style.display='none';$('b').style.display='flex';
 $('who').textContent=j.name?('স্বাগতম, '+j.name):'স্বাগতম';
 $('left').textContent=bn(j.left)+'টি';
 $('inf').innerHTML=(j.price?'প্রতিটি ৳'+bn(j.price)+'<br>':'')+'মোট সীমা '+bn(j.lim)+'টি';
 $('get').style.display=j.left>0?'block':'none';
 var d=j.cost-j.paid-(j.disc||0),h='<div class="r2"><span>নিয়েছেন</span><b>'+bn(j.used)+'টি (৳'+bn(j.cost)+')</b></div><div class="r2"><span>জমা দিয়েছেন</span><b>৳'+bn(j.paid+(j.back||0))+'</b></div>';
 if(j.back>0)h+='<div class="r2"><span>টাকা ফেরত পেয়েছেন</span><b>৳'+bn(j.back)+'</b></div>';
 if(j.disc>0)h+='<div class="r2"><span>ছাড় পেয়েছেন</span><b style="color:#b9e69c">৳'+bn(j.disc)+'</b></div>';
 if(j.lose>0&&j.lim>j.used)h+='<div class="r2"><span>বাতিল করলে ছাড় থাকবে না</span><b>৳'+bn(j.lose)+'</b></div>';
 if(j.disc>0&&j.lim>j.used){if(d>0)h+='<div class="r2"><span>বাকি আছে</span><b style="color:#ffc4b3">৳'+bn(d)+'</b></div>';
  h+='<div class="r2"><span>বাকি প্যাকেটের দাম</span><b>৳'+bn(j.remain)+'</b></div><div class="r2"><span>এখন বাতিল করলে ফেরত</span><b style="color:#b9e69c">৳'+bn(j.refund)+'</b></div>'}
 else if(d>0)h+='<div class="r2"><span>বাকি আছে</span><b style="color:#ffc4b3">৳'+bn(d)+'</b></div>';else if(d<0)h+='<div class="r2"><span>অগ্রিম আছে</span><b style="color:#b9e69c">৳'+bn(-d)+'</b></div>';else h+='<div class="r2"><span>হিসাব</span><b>সমান</b></div>';
 $('hs').innerHTML=h;
 var x='';j.hist.forEach(function(o){x+='<div class="r2"><span>'+esc(dt(o.ts))+'</span><b>'+(o.s=='done'?'১টি':'ফেরত')+'</b></div>'});
 $('hh').innerHTML=x||'<div class="r2"><span>এখনো নেননি</span></div>'}
$('out').onclick=function(){$('b').style.display='none';$('a').style.display='block';T='';m.textContent=''};
$('go').onclick=function(){T=getT();m.textContent='';if(T.length!=6){note('পুরো ৬ অঙ্কের টোকেন দিন','info');return}$('go').disabled=true;
 post('/api/token',{token:T},function(j){$('go').disabled=false;if(j.closed)rB({online:BS.online,open:false,count:BS.count});if(j.ok){if($('rm').checked){ss(T);$('fg').style.display='inline-block'}else ss('');show(j)}else{note(j.msg,j.closed?'info':'error');if(j.wait)cd(j.wait,$('go'),'দেখুন')}})};
function again(){post('/api/token',{token:T},function(j){if(j.closed)rB({online:BS.online,open:false,count:BS.count});if(j.ok)show(j)})}
$('get').onclick=function(){$('get').disabled=true;m.textContent='পাঠানো হচ্ছে...';
 post('/api/push',{token:T},function(j){m.textContent='';if(j.ok){toast(j.msg);clearTimeout(RT);RT=setTimeout(again,9000)}else note(j.msg,j.wait&&j.ok===false&&j.msg.indexOf('অপেক্ষা')>=0?'info':'error');if(j.left!==undefined)$('left').textContent=bn(j.left)+'টি';
  if(j.left===0)$('get').style.display='none';
  if(j.wait)cd(j.wait,$('get'),L);else $('get').disabled=false;gb()})};
</script></body></html>`;

const LOGIN = () =>
  '<!doctype html><title>অ্যাডমিন</title>' + STYLE +
  '<h2>অ্যাডমিন লগইন</h2><form id=f><input type=password name=password placeholder="পাসওয়ার্ড" autocomplete=current-password><br>' +
  '<button>প্রবেশ</button></form><p id=m></p><script>' +
  'f.onsubmit=function(e){e.preventDefault();fetch("/admin/login",{method:"POST",body:new FormData(f)})' +
  '.then(function(r){return r.json()}).then(function(j){if(j.ok)location.reload();else m.textContent=j.msg})' +
  '.catch(function(){m.textContent="সংযোগ সমস্যা"})};</script>';

const ADMIN = `<!doctype html><title>অ্যাডমিন</title>${STYLE}${SWAL}
<style>
#hd{position:sticky;top:0;z-index:5;background:#fff;margin:-14px -14px 12px;padding:8px 10px;box-shadow:0 1px 4px #0003}
#hd .t{display:flex;justify-content:space-between;align-items:center;gap:8px}
#bs{font-size:15px;padding:4px 10px;border-radius:12px;background:#ddd}
#bs.on{background:#bfe9cf}#bs.po{background:#ffe9a8}#bs.off{background:#f5c2c2}
#tabs{display:flex;gap:4px;margin-top:8px}
#tabs button,#vt button{flex:1;font-size:16px;padding:9px 2px;margin:0;background:#e3e5e8;color:#222;border-radius:8px}
#tabs button.on,#vt button.on{background:#0a7;color:#fff}
#vt{display:flex;gap:4px;margin:6px 0}
.pg{display:none}.pg.on{display:block}
.pv{max-width:150px;max-height:90px;display:none;margin:4px 0;border-radius:8px}
#slipbox{position:fixed;inset:0;background:rgba(0,0,0,.7);z-index:999;overflow:auto;text-align:center;padding:16px 8px}#slipbox .sb{background:#fff;border-radius:12px;padding:10px;display:inline-block;max-width:100%}#slipimg{width:256px;max-width:100%;border:1px solid #ddd}@media print{@page{margin:0}body{background:#fff;margin:0;padding:0}body>*{display:none!important}body>#slipbox{display:block!important;position:static;background:#fff;padding:0;text-align:left}#slipbox .sb{padding:0;border-radius:0}#slipbox button,#slipbox br{display:none}#slipimg{width:48mm;border:0}}</style>
<div id=hd><div class=t><b>অ্যাডমিন</b><span id=bs>...</span><button id=rf class="g sm" style="margin:0">রিফ্রেশ</button></div>
<div id=tabs><button data-p=home>হোম</button><button data-p=tok>টোকেন</button><button data-p=cus>ক্রেতা</button><button data-p=set>সেটিংস</button></div></div>

<div class=pg id=p_home>
<div class=c id=s>লোড হচ্ছে...</div>
<div style="text-align:center">
<button id=sw2 class=g>বিক্রি: ...</button>
<button class="b" data-u="/admin/api/refill" data-t="রিফিল (সব)">রিফিল (সব)</button>
<button class="b r" data-u="/admin/api/reboot" data-t="রিবুট">রিবুট</button>
<p id=m></p>
</div>
</div>

<div class=pg id=p_tok>
<div class=c id=lw style="display:none;background:#fde;color:#a00;font-weight:bold"></div>
<div class=c><b>তৈরি টোকেন (বন্ধ অবস্থায় থাকে, কপি করলে চালু হয়)</b><br>
<input id=gc type=number inputmode=numeric placeholder="কতগুলো বানাবেন (১–৫০)"><input id=gl type=number inputmode=numeric placeholder="প্রতিটিতে কতটি প্যাকেট">
<button class="g sm" data-q=1>১</button><button class="g sm" data-q=2>২</button><button class="g sm" data-q=5>৫</button>
<button id=gb>বানান</button>
<div id=rflt></div><div id=rl style="margin-top:8px">...</div></div>
<div class=c><b>দেওয়া হয়েছে (সর্বশেষ)</b><div id=gv>...</div></div>
<div class=c><b>নতুন ক্রেতা</b><br>
<select id=nt><option value=adv>অগ্রিম (টাকা আগে)</option><option value=credit>বাকি (প্যাকেট আগে)</option></select>
<input id=nn placeholder="নাম"><input id=np placeholder="ফোন (বাকিতে বাধ্যতামূলক)" inputmode=tel>
<input id=nl type=number inputmode=numeric placeholder="সর্বোচ্চ প্যাকেট">
<input id=nk placeholder="টোকেন (ফাঁকা = এলোমেলো ৬ সংখ্যা)" inputmode=numeric maxlength=6>
<label style="display:block"><input id=npd type=checkbox checked style="width:auto"> অগ্রিমে টাকা পেয়েছি</label><br>
<div id=nbox>ছাড় (টাকা)<input id=nd type=number inputmode=numeric value=0 min=0><div id=nsum style="font-weight:bold"></div><div class=s>বাতিল করলে ছাড় থাকবে না</div></div>
<button id=nc>সেভ</button><p id=nm></p></div>
</div>

<div class=pg id=p_cus>
<div class=c><b>মোট পাওনা: <span id=td>-</span></b> <span id=tn class=s></span>
<input id=qs placeholder="নাম / ফোন / টোকেন দিয়ে খুঁজুন">
<div id=vt><button data-v=dues>পাওনা</button><button data-v=run>চলমান</button><button data-v=done>শেষ</button></div>
<div id=cl>...</div>
<div style="text-align:center"><button id=cm class=g style="display:none">আরও দেখুন</button></div>
<button id=e1 class="g sm">CSV: ক্রেতা</button><button id=e2 class="g sm">CSV: বিক্রি</button></div>
<div class=c id=dt style="display:none"></div>
</div>

<div class=pg id=p_set>
<div class=c><b>দাম ও যোগাযোগ</b><br>দাম (প্রতি প্যাকেট, টাকা)<input id=pr type=number inputmode=numeric>
<button id=sp>সেভ</button><br>হোয়াটসঅ্যাপ নম্বর (৮৮০ সহ)<input id=wn inputmode=numeric><button id=sw>সেভ</button></div>
<div class=c><b>দোকানের পরিচয়</b><br>দোকানের নাম<input id=sn maxlength=40>
লোগোর লিংক (https://...)<input id=lg inputmode=url><img id=lgp class=pv alt="">
প্যাকেটের ছবির লিংক (https://...)<input id=im inputmode=url><img id=imp class=pv alt="">
<button id=sd>সেভ</button></div>
<div class=c><b>নোটিশ বোর্ড</b> (পাবলিক পেজে দেখায়)<br>
<label><input id=non type=checkbox style="width:auto"> চালু</label>
<textarea id=nh rows=7 placeholder="এখানে HTML লিখুন" style="width:100%;font-size:15px;font-family:monospace"></textarea>
<button class="g sm" data-nt=0>নমুনা ১: ঘোষণা</button><button class="g sm" data-nt=1>নমুনা ২: অফার</button><button class="g sm" data-nt=2>নমুনা ৩: ছবিসহ</button><br>
<button id=npv class=g>প্রিভিউ</button><button id=nsv>সেভ</button>
<div id=npr style="display:none;background:#2a1b14;color:#f6ebd9;padding:12px;border-radius:10px;margin-top:8px;text-align:center"></div>
<span class=s>চলে: div span p br hr b strong i em u s small h2-h4 ul ol li center a img এবং রং, ফন্টের আকার, ফাঁক, বর্ডার। লিংক ও ছবি শুধু https://। স্ক্রিপ্ট ও বাকি সব বাদ যায়।</span></div>
<div class=c><b>সতর্কতা</b><br>তৈরি টোকেন কমে গেলে (এই সংখ্যা বা কম হলে)<input id=lw2 type=number inputmode=numeric><button id=sl>সেভ</button><br>
স্টক কমে এলে টেলিগ্রাম বার্তা (এতগুলো স্লট বা কম থাকলে, ০ = বন্ধ)<input id=sk type=number inputmode=numeric><button id=ss>সেভ</button><br>
<span id=tgs class=s></span> <button id=tgt class="g sm">টেলিগ্রাম পরীক্ষা</button></div>
<div class=c><b>নিরাপত্তা</b><br><button id=ul class=g>সব টোকেন-লক খুলুন</button></div>
<div class=c><b>ব্যাকআপ</b><br><span class=s>ব্যাকআপ ফাইল শুধু আপনার ফোনে নামে, GitHub বা সার্ভারে যায় না। ফাইলে ক্রেতার নাম-ফোন থাকে, সাবধানে রাখুন।</span><br>
<button id=bk>ব্যাকআপ নামান</button><br>
<input id=rfl type=file accept=".json,application/json"><button id=rs class=r>ব্যাকআপ থেকে ফেরান</button></div>
<div style="text-align:center"><button id=lo class=g>লগআউট</button></div>
</div>
<script>
${SWJS}
var PRICE=0,SHOP='';
var K={refund:'ফেরত',remote:'দূর',local:'লোকাল',refill:'রিফিল',reboot:'রিবুট',fail:'ব্যর্থ',back:'টোকেন ফেরত'},cur=null,n=0,curC=0;
function $(i){return document.getElementById(i)}
function esc(x){return String(x==null?'':x).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
function fd(t){return new Date(t).toLocaleString('bn-BD')}
function api(u,d,cb){var o=d===null?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)};
 fetch(u,o).then(function(r){if(r.status==401&&u.indexOf('login')<0){location.reload();return}return r.json()}).then(function(j){if(j)cb(j)}).catch(function(){note('সংযোগ সমস্যা','error')})}
function bnd(x){return String(x).replace(/[0-9]/g,function(d){return '০১২৩৪৫৬৭৮৯'.charAt(Number(d))})}
function ago(s){return bnd(s<60?s+' সেকেন্ড':s<3600?Math.floor(s/60)+' মিনিট':s<86400?Math.floor(s/3600)+' ঘণ্টা '+Math.floor(s%3600/60)+' মিনিট':Math.floor(s/86400)+' দিন '+Math.floor(s%86400/3600)+' ঘণ্টা')}
function due(c){var x=c.cost-c.paid-(c.disc||0);return x>0?'পাওনা ৳'+x:(x<0?'অগ্রিম জমা ৳'+(-x):'হিসাব সমান')}
var FS=false;
function ld(force){api('/admin/api/state',null,function(j){var h='<b>স্টক</b><br>';
 for(var i=0;i<j.stock.length;i+=2)h+='মোটর '+(i/2+1)+': সামনে '+(j.stock[i]=='1'?'আছে':'নেই')+', পেছনে '+(j.stock[i+1]=='1'?'আছে':'নেই')+' <button class="g sm" data-rm="'+(i/2+1)+'">রিফিল</button><br>';
 if(!j.stock)h+='এখনো তথ্য আসেনি<br>';
 var bs=$('bs');bs.textContent=j.ws?'● লাইভ':j.online?'● পোলিং':'● বিচ্ছিন্ন'+(j.age!==null?' ('+ago(j.age)+')':'');bs.className=j.ws?'on':j.online?'po':'off';
 h+='<br>';
 h+='<b>আজকের বিক্রি:</b> '+(j.today.remote+j.today.local-j.today.refund)+' (দূর '+j.today.remote+', লোকাল '+j.today.local+(j.today.refund?', ফেরত '+j.today.refund:'')+')<br><br><b>শেষ ঘটনা</b><br>';
 j.log.forEach(function(x){h+=esc(fd(x.ts))+' — '+esc(K[x.kind]||x.kind)+(x.info?' ('+esc(x.info)+')':'')+'<br>'});
 $('s').innerHTML=h;PRICE=Number(j.price)||0;SHOP=j.shop||'';nsum();TG=j.tg;$('tgs').textContent=j.tg?'টেলিগ্রাম: সেট আছে':'টেলিগ্রাম: সেট নেই';Array.prototype.forEach.call($('s').querySelectorAll('button[data-rm]'),function(b){b.onclick=function(){var k=b.getAttribute('data-rm');ask('মোটর '+k+' রিফিল করা হয়েছে বলে চিহ্নিত করবেন? (বাস্তবে প্যাকেট ভরার পর চাপুন)',function(){fetch('/admin/api/refill?m='+k,{method:'POST'}).then(function(r){return r.json()}).then(function(x){if(x.ok){toast(x.msg);setTimeout(ld,12000)}else note(x.msg,'error')}).catch(function(){note('সংযোগ সমস্যা','error')})})}});SALES=j.sales;$('sw2').textContent='বিক্রি: '+(j.sales?'চালু':'বন্ধ');$('sw2').className=j.sales?'g':'r';if(!FS||force===true){FS=true;$('pr').value=j.price;$('wn').value=j.wa;$('lw2').value=j.low;$('sn').value=j.shop;$('lg').value=j.logo;$('im').value=j.img;$('sk').value=j.slow;$('nh').value=j.notice;$('non').checked=j.noticeon;pv('lg','lgp');pv('im','imp')}
 var w=$('lw');if(j.ready<=j.low){w.style.display='block';w.textContent='সতর্কতা: তৈরি টোকেন মাত্র '+j.ready+'টি আছে, আরও বানান'}else w.style.display='none'})}
var CV='dues',CO=0,QT=null;
function lc(more){if(more!==true)CO=0;var q=$('qs').value.trim();
 api('/admin/api/customers?view='+(q?'all':CV)+'&off='+CO+(q?'&q='+encodeURIComponent(q):''),null,function(j){var h='';
 j.list.forEach(function(c){h+='<div class=k data-i="'+c.id+'" style="cursor:pointer"><b>'+esc(c.name||'(নামহীন)')+'</b> '+esc(c.phone)+(c.status=='off'?' <span style="color:#c33">[বন্ধ]</span>':'')+'<br><span class=s>'+(c.type=='adv'?'অগ্রিম':'বাকি')+' | '+c.used+'/'+c.lim+(c.pend?' (+'+c.pend+' চলছে)':'')+' | '+due(c)+'</span></div>'});
 $('td').textContent='৳'+j.due;$('tn').textContent='('+j.debtors+' জন বাকিদার)';
 if(CO==0)$('cl').innerHTML='';
 if(h)$('cl').insertAdjacentHTML('beforeend',h);else if(CO==0)$('cl').innerHTML='কেউ নেই';
 $('cm').style.display=j.more?'inline-block':'none'})}
function setv(v){CV=v;Array.prototype.forEach.call(document.querySelectorAll('#vt button'),function(b){b.className=b.getAttribute('data-v')==v?'on':''});lc()}
$('cl').onclick=function(ev){var e=ev.target;while(e&&e!==this&&!(e.getAttribute&&e.getAttribute('data-i')))e=e.parentNode;if(e&&e!==this)oc(Number(e.getAttribute('data-i')))};
$('cm').onclick=function(){CO+=50;lc(true)};
$('qs').oninput=function(){clearTimeout(QT);QT=setTimeout(function(){lc()},350)};
Array.prototype.forEach.call(document.querySelectorAll('#vt button'),function(b){b.onclick=function(){$('qs').value='';setv(b.getAttribute('data-v'))}});
function tab(p){if(['home','tok','cus','set'].indexOf(p)<0)p='home';
 Array.prototype.forEach.call(document.querySelectorAll('.pg'),function(e){e.className='pg'+(e.id=='p_'+p?' on':'')});
 Array.prototype.forEach.call(document.querySelectorAll('#tabs button'),function(b){b.className=b.getAttribute('data-p')==p?'on':''});
 try{history.replaceState(null,'','#'+p)}catch(e){location.hash=p}window.scrollTo(0,0)}
Array.prototype.forEach.call(document.querySelectorAll('#tabs button'),function(b){b.onclick=function(){tab(b.getAttribute('data-p'))}});
function pv(i,p){var v=$(i).value.trim(),m=$(p);if(!v){m.style.display='none';return}m.onload=function(){m.style.display='block'};m.onerror=function(){m.style.display='none'};m.src=v}
$('lg').oninput=function(){pv('lg','lgp')};$('im').oninput=function(){pv('im','imp')};
function oc(id){curC=id;api('/admin/api/customer?id='+id,null,function(j){if(!j.ok){note(j.msg,'error');return}var c=j.c;
 var h='<b>'+esc(c.name||'(নামহীন)')+'</b> '+esc(c.phone)+'<br>টোকেন: <b>'+esc(c.token)+'</b> | '+(c.type=='adv'?'অগ্রিম':'বাকি')+' | '+(c.status=='off'?'বন্ধ':'চালু')+'<br>নিয়েছেন '+c.used+' / সীমা '+c.lim+((c.disc>0&&c.lim>c.used)?(c.cost-c.paid-c.disc>0?' | '+due(c):'')+'<br>বাকি প্যাকেটের দাম ৳'+c.remain+'<br>এখন বাতিল করলে ফেরত ৳'+c.refund+(c.lose>0?'<br>বাতিল করলে ছাড় থাকবে না ৳'+c.lose:''):' | '+due(c))+'<br>'
 +'<input id=pa type=number inputmode=numeric placeholder="টাকা জমা (টাকা)"><input id=pn placeholder="নোট (ঐচ্ছিক)"><button id=pb>টাকা জমা</button><br>'
 +'<input id=ea type=number inputmode=numeric placeholder="সীমা বাড়ান (+প্যাকেট)">'
 +(c.type=='adv'?'<label style="display:block"><input id=ek type=checkbox checked style="width:auto"> অগ্রিমে টাকা পেয়েছি</label><div id=ebox>ছাড় (টাকা)<input id=ed type=number inputmode=numeric value=0 min=0><div id=esum style="font-weight:bold"></div><div class=s>বাতিল করলে ছাড় থাকবে না</div></div>':'')
 +'<button id=eb>বাড়ান</button><br>'
 +(c.type=='adv'&&c.lim>c.used?'<button id=xc class=r>বাকি '+(c.lim-c.used)+'টি বাতিল ও টাকা ফেরত</button>'+(c.disc>0?'<button id=xk class=g>ছাড় রেখে ফেরত</button><div class=s>বাতিল করলে ছাড় থাকবে না। আপনার দোষে বাতিল হলে "ছাড় রেখে ফেরত" চাপুন।</div>':'')+'<br>':'')
 +'<input id=ta placeholder="নতুন টোকেন (ফাঁকা = এলোমেলো)" inputmode=numeric maxlength=6><button id=tb>টোকেন বদলান</button><br>'
 +(c.phone?'<button id=wb class=w>হোয়াটসঅ্যাপে পাঠান</button>':'')+'<button id=sb class="'+(c.status=='off'?'':'r')+'">'+(c.status=='off'?'চালু করুন':'বন্ধ করুন')+'</button><button id=cb class=g>বন্ধ</button>';
 h+='<br><b>নেওয়ার ইতিহাস</b><br>';
 j.orders.forEach(function(o){h+='<span class=s>'+esc(fd(o.ts))+' — '+(o.state=='done'?'১টি, ৳'+o.price:o.state=='refund'?'ফেরত (৳'+o.price+')':'ব্যর্থ')+'</span>'+(o.state=='done'?' <button class="r sm" data-o="'+o.id+'">ফেরত দিন</button>':'')+'<br>'});
 h+='<b>টাকা জমা</b><br>';
 j.pays.forEach(function(p){h+='<span class=s>'+esc(fd(p.ts))+' — '+(p.amount<0?'ফেরত ৳'+(-p.amount):'৳'+p.amount)+(p.note?' ('+esc(p.note)+')':'')+'</span><br>'});
 if(j.discs.length){h+='<b>ছাড় (মোট ৳'+c.disc+', স্থায়ী ৳'+c.perm+')</b><br>';j.discs.forEach(function(x){h+='<span class=s>'+esc(fd(x.ts))+' — '+(x.amount<0?'ছাড় বাতিল ৳'+(-x.amount):'৳'+x.amount)+'</span><br>'})}
 var d=$('dt');d.innerHTML=h;d.style.display='block';d.scrollIntoView();
 $('pb').onclick=function(){act('pay',{id:id,amount:Number($('pa').value),note:$('pn').value})};
 function esum(){if(!$('ek'))return 0;var on=$('ek').checked;$('ebox').style.display=on?'block':'none';return on?sumLine(Number($('ea').value),$('ed').value,$('esum')):0}
 if($('ek'))$('ea').oninput=$('ed').oninput=$('ek').onchange=esum;
 $('eb').onclick=function(){var dc=esum(),add=Number($('ea').value),paid=!!($('ek')&&$('ek').checked);if(dc===null){note('ছাড়ের পরিমাণ ঠিক নয়','error');return}
  var d={id:id,add:add,paid:paid,disc:dc};if(paid&&add>0&&PRICE>0)ask(bnd(add+'টি প্যাকেট বাড়বে। '+$('esum').textContent+'। টাকা জমা হিসেবে লেখা হবে। ঠিক আছে?'),function(){act('extend',d)});else act('extend',d)};
 function cancel(keep){api('/admin/api/c/cancel',{id:id,keep:keep,dry:true},function(q){if(!q.ok){note(q.msg,'error');return}
  ask(bnd(q.n+'টি প্যাকেট বাতিল হবে। ক্রেতাকে ফেরত দিতে হবে ৳'+q.refund+'।'+(q.wasDisc>0?' ছাড় ছিল ৳'+q.wasDisc+', থাকবে ৳'+q.disc+'।':'')+(q.due>0?' এরপরও পাওনা থাকবে ৳'+q.due+'।':'')+' টাকা হাতে দিয়ে তবেই হ্যাঁ চাপুন। ঠিক আছে?'),function(){act('cancel',{id:id,keep:keep,n:q.n,refund:q.refund})})})}
 if($('xc'))$('xc').onclick=function(){cancel(false)};
 if($('xk'))$('xk').onclick=function(){cancel(true)};
 $('tb').onclick=function(){act('token',{id:id,token:$('ta').value.trim()})};
 $('sb').onclick=function(){act('status',{id:id,status:c.status=='off'?'active':'off'})};
 $('cb').onclick=function(){d.style.display='none'};
 Array.prototype.forEach.call(d.querySelectorAll('button[data-o]'),function(b){b.onclick=function(){ask('প্যাকেটটি ক্রেতার হিসাবে ফেরত যাবে (নেওয়া ১ কমবে, দামও বাদ)। নিশ্চিত?',function(){act('refund',{id:id,order:Number(b.getAttribute('data-o'))})})}});
 if($('wb'))$('wb').onclick=function(){wsend(c.phone,c.token,c.lim)}})}
var TG=false,SALES=true,NL=String.fromCharCode(10);
// ছাড়ের হিসাব দেখানো; ভুল হলে null
function sumLine(n,dv,el){var t=PRICE*n,d=dv===''?0:Number(dv);if(!(n>0)){el.textContent='';return 0}
 if(d<0||d!==Math.floor(d)||d>t){el.textContent='ছাড় ০ থেকে '+t+' টাকার মধ্যে পূর্ণ সংখ্যা হতে হবে';el.style.color='#c00';return null}
 el.style.color='';el.textContent='মোট ৳'+t+', ছাড় ৳'+d+', নিতে হবে ৳'+(t-d);return d}
function nsum(){var on=$('nt').value=='adv'&&$('npd').checked;$('nbox').style.display=on?'block':'none';return on?sumLine(Number($('nl').value),$('nd').value,$('nsum')):0}
$('nt').onchange=$('npd').onchange=$('nl').oninput=$('nd').oninput=nsum;
function msg(t,l){return 'আপনার টোকেন: '+t+NL+'প্যাকেট সীমা: '+l+'টি'+NL+'লিংক: '+location.origin+'/'+NL+'প্যাকেট নিতে লিংক খুলে টোকেনটি দিন।'}
function wan(p){p=String(p).split('').filter(function(c){return c>='0'&&c<='9'}).join('');if(p.indexOf('880')==0)return p;if(p.charAt(0)=='0')return '88'+p;return p}
function wsend(p,t,l){window.open('https://wa.me/'+wan(p)+'?text='+encodeURIComponent(msg(t,l)),'_blank')}
function cp(t,cb){if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(t).then(function(){cb(true)},function(){cb(false)})}else{var e=document.createElement('textarea');e.value=t;document.body.appendChild(e);e.select();var ok=false;try{ok=document.execCommand('copy')}catch(x){}document.body.removeChild(e);cb(ok)}}
var RF=0;
function lr(){api('/admin/api/ready',null,function(j){var h='',cnt={},big=0;
 j.ready.forEach(function(x){var k=x.lim>5?6:x.lim;cnt[k]=(cnt[k]||0)+1});
 if(RF&&!cnt[RF])cnt[RF]=0;
 var f='';[0,1,2,3,4,5,6].forEach(function(k){if(k==6&&!cnt[6]&&RF!=6)return;var n=k?(cnt[k]||0):j.ready.length;f+='<button class="sm'+(RF==k?'':' g')+'" data-f="'+k+'">'+(k==0?'সব':k==6?'৫-এর বেশি':bnd(k)+' প্যাকেট')+' ('+bnd(n)+')</button>'});
 $('rflt').innerHTML=f;
 Array.prototype.forEach.call($('rflt').querySelectorAll('button'),function(b){b.onclick=function(){RF=Number(b.getAttribute('data-f'));lr()}});
 j.ready.filter(function(x){return !RF||(RF==6?x.lim>5:x.lim==RF)}).forEach(function(x){h+='<div class=k><b>'+esc(x.token)+'</b> — '+x.lim+' প্যাকেট <button class="g sm" data-a=copy data-i="'+x.id+'" data-t="'+esc(x.token)+'" data-l="'+x.lim+'">কপি</button><button class="g sm" data-a=del data-i="'+x.id+'">মুছুন</button><div id="gf'+x.id+'"></div></div>'});
 $('rl').innerHTML=h||(RF?'এই ভাগে কোনো তৈরি টোকেন নেই':'কোনো তৈরি টোকেন নেই');
 Array.prototype.forEach.call($('rl').querySelectorAll('button[data-a]'),function(b){b.onclick=function(){var i=Number(b.getAttribute('data-i'));
  if(b.getAttribute('data-a')=='del'){ask('টোকেনটি মুছবেন?',function(){act2('del',{id:i})});return}
  gform(i,b.getAttribute('data-t'),Number(b.getAttribute('data-l')))}});
 var g='';
 j.given.forEach(function(x){g+='<div class=k><b>'+esc(x.name||'(নামহীন)')+'</b> '+esc(x.phone)+' | টোকেন '+esc(x.token)+'<br><span class=s>'+(x.type=='adv'?'অগ্রিম':'বাকি')+' | '+x.used+'/'+x.lim+' | '+(x.status=='off'?'বন্ধ':'চালু')+' | '+esc(fd(x.given_at))+'</span><br>'
  +(x.phone?'<button class="w sm" data-a=wa data-p="'+esc(x.phone)+'" data-t="'+esc(x.token)+'" data-l="'+x.lim+'">হোয়াটসঅ্যাপে পাঠান</button>':'')
  +(x.status!='off'?'<button class="g sm" data-a=print data-t="'+esc(x.token)+'" data-l="'+x.lim+'">প্রিন্ট</button>':'')
  +((x.status!='off'||(x.used==0&&x.taken==0&&x.paid>0))?'<button class="r sm" data-a=back data-i="'+x.id+'">ফিরিয়ে নিন</button>':'')+'</div>'});
 $('gv').innerHTML=g||'কেউ নেই';
 Array.prototype.forEach.call($('gv').querySelectorAll('button[data-a]'),function(b){b.onclick=function(){
  if(b.getAttribute('data-a')=='wa'){wsend(b.getAttribute('data-p'),b.getAttribute('data-t'),b.getAttribute('data-l'));return}
  if(b.getAttribute('data-a')=='print'){slip(b.getAttribute('data-t'),Number(b.getAttribute('data-l')));return}
  ask('টোকেনটি ফিরিয়ে নেবেন? (ব্যবহার না হলে আবার তৈরি-তালিকায় যাবে, নইলে বন্ধ হবে)',function(){takeBack({id:Number(b.getAttribute('data-i'))})})}})})}
function takeBack(d){api('/admin/api/c/back',d,function(j){if(!j.ok){note(j.msg,'error');return}
 if(j.state=='confirm'){ask(bnd('৳'+j.amount+' ক্রেতাকে ফেরত দিয়েছেন?'),function(){takeBack({id:d.id,refunded:j.amount})});return}
 if(j.state=='off')note(j.msg,'warning');else note('তৈরি-তালিকায় ফিরেছে। নতুন নম্বর: '+j.token,'success');lr();lc();ld()})}
// ২ ইঞ্চি (৫৮ মিমি) থার্মাল প্রিন্টারের স্লিপ: ৩৮৪ বিন্দু চওড়া ছবি
function slipImage(t,l){var c=document.createElement('canvas'),W=384,x=c.getContext('2d'),y=0,rows=[];
 function fit(text,size,bold){var s=size;do{x.font=(bold?'bold ':'')+s+'px sans-serif';s-=1}while(x.measureText(text).width>W-16&&s>12);return x.font}
 function add(text,size,bold,gap){rows.push({t:text,f:fit(text,size,bold),y:y+size,s:size});y+=size+(gap||12)}
 function line(){rows.push({line:true,y:y+4});y+=20}
 y=10;add(SHOP||'ভেন্ডিং মেশিন',38,true);line();add('আপনার টোকেন',26,false);add(String(t).slice(0,3)+' '+String(t).slice(3),72,true,18);add(bnd(l)+'টি প্যাকেট',34,true);line();
 add('প্যাকেট নিতে এই ঠিকানায় যান',22,false);
 var u=location.host,i=u.indexOf('.');if(i>0&&u.length>26){add(u.slice(0,i+1),24,true,4);add(u.slice(i+1),24,true)}else add(u,24,true);
 add('টোকেনটি গোপন রাখুন',22,false);y+=30;
 c.width=W;c.height=y;x.fillStyle='#fff';x.fillRect(0,0,W,y);x.fillStyle='#000';x.textAlign='center';
 rows.forEach(function(r){if(r.line){for(var k=8;k<W-8;k+=12)x.fillRect(k,r.y,7,2);return}x.font=r.f;x.fillText(r.t,W/2,r.y)});
 return c}
function slip(t,l){var old=$('slipbox');if(old)old.remove();var c=slipImage(t,l),url=c.toDataURL('image/png'),file=null;
 c.toBlob(function(b){if(b)file=new File([b],'token-'+t+'.png',{type:'image/png'})},'image/png');
 var o=document.createElement('div');o.id='slipbox';
 o.innerHTML='<div class=sb><img id=slipimg alt="টোকেন স্লিপ"><br><button id=sshare>প্রিন্টার অ্যাপে পাঠান</button><button id=sprint class=g>প্রিন্ট</button><button id=sclose class=r>বন্ধ করুন</button></div>';
 document.body.appendChild(o);$('slipimg').src=url;
 $('sclose').onclick=function(){o.remove()};
 $('sprint').onclick=function(){window.print()};
 $('sshare').onclick=function(){if(file&&navigator.canShare&&navigator.canShare({files:[file]})){navigator.share({files:[file]}).catch(function(){});return}
  var a=document.createElement('a');a.href=url;a.download='token-'+t+'.png';document.body.appendChild(a);a.click();a.remove();toast('ছবি নামানো হয়েছে। প্রিন্টার অ্যাপে খুলুন')}}
function act2(a,d){api('/admin/api/c/'+a,d,function(j){if(!j.ok){note(j.msg,'error');return}toast('হয়েছে');lr();lc();ld()})}
function gform(i,t,l){var f=$('gf'+i);if(f.innerHTML){f.innerHTML='';return}
 f.innerHTML='<select id="gt'+i+'"><option value=adv>অগ্রিম (টাকা আগে)</option><option value=credit>বাকি (প্যাকেট আগে)</option></select><input id="gn'+i+'" placeholder="নাম (ঐচ্ছিক)"><input id="gp'+i+'" placeholder="ফোন (বাকিতে বাধ্যতামূলক)" inputmode=tel><label style="display:block"><input id="gk'+i+'" type=checkbox checked style="width:auto"> অগ্রিমে টাকা পেয়েছি</label><br><div id="gx'+i+'">ছাড় (টাকা)<input id="gd'+i+'" type=number inputmode=numeric value=0 min=0><div id="gs'+i+'" style="font-weight:bold"></div><div class=s>বাতিল করলে ছাড় থাকবে না</div></div><button id="go'+i+'">কপি করে চালু করুন</button><button id="pslip'+i+'" class=g>প্রিন্ট করে চালু করুন</button>';
 function gsum(){var on=$('gt'+i).value=='adv'&&$('gk'+i).checked;$('gx'+i).style.display=on?'block':'none';return on?sumLine(l,$('gd'+i).value,$('gs'+i)):0}
 $('gt'+i).onchange=$('gk'+i).onchange=$('gd'+i).oninput=gsum;gsum();
 function fd2(){var d={id:i,type:$('gt'+i).value,name:$('gn'+i).value,phone:$('gp'+i).value,paid:$('gk'+i).checked,disc:gsum()};
  if(d.disc===null){note('ছাড়ের পরিমাণ ঠিক নয়','error');return}
  if(d.type=='credit'&&!d.phone.trim()){note('বাকির ক্রেতার ফোন নম্বর দিন','error');return}
  return d}
 $('pslip'+i).onclick=function(){var d=fd2();if(!d)return;$('pslip'+i).disabled=true;
  api('/admin/api/c/give',d,function(j){if(!j.ok){note('চালু হয়নি: '+j.msg,'error');$('pslip'+i).disabled=false;return}lr();lc();ld();slip(t,l)})};
 $('go'+i).onclick=function(){var d=fd2();if(!d)return;
  var text=msg(t,l);
  function go2(ok){api('/admin/api/c/give',d,function(j){if(!j.ok){note((ok?'কপি হয়েছে কিন্তু চালু হয়নি: ':'চালু হয়নি: ')+j.msg,'error');return}
    toast((ok?'কপি হয়েছে। ':'')+'টোকেন '+t+' চালু হয়েছে');lr();lc();ld()})}
  cp(text,function(ok){if(ok){go2(true);return}
   if(window.Swal)Swal.fire({title:'কপি করা যায়নি, হাতে কপি করুন',input:'textarea',inputValue:text,confirmButtonText:'কপি করেছি, চালু করুন',showCancelButton:true,cancelButtonText:'বাতিল'}).then(function(r){if(r.isConfirmed)go2(false)});
   else{prompt('কপি করা যায়নি, হাতে কপি করুন',text);go2(false)}})}}
function act(a,d){api('/admin/api/c/'+a,d,function(j){if(!j.ok){note(j.msg,'error');return}if(j.token)note('টোকেন: '+j.token,'success');else toast('হয়েছে');lc();oc(curC);ld()})}
$('nc').onclick=function(){var dc=nsum();if(dc===null){note('ছাড়ের পরিমাণ ঠিক নয়','error');return}api('/admin/api/c/new',{type:$('nt').value,name:$('nn').value,phone:$('np').value,lim:Number($('nl').value),token:$('nk').value.trim(),paid:$('npd').checked,disc:dc},function(j){
 if(!j.ok){$('nm').textContent=j.msg;return}$('nm').textContent='তৈরি হয়েছে। টোকেন: '+j.token;$('nn').value=$('np').value=$('nl').value=$('nk').value='';$('nd').value=0;nsum();lc()})};
$('sp').onclick=function(){api('/admin/api/settings',{price:Number($('pr').value)},function(j){if(j.ok)toast('সেভ হয়েছে');else note(j.msg,'error')})};
$('sd').onclick=function(){api('/admin/api/settings',{shop:$('sn').value,logo:$('lg').value,img:$('im').value},function(j){if(j.ok)toast('সেভ হয়েছে');else note(j.msg,'error')})};
$('ss').onclick=function(){api('/admin/api/settings',{slow:Number($('sk').value)},function(j){if(j.ok)toast('সেভ হয়েছে');else note(j.msg,'error')})};
var NTP=['<div style="border:1px solid #e8b54d;border-radius:10px;padding:10px;text-align:center"><b style="color:#e8b54d;font-size:20px">[শিরোনাম]</b><br>[এখানে আপনার ঘোষণা লিখুন]</div>','<div style="background:#e8b54d;color:#2a1b14;border-radius:10px;padding:12px;text-align:center"><b style="font-size:22px">[অফারের নাম]</b><br>[বিস্তারিত]<br><a href="https://wa.me/8801XXXXXXXXX" style="color:#2a1b14;font-weight:700">হোয়াটসঅ্যাপে জানান</a></div>','<div style="text-align:center"><img src="https://example.com/photo.jpg" alt="ছবি" width="300"><br><span style="font-size:18px">[ছবির নিচের লেখা]</span></div>'];
Array.prototype.forEach.call(document.querySelectorAll('button[data-nt]'),function(b){b.onclick=function(){$('nh').value=NTP[Number(b.getAttribute('data-nt'))];npv()}});
function npv(){api('/admin/api/notice/preview',{html:$('nh').value},function(j){var p=$('npr');if(j.ok){p.innerHTML=j.html||'(ফাঁকা)';p.style.display='block'}else note(j.msg,'error')})}
$('npv').onclick=npv;
$('nsv').onclick=function(){api('/admin/api/settings',{notice:$('nh').value,noticeon:$('non').checked},function(j){if(j.ok){toast('সেভ হয়েছে');npv()}else note(j.msg,'error')})};
$('bk').onclick=function(){location.href='/admin/api/backup'};
$('rs').onclick=function(){var f=$('rfl').files[0];if(!f){note('আগে ব্যাকআপ ফাইল বাছুন','error');return}
 ask('সতর্কতা: বর্তমান সব ক্রেতা, বিক্রি ও জমার তথ্য মুছে ব্যাকআপের তথ্য বসবে। চালিয়ে যাবেন?',function(){
  ask('দ্বিতীয়বার নিশ্চিত করুন: এটা আর ফেরানো যাবে না (আগে নতুন ব্যাকআপ নামিয়ে নিন)। সত্যিই ফেরাবেন?',function(){
   var r=new FileReader();r.onload=function(){var o;try{o=JSON.parse(r.result)}catch(e){note('ফাইলটি ব্যাকআপ ফাইল নয়','error');return}o.confirm='RESTORE';
    api('/admin/api/restore',o,function(j){if(j.ok){note(j.msg,'success');FS=false;ld();lc();lr()}else note(j.msg,'error')})};r.readAsText(f)})})};
$('sw').onclick=function(){api('/admin/api/settings',{wa:$('wn').value},function(j){if(j.ok)toast('সেভ হয়েছে');else note(j.msg,'error')})};
$('sw2').onclick=function(){ask(SALES?'বিক্রি বন্ধ করবেন? (গ্রাহক টোকেন দিয়ে প্যাকেট নিতে পারবে না)':'বিক্রি চালু করবেন?',function(){api('/admin/api/settings',{sales:!SALES},function(j){if(j.ok){toast('হয়েছে');ld()}else note(j.msg,'error')})})};
$('tgt').onclick=function(){fetch('/admin/api/tgtest',{method:'POST'}).then(function(r){return r.json()}).then(function(x){if(x.ok)toast(x.msg);else note(x.msg,'error')}).catch(function(){note('সংযোগ সমস্যা','error')})};
$('e1').onclick=function(){location.href='/admin/api/export?what=customers'};
$('e2').onclick=function(){location.href='/admin/api/export?what=sales'};
$('ul').onclick=function(){api('/admin/api/c/unlock',{},function(j){if(j.ok)toast('লক খোলা হয়েছে');else note(j.msg,'error')})};
$('sl').onclick=function(){api('/admin/api/settings',{low:Number($('lw2').value)},function(j){if(j.ok)toast('সেভ হয়েছে');else note(j.msg,'error');ld()})};
Array.prototype.forEach.call(document.querySelectorAll('button[data-q]'),function(b){b.onclick=function(){$('gl').value=b.getAttribute('data-q')}});
$('gb').onclick=function(){api('/admin/api/c/gen',{count:Number($('gc').value),lim:Number($('gl').value)},function(j){if(!j.ok){note(j.msg,'error');return}$('gc').value='';toast(j.count+'টি টোকেন তৈরি হয়েছে');lr();ld()})};
$('rf').onclick=function(){ld(true);lc();lr()};
$('lo').onclick=function(){fetch('/admin/logout',{method:'POST'}).then(function(){location.reload()})};
var bs=document.querySelectorAll('.b');Array.prototype.forEach.call(bs,function(b){b.onclick=function(){
 if(cur!==b){Array.prototype.forEach.call(bs,function(x){x.textContent=x.dataset.t});cur=b;b.textContent='নিশ্চিত? আবার চাপুন';return}
 b.disabled=true;fetch(b.dataset.u,{method:'POST'}).then(function(r){return r.json()}).then(function(j){$('m').textContent=j.msg;
 b.disabled=false;b.textContent=b.dataset.t;cur=null;setTimeout(ld,12000)}).catch(function(){$('m').textContent='সংযোগ সমস্যা';b.disabled=false;cur=null})}});
setv('dues');lr();tab(location.hash.slice(1));ld();setInterval(function(){if(!document.hidden)ld()},15000);document.addEventListener('visibilitychange',function(){if(!document.hidden)ld()});
</script>`;
