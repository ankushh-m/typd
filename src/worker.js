const ID_RE = /^[A-Za-z0-9]{3,6}$/;
const MAX_LEN = 200000;
const MAX_FILE = 25 * 1024 * 1024, MAX_PAD = 100 * 1024 * 1024, MAX_ITEMS = 50, CHUNK = 1024 * 1024;
const MEDIA_RE = /^(image\/(png|jpeg|gif|webp|avif)|video\/(mp4|webm|ogg|quicktime))$/;
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json' } });

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const m = url.pathname.match(/^\/api\/(pad|create|ws|media|m)(?:\/([^/]+))?(?:\/([^/]+))?$/);
    if (!m) return json({ error: 'not found' }, 404);
    let [, kind, id, extra] = m;
    let init = req;
    let path = { pad: '/info', create: '/create', ws: '/ws', media: '/media' + url.search, m: '/m/' + (extra || '') }[kind];
    if (kind === 'create') {
      if (req.method !== 'POST') return json({ error: 'method' }, 405);
      const body = await req.json().catch(() => ({}));
      id = body.id;
      init = { method: 'POST', body: JSON.stringify({ password: body.password || '' }) };
    }
    id = String(id || '');
    if (!ID_RE.test(id)) return json({ error: 'invalid id' }, 400);
    if (kind === 'm' && !/^[0-9a-f]{24}$/.test(extra || '')) return json({ error: 'not found' }, 404);
    if (kind === 'pad' && req.method === 'DELETE') {
      const b = await req.json().catch(() => ({}));
      path = '/delete';
      init = { method: 'POST', body: JSON.stringify({ password: String(b.password || ''), typed: String(b.confirm || '').trim() === id }) };
    }
    const stub = env.PAD.get(env.PAD.idFromName(id));
    return stub.fetch(new Request('https://pad' + path, init));
  },
};

// Transform splice `a` so it applies after splice `b` (both made against the same text).
export function xf(a, b) {
  const be = b.p + b.d, bl = b.s.length;
  const ms = x => (x < b.p || (x === b.p && !(b.d === 0 && a.d > 0))) ? x : x >= be ? x - b.d + bl : b.p + bl;
  const me = x => x <= b.p ? x : x >= be ? x - b.d + bl : b.p;
  const p = ms(a.p);
  return { p, d: Math.max(0, me(a.p + a.d) - p), s: a.s };
}

const hex = u => [...u].map(b => b.toString(16).padStart(2, '0')).join('');
async function hashPw(pw, salt) {
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: new TextEncoder().encode(salt), iterations: 100000 }, k, 256);
  return hex(new Uint8Array(bits));
}

export class Pad {
  constructor(state) {
    this.state = state;
    this.sql = state.storage.sql;
    this.sessions = new Set();
    this.tokens = new Set();   // upload tokens of connected sessions
    this.hist = [];            // hist[i] is the op that produced version base + i + 1
    this.fails = 0;
    this.lockUntil = 0;
    this.dirty = false;
    this.ready = state.blockConcurrencyWhile(async () => {
      const m = await state.storage.get(['meta', 'text', 'ver', 'items']);
      this.meta = m.get('meta');
      this.text = m.get('text') || '';
      this.ver = this.base = m.get('ver') || 0;
      this.items = m.get('items') || [];
      this.z = this.items.reduce((a, i) => Math.max(a, i.z), 0);
      this.initSql();
    });
  }

  initSql() {
    this.sql.exec('CREATE TABLE IF NOT EXISTS blobs (id TEXT, n INTEGER, data BLOB, PRIMARY KEY (id, n))');
  }

  async auth(pw) {
    if (Date.now() < this.lockUntil) return 'locked';
    if (!this.meta.hash) return 'ok';
    const given = await hashPw(String(pw || '').slice(0, 100), this.meta.salt);
    let diff = given.length ^ this.meta.hash.length;
    for (let i = 0; i < given.length; i++) diff |= given.charCodeAt(i) ^ (this.meta.hash.charCodeAt(i) || 0);
    if (diff) { if (++this.fails >= 5) { this.fails = 0; this.lockUntil = Date.now() + 30000; } return 'bad'; }
    this.fails = 0;
    return 'ok';
  }

  async fetch(req) {
    await this.ready;
    const path = new URL(req.url).pathname;
    if (path === '/info') return json({ exists: !!this.meta, protected: !!this.meta?.hash });
    if (path === '/create') {
      if (this.meta) return json({ error: 'taken' }, 409);
      const { password } = await req.json();
      if (password.length > 100) return json({ error: 'password too long' }, 400);
      const meta = { created: Date.now() };
      if (password) { meta.salt = hex(crypto.getRandomValues(new Uint8Array(16))); meta.hash = await hashPw(password, meta.salt); }
      this.meta = meta;
      await this.state.storage.put({ meta, text: '', ver: 0, items: [] });
      return json({ ok: true });
    }
    if (path === '/delete') {
      if (!this.meta) return json({ error: 'missing' }, 404);
      const { password, typed } = await req.json();
      if (this.meta.hash) {
        const r = await this.auth(password);
        if (r !== 'ok') return json({ error: r === 'bad' ? 'password' : 'locked' }, 403);
      } else if (!typed) return json({ error: 'confirm' }, 403);
      for (const s of this.sessions) { this.send(s, { t: 'deleted' }); try { s.ws.close(1000, 'deleted'); } catch {} }
      this.sessions.clear(); this.tokens.clear(); this.hist = []; this.dirty = false; this.fails = 0; this.lockUntil = 0;
      await this.state.storage.deleteAlarm();
      await this.state.storage.deleteAll();
      this.meta = undefined; this.text = ''; this.ver = this.base = 0; this.items = []; this.z = 0;
      this.initSql();
      return json({ ok: true });
    }
    if (path === '/media') return this.upload(req);
    if (path.startsWith('/m/')) return this.serve(req, path.slice(3));
    if (req.headers.get('Upgrade') !== 'websocket') return json({ error: 'expected websocket' }, 426);
    const [client, server] = Object.values(new WebSocketPair());
    server.accept();
    const s = { ws: server, authed: false, token: '' };
    server.addEventListener('message', e => this.onMessage(s, e.data).catch(() => {}));
    server.addEventListener('close', () => this.drop(s));
    server.addEventListener('error', () => this.drop(s));
    return new Response(null, { status: 101, webSocket: client });
  }

  /* ---------- media: stored as 1 MB chunks in this pad's SQLite database ---------- */
  async upload(req) {
    const q = new URL(req.url).searchParams;
    if (req.method !== 'PUT' || !this.meta || !req.body) return json({ error: 'bad request' }, 400);
    if (!this.tokens.has(q.get('t'))) return json({ error: 'auth' }, 403);
    const type = (req.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
    if (!MEDIA_RE.test(type)) return json({ error: 'type' }, 415);
    const len = Number(req.headers.get('content-length') || 0);
    const used = this.items.reduce((a, i) => a + i.size, 0);
    if (!len || len > MAX_FILE || used + len > MAX_PAD || this.items.length >= MAX_ITEMS) return json({ error: 'size' }, 413);
    const id = hex(crypto.getRandomValues(new Uint8Array(12)));
    let n = 0, size = 0, fill = 0;
    const buf = new Uint8Array(CHUNK);
    const put = () => { this.sql.exec('INSERT INTO blobs VALUES (?, ?, ?)', id, n++, buf.slice(0, fill).buffer); fill = 0; };
    try {
      const reader = req.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > MAX_FILE || used + size > MAX_PAD) throw new Error('size');
        for (let off = 0; off < value.length;) {
          const take = Math.min(CHUNK - fill, value.length - off);
          buf.set(value.subarray(off, off + take), fill); fill += take; off += take;
          if (fill === CHUNK) put();
        }
      }
      if (fill) put();
      if (!size) throw new Error('empty');
    } catch {
      this.sql.exec('DELETE FROM blobs WHERE id = ?', id);
      return json({ error: 'upload failed' }, 400);
    }
    const num = (k, d, hi) => { const v = Number(q.get(k)); return Number.isFinite(v) ? Math.min(hi, Math.max(0, Math.round(v))) : d; };
    const item = {
      id, kind: type.startsWith('video') ? 'video' : 'image', mime: type, name: (q.get('name') || '').slice(0, 80), size,
      x: num('x', 40, 5000), y: num('y', 40, 20000), w: 280, z: ++this.z,
    };
    this.items.push(item);
    this.broadcast({ t: 'item', item });
    await this.touch();
    return json({ ok: true, id });
  }

  serve(req, id) {
    const it = this.items.find(i => i.id === id);
    if (!it) return new Response('Not found', { status: 404 });
    const total = it.size;
    let start = 0, end = total - 1, status = 200;
    const r = (req.headers.get('range') || '').match(/^bytes=(\d*)-(\d*)$/);
    if (r && (r[1] || r[2])) {
      if (r[1] === '') start = Math.max(0, total - Number(r[2]));
      else { start = Number(r[1]); if (r[2]) end = Math.min(end, Number(r[2])); }
      if (start > end) return new Response(null, { status: 416, headers: { 'content-range': `bytes */${total}` } });
      status = 206;
    }
    const headers = {
      'content-type': it.mime, 'accept-ranges': 'bytes', 'content-length': String(end - start + 1),
      'cache-control': 'private, max-age=31536000, immutable',
      'x-content-type-options': 'nosniff', 'content-security-policy': 'sandbox',
    };
    if (status === 206) headers['content-range'] = `bytes ${start}-${end}/${total}`;
    if (req.method === 'HEAD') return new Response(null, { status, headers });
    const sql = this.sql;
    let n = Math.floor(start / CHUNK), pos = n * CHUNK;
    const body = new ReadableStream({
      pull(ctrl) {
        if (pos > end) return ctrl.close();
        const d = new Uint8Array(sql.exec('SELECT data FROM blobs WHERE id = ? AND n = ?', id, n).one().data);
        ctrl.enqueue(d.subarray(Math.max(start - pos, 0), Math.min(end - pos + 1, d.length)));
        pos += CHUNK; n++;
      },
    });
    return new Response(body, { status, headers });
  }

  /* ---------- sessions ---------- */
  send(s, o) { try { s.ws.send(JSON.stringify(o)); } catch {} }
  broadcast(o, except) { for (const s of this.sessions) if (s !== except) this.send(s, o); }
  users() { this.broadcast({ t: 'users', n: this.sessions.size }); }

  drop(s) {
    this.tokens.delete(s.token);
    if (this.sessions.delete(s)) { this.users(); if (!this.sessions.size) this.flush(); }
  }

  async touch() {
    if (!this.dirty) { this.dirty = true; await this.state.storage.setAlarm(Date.now() + 1500); }
  }
  async flush() {
    if (!this.dirty) return;
    this.dirty = false;
    await this.state.storage.put({ text: this.text, ver: this.ver, items: this.items });
  }
  async alarm() { await this.ready; await this.flush(); }

  async onMessage(s, raw) {
    await this.ready;
    let m; try { m = JSON.parse(raw); } catch { return; }
    if (!s.authed) {
      if (m.t !== 'join') return;
      if (!this.meta) { this.send(s, { t: 'err', code: 'missing' }); return s.ws.close(1008, 'missing'); }
      const r = await this.auth(m.password);
      if (r !== 'ok') {
        this.send(s, { t: 'err', code: r === 'bad' ? 'password' : 'locked' });
        return s.ws.close(1008, r);
      }
      this.fails = 0; s.authed = true; this.sessions.add(s);
      s.token = hex(crypto.getRandomValues(new Uint8Array(16))); this.tokens.add(s.token);
      this.send(s, { t: 'joined', text: this.text, v: this.ver, n: this.sessions.size, token: s.token, items: this.items });
      return this.users();
    }
    if (!this.sessions.has(s)) return;
    if (m.t === 'mv') {
      const it = this.items.find(i => i.id === m.id);
      if (!it) return;
      const num = (k, lo, hi, d) => { const v = Number(m[k]); return Number.isFinite(v) ? Math.min(hi, Math.max(lo, Math.round(v))) : d; };
      it.x = num('x', 0, 5000, it.x); it.y = num('y', 0, 20000, it.y);
      it.w = num('w', 60, 2000, it.w); it.z = num('z', 0, 1e6, it.z);
      this.z = Math.max(this.z, it.z);
      this.broadcast({ t: 'mv', id: it.id, x: it.x, y: it.y, w: it.w, z: it.z }, s);
      return this.touch();
    }
    if (m.t === 'rm') {
      const i = this.items.findIndex(x => x.id === m.id);
      if (i < 0) return;
      this.items.splice(i, 1);
      this.sql.exec('DELETE FROM blobs WHERE id = ?', m.id);
      this.broadcast({ t: 'rm', id: m.id });
      return this.touch();
    }
    if (m.t !== 'op') return;
    const { v, op } = m;
    const ok = Number.isInteger(v) && op && Number.isInteger(op.p) && Number.isInteger(op.d) &&
      op.p >= 0 && op.d >= 0 && typeof op.s === 'string' && v >= this.base && v <= this.ver;
    let o = ok ? { p: op.p, d: op.d, s: op.s } : null;
    if (o) for (const h of this.hist.slice(v - this.base)) o = xf(o, h);
    const next = o && o.p + o.d <= this.text.length
      ? this.text.slice(0, o.p) + o.s + this.text.slice(o.p + o.d) : null;
    if (next === null || next.length > MAX_LEN) return this.send(s, { t: 'resync', text: this.text, v: this.ver });
    this.text = next; this.ver++;
    this.hist.push(o);
    if (this.hist.length > 1000) { this.hist.shift(); this.base++; }
    this.send(s, { t: 'ack', v: this.ver, op: o });
    this.broadcast({ t: 'op', v: this.ver, op: o }, s);
    await this.touch();
  }
}