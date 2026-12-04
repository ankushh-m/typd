const ID_RE = /^[a-z0-9]{3,6}$/;
const MAX_LEN = 200000;
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json' } });

export default {
  async fetch(req, env) {
    const m = new URL(req.url).pathname.match(/^\/api\/(pad|create|ws)(?:\/([^/]+))?$/);
    if (!m) return json({ error: 'not found' }, 404);
    let [, kind, id] = m;
    let init = req, path = { pad: '/info', create: '/create', ws: '/ws' }[kind];
    if (kind === 'create') {
      if (req.method !== 'POST') return json({ error: 'method' }, 405);
      const body = await req.json().catch(() => ({}));
      id = body.id;
      init = { method: 'POST', body: JSON.stringify({ password: body.password || '' }) };
    }
    id = String(id || '').toLowerCase();
    if (!ID_RE.test(id)) return json({ error: 'invalid id' }, 400);
    if (kind === 'pad' && req.method === 'DELETE') {
      const b = await req.json().catch(() => ({}));
      path = '/delete';
      init = { method: 'POST', body: JSON.stringify({ password: String(b.password || ''), typed: String(b.confirm || '').toLowerCase() === id }) };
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
    this.sessions = new Set();
    this.hist = [];       // hist[i] is the op that produced version base + i + 1
    this.fails = 0;
    this.lockUntil = 0;
    this.dirty = false;
    this.ready = state.blockConcurrencyWhile(async () => {
      const m = await state.storage.get(['meta', 'text', 'ver']);
      this.meta = m.get('meta');
      this.text = m.get('text') || '';
      this.ver = this.base = m.get('ver') || 0;
    });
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
      await this.state.storage.put({ meta, text: '', ver: 0 });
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
      this.sessions.clear(); this.hist = []; this.dirty = false; this.fails = 0; this.lockUntil = 0;
      await this.state.storage.deleteAlarm();
      await this.state.storage.deleteAll();
      this.meta = undefined; this.text = ''; this.ver = this.base = 0;
      return json({ ok: true });
    }
    if (req.headers.get('Upgrade') !== 'websocket') return json({ error: 'expected websocket' }, 426);
    const [client, server] = Object.values(new WebSocketPair());
    server.accept();
    const s = { ws: server, authed: false };
    server.addEventListener('message', e => this.onMessage(s, e.data).catch(() => {}));
    server.addEventListener('close', () => this.drop(s));
    server.addEventListener('error', () => this.drop(s));
    return new Response(null, { status: 101, webSocket: client });
  }

  send(s, o) { try { s.ws.send(JSON.stringify(o)); } catch {} }
  broadcast(o, except) { for (const s of this.sessions) if (s !== except) this.send(s, o); }
  users() { this.broadcast({ t: 'users', n: this.sessions.size }); }

  drop(s) {
    if (this.sessions.delete(s)) { this.users(); if (!this.sessions.size) this.flush(); }
  }

  async flush() {
    if (!this.dirty) return;
    this.dirty = false;
    await this.state.storage.put({ text: this.text, ver: this.ver });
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
      this.send(s, { t: 'joined', text: this.text, v: this.ver, n: this.sessions.size });
      return this.users();
    }
    if (m.t !== 'op' || !this.sessions.has(s)) return;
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
    if (!this.dirty) { this.dirty = true; await this.state.storage.setAlarm(Date.now() + 1500); }
  }
}
