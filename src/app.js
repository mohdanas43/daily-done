'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const sec = require('./security');
const domain = require('./domain');
const v = require('./validate');
const { HttpError } = require('./errors');
const { Store } = require('./store');
const { startScheduler } = require('./scheduler');
const { createLogger } = require('./log');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const BODY_LIMIT = 10 * 1024;
const MAX_TASKS_PER_USER = 100;
const MAX_SESSIONS_PER_USER = 5;
const FIFTEEN_MIN = 15 * 60 * 1000;

// Only these exact routes are ever served from disk: no path traversal is possible.
const STATIC_ROUTES = new Map([
  ['/', 'index.html'],
  ['/index.html', 'index.html'],
  ['/app.js', 'app.js'],
  ['/style.css', 'style.css'],
  ['/favicon.svg', 'favicon.svg'],
]);
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function loadStatic() {
  const out = new Map();
  for (const [route, file] of STATIC_ROUTES) {
    const body = fs.readFileSync(path.join(PUBLIC_DIR, file));
    const etag = `"${crypto.createHash('sha256').update(body).digest('base64url').slice(0, 22)}"`;
    out.set(route, { body, etag, type: MIME[path.extname(file)] });
  }
  return out;
}

function sendJson(res, status, payload, headers = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    ...headers,
  });
  res.end(body);
}

function readJson(req, limit = BODY_LIMIT) {
  return new Promise((resolve, reject) => {
    const type = String(req.headers['content-type'] || '');
    if (!/^application\/json\s*(;|$)/i.test(type)) {
      reject(new HttpError(415, 'Content-Type must be application/json'));
      return;
    }
    const declared = Number(req.headers['content-length']);
    if (Number.isFinite(declared) && declared > limit) {
      reject(new HttpError(413, 'Request body too large'));
      return;
    }
    const chunks = [];
    let size = 0;
    let finished = false;
    req.on('data', (chunk) => {
      if (finished) return;
      size += chunk.length;
      if (size > limit) {
        finished = true;
        reject(new HttpError(413, 'Request body too large'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (finished) return;
      finished = true;
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('shape');
        resolve(parsed);
      } catch {
        reject(new HttpError(400, 'Invalid JSON'));
      }
    });
    req.on('error', () => {
      if (finished) return;
      finished = true;
      reject(new HttpError(400, 'Request aborted'));
    });
  });
}

async function createApp(config, deps = {}) {
  const now = deps.now || (() => new Date());
  const log = createLogger(config.silent);
  const store = new Store(config.dataDir);
  store.onError = (err) => log('store_error', { message: err.message });
  await store.load();

  const limiter = new sec.RateLimiter();
  const statics = loadStatic();
  const cookieName = config.cookieSecure ? '__Host-sid' : 'sid';
  const limits = config.limits;

  const today = () => domain.localDate(now(), config.timeZone);

  // ---------------------------------------------------------------- daily job
  let lastBackup = Promise.resolve();

  function runRollover(date = today()) {
    const stats = domain.rollover(store.data, date, {
      retentionDays: config.retentionDays,
      nowMs: now().getTime(),
    });
    if (stats) {
      store.save();
      lastBackup = store
        .backup(date, config.backupsToKeep)
        .catch((err) => log('backup_failed', { message: err.message }));
      log('daily_rollover', stats);
    }
    return stats;
  }

  const scheduler = startScheduler({
    tick: () => {
      const date = today();
      if (store.data.meta.lastRunDate !== date) runRollover(date);
    },
    onError: (err) => log('scheduler_error', { message: err.message }),
  });

  // ----------------------------------------------------------------- sessions
  function sessionCookie(token, maxAgeSeconds) {
    return [
      `${cookieName}=${token}`,
      'Path=/',
      'HttpOnly',
      'SameSite=Strict',
      `Max-Age=${maxAgeSeconds}`,
      ...(config.cookieSecure ? ['Secure'] : []),
    ].join('; ');
  }

  function createSession(res, userId) {
    const token = sec.randomToken(32);
    const csrf = sec.randomToken(24);
    const nowMs = now().getTime();
    const sessions = store.data.sessions;
    sessions[sec.sha256(token)] = { userId, csrf, created: nowMs, expires: nowMs + config.sessionDays * 86_400_000 };

    const mine = Object.entries(sessions)
      .filter(([, s]) => s.userId === userId)
      .sort((a, b) => a[1].created - b[1].created);
    for (const [key] of mine.slice(0, Math.max(0, mine.length - MAX_SESSIONS_PER_USER))) delete sessions[key];

    res.setHeader('Set-Cookie', sessionCookie(token, config.sessionDays * 86_400));
    return csrf;
  }

  function authenticate(req) {
    const token = sec.parseCookies(req.headers.cookie)[cookieName];
    if (!token || token.length > 100) return null;
    const key = sec.sha256(token); // only the hash of the token is ever stored
    if (!Object.hasOwn(store.data.sessions, key)) return null;
    const session = store.data.sessions[key];
    if (session.expires <= now().getTime()) {
      delete store.data.sessions[key];
      store.save();
      return null;
    }
    const user = store.data.users[session.userId];
    if (!user) return null;
    return { key, session, user };
  }

  const findUser = (lower) => Object.values(store.data.users).find((u) => u.usernameLower === lower);

  // ------------------------------------------------------------------ handlers
  async function register(req, res, ip) {
    if (!config.allowRegistration) throw new HttpError(403, 'Registration is closed');
    const gate = limiter.hit(`reg:${ip}`, limits.registerPerHour, 60 * 60 * 1000);
    if (!gate.allowed) throw new HttpError(429, 'Too many sign-ups. Try again later.', { 'Retry-After': String(gate.retryAfter) });

    const body = await readJson(req);
    const name = v.username(body.username);
    const pw = v.password(body.password, name);
    const lower = name.toLowerCase();

    if (Object.keys(store.data.users).length >= config.maxUsers) throw new HttpError(403, 'Registration is full');
    if (findUser(lower)) throw new HttpError(409, 'That username is not available');

    const passwordHash = await sec.hashPassword(pw);
    if (findUser(lower)) throw new HttpError(409, 'That username is not available'); // re-check after await

    const id = domain.newId();
    store.data.users[id] = { id, username: name, usernameLower: lower, passwordHash, createdAt: now().getTime() };
    const csrfToken = createSession(res, id);
    store.save();
    log('user_registered', {});
    sendJson(res, 201, { username: name, csrfToken });
  }

  async function login(req, res, ip) {
    const body = await readJson(req);
    const rawName = typeof body.username === 'string' ? body.username.trim().slice(0, 64) : '';
    const pw = v.loginSecret(body.password);
    const lower = rawName.toLowerCase();

    const a = limiter.hit(`login-ip:${ip}`, limits.loginPerIp, FIFTEEN_MIN);
    const b = limiter.hit(`login:${ip}:${lower}`, limits.loginPerAccount, FIFTEEN_MIN);
    if (!a.allowed || !b.allowed) {
      log('login_throttled', { ip });
      throw new HttpError(429, 'Too many attempts. Try again later.', {
        'Retry-After': String(Math.max(a.retryAfter, b.retryAfter)),
      });
    }

    const user = findUser(lower);
    if (!user) {
      await sec.dummyVerify(pw);
      log('login_failed', { ip });
      throw new HttpError(401, 'Invalid username or password');
    }
    if (!(await sec.verifyPassword(pw, user.passwordHash))) {
      log('login_failed', { ip });
      throw new HttpError(401, 'Invalid username or password');
    }

    limiter.reset(`login:${ip}:${lower}`);
    const csrfToken = createSession(res, user.id); // new session id on every login (no fixation)
    store.save();
    sendJson(res, 200, { username: user.username, csrfToken });
  }

  function todayView(auth, res) {
    const date = today();
    if (store.data.meta.lastRunDate !== date) runRollover(date); // safety net if the timer was late
    const items = domain.listEntries(store.data, auth.user.id, date);
    const total = items.length;
    const done = items.filter((i) => i.done).length;
    const daily = items.filter((i) => i.daily);
    const dailyDone = daily.filter((i) => i.done).length;
    sendJson(res, 200, {
      date,
      timeZone: config.timeZone,
      tasks: items,
      summary: { total, done },
      streak: domain.streak(store.data, auth.user.id, date, { total: daily.length, done: dailyDone }),
      history: domain.recentDigests(store.data, auth.user.id, date, 14),
    });
  }

  async function changePassword(req, res, auth) {
    const gate = limiter.hit(`pw:${auth.user.id}`, limits.passwordChange, FIFTEEN_MIN);
    if (!gate.allowed) throw new HttpError(429, 'Too many attempts. Try again later.', { 'Retry-After': String(gate.retryAfter) });

    const body = await readJson(req);
    const current = v.loginSecret(body.currentPassword);
    const next = v.password(body.newPassword, auth.user.username);
    if (!(await sec.verifyPassword(current, auth.user.passwordHash))) {
      throw new HttpError(403, 'Current password is incorrect');
    }
    auth.user.passwordHash = await sec.hashPassword(next);
    // Sign out every other device.
    for (const [key, s] of Object.entries(store.data.sessions)) {
      if (s.userId === auth.user.id && key !== auth.key) delete store.data.sessions[key];
    }
    store.save();
    sendJson(res, 200, { ok: true });
  }

  async function handleApi(req, res, url, ip) {
    const { pathname } = url;
    const method = req.method;
    const unsafe = method !== 'GET' && method !== 'HEAD';

    if (unsafe && !sec.sameOrigin(req)) throw new HttpError(403, 'Cross-origin request blocked');

    if (pathname === '/api/register' && method === 'POST') return register(req, res, ip);
    if (pathname === '/api/login' && method === 'POST') return login(req, res, ip);

    const auth = authenticate(req);

    if (pathname === '/api/session' && method === 'GET') {
      if (!auth) return sendJson(res, 200, { authenticated: false });
      return sendJson(res, 200, { authenticated: true, username: auth.user.username, csrfToken: auth.session.csrf });
    }

    if (!auth) throw new HttpError(401, 'Please sign in');
    if (unsafe) {
      const sent = req.headers['x-csrf-token'];
      if (typeof sent !== 'string' || !sec.safeEqual(sent, auth.session.csrf)) {
        throw new HttpError(403, 'Invalid CSRF token');
      }
    }

    if (pathname === '/api/logout' && method === 'POST') {
      delete store.data.sessions[auth.key];
      store.save();
      return sendJson(res, 200, { ok: true }, { 'Set-Cookie': sessionCookie('', 0) });
    }

    if (pathname === '/api/today' && method === 'GET') return todayView(auth, res);

    if (pathname === '/api/tasks' && method === 'GET') {
      const tasks = domain.userTasks(store.data, auth.user.id).map((t) => ({ id: t.id, title: t.title, daily: t.daily }));
      return sendJson(res, 200, { tasks });
    }

    if (pathname === '/api/tasks' && method === 'POST') {
      const body = await readJson(req);
      const title = v.title(body.title);
      const daily = v.bool(body.daily, 'daily');
      if (domain.userTasks(store.data, auth.user.id).length >= MAX_TASKS_PER_USER) {
        throw new HttpError(400, `You can have at most ${MAX_TASKS_PER_USER} tasks`);
      }
      const task = domain.createTask(store.data, auth.user.id, { title, daily }, today(), now().getTime());
      store.save();
      return sendJson(res, 201, { id: task.id });
    }

    let m = /^\/api\/tasks\/([^/]+)$/.exec(pathname);
    if (m && method === 'DELETE') {
      if (!v.isId(m[1]) || !domain.deleteTask(store.data, auth.user.id, m[1])) throw new HttpError(404, 'Not found');
      store.save();
      return sendJson(res, 200, { ok: true });
    }

    m = /^\/api\/entries\/([^/]+)\/toggle$/.exec(pathname);
    if (m && method === 'POST') {
      const body = await readJson(req);
      const done = v.bool(body.done, 'done');
      const entry = v.isId(m[1]) && Object.hasOwn(store.data.entries, m[1]) ? store.data.entries[m[1]] : null;
      // Same response for "missing" and "someone else's": no information leak (IDOR-safe).
      if (!entry || entry.userId !== auth.user.id || entry.date !== today()) throw new HttpError(404, 'Not found');
      entry.done = done;
      entry.doneAt = done ? now().getTime() : null;
      store.save();
      return sendJson(res, 200, { ok: true });
    }

    if (pathname === '/api/account/password' && method === 'POST') return changePassword(req, res, auth);

    throw new HttpError(404, 'Not found');
  }

  function serveStatic(req, res, pathname) {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      throw new HttpError(405, 'Method not allowed', { Allow: 'GET, HEAD' });
    }
    const asset = statics.get(pathname);
    if (!asset) throw new HttpError(404, 'Not found');
    if (req.headers['if-none-match'] === asset.etag) {
      res.writeHead(304, { ETag: asset.etag, 'Cache-Control': 'no-cache' });
      res.end();
      return;
    }
    res.writeHead(200, {
      'Content-Type': asset.type,
      'Content-Length': asset.body.length,
      'Cache-Control': 'no-cache',
      ETag: asset.etag,
    });
    res.end(req.method === 'HEAD' ? undefined : asset.body);
  }

  // ------------------------------------------------------------------- server
  async function onRequest(req, res) {
    sec.applySecurityHeaders(res, config);
    const started = Date.now();
    let route = '-';
    res.once('finish', () => log('request', { method: req.method, path: route, status: res.statusCode, ms: Date.now() - started }));

    try {
      const ip = sec.clientIp(req, config.trustProxy);

      if (config.allowedHosts.length && !config.allowedHosts.includes(String(req.headers.host || '').toLowerCase())) {
        throw new HttpError(400, 'Unexpected host');
      }
      const gate = limiter.hit(`global:${ip}`, limits.globalPerMinute, 60_000);
      if (!gate.allowed) throw new HttpError(429, 'Too many requests', { 'Retry-After': String(gate.retryAfter) });

      if (typeof req.url !== 'string' || !req.url.startsWith('/') || req.url.startsWith('//')) {
        throw new HttpError(400, 'Bad request');
      }
      let url;
      try {
        url = new URL(req.url, 'http://localhost');
      } catch {
        throw new HttpError(400, 'Bad request');
      }
      route = url.pathname.slice(0, 120);

      if (url.pathname === '/healthz') return sendJson(res, 200, { status: 'ok' });
      if (url.pathname.startsWith('/api/')) return await handleApi(req, res, url, ip);
      return serveStatic(req, res, url.pathname);
    } catch (err) {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      if (err instanceof HttpError) {
        if (err.status === 413) {
          // Don't keep reading an oversized upload.
          res.setHeader('Connection', 'close');
          res.once('finish', () => setTimeout(() => req.socket.destroy(), 1000).unref());
        }
        sendJson(res, err.status, { error: err.message }, err.headers);
        return;
      }
      log('server_error', { message: err && err.message });
      sendJson(res, 500, { error: 'Internal server error' });
    }
  }

  const server = http.createServer(
    { maxHeaderSize: 8 * 1024, headersTimeout: 10_000, requestTimeout: 15_000, keepAliveTimeout: 5_000 },
    (req, res) => {
      onRequest(req, res).catch((err) => {
        log('server_error', { message: err && err.message });
        if (!res.headersSent) sendJson(res, 500, { error: 'Internal server error' });
        else res.destroy();
      });
    },
  );
  server.on('clientError', (err, socket) => {
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
  });

  return {
    store,
    server,
    runRollover,
    /** Resolves when the data file and the latest daily backup are fully written. */
    async settled() {
      await store.flush();
      await lastBackup;
    },
    listen() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(config.port, config.host, () => {
          server.off('error', reject);
          resolve(server.address().port);
        });
      });
    },
    async close() {
      scheduler.stop();
      limiter.close();
      const closed = new Promise((resolve) => server.close(resolve));
      server.closeIdleConnections();
      setTimeout(() => server.closeAllConnections(), 3000).unref();
      await closed;
      await store.flush();
      await lastBackup;
    },
  };
}

module.exports = { createApp };
