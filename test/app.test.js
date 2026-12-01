'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { loadConfig } = require('../src/config');
const { createApp } = require('../src/app');
const domain = require('../src/domain');

const PASSWORD = 'correct-horse-battery';

function request(port, method, urlPath, { headers = {}, body, rawBody } = {}) {
  return new Promise((resolve, reject) => {
    const payload = rawBody !== undefined ? rawBody : body !== undefined ? JSON.stringify(body) : undefined;
    const h = { ...headers };
    if (payload !== undefined) {
      h['Content-Type'] = h['Content-Type'] || 'application/json';
      h['Content-Length'] = Buffer.byteLength(payload);
    }
    const req = http.request({ host: '127.0.0.1', port, method, path: urlPath, headers: h, agent: false }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try {
          json = JSON.parse(text);
        } catch {
          /* not json */
        }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

async function startApp(overrides = {}) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'daily-done-test-'));
  const config = { ...loadConfig({}), dataDir, port: 0, silent: true, ...overrides };
  config.limits = { ...config.limits, registerPerHour: 1000, ...(overrides.limits || {}) };
  const app = await createApp(config);
  const port = await app.listen();
  return { app, port, dataDir, config };
}

async function signUp(port, username) {
  const res = await request(port, 'POST', '/api/register', { body: { username, password: PASSWORD } });
  assert.equal(res.status, 201, res.text);
  const cookie = res.headers['set-cookie'][0].split(';')[0];
  return { cookie, csrf: res.json.csrfToken, res };
}

const authed = (s) => ({ Cookie: s.cookie, 'X-CSRF-Token': s.csrf });

test('security headers are present on every kind of response', async () => {
  const { app, port } = await startApp();
  try {
    for (const p of ['/', '/api/session', '/nope']) {
      const res = await request(port, 'GET', p);
      assert.match(res.headers['content-security-policy'], /default-src 'self'/);
      assert.match(res.headers['content-security-policy'], /frame-ancestors 'none'/);
      assert.equal(res.headers['x-content-type-options'], 'nosniff');
      assert.equal(res.headers['x-frame-options'], 'DENY');
      assert.equal(res.headers['referrer-policy'], 'no-referrer');
    }
    const page = await request(port, 'GET', '/');
    assert.equal(page.status, 200);
    assert.doesNotMatch(page.text, /<script(?![^>]*\bsrc=)[^>]*>/i, 'no inline scripts allowed by CSP');
    assert.doesNotMatch(page.text, /\sstyle=/i, 'no inline style attributes');
    assert.doesNotMatch(page.text, /\son\w+=/i, 'no inline event handlers');
  } finally {
    await app.close();
  }
});

test('registration sets a hardened session cookie and stores only a password hash', async () => {
  const { app, port, dataDir } = await startApp();
  try {
    const s = await signUp(port, 'alice');
    const raw = s.res.headers['set-cookie'][0];
    assert.match(raw, /HttpOnly/);
    assert.match(raw, /SameSite=Strict/);

    await app.store.flush();
    const disk = fs.readFileSync(path.join(dataDir, 'data.json'), 'utf8');
    assert.ok(!disk.includes(PASSWORD), 'plaintext password must never be stored');
    assert.match(disk, /scrypt\$32768\$8\$1\$/);
    const token = s.cookie.split('=')[1];
    assert.ok(!disk.includes(token), 'raw session tokens must never be stored (only hashes)');
    const mode = fs.statSync(path.join(dataDir, 'data.json')).mode & 0o777;
    assert.equal(mode, 0o600);
  } finally {
    await app.close();
  }
});

test('weak passwords and bad usernames are rejected', async () => {
  const { app, port } = await startApp();
  try {
    const short = await request(port, 'POST', '/api/register', { body: { username: 'bob', password: 'short' } });
    assert.equal(short.status, 400);
    const common = await request(port, 'POST', '/api/register', { body: { username: 'bob', password: 'password123' } });
    assert.equal(common.status, 400);
    const badName = await request(port, 'POST', '/api/register', { body: { username: '<script>', password: PASSWORD } });
    assert.equal(badName.status, 400);
    const wrongType = await request(port, 'POST', '/api/register', { body: { username: 'bob', password: { $ne: 1 } } });
    assert.equal(wrongType.status, 400);
  } finally {
    await app.close();
  }
});

test('API requires authentication and a valid CSRF token', async () => {
  const { app, port } = await startApp();
  try {
    assert.equal((await request(port, 'GET', '/api/today')).status, 401);
    const s = await signUp(port, 'carol');
    assert.equal((await request(port, 'GET', '/api/today', { headers: { Cookie: s.cookie } })).status, 200);

    const noCsrf = await request(port, 'POST', '/api/tasks', { headers: { Cookie: s.cookie }, body: { title: 'x', daily: true } });
    assert.equal(noCsrf.status, 403);
    const badCsrf = await request(port, 'POST', '/api/tasks', {
      headers: { Cookie: s.cookie, 'X-CSRF-Token': 'nope' },
      body: { title: 'x', daily: true },
    });
    assert.equal(badCsrf.status, 403);
    const ok = await request(port, 'POST', '/api/tasks', { headers: authed(s), body: { title: 'x', daily: true } });
    assert.equal(ok.status, 201);
  } finally {
    await app.close();
  }
});

test('cross-origin state-changing requests are blocked', async () => {
  const { app, port } = await startApp();
  try {
    const evil = await request(port, 'POST', '/api/login', {
      headers: { Origin: 'https://evil.example' },
      body: { username: 'x', password: 'y' },
    });
    assert.equal(evil.status, 403);
    const fetchSite = await request(port, 'POST', '/api/login', {
      headers: { 'Sec-Fetch-Site': 'cross-site' },
      body: { username: 'x', password: 'y' },
    });
    assert.equal(fetchSite.status, 403);
    const form = await request(port, 'POST', '/api/login', {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      rawBody: 'username=a&password=b',
    });
    assert.equal(form.status, 415, 'only JSON bodies are accepted');
  } finally {
    await app.close();
  }
});

test('task lifecycle: add, complete, remove; input is validated', async () => {
  const { app, port } = await startApp();
  try {
    const s = await signUp(port, 'dave');
    await request(port, 'POST', '/api/tasks', { headers: authed(s), body: { title: '  Read   20 pages ', daily: true } });
    await request(port, 'POST', '/api/tasks', { headers: authed(s), body: { title: 'Call the plumber', daily: false } });

    let today = (await request(port, 'GET', '/api/today', { headers: { Cookie: s.cookie } })).json;
    assert.equal(today.tasks.length, 2);
    assert.equal(today.tasks[0].title, 'Read 20 pages', 'whitespace is normalised');
    assert.deepEqual(today.summary, { total: 2, done: 0 });

    const entryId = today.tasks[0].id;
    const t = await request(port, 'POST', `/api/entries/${entryId}/toggle`, { headers: authed(s), body: { done: true } });
    assert.equal(t.status, 200);
    today = (await request(port, 'GET', '/api/today', { headers: { Cookie: s.cookie } })).json;
    assert.deepEqual(today.summary, { total: 2, done: 1 });

    const empty = await request(port, 'POST', '/api/tasks', { headers: authed(s), body: { title: '   ', daily: true } });
    assert.equal(empty.status, 400);
    const long = await request(port, 'POST', '/api/tasks', { headers: authed(s), body: { title: 'x'.repeat(101), daily: true } });
    assert.equal(long.status, 400);
    const ctrl = await request(port, 'POST', '/api/tasks', { headers: authed(s), body: { title: 'a' + String.fromCharCode(0x202e) + 'b', daily: true } });
    assert.equal(ctrl.status, 400);

    const list = (await request(port, 'GET', '/api/tasks', { headers: { Cookie: s.cookie } })).json.tasks;
    const del = await request(port, 'DELETE', `/api/tasks/${list[0].id}`, { headers: authed(s) });
    assert.equal(del.status, 200);
    today = (await request(port, 'GET', '/api/today', { headers: { Cookie: s.cookie } })).json;
    assert.equal(today.tasks.length, 1);
  } finally {
    await app.close();
  }
});

test('users cannot read or modify each other\'s data (IDOR)', async () => {
  const { app, port } = await startApp();
  try {
    const a = await signUp(port, 'erin');
    const b = await signUp(port, 'frank');
    await request(port, 'POST', '/api/tasks', { headers: authed(a), body: { title: 'Erin secret', daily: true } });
    const today = (await request(port, 'GET', '/api/today', { headers: { Cookie: a.cookie } })).json;
    const taskList = (await request(port, 'GET', '/api/tasks', { headers: { Cookie: a.cookie } })).json.tasks;

    const toggle = await request(port, 'POST', `/api/entries/${today.tasks[0].id}/toggle`, { headers: authed(b), body: { done: true } });
    assert.equal(toggle.status, 404);
    const del = await request(port, 'DELETE', `/api/tasks/${taskList[0].id}`, { headers: authed(b) });
    assert.equal(del.status, 404);
    const bToday = (await request(port, 'GET', '/api/today', { headers: { Cookie: b.cookie } })).json;
    assert.equal(bToday.tasks.length, 0);
    const bad = await request(port, 'DELETE', '/api/tasks/__proto__', { headers: authed(b) });
    assert.equal(bad.status, 404);
  } finally {
    await app.close();
  }
});

test('login: generic errors, session rotation, logout invalidates the session', async () => {
  const { app, port } = await startApp();
  try {
    await signUp(port, 'gina');
    const wrongPw = await request(port, 'POST', '/api/login', { body: { username: 'gina', password: 'wrong-password-1' } });
    const noUser = await request(port, 'POST', '/api/login', { body: { username: 'nobody', password: 'wrong-password-1' } });
    assert.equal(wrongPw.status, 401);
    assert.equal(noUser.status, 401);
    assert.equal(wrongPw.json.error, noUser.json.error, 'no user enumeration');

    const ok = await request(port, 'POST', '/api/login', { body: { username: 'GINA', password: PASSWORD } });
    assert.equal(ok.status, 200);
    const cookie = ok.headers['set-cookie'][0].split(';')[0];
    const csrf = ok.json.csrfToken;
    assert.equal((await request(port, 'GET', '/api/today', { headers: { Cookie: cookie } })).status, 200);

    const out = await request(port, 'POST', '/api/logout', { headers: { Cookie: cookie, 'X-CSRF-Token': csrf }, body: {} });
    assert.equal(out.status, 200);
    assert.equal((await request(port, 'GET', '/api/today', { headers: { Cookie: cookie } })).status, 401);
  } finally {
    await app.close();
  }
});

test('brute-force login attempts are rate limited', async () => {
  const { app, port } = await startApp();
  try {
    await signUp(port, 'harry');
    const statuses = [];
    for (let i = 0; i < 7; i += 1) {
      const r = await request(port, 'POST', '/api/login', { body: { username: 'harry', password: `guess-number-${i}-xx` } });
      statuses.push(r.status);
      if (r.status === 429) assert.ok(r.headers['retry-after']);
    }
    assert.deepEqual(statuses.slice(0, 5), [401, 401, 401, 401, 401]);
    assert.equal(statuses[5], 429);
    // Even the right password is refused while throttled.
    const locked = await request(port, 'POST', '/api/login', { body: { username: 'harry', password: PASSWORD } });
    assert.equal(locked.status, 429);
  } finally {
    await app.close();
  }
});

test('changing the password signs out other sessions', async () => {
  const { app, port } = await startApp();
  try {
    const s1 = await signUp(port, 'iris');
    const l2 = await request(port, 'POST', '/api/login', { body: { username: 'iris', password: PASSWORD } });
    const s2 = { cookie: l2.headers['set-cookie'][0].split(';')[0], csrf: l2.json.csrfToken };

    const wrong = await request(port, 'POST', '/api/account/password', {
      headers: authed(s1),
      body: { currentPassword: 'not-my-password', newPassword: 'a-brand-new-passphrase' },
    });
    assert.equal(wrong.status, 403);

    const ok = await request(port, 'POST', '/api/account/password', {
      headers: authed(s1),
      body: { currentPassword: PASSWORD, newPassword: 'a-brand-new-passphrase' },
    });
    assert.equal(ok.status, 200);
    assert.equal((await request(port, 'GET', '/api/today', { headers: { Cookie: s1.cookie } })).status, 200);
    assert.equal((await request(port, 'GET', '/api/today', { headers: { Cookie: s2.cookie } })).status, 401);
    const relogin = await request(port, 'POST', '/api/login', { body: { username: 'iris', password: 'a-brand-new-passphrase' } });
    assert.equal(relogin.status, 200);
  } finally {
    await app.close();
  }
});

test('static serving cannot escape the public folder; oversized bodies are refused', async () => {
  const { app, port } = await startApp();
  try {
    for (const p of ['/../server.js', '/%2e%2e/server.js', '/..%2fpackage.json', '/src/app.js', '/data/data.json', '//etc/passwd']) {
      const res = await request(port, 'GET', p);
      assert.ok([400, 404].includes(res.status), `${p} -> ${res.status}`);
      assert.doesNotMatch(res.text, /createServer|"name"/);
    }
    const big = await request(port, 'POST', '/api/login', { rawBody: JSON.stringify({ username: 'a', password: 'x'.repeat(20_000) }) });
    assert.equal(big.status, 413);
    const bad = await request(port, 'POST', '/api/login', { rawBody: '{not json' });
    assert.equal(bad.status, 400);
    const post = await request(port, 'POST', '/', { body: {} });
    assert.equal(post.status, 405);
  } finally {
    await app.close();
  }
});

test('daily rollover: recreates daily tasks, carries one-offs over, records summary and streak', async () => {
  let clock = new Date('2026-12-02T10:00:00Z');
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'daily-done-roll-'));
  const config = { ...loadConfig({}), dataDir, port: 0, silent: true, timeZone: 'UTC' };
  config.limits = { ...config.limits, registerPerHour: 1000 };
  const app = await createApp(config, { now: () => clock });
  const port = await app.listen();
  try {
    const s = await signUp(port, 'jules');
    await request(port, 'POST', '/api/tasks', { headers: authed(s), body: { title: 'Stretch', daily: true } });
    await request(port, 'POST', '/api/tasks', { headers: authed(s), body: { title: 'Pay invoice', daily: false } });

    let today = (await request(port, 'GET', '/api/today', { headers: { Cookie: s.cookie } })).json;
    assert.equal(today.date, '2026-12-02');
    const stretch = today.tasks.find((t) => t.title === 'Stretch');
    await request(port, 'POST', `/api/entries/${stretch.id}/toggle`, { headers: authed(s), body: { done: true } });
    today = (await request(port, 'GET', '/api/today', { headers: { Cookie: s.cookie } })).json;
    assert.equal(today.streak, 1);

    // Midnight passes. The next scheduler tick / request triggers the job.
    clock = new Date('2026-12-03T00:00:30Z');
    const stats = app.runRollover();
    assert.equal(stats.digests, 1);
    assert.equal(stats.carried, 1);
    assert.equal(stats.created, 1);
    assert.equal(app.runRollover(), null, 'job is idempotent within a day');

    today = (await request(port, 'GET', '/api/today', { headers: { Cookie: s.cookie } })).json;
    assert.equal(today.date, '2026-12-03');
    assert.equal(today.tasks.length, 2);
    const stretchAgain = today.tasks.find((t) => t.title === 'Stretch');
    assert.equal(stretchAgain.done, false, 'daily task is fresh each day');
    const invoice = today.tasks.find((t) => t.title === 'Pay invoice');
    assert.equal(invoice.carried, 1, 'unfinished one-off task carried over');
    assert.deepEqual(today.history, [{ date: '2026-12-02', total: 2, done: 1 }]);
    assert.equal(today.streak, 1, 'yesterday was complete for daily tasks; today not yet');

    // Yesterday's entries cannot be edited any more.
    const old = await request(port, 'POST', `/api/entries/${stretch.id}/toggle`, { headers: authed(s), body: { done: false } });
    assert.equal(old.status, 404);

    await app.settled();
    const backupFile = path.join(dataDir, 'backups', 'data-2026-12-03.json');
    assert.ok(fs.existsSync(backupFile), 'backup written');
    assert.equal(fs.statSync(backupFile).mode & 0o777, 0o600, 'backup is owner-only');
    assert.equal(fs.statSync(path.join(dataDir, 'backups')).mode & 0o777, 0o700, 'backup dir is owner-only');
  } finally {
    await app.close();
  }
});

test('domain: time zones, streaks with gaps, retention pruning', () => {
  assert.equal(domain.localDate(new Date('2026-12-02T20:00:00Z'), 'Asia/Kolkata'), '2026-12-03');
  assert.equal(domain.localDate(new Date('2026-12-02T20:00:00Z'), 'UTC'), '2026-12-02');
  assert.equal(domain.addDays('2026-12-31', 1), '2027-01-01');

  const data = { users: { u: { id: 'u' } }, tasks: {}, entries: {}, sessions: {}, digests: {}, meta: { lastRunDate: '2026-01-01' } };
  const mk = (date, dailyTotal, dailyDone) => {
    data.digests[`u:${date}`] = { userId: 'u', date, total: dailyTotal, done: dailyDone, dailyTotal, dailyDone };
  };
  mk('2026-12-01', 2, 2);
  mk('2026-11-30', 2, 2);
  mk('2026-11-28', 2, 2); // gap on the 29th breaks the streak
  assert.equal(domain.streak(data, 'u', '2026-12-02', { total: 2, done: 1 }), 2);
  assert.equal(domain.streak(data, 'u', '2026-12-02', { total: 2, done: 2 }), 3);

  const old = domain.newId();
  data.entries[old] = { id: old, userId: 'u', taskId: 'gone', date: '2026-01-05', done: true, carried: 0 };
  const stats = domain.rollover(data, '2026-12-02', { retentionDays: 90, nowMs: Date.now() });
  assert.equal(stats.pruned, 1);
  assert.equal(data.entries[old], undefined);
});
