# Daily Done

A small, private website for daily tasks. Sign up, add **daily** tasks (they come back every day) and **one-off** tasks (they carry over until done), tick things off, and watch your streak grow.

**Zero dependencies.** It only needs Node.js 20 or newer. Nothing to `npm install`.

## The daily job

A built-in scheduler checks every 30 seconds whether the calendar day has changed (in the time zone you configure). At the first check after midnight, and also once at startup to catch up after downtime, it runs the **rollover**:

1. Summarises yesterday for every user (done/total, used for history and streaks).
2. Carries unfinished one-off tasks over to today.
3. Creates today's list from every daily task.
4. Deletes expired sessions and data older than `RETENTION_DAYS`.
5. Writes a backup of the data file to `data/backups/` and keeps the last `BACKUPS_TO_KEEP`.

The job is idempotent: running it twice in one day does nothing the second time, so restarts and clock hiccups cannot duplicate or skip a day. The API also triggers it as a safety net if the timer was ever late.

## Quick start

```bash
cd daily-done
cp .env.example .env        # optional; edit APP_TZ to your time zone
npm start                   # or: node server.js
```

Open <http://127.0.0.1:3000>, create an account, and add a task.

```bash
npm test                    # 13 automated tests (security + the daily job)
```

## Configuration

Set in `.env` or as real environment variables (see `.env.example`).

| Variable | Default | Purpose |
|---|---|---|
| `HOST` | `127.0.0.1` | Interface to bind. Loopback is safe by default. |
| `PORT` | `3000` | Port. |
| `APP_TZ` | machine zone | IANA zone in which "midnight" is evaluated. |
| `NODE_ENV` | - | `production` enables HSTS, secure cookies, `upgrade-insecure-requests`. |
| `COOKIE_SECURE` | `true` in production | Adds `Secure` and uses the `__Host-` cookie prefix. |
| `TRUST_PROXY` | `false` | Trust `X-Forwarded-For` from your own reverse proxy. |
| `ALLOWED_HOSTS` | any | Optional allow-list of `Host` headers. |
| `ALLOW_REGISTRATION` | `true` | Set `false` to close sign-ups. |
| `MAX_USERS` | `50` | Cap on accounts. |
| `DATA_DIR` | `./data` | Where `data.json` and `backups/` live. |
| `RETENTION_DAYS` | `90` | History kept. |
| `BACKUPS_TO_KEEP` | `7` | Daily backups kept. |
| `SESSION_DAYS` | `7` | Session lifetime. |

## Security design

| Threat | Defence |
|---|---|
| Stolen database | Passwords hashed with **scrypt** (N=32768, r=8, per-user random salt). Session tokens are stored only as SHA-256 hashes. Data files are `0600` in a `0700` directory. |
| Password guessing | Rate limits per IP+username (5 per 15 min), per IP (30 per 15 min) and per IP overall. Constant-work login (a dummy hash is checked for unknown users) and identical error messages, so usernames cannot be enumerated by login. Common and too-short passwords rejected (10-128 characters). |
| Session theft | Random 256-bit tokens, `HttpOnly`, `SameSite=Strict`, `Secure` + `__Host-` prefix in production, new session on every login, max 5 per user, 7-day expiry, all other sessions revoked on password change. |
| CSRF | `SameSite=Strict` cookies **plus** a per-session CSRF token on every state-changing request **plus** `Origin` / `Sec-Fetch-Site` checks **plus** JSON-only bodies. |
| XSS | Strict Content-Security-Policy (`script-src 'self'`, no inline scripts or styles), and the UI writes user text with `textContent` only. |
| Clickjacking and sniffing | `frame-ancestors 'none'`, `X-Frame-Options`, `nosniff`, `Referrer-Policy: no-referrer`, COOP/CORP, restrictive `Permissions-Policy`. |
| Access to other people's data | Every record is checked against the signed-in user. "Not yours" and "does not exist" return the same 404. IDs are random 128-bit values. |
| Injection and parsing abuse | No SQL and no shell. Strict type, length and character validation (control and bidi characters rejected). 10 KB body cap, header size limit, request timeouts against slow-loris. |
| Path traversal | Only five known files are served, from memory, by exact route match. |
| Data loss and corruption | Atomic writes (temp file + fsync + rename). The server refuses to start on a corrupt file instead of overwriting it. Daily backups. |
| Leaky logs | Logs never contain passwords, tokens, cookies, usernames or request bodies. |
| Dependency risk | None: no third-party packages, so no supply-chain exposure. |

## Deploying with HTTPS (required for real use)

Passwords and cookies must never travel over plain HTTP on the internet. Put a TLS-terminating reverse proxy in front. The proxy must keep the original `Host` header.

**Caddy** (automatic certificates):

```
todo.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

**nginx** (inside your TLS `server` block):

```
location / {
    proxy_pass http://127.0.0.1:3000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

Then set in `.env`:

```
NODE_ENV=production
TRUST_PROXY=true
ALLOWED_HOSTS=todo.example.com
APP_TZ=Your/Zone
```

**Docker:** see the comments at the bottom of `Dockerfile`. The container runs as a non-root user with data on a volume.

**Keep it running:** use a process manager, for example a systemd service with `Restart=always`, `User=` set to an unprivileged account, `NoNewPrivileges=true` and `ProtectSystem=strict` (with `ReadWritePaths=` for the data directory), or the Docker `--restart unless-stopped` flag.

After you and your people have signed up, set `ALLOW_REGISTRATION=false`.

## Backup and restore

- Live data: `data/data.json`. Daily copies: `data/backups/data-YYYY-MM-DD.json`.
- To restore: stop the server, copy a backup over `data/data.json`, start the server.
- Copy backups off the machine regularly. A backup on the same disk is not protection from losing the disk. Backups contain password hashes, so keep them private.

## Project layout

```
server.js            entry point (loads .env, starts the app, graceful shutdown)
src/app.js           HTTP server, routes, sessions, CSRF, rate limiting
src/domain.js        tasks, entries, streaks and the daily rollover job
src/scheduler.js     timer that triggers the daily job
src/security.js      scrypt, tokens, rate limiter, headers, origin checks
src/validate.js      input validation
src/store.js         atomic JSON persistence + backups
src/config.js        environment configuration
public/              the web UI (HTML, CSS, JS; no inline code)
test/app.test.js     automated tests
```

## Honest limits

- It is a **single-process** app with a JSON file store, built for a personal or small-team site (tens of users), not for large scale. Move to a real database before running multiple instances.
- There is **no email, password reset or 2FA.** If someone forgets their password, an admin must edit the data file; to add 2FA, extend `login()` in `src/app.js`.
- Rate-limit counters live in memory and reset on restart.
- This code was tested with automated tests and a live server run, but no software is guaranteed free of vulnerabilities. Keep Node.js updated, keep HTTPS on, and review before exposing it to the open internet.
