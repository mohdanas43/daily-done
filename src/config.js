'use strict';

const fs = require('node:fs');
const path = require('node:path');

/** Minimal .env loader (KEY=VALUE lines). Never overrides real environment variables. */
function loadDotEnv(file) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch {
    return;
  }
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq < 1) continue;
    const key = line.slice(0, eq).trim();
    let value = line.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    if (!/^[A-Z][A-Z0-9_]*$/.test(key)) continue;
    if (process.env[key] === undefined) process.env[key] = value;
  }
}

const toBool = (value, fallback) => {
  if (value === undefined || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(value).toLowerCase());
};

const toInt = (value, fallback, min, max) => {
  const n = Number.parseInt(value, 10);
  if (!Number.isInteger(n)) return fallback;
  return Math.min(max, Math.max(min, n));
};

function validTimeZone(tz) {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

function loadConfig(env = process.env) {
  const production = env.NODE_ENV === 'production';
  // "Midnight" is evaluated in this zone. Defaults to the machine's own zone (often UTC on servers).
  const systemZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const timeZone =
    env.APP_TZ && validTimeZone(env.APP_TZ) ? env.APP_TZ : validTimeZone(systemZone) ? systemZone : 'UTC';

  return {
    production,
    // Bind to loopback by default. Set HOST=0.0.0.0 only behind a firewall / reverse proxy.
    host: env.HOST || '127.0.0.1',
    port: toInt(env.PORT, 3000, 0, 65535),
    dataDir: path.resolve(env.DATA_DIR || path.join(__dirname, '..', 'data')),
    timeZone,
    cookieSecure: toBool(env.COOKIE_SECURE, production),
    trustProxy: toBool(env.TRUST_PROXY, false),
    allowRegistration: toBool(env.ALLOW_REGISTRATION, true),
    maxUsers: toInt(env.MAX_USERS, 50, 1, 100000),
    retentionDays: toInt(env.RETENTION_DAYS, 90, 7, 3650),
    backupsToKeep: toInt(env.BACKUPS_TO_KEEP, 7, 1, 365),
    sessionDays: toInt(env.SESSION_DAYS, 7, 1, 90),
    allowedHosts: (env.ALLOWED_HOSTS || '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
    silent: toBool(env.LOG_SILENT, false),
    limits: {
      globalPerMinute: 600, // all requests, per IP
      loginPerAccount: 5, // per IP + username, per 15 minutes
      loginPerIp: 30, // per IP, per 15 minutes
      registerPerHour: 5, // per IP
      passwordChange: 5, // per user, per 15 minutes
    },
  };
}

module.exports = { loadDotEnv, loadConfig };
