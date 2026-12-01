'use strict';

const { HttpError } = require('./errors');

// Control characters, zero-width characters and bidi overrides (used for display spoofing).
const BAD_CHARS = new RegExp('[\\u0000-\\u001f\\u007f-\\u009f\\u200b-\\u200f\\u2028-\\u202e\\u2066-\\u2069\\ufeff]');
const USERNAME_RE = /^[A-Za-z0-9_.-]{3,32}$/;
const ID_RE = /^[a-f0-9]{32}$/;

const COMMON_PASSWORDS = new Set([
  '1234567890', '0123456789', '9876543210', '0000000000', '1111111111',
  'password123', 'password1234', 'passwordpassword', 'qwertyuiop', 'qwerty12345',
  '1q2w3e4r5t', 'iloveyou123', 'abcdefghij', 'admin12345', 'welcome123',
  'letmein1234', 'changeme123', 'qazwsxedcrfv', 'password12345', 'internet123',
]);

function asString(value, label) {
  if (typeof value !== 'string') throw new HttpError(400, `${label} must be text`);
  return value;
}

function username(value) {
  const name = asString(value, 'Username').trim();
  if (!USERNAME_RE.test(name)) {
    throw new HttpError(400, 'Username must be 3-32 characters: letters, numbers, dot, dash or underscore');
  }
  return name;
}

function password(value, name) {
  const pw = asString(value, 'Password');
  if (pw.length < 10 || pw.length > 128) {
    throw new HttpError(400, 'Password must be 10-128 characters');
  }
  const lower = pw.toLowerCase();
  if (COMMON_PASSWORDS.has(lower) || (name && lower === String(name).toLowerCase())) {
    throw new HttpError(400, 'That password is too easy to guess');
  }
  if (new Set(pw).size < 5) {
    throw new HttpError(400, 'Password needs more variety');
  }
  return pw;
}

/** Login-time check: only enforce type and sane length so we never leak the policy via errors. */
function loginSecret(value) {
  const pw = asString(value, 'Password');
  if (pw.length === 0 || pw.length > 128) throw new HttpError(401, 'Invalid username or password');
  return pw;
}

function title(value) {
  const t = asString(value, 'Title').normalize('NFC').trim().replace(/\s+/g, ' ');
  const length = [...t].length;
  if (length < 1 || length > 100) throw new HttpError(400, 'Title must be 1-100 characters');
  if (BAD_CHARS.test(t)) throw new HttpError(400, 'Title contains unsupported characters');
  return t;
}

function bool(value, label) {
  if (typeof value !== 'boolean') throw new HttpError(400, `${label} must be true or false`);
  return value;
}

function isId(value) {
  return typeof value === 'string' && ID_RE.test(value);
}

module.exports = { username, password, loginSecret, title, bool, isId, ID_RE };
