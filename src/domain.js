'use strict';

const crypto = require('node:crypto');

const newId = () => crypto.randomBytes(16).toString('hex');

/** Calendar date (YYYY-MM-DD) of an instant in the given IANA time zone. */
function localDate(date, timeZone) {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).formatToParts(date);
  const get = (type) => parts.find((p) => p.type === type).value;
  return `${get('year')}-${get('month')}-${get('day')}`;
}

function addDays(dateStr, n) {
  const d = new Date(`${dateStr}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + n);
  return d.toISOString().slice(0, 10);
}

function addEntry(data, task, date) {
  const entry = { id: newId(), userId: task.userId, taskId: task.id, date, done: false, doneAt: null, carried: 0 };
  data.entries[entry.id] = entry;
  return entry;
}

function createTask(data, userId, { title, daily }, date, nowMs) {
  const task = { id: newId(), userId, title, daily, createdAt: nowMs };
  data.tasks[task.id] = task;
  addEntry(data, task, date);
  return task;
}

function deleteTask(data, userId, taskId) {
  const task = data.tasks[taskId];
  if (!task || task.userId !== userId) return false;
  delete data.tasks[taskId];
  for (const [id, entry] of Object.entries(data.entries)) {
    if (entry.taskId === taskId) delete data.entries[id];
  }
  return true;
}

function userTasks(data, userId) {
  return Object.values(data.tasks)
    .filter((t) => t.userId === userId)
    .sort((a, b) => a.createdAt - b.createdAt || a.id.localeCompare(b.id));
}

/** The user's list for one day, in stable order. */
function listEntries(data, userId, date) {
  const rows = [];
  for (const entry of Object.values(data.entries)) {
    if (entry.userId !== userId || entry.date !== date) continue;
    const task = data.tasks[entry.taskId];
    if (task) rows.push({ entry, task });
  }
  rows.sort((a, b) => a.task.createdAt - b.task.createdAt || a.entry.id.localeCompare(b.entry.id));
  return rows.map(({ entry, task }) => ({
    id: entry.id,
    title: task.title,
    daily: task.daily,
    done: entry.done,
    carried: entry.carried,
  }));
}

function ensureDailyEntries(data, userId, date) {
  const have = new Set();
  for (const e of Object.values(data.entries)) {
    if (e.userId === userId && e.date === date) have.add(e.taskId);
  }
  let created = 0;
  for (const task of Object.values(data.tasks)) {
    if (task.userId === userId && task.daily && !have.has(task.id)) {
      addEntry(data, task, date);
      created += 1;
    }
  }
  return created;
}

function writeDigest(data, userId, date) {
  const key = `${userId}:${date}`;
  if (data.digests[key]) return false;
  let total = 0;
  let done = 0;
  let dailyTotal = 0;
  let dailyDone = 0;
  for (const e of Object.values(data.entries)) {
    if (e.userId !== userId || e.date !== date) continue;
    total += 1;
    if (e.done) done += 1;
    const task = data.tasks[e.taskId];
    if (task && task.daily) {
      dailyTotal += 1;
      if (e.done) dailyDone += 1;
    }
  }
  if (total === 0) return false;
  data.digests[key] = { userId, date, total, done, dailyTotal, dailyDone };
  return true;
}

/** Consecutive days on which every daily task was completed (today counts once complete). */
function streak(data, userId, today, todayDaily) {
  let count = 0;
  if (todayDaily.total > 0 && todayDaily.done === todayDaily.total) count += 1;
  let day = addDays(today, -1);
  for (let i = 0; i < 3650; i += 1) {
    const d = data.digests[`${userId}:${day}`];
    if (!d || d.dailyTotal === 0 || d.dailyDone !== d.dailyTotal) break;
    count += 1;
    day = addDays(day, -1);
  }
  return count;
}

function recentDigests(data, userId, today, days = 14) {
  const out = [];
  for (let i = 1; i <= days; i += 1) {
    const d = data.digests[`${userId}:${addDays(today, -i)}`];
    if (d) out.push({ date: d.date, total: d.total, done: d.done });
  }
  return out;
}

/**
 * THE DAILY JOB. Idempotent: safe to call any number of times per day.
 * 1. Summarises the previous day for every user (totals + streak data).
 * 2. Carries unfinished one-off tasks over to today.
 * 3. Creates today's entries for every daily task.
 * 4. Purges expired sessions and data older than the retention window.
 * Returns stats, or null if today's run already happened.
 */
function rollover(data, today, { retentionDays = 90, nowMs = Date.now() } = {}) {
  const previous = data.meta.lastRunDate;
  if (previous === today) return null;

  const stats = { date: today, previous, users: 0, digests: 0, carried: 0, created: 0, expiredSessions: 0, pruned: 0 };

  for (const user of Object.values(data.users)) {
    stats.users += 1;
    if (previous && previous < today && writeDigest(data, user.id, previous)) stats.digests += 1;

    for (const entry of Object.values(data.entries)) {
      if (entry.userId !== user.id || entry.done || entry.date >= today) continue;
      const task = data.tasks[entry.taskId];
      if (task && !task.daily) {
        entry.date = today;
        entry.carried += 1;
        stats.carried += 1;
      }
    }
    stats.created += ensureDailyEntries(data, user.id, today);
  }

  for (const [key, session] of Object.entries(data.sessions)) {
    if (session.expires <= nowMs) {
      delete data.sessions[key];
      stats.expiredSessions += 1;
    }
  }

  const cutoff = addDays(today, -retentionDays);
  for (const [id, entry] of Object.entries(data.entries)) {
    if (entry.date < cutoff) {
      delete data.entries[id];
      stats.pruned += 1;
    }
  }
  for (const [key, digest] of Object.entries(data.digests)) {
    if (digest.date < cutoff) delete data.digests[key];
  }

  data.meta.lastRunDate = today;
  return stats;
}

module.exports = {
  newId,
  localDate,
  addDays,
  createTask,
  deleteTask,
  userTasks,
  listEntries,
  ensureDailyEntries,
  streak,
  recentDigests,
  rollover,
};
