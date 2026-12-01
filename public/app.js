'use strict';

// All user-provided text is inserted with textContent (never innerHTML), so stored
// content cannot inject markup or script.
(() => {
  const $ = (id) => document.getElementById(id);
  const VIEWS = ['view-auth', 'view-app', 'view-settings'];
  const state = { csrf: null, username: null, mode: 'login', date: null };

  // ------------------------------------------------------------------ helpers
  async function api(method, path, body) {
    const headers = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (state.csrf && method !== 'GET') headers['X-CSRF-Token'] = state.csrf;

    const res = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'same-origin',
      cache: 'no-store',
    });
    let data = null;
    try {
      data = await res.json();
    } catch {
      /* non-JSON response */
    }
    if (!res.ok) {
      const err = new Error((data && data.error) || `Something went wrong (${res.status})`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function show(viewId) {
    for (const id of VIEWS) $(id).hidden = id !== viewId;
    $('nav').hidden = viewId === 'view-auth';
  }

  function message(el, text, kind) {
    el.textContent = text || '';
    el.hidden = !text;
    el.classList.toggle('error', kind === 'error');
    el.classList.toggle('ok', kind === 'ok');
  }

  function prettyDate(dateStr) {
    const d = new Date(`${dateStr}T12:00:00`);
    return d.toLocaleDateString(undefined, { weekday: 'long', month: 'long', day: 'numeric' });
  }

  function shortDate(dateStr) {
    const d = new Date(`${dateStr}T12:00:00`);
    return d.toLocaleDateString(undefined, { weekday: 'short', month: 'short', day: 'numeric' });
  }

  function signedOut() {
    state.csrf = null;
    state.username = null;
    state.date = null;
    $('auth-password').value = '';
    setMode('login');
    show('view-auth');
  }

  async function guarded(fn, errorEl) {
    try {
      return await fn();
    } catch (err) {
      if (err.status === 401) {
        signedOut();
        return undefined;
      }
      message(errorEl, err.message, 'error');
      return undefined;
    }
  }

  // --------------------------------------------------------------------- auth
  function setMode(mode) {
    state.mode = mode;
    const register = mode === 'register';
    $('auth-title').textContent = register ? 'Create your account' : 'Welcome back';
    $('auth-hint').textContent = register
      ? 'Choose a username and a password of at least 10 characters.'
      : "Sign in to see today's list.";
    $('auth-submit').textContent = register ? 'Create account' : 'Sign in';
    $('auth-switch-text').textContent = register ? 'Already have an account?' : 'New here?';
    $('auth-switch').textContent = register ? 'Sign in' : 'Create an account';
    $('auth-password').autocomplete = register ? 'new-password' : 'current-password';
    message($('auth-error'), '');
  }

  async function submitAuth(event) {
    event.preventDefault();
    const button = $('auth-submit');
    button.disabled = true;
    message($('auth-error'), '');
    try {
      const path = state.mode === 'register' ? '/api/register' : '/api/login';
      const data = await api('POST', path, {
        username: $('auth-username').value,
        password: $('auth-password').value,
      });
      state.csrf = data.csrfToken;
      state.username = data.username;
      $('auth-password').value = '';
      await loadToday();
    } catch (err) {
      message($('auth-error'), err.message, 'error');
    } finally {
      button.disabled = false;
    }
  }

  async function logout() {
    try {
      await api('POST', '/api/logout', {});
    } catch {
      /* already signed out */
    }
    signedOut();
  }

  // -------------------------------------------------------------------- today
  function badge(text) {
    const el = document.createElement('span');
    el.className = 'badge';
    el.textContent = text;
    return el;
  }

  function renderTasks(tasks) {
    const list = $('task-list');
    list.replaceChildren();
    $('empty').hidden = tasks.length > 0;

    for (const task of tasks) {
      const li = document.createElement('li');
      li.className = task.done ? 'task done' : 'task';

      const label = document.createElement('label');
      const box = document.createElement('input');
      box.type = 'checkbox';
      box.checked = task.done;
      box.addEventListener('change', () => toggle(task.id, box));
      const title = document.createElement('span');
      title.className = 'title';
      title.textContent = task.title;
      label.append(box, title);
      li.append(label);

      if (task.daily) li.append(badge('Daily'));
      else if (task.carried > 0) li.append(badge(`Carried over x${task.carried}`));

      list.append(li);
    }
  }

  function renderHistory(history) {
    const list = $('history');
    list.replaceChildren();
    $('history-empty').hidden = history.length > 0;
    for (const day of history) {
      const li = document.createElement('li');
      const when = document.createElement('span');
      when.textContent = shortDate(day.date);
      const bar = document.createElement('progress');
      bar.max = Math.max(day.total, 1);
      bar.value = day.done;
      bar.setAttribute('aria-label', `${day.done} of ${day.total} done`);
      const score = document.createElement('span');
      score.className = 'score';
      score.textContent = `${day.done}/${day.total}`;
      li.append(when, bar, score);
      list.append(li);
    }
  }

  async function loadToday() {
    const data = await guarded(() => api('GET', '/api/today'), $('app-error'));
    if (!data) return;
    state.date = data.date;
    $('whoami').textContent = state.username || '';
    $('today-date').textContent = prettyDate(data.date);

    const { total, done } = data.summary;
    $('today-headline').textContent =
      total === 0 ? 'A fresh day' : done === total ? 'All done. Nice work!' : `${done} of ${total} done`;
    const bar = $('today-progress');
    bar.max = Math.max(total, 1);
    bar.value = done;

    $('today-streak').textContent =
      data.streak > 0
        ? `Streak: ${data.streak} ${data.streak === 1 ? 'day' : 'days'} of finishing every daily task.`
        : 'Finish all your daily tasks to start a streak.';
    $('rollover-note').textContent = `A new day starts at midnight (${data.timeZone}). Daily tasks reappear automatically; unfinished one-off tasks carry over.`;

    renderTasks(data.tasks);
    renderHistory(data.history);
    message($('app-error'), '');
    show('view-app');
  }

  async function toggle(entryId, box) {
    const wanted = box.checked;
    box.disabled = true;
    try {
      await api('POST', `/api/entries/${entryId}/toggle`, { done: wanted });
      await loadToday();
    } catch (err) {
      box.checked = !wanted;
      box.disabled = false;
      if (err.status === 401) signedOut();
      else message($('app-error'), err.message, 'error');
    }
  }

  async function addTask(event) {
    event.preventDefault();
    const input = $('add-title');
    const title = input.value.trim();
    if (!title) return;
    message($('app-error'), '');
    const ok = await guarded(async () => {
      await api('POST', '/api/tasks', { title, daily: $('add-daily').checked });
      return true;
    }, $('app-error'));
    if (ok) {
      input.value = '';
      await loadToday();
      input.focus();
    }
  }

  // ----------------------------------------------------------------- settings
  async function loadSettings() {
    message($('pw-msg'), '');
    const data = await guarded(() => api('GET', '/api/tasks'), $('pw-msg'));
    if (!data) return;
    const list = $('manage-list');
    list.replaceChildren();
    $('manage-empty').hidden = data.tasks.length > 0;
    for (const task of data.tasks) {
      const li = document.createElement('li');
      li.className = 'task';
      const label = document.createElement('span');
      label.className = 'title';
      label.textContent = task.title;
      const kind = badge(task.daily ? 'Daily' : 'One-off');
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'btn ghost danger';
      remove.textContent = 'Remove';
      remove.setAttribute('aria-label', `Remove ${task.title}`);
      remove.addEventListener('click', () => removeTask(task));
      li.append(label, kind, remove);
      list.append(li);
    }
    show('view-settings');
  }

  async function removeTask(task) {
    const what = task.daily ? 'This daily task will stop appearing.' : 'This task will be deleted.';
    if (!window.confirm(`Remove "${task.title}"? ${what}`)) return;
    await guarded(() => api('DELETE', `/api/tasks/${task.id}`), $('pw-msg'));
    await loadSettings();
  }

  async function changePassword(event) {
    event.preventDefault();
    message($('pw-msg'), '');
    const result = await guarded(async () => {
      await api('POST', '/api/account/password', {
        currentPassword: $('pw-current').value,
        newPassword: $('pw-new').value,
      });
      return true;
    }, $('pw-msg'));
    if (result) {
      $('pw-current').value = '';
      $('pw-new').value = '';
      message($('pw-msg'), 'Password updated. Other devices were signed out.', 'ok');
    }
  }

  // --------------------------------------------------------------------- init
  function bind() {
    $('auth-form').addEventListener('submit', submitAuth);
    $('auth-switch').addEventListener('click', () => setMode(state.mode === 'login' ? 'register' : 'login'));
    $('btn-logout').addEventListener('click', logout);
    $('btn-settings').addEventListener('click', loadSettings);
    $('btn-back').addEventListener('click', loadToday);
    $('add-form').addEventListener('submit', addTask);
    $('pw-form').addEventListener('submit', changePassword);

    // Keep the page fresh if it stays open across midnight.
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && state.csrf && !$('view-app').hidden) loadToday();
    });
    setInterval(() => {
      if (!document.hidden && state.csrf && !$('view-app').hidden) loadToday();
    }, 5 * 60 * 1000);
  }

  async function init() {
    bind();
    try {
      const session = await api('GET', '/api/session');
      if (session.authenticated) {
        state.csrf = session.csrfToken;
        state.username = session.username;
        await loadToday();
        return;
      }
    } catch {
      /* fall through to the sign-in screen */
    }
    setMode('login');
    show('view-auth');
  }

  init();
})();
