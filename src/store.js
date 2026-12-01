'use strict';

const fsp = require('node:fs/promises');
const path = require('node:path');

const EMPTY = () => ({
  version: 1,
  users: {},
  tasks: {},
  entries: {},
  sessions: {},
  digests: {},
  meta: { lastRunDate: null },
});

const BACKUP_RE = /^data-\d{4}-\d{2}-\d{2}\.json$/;

/**
 * A tiny JSON-file store: whole dataset in memory, written atomically
 * (temp file + fsync + rename) with owner-only permissions.
 * Fine for a small single-process site; swap for a real database to scale out.
 */
class Store {
  constructor(dir) {
    this.dir = dir;
    this.file = path.join(dir, 'data.json');
    this.backupDir = path.join(dir, 'backups');
    this.data = EMPTY();
    this.queue = Promise.resolve();
    this.pending = false;
    this.onError = (err) => console.error('Store write failed:', err.message);
  }

  async load() {
    await fsp.mkdir(this.dir, { recursive: true, mode: 0o700 });
    let text;
    try {
      text = await fsp.readFile(this.file, 'utf8');
    } catch (err) {
      if (err.code === 'ENOENT') return;
      throw err;
    }
    try {
      this.data = { ...EMPTY(), ...JSON.parse(text) };
    } catch {
      // Refuse to start rather than silently overwrite a damaged file.
      throw new Error(`${this.file} is not valid JSON. Restore it from backups/ or remove it.`);
    }
  }

  /** Schedule a write. Multiple calls in the same tick are coalesced into one write. */
  save() {
    if (this.pending) return;
    this.pending = true;
    this.queue = this.queue
      .then(async () => {
        this.pending = false;
        await this.#write();
      })
      .catch((err) => this.onError(err));
  }

  flush() {
    return this.queue;
  }

  async #write() {
    const tmp = `${this.file}.${process.pid}.tmp`;
    const handle = await fsp.open(tmp, 'w', 0o600);
    try {
      await handle.writeFile(JSON.stringify(this.data));
      await handle.sync();
    } finally {
      await handle.close();
    }
    await fsp.rename(tmp, this.file);
  }

  async backup(dateStr, keep) {
    await this.flush();
    await fsp.mkdir(this.backupDir, { recursive: true, mode: 0o700 });
    const target = path.join(this.backupDir, `data-${dateStr}.json`);
    try {
      await fsp.copyFile(this.file, target);
      await fsp.chmod(target, 0o600);
    } catch (err) {
      if (err.code === 'ENOENT') return; // nothing written yet
      throw err;
    }
    const names = (await fsp.readdir(this.backupDir)).filter((n) => BACKUP_RE.test(n)).sort();
    for (const name of names.slice(0, Math.max(0, names.length - keep))) {
      await fsp.unlink(path.join(this.backupDir, name));
    }
  }
}

module.exports = { Store };
