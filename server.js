'use strict';

const path = require('node:path');
const { loadDotEnv, loadConfig } = require('./src/config');

loadDotEnv(path.join(__dirname, '.env'));
const config = loadConfig();

const { createApp } = require('./src/app');

process.on('unhandledRejection', (err) => {
  console.error('Unhandled rejection:', err && err.message ? err.message : err);
  process.exit(1);
});

(async () => {
  if (config.production && !config.cookieSecure) {
    console.warn('WARNING: NODE_ENV=production but COOKIE_SECURE is off. Serve over HTTPS and enable it.');
  }

  const app = await createApp(config);
  const port = await app.listen();
  console.log(`Daily Done listening on http://${config.host}:${port} (time zone: ${config.timeZone})`);

  let stopping = false;
  const shutdown = async (signal) => {
    if (stopping) return;
    stopping = true;
    console.log(`${signal} received, shutting down...`);
    try {
      await app.close();
    } finally {
      process.exit(0);
    }
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
})().catch((err) => {
  console.error('Failed to start:', err.message);
  process.exit(1);
});
