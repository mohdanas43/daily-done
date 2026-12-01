'use strict';

/**
 * Tiny structured logger (JSON lines on stdout).
 * Never pass passwords, tokens, cookies or request bodies to it.
 */
function createLogger(silent) {
  if (silent) return () => {};
  return (event, fields = {}) => {
    process.stdout.write(JSON.stringify({ t: new Date().toISOString(), event, ...fields }) + '\n');
  };
}

module.exports = { createLogger };
