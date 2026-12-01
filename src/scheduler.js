'use strict';

/**
 * Runs `tick` once immediately (catch-up after downtime) and then every `intervalMs`.
 * The tick itself decides whether the daily job is due, so a restart or a missed
 * midnight never skips a day.
 */
function startScheduler({ tick, intervalMs = 30_000, onError = console.error }) {
  const run = () => {
    try {
      tick();
    } catch (err) {
      onError(err);
    }
  };
  run();
  const timer = setInterval(run, intervalMs);
  timer.unref();
  return { stop: () => clearInterval(timer) };
}

module.exports = { startScheduler };
