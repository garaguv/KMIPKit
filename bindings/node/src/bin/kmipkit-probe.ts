#!/usr/bin/env node
// The command `kmipkit-probe` (docs/probe.md). Ctrl-C or SIGTERM, as many
// times as they come, stop the measuring, and the objects are destroyed
// before it ends with 1.

import { command } from '../probe.ts';

const stop = new AbortController();
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    stop.abort();
  });
}
try {
  process.exitCode = await command(process.argv.slice(2), { signal: stop.signal });
} catch (error) {
  console.error(`kmipkit-probe: ${String(error)}`);
  process.exitCode = 1;
}
