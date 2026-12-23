// Measure what a server needs beyond the standard, from a program's own code:
// what the probe found for each setting, the profile it wrote and what became of
// the objects it made. The command `kmipkit-probe`, which the package brings, is
// the same as a program.
//
//     KMIP_HTTPS_PORT=9998 node probe.ts
//
// The server is the one KMIP_HOST, KMIP_PORT... name, and the same over HTTPS at
// KMIP_HTTPS_PORT (9998 if not set). KMIP_PROBE_VENDOR names the vendor tables
// of the product (cosmian), KMIP_PROBE_READ_ONLY makes it send nothing that
// creates an object. KMIP_PROBE_PRODUCT, KMIP_PROBE_PRODUCT_VERSION and
// KMIP_PROBE_PRODUCT_VENDOR say what a server does not say of itself: without
// them such a run fails. It writes profile.yaml and report.md here, and while it
// runs the ledger kmipkit-probe.ledger, which it removes when nothing is left; if
// the program is killed, `cleanup` reads it.

import { rm, writeFile } from 'node:fs/promises';

import { ProbeExit, ProbeOutcome, ProbeRemains, ProbeVerdict, versionName } from 'kmipkit';
import type { ProbeResult } from 'kmipkit/probe';
import { run } from 'kmipkit/probe';

import { main, options, variable } from './_common.ts';

const LEDGER = 'kmipkit-probe.ledger';

/** What the server needs, and what became of the objects. */
function show(result: ProbeResult): void {
  console.log(`${result.serverName ?? 'a server without a name'} ${result.serverVersion ?? ''}`);
  for (const { setting, outcome, value } of result.findings) {
    if (outcome === ProbeOutcome.NEEDS) console.log(`  ${setting}: ${value ?? ''}`);
  }
  for (const { verdict, subject, version, text } of result.observations) {
    if (verdict === ProbeVerdict.DEVIATES) {
      console.log(`  departs from KMIP: ${subject} (KMIP ${versionName(version)}): ${text}`);
    }
  }
  for (const { name, remains, remainsText } of result.objects) {
    if (remains === ProbeRemains.LEFT) {
      console.log(`  made ${name}: IT MAY STILL BE USABLE: ${remainsText}`);
    } else console.log(`  made ${name} and destroyed it`);
  }
  for (const problem of result.problems) console.error(`problem: ${problem}`);
}

await main(async () => {
  // Where the server is and who the client is, as for a Client. The ports are
  // the probe's own: it uses both, and it tries every setting itself.
  const { port, profile: _, trace: __, ...connection } = options();
  const readOnly = variable('KMIP_PROBE_READ_ONLY') !== undefined;
  // Ctrl-C stops the run, which destroys what it had made first.
  const stop = new AbortController();
  process.once('SIGINT', () => {
    stop.abort();
  });
  const result = await run({
    connection,
    tlsPort: port,
    httpsPort: Number(variable('KMIP_HTTPS_PORT') ?? 0),
    vendor: variable('KMIP_PROBE_VENDOR'),
    product: variable('KMIP_PROBE_PRODUCT'),
    productVersion: variable('KMIP_PROBE_PRODUCT_VERSION'),
    productVendor: variable('KMIP_PROBE_PRODUCT_VENDOR'),
    readOnly,
    ledger: LEDGER,
    signal: stop.signal,
  });
  show(result);
  // The profile and the report are texts: the library writes neither. A program
  // can load the first with Profile.loadText.
  if (result.profile !== null) {
    await writeFile('profile.yaml', result.profile);
    console.log('wrote profile.yaml');
  }
  await writeFile('report.md', result.report);
  console.log('wrote report.md');
  // A run that only reads writes no ledger: one that is there is of an earlier
  // run, and says what that one left on the server.
  if (result.exit !== ProbeExit.FAILED && !readOnly) await rm(LEDGER, { force: true });
  process.exitCode = result.exit;
});
