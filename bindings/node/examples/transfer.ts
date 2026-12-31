// Move a key of one KMIP server to another, wrapped on the way: first a
// rehearsal, which writes nothing, and then the transfer, with its report and
// the table of old and new identifiers. From 1.3.0 on.
//
// The source is the server of every example. The target is named by
// KMIP_TARGET_HOST, KMIP_TARGET_PORT, KMIP_TARGET_CA, KMIP_TARGET_CERT and
// KMIP_TARGET_KEY; what is not set is as in the source. KMIP_WRAPPING_KEY and
// KMIP_TARGET_WRAPPING_KEY are the same AES key, by its identifier in each
// server: docs/transfer.md says how to put it in both.
//
//     node transfer.ts

import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { Options } from 'kmipkit';
import { Client, CryptographicUsageMask, transfer } from 'kmipkit';

import { createAesKey, options, retire, run, uniqueName, variable } from './_common.ts';

function newServer(): Options {
  const settings = options();
  settings.host = variable('KMIP_TARGET_HOST') ?? settings.host;
  settings.port = Number(variable('KMIP_TARGET_PORT') ?? settings.port);
  settings.caFile = variable('KMIP_TARGET_CA') ?? settings.caFile;
  if (variable('KMIP_TARGET_CERT') !== undefined) {
    settings.certificateFile = variable('KMIP_TARGET_CERT');
    settings.keyFile = variable('KMIP_TARGET_KEY');
  }
  settings.profile = undefined; // The one of the environment is of the source.
  return settings;
}

const inSource = variable('KMIP_WRAPPING_KEY');
const inTarget = variable('KMIP_TARGET_WRAPPING_KEY');
if (inSource === undefined || inTarget === undefined) {
  console.error(
    'KMIP_WRAPPING_KEY and KMIP_TARGET_WRAPPING_KEY are not set: the key both servers have',
  );
  process.exit(1);
}
const wrappingKey = { source: inSource, target: inTarget };

await run(async (source) => {
  // A key to move; yours are there already.
  const usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
  const key = await createAesKey(source, uniqueName('transfer'), usage);
  const folder = await mkdtemp(join(tmpdir(), 'kmipkit-transfer-'));
  try {
    const target = await Client.connect(newServer());
    try {
      const journal = join(folder, 'old-kms.journal'); // Yours: a place that stays.
      // `everything: true` in place of `only` moves all the client can see.
      const what = { wrappingKey, only: [String(key)] };
      const rehearsal = await transfer.run(source, target, 'old-kms', journal, {
        ...what,
        dryRun: true,
      });
      console.log(rehearsal.text);

      const report = await transfer.run(source, target, 'old-kms', journal, what);
      console.log(report.text); // report.json has all of it, for a program.
      console.log(report.csv);

      for (const moved of report.objects) {
        // Only what this run made: with no way, it was there already.
        if (moved.way !== null) await retire(target, moved.targetId ?? undefined);
      }
    } finally {
      await target.close();
    }
  } finally {
    await rm(folder, { recursive: true });
    await retire(source, key);
  }
});
