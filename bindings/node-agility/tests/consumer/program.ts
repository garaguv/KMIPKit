// A program that uses both packages as they are published, compiled as the compiler does unless told
// otherwise: it reads every declaration it is given (`npm run check:package`, after the builds).

import * as agility from 'kmipkit-agility';
import * as kmipkit from 'kmipkit';
import * as constants from 'kmipkit/constants';
import * as internal from 'kmipkit/internal';
import * as operations from 'kmipkit/operations';
import * as probe from 'kmipkit/probe';
import * as telemetry from 'kmipkit/telemetry';
import * as vendors from 'kmipkit/vendors';

export async function program(options: kmipkit.Options): Promise<string> {
  await using store = new agility.Store(agility.Source.folder('policies'));
  const guard: agility.Guard = await store.guard(agility.Mode.ENFORCE);
  await using client = await kmipkit.Client.connect({ ...options, requestHook: guard.hook });
  return String((await client.createAesKey(256, kmipkit.KeyPurpose.ENCRYPT)).uniqueIdentifier);
}

export { constants, internal, operations, probe, telemetry, vendors };
