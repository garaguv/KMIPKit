// Talk to two servers that need different things, with the same code.
//
// Each server gets its own options; one of them a server profile, the settings
// the library keeps for a product at a version (masks written as numbers,
// enumeration values in hexadecimal... for Cosmian KMS 5.30.0). The code that
// uses them never asks which server it talks to. One request then says
// something of its own, before what its connection says. Each server is also
// asked which product it is, and which profile there is for it: only a
// suggestion, which the program prints.
//
//     KMIP_PROFILE_PORT=9998 KMIP_PROFILE_HTTPS=1 KMIP_PROFILE="Cosmian KMS 5.30.0" \
//         node profiles.ts
//
// The first server is the one KMIP_HOST, KMIP_PORT... name, taken as one that
// follows KMIP. The second is on the same host, at KMIP_PROFILE_PORT (the same
// port if not set; with KMIP_PROFILE_HTTPS set, in HTTPS and JSON), with the
// profile KMIP_PROFILE names: the product and its version (Cosmian KMS 5.30.0
// if not set). KMIP_PROFILE_FILE is a profile to load first
// (docs/profiles/format.md), which KMIP_PROFILE can then name.

import type { Options } from 'kmipkit';
import {
  Client,
  CryptographicUsageMask,
  Encoding,
  KeyFormatType,
  Profile,
  UnreadableAttributes,
} from 'kmipkit';

import { createAesKey, main, options, retire, uniqueName, variable } from './_common.ts';

/** Each server, by what the program calls it, with its options. */
function servers(): Map<string, Options> {
  // A profile the library does not have, from a file: loaded first, so that
  // KMIP_PROFILE can name it.
  const file = variable('KMIP_PROFILE_FILE');
  if (file !== undefined) Profile.load(file);
  // KMIP_PROFILE is the second server's here: the first has none.
  const standard: Options = { ...options(), profile: null };
  const named = variable('KMIP_PROFILE') ?? 'Cosmian KMS 5.30.0';
  const at = named.lastIndexOf(' ');
  // A profile the library does not have, or a version it was not prepared for,
  // is an error here, before anything is sent: its message names the versions
  // the library knows.
  const profiled = {
    ...standard,
    profile:
      at < 0 ? Profile.find(named, '') : Profile.find(named.slice(0, at), named.slice(at + 1)),
  };
  const port = variable('KMIP_PROFILE_PORT');
  if (port !== undefined) profiled.port = Number(port);
  if (variable('KMIP_PROFILE_HTTPS') !== undefined) {
    profiled.https = true;
    profiled.encoding = Encoding.JSON;
  }
  return new Map([
    ['the standard', standard],
    [profiled.profile.toString(), profiled],
  ]);
}

/** The same work, whatever the server: create a key, read it back, destroy it. */
async function use(client: Client): Promise<void> {
  const usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT;
  const key = await createAesKey(client, uniqueName('profiles'), usage);
  try {
    // One request may say more than its connection: this one keeps apart the
    // attributes of the answer it cannot read, instead of failing, whatever the
    // server's profile says.
    const { object } = await client.get(key, {
      keyFormatType: KeyFormatType.RAW,
      call: { unreadableAttributes: UnreadableAttributes.KEEP },
    });
    const material = object.keyBytes(client.version);
    console.log(`  created a key of ${String(8 * material.length)} bits and read it back`);
    material.fill(0);
  } finally {
    await retire(client, key);
  }
}

await main(async () => {
  for (const [name, settings] of servers()) {
    console.log(`${name}:`);
    const client = await Client.connect(settings);
    try {
      // What the server says it is, and its profile: the program decides whether
      // to use it.
      console.log(`  ${(await client.detectProfile()).toString()}`);
      await use(client);
    } finally {
      await client.close();
    }
  }
});
