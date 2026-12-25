// Connect to a KMIP server with mutual TLS and ask it what it can do.
//
// This is the first thing to run against a new server: if it works, the
// certificates are right, and it prints which KMIP versions and operations
// the server offers.
//
//     KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
//         node connect.ts

import type { Options } from 'kmipkit';
import { Client, Profile, QueryFunction, Tag, versionName } from 'kmipkit';

import { main, nameOf, trace } from './_common.ts';

/** Writes the names of the values of a list, separated by commas. */
function printValues(what: string, tag: Tag, values: readonly number[] | null): void {
  console.log(`${what}: ${(values ?? []).map((value) => nameOf(tag, value)).join(', ')}`);
}

await main(async () => {
  const host = process.env['KMIP_HOST'] ?? 'localhost';
  const options: Options = {
    // What is not given is the default of the library.
    host,
    // Mutual TLS: the client checks the server's certificate against an
    // authority, and proves who it is with a certificate of its own. Most KMIP
    // servers identify the user by that certificate.
    caFile: process.env['KMIP_CA'], // if undefined, the authorities of the system
    certificateFile: process.env['KMIP_CERT'],
    keyFile: process.env['KMIP_KEY'],
    // TTLV over TLS on port 5696 is what every KMIP server offers. Others:
    //   port: 9998, https: true              messages in HTTPS requests
    //   encoding: Encoding.JSON              JSON instead of TTLV
    //   versions: [Version.V2_1]             do not ask, speak this version
    //   username, password                   a user name and password too
    //   groups: 'X25519MLKEM768:x25519'      a post-quantum key exchange first
    port: Number(process.env['KMIP_PORT'] ?? 5696),
  };
  // What the server needs beyond KMIP, and every message as text.
  const profile = process.env['KMIP_PROFILE'];
  if (profile) {
    const at = profile.lastIndexOf(' ');
    options.profile =
      at < 0
        ? Profile.find(profile, '')
        : Profile.find(profile.slice(0, at), profile.slice(at + 1));
  }
  if (process.env['KMIP_TRACE']) options.trace = trace;

  // Connecting agrees on the KMIP version the server prefers of those both
  // ends speak.
  const client = await Client.connect(options);
  try {
    console.log(`connected to ${host}, speaking KMIP ${versionName(client.version)}`);
    // What TLS agreed on: the group is a post-quantum one (X25519MLKEM768)
    // when both ends have OpenSSL 3.5 or something like it.
    const tls = await client.tlsDetails();
    if (tls !== null) {
      console.log(`TLS: ${tls.version}, ${tls.cipherSuite}, group ${tls.group ?? 'none'}`);
    }

    const { protocolVersions } = await client.discoverVersions();
    const spoken = (protocolVersions ?? []).map((item) => versionName(item.getProtocolVersion()!));
    console.log(`the server speaks KMIP ${spoken.join(', ')}`);

    const answer = await client.query({
      queryFunctions: [
        QueryFunction.QUERY_SERVER_INFORMATION,
        QueryFunction.QUERY_OPERATIONS,
        QueryFunction.QUERY_OBJECTS,
      ],
    });
    if (answer.vendorIdentification !== null) console.log(`vendor: ${answer.vendorIdentification}`);
    printValues('operations', Tag.OPERATION, answer.operations);
    printValues('object types', Tag.OBJECT_TYPE, answer.objectTypes);
  } finally {
    await client.close();
  }
});
