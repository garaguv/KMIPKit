// Have the server issue an X.509 certificate for a key pair it holds, and
// write it as PEM.
//
//     node certificate.ts
//     KMIP_PROFILE="Cosmian KMS 5.30.0" node certificate.ts
//
// The first form is KMIP and nothing else. With the profile of Cosmian KMS,
// which reads the subject only from a structure of its own, the example sends
// that structure instead: it shows how a vendor's extension is used
// (`Cosmian`) with the same methods as everything else.

import type { Client, Identifier } from 'kmipkit';
import {
  Attributes,
  CertificateType,
  Cosmian,
  CryptographicAlgorithm,
  CryptographicUsageMask,
  KeyPurpose,
  ObjectType,
  Tag,
} from 'kmipkit';

import { options, retire, run, uniqueName } from './_common.ts';

/** Whether the profile the environment names (KMIP_PROFILE) is that of Cosmian KMS. */
function forCosmian(): boolean {
  return options().profile?.product.toLowerCase() === 'cosmian kms';
}

/** Gives the identifier of what was issued. */
async function issue(client: Client, privateKey: Identifier, publicKey: Identifier) {
  await client.activate(privateKey);
  await client.activate(publicKey);
  const commonName = uniqueName('certificate');

  // Certify the public key. The request names no authority, and KMIP
  // leaves to the server which one signs then. Cosmian KMS 5.30.0 signs
  // with the private key of the same pair (self-signed), which is why that
  // key was made with Certificate Sign.
  const attributes = new Attributes();
  if (forCosmian()) {
    // A vendor's attribute goes in the list as the item it is: the subject as
    // Cosmian KMS 5.30.0 reads it (every field is sent, the empty ones too).
    attributes.addItem(
      Cosmian.certificateAttributes({ subjectCn: commonName, subjectO: 'Example', subjectC: 'ES' }),
    );
  } else {
    // KMIP 2.x: the subject is one attribute per field.
    attributes
      .addEnumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
      .addText(Tag.CERTIFICATE_SUBJECT_CN, commonName)
      .addText(Tag.CERTIFICATE_SUBJECT_O, 'Example')
      .addText(Tag.CERTIFICATE_SUBJECT_C, 'ES');
  }
  const { uniqueIdentifier } = await client.certify(publicKey, { attributes });
  console.log(`issued certificate ${String(uniqueIdentifier)}`);
  return uniqueIdentifier;
}

async function show(client: Client, certificate: Identifier): Promise<void> {
  // A certificate is a managed object like a key: Get returns it, in DER.
  const { objectType, object } = await client.get(certificate);
  if (objectType !== ObjectType.CERTIFICATE) {
    throw new Error(`${String(certificate)} is not a certificate`);
  }
  const der = object.child(Tag.CERTIFICATE_VALUE)?.getBytes();
  const lines = der?.toString('base64').match(/.{1,64}/g) ?? [];
  console.log(['-----BEGIN CERTIFICATE-----', ...lines, '-----END CERTIFICATE-----'].join('\n'));
}

await run(async (client) => {
  // The private key signs the certificate (CERTIFICATE_SIGN); the public key
  // is the one certified.
  const pair = await client.createKeyPair(CryptographicAlgorithm.RSA, 2048, KeyPurpose.SIGN, {
    usage: [
      CryptographicUsageMask.SIGN | CryptographicUsageMask.CERTIFICATE_SIGN,
      CryptographicUsageMask.VERIFY,
    ],
  });
  const { privateKeyUniqueIdentifier, publicKeyUniqueIdentifier } = pair;
  let certificate: Identifier | undefined;
  try {
    certificate = await issue(client, privateKeyUniqueIdentifier, publicKeyUniqueIdentifier);
    await show(client, certificate);
  } finally {
    await retire(client, certificate);
    await retire(client, privateKeyUniqueIdentifier);
    await retire(client, publicKeyUniqueIdentifier);
  }
});
