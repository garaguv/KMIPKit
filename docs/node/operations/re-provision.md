# Re-Provision (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The client asks, over a connection made with its current certificate, for
the one it will use from now on. It sends a certificate request to be
signed, or a certificate it already has, or nothing: then the server
makes the key too, and its private key is read with *Get*.

> [!WARNING]
> **The old certificate stops working**, for every program that uses it: the new
> one, with its key, has to be stored before closing the connection.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.reProvision` |
| Request | `ReProvisionRequest` |
| Response | `ReProvisionResponse` |

<!-- /generated -->

## Basic example

Asks the server for a new certificate for this client, from a PKCS#10
request (`certificateRequest`, in DER).

```ts
import { CertificateRequestType, Item, Tag } from 'kmipkit';

const request = Item.structure(
  Tag.CERTIFICATE_REQUEST,
  Item.enumeration(Tag.CERTIFICATE_REQUEST_TYPE, CertificateRequestType.PKCS_10),
  Item.bytes(Tag.CERTIFICATE_REQUEST_VALUE, certificateRequest),
);
const answer = await client.reProvision({ certificateRequest: request });
console.log('the new certificate is', answer.uniqueIdentifier);
```

From this moment the old certificate is not valid for the server. Read the
new one with [*Get*](get.md) on this same connection, before closing it. If
the server refuses that too, somebody else has to read it, or use the way
below.

## Advanced example

Changes the certificate of a client for one that an authority of yours has
already issued. The program has the new file before it starts, so it does
not have to read it from the server, and it closes the old connection only
when another one works with the new certificate: the old certificate stops
working once the server has answered, so that connection is the only way
back in until the new one works.

```ts
import { X509Certificate } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { certificate, CertificateType, Client, KmipError, type Options } from 'kmipkit';

/** The options to connect with from now on. */
async function changeCertificate(
  settings: Options,
  certificateFile: string,
  keyFile: string,
): Promise<Options> {
  const der = new X509Certificate(await readFile(certificateFile)).raw;
  const renewed = { ...settings, certificateFile, keyFile };
  const current = await Client.connect(settings);
  try {
    const answer = await current.reProvision({
      certificate: certificate(CertificateType.X_509, der),
    });
    console.log('registered as', answer.uniqueIdentifier);
    try {
      const check = await Client.connect(renewed);
      try {
        await check.query(); // a request that the server has to authorize
      } finally {
        await check.close();
      }
    } catch (error) {
      if (!(error instanceof KmipError)) throw error;
      throw new Error('the new certificate does not work: keep both', { cause: error });
    }
  } finally {
    await current.close();
  }
  return renewed;
}

const newOptions = await changeCertificate(
  options,
  'client-2027.pem',
  'client-2027.key',
);
```

Save the names of the new files where the program reads them, so that the
next start uses them.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `certificateRequest` | `Item \| Given<types.CertificateRequest>` | *Certificate Request* for the server to sign. An item with tag `Tag.CERTIFICATE_REQUEST`. |
| `certificate` | `Item \| Given<types.Certificate>` | *Certificate* to replace the current one with. An item with tag `Tag.CERTIFICATE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier \| null` | *Unique Identifier* of the certificate or private key. |

## What can go wrong

- **It is too late**: KMIP has it refused when the current certificate was revoked or compromised, and asks for the same when it has expired.
- **Few servers have it**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse it. It was not tried against keytend-kmip-server nor PyKMIP.

## Related

[Certify](certify.md), [Get](get.md).

<!-- /generated -->
