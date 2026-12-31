# Validate (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

The request has certificates, or identifiers of those the server holds,
and perhaps a date. The answer has a *Validity Indicator*: valid,
invalid or unknown.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.validate` |
| Request | `ValidateRequest` |
| Response | `ValidateResponse` |

<!-- /generated -->

## Basic example

Asks whether a certificate of the server is valid now.

```ts
import { ValidityIndicator } from 'kmipkit';

async function isValid(certificateId: string): Promise<boolean> {
  const answer = await client.validate({ uniqueIdentifiers: [certificateId] });
  return answer.validityIndicator === ValidityIndicator.VALID;
}
```

## Advanced example

Checks a chain that the server does not have, as it was on the day a
document was signed. The certificates are given as bytes (DER).

```ts
import { readFile } from 'node:fs/promises';
import { certificate, CertificateType, ValidityIndicator } from 'kmipkit';

/** `chain` goes from the certificate to its authority. */
async function chainWasValid(chain: string[], when: Date): Promise<boolean> {
  const files = await Promise.all(chain.map((path) => readFile(path)));
  const answer = await client.validate({
    certificates: files.map((der) => certificate(CertificateType.X_509, der)),
    validityDate: Math.floor(when.getTime() / 1000),
  });
  if (answer.validityIndicator === ValidityIndicator.UNKNOWN) {
    // Not the same as invalid: the server lacks something to decide.
    throw new Error('the server cannot tell: is its authority missing from the chain?');
  }
  return answer.validityIndicator === ValidityIndicator.VALID;
}

const signedOn = new Date('2025-06-30T12:00:00Z');
if (await chainWasValid(['signer.der', 'authority.der'], signedOn)) {
  console.log('the certificate was valid when the document was signed');
}
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `certificates` | `readonly (Item \| Given<types.Certificate>)[]` | *Certificate*: certificates of the chain, given by value. Items with tag `Tag.CERTIFICATE`. |
| `uniqueIdentifiers` | `readonly Identifier[]` | *Unique Identifier* of certificates of the chain the server holds. |
| `validityDate` | `number \| bigint` | *Validity Date*: the instant the chain must be valid at (now, if absent), in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `validityIndicator` | `ValidityIndicator` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`. |

## What can go wrong

- **Looking only at whether the call failed**: a chain that is not valid is a successful answer that says *Invalid*.
- **The chain is incomplete**: the server answers *Invalid* or *Unknown* if it does not have the authority.

## Related

[Certify](certify.md), [Signature Verify](signature-verify.md).

<!-- /generated -->
