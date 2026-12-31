# MAC Verify (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

As *Signature Verify*, the answer has a *Validity Indicator* that says
whether the code is valid, and the operation succeeds in both cases.

For data that is not whole in memory: [in several parts](../cryptography.md#data-in-several-parts).

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.macVerify` |
| Request | `MacVerifyRequest` |
| Response | `MacVerifyResponse` |

<!-- /generated -->

## Basic example

Checks a code made with [*MAC*](mac.md). A wrong code is not an error: it is
in the *Validity Indicator*.

```ts
import {
  CryptographicAlgorithm,
  cryptographicParameters,
  ValidityIndicator,
} from 'kmipkit';

async function isAuthentic(data: Buffer, code: Buffer): Promise<boolean> {
  const hmac = cryptographicParameters({
    cryptographicAlgorithm: CryptographicAlgorithm.HMAC_SHA256,
  });
  const verified = await client.macVerify(key, data, code, {
    cryptographicParameters: hmac,
  });
  return verified.validityIndicator === ValidityIndicator.VALID;
}
```

## Advanced example

Checks a token that arrives from outside: the data and its code in base64,
joined by a point. Whatever goes wrong (a token cut short, another code, a
server that does not answer), the token is not accepted.

```ts
import {
  CryptographicAlgorithm,
  cryptographicParameters,
  KmipError,
  ValidityIndicator,
} from 'kmipkit';

/** The data of the token; null if it is not to be trusted. */
async function readToken(token: string): Promise<Buffer | null> {
  const [data, code] = token.split('.').map((part) => Buffer.from(part, 'base64'));
  if (data === undefined || code?.length !== 32) return null;

  const hmac = cryptographicParameters({
    cryptographicAlgorithm: CryptographicAlgorithm.HMAC_SHA256,
  });
  try {
    const verified = await client.macVerify(key, data, code, {
      cryptographicParameters: hmac,
    });
    return verified.validityIndicator === ValidityIndicator.VALID ? data : null;
  } catch (error) {
    if (!(error instanceof KmipError)) throw error;
    console.log('token not checked:', error.message);
    return null;
  }
}
```

The data is returned only after the check, so the rest of the program cannot
use it by mistake before.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier` | *Unique Identifier* of the key. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `cryptographicParameters` | `Item \| Given<types.CryptographicParameters>` | *Cryptographic Parameters* (mode, padding, hashing algorithm...); if absent, those of the key are used. An item with tag `Tag.CRYPTOGRAPHIC_PARAMETERS`. |
| `data` | `Uint8Array \| DataSource` | *Data* that was authenticated. |
| `macData` | `Uint8Array` | *MAC Data*: the code to verify. |
| `correlationValue` | `Uint8Array` | *Correlation Value*: continues the multi-part operation that returned this value. |
| `initIndicator` | `boolean` | *Init Indicator*: this is the first request of a multi-part operation. |
| `finalIndicator` | `boolean` | *Final Indicator*: this is the last request of a multi-part operation. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Identifier \| null` | *Unique Identifier* of the key used. Absent if the request asked for an ephemeral result. |
| `validityIndicator` | `ValidityIndicator` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`; 0 if absent. |
| `correlationValue` | `Buffer \| null` | *Correlation Value*: to give in the next request of a multi-part operation. |

## What can go wrong

- **Looking only at whether the call failed**: an invalid code is a successful answer that says *Invalid*.
- **The key's *Cryptographic Usage Mask* does not have *MAC Verify***.

## Related

[MAC](mac.md), [Signature Verify](signature-verify.md).

<!-- /generated -->
