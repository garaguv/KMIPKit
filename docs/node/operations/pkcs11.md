# PKCS#11 (Node.js)

<!-- generated: about -->

Part of the [Node.js guide](../../node.md): [every operation](../operations.md).

For programs that speak PKCS#11 to a module that is behind a KMIP
server. The request has the number of the function and its parameters as
bytes, encoded as the *PKCS#11 profile* of KMIP says; the answer, the
output as bytes and the return code. The library carries them and does
not read them.

The number of each function and of each return code is a constant of the
library. In JSON and XML both are written as that number, in hexadecimal,
and read by their name in PKCS#11 too: `C_Initialize`, `OK`.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.pkcs11` |
| Request | `Pkcs11Request` |
| Response | `Pkcs11Response` |

<!-- /generated -->

## Basic example

Calls `C_Initialize`, the first function of PKCS#11, and reads its return
code. A function is given by its number, which is its place in the list of
functions of PKCS#11: `Pkcs11Function` has them all.

```ts
import { Pkcs11Function } from 'kmipkit';

const CKR_OK = 0;

const answer = await client.pkcs11({
  function: Pkcs11Function.C_INITIALIZE,
  inputParameters: Buffer.from('01', 'hex'), // the version of the encoding of the parameters
});
if (answer.returnCode === CKR_OK) {
  console.log('ready');
} else {
  console.log(`PKCS#11 error ${answer.returnCode}`);
}
```

An error of PKCS#11 is in `returnCode`; it is not an error of the call.

## Advanced example

A whole session: initialize, ask who made the module, and finalize. The
server gives a *Correlation Value* in its first answer, and each call has to
send back the last one it gave.

```ts
import { Pkcs11Function } from 'kmipkit';

const CKR_OK = 0;

class Pkcs11Session {
  #correlationValue: Buffer | null = null;

  async call(
    pkcs11Function: Pkcs11Function,
    inputParameters?: Buffer,
  ): Promise<Buffer> {
    const answer = await client.pkcs11({
      function: pkcs11Function,
      correlationValue: this.#correlationValue,
      inputParameters,
    });
    this.#correlationValue = answer.correlationValue ?? this.#correlationValue;
    if (answer.returnCode !== CKR_OK) {
      throw new Error(`PKCS#11 function ${pkcs11Function}: error ${answer.returnCode}`);
    }
    return answer.outputParameters ?? Buffer.alloc(0);
  }
}

const session = new Pkcs11Session();
// 1: the version of the encoding of the parameters.
await session.call(Pkcs11Function.C_INITIALIZE, Buffer.of(1));
try {
  const info = await session.call(Pkcs11Function.C_GETINFO);
  // CK_INFO: the version of PKCS#11 in two bytes, then 32 of manufacturer.
  const maker = info.subarray(2, 34).toString().trimEnd();
  console.log(`PKCS#11 ${info[0]}.${info[1]}`, maker);
} finally {
  await session.call(Pkcs11Function.C_FINALIZE);
}
```

How the parameters of each function are encoded is in the PKCS#11 profile of
KMIP.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `interface` | `string` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `number` | **Required.** *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `correlationValue` | `Uint8Array` | *Correlation Value*: the one an earlier response had, if any; it must be sent back. |
| `inputParameters` | `Uint8Array` | *PKCS#11 Input Parameters*, encoded as the PKCS#11 profile says. |

## The response

| Field | Type | What it is |
|---|---|---|
| `interface` | `string \| null` | *PKCS#11 Interface*: the name of the interface (the default one of PKCS#11 3.0, if absent). |
| `function` | `number` | *PKCS#11 Function*: the function, by its place in the list of functions of PKCS#11 3.0, from 1. |
| `correlationValue` | `Buffer \| null` | *Correlation Value*: a value of the server's, which the next request must send back. |
| `outputParameters` | `Buffer \| null` | *PKCS#11 Output Parameters*, encoded as the PKCS#11 profile says. |
| `returnCode` | `number` | *PKCS#11 Return Code*: a `CK_RV` value. |

## What can go wrong

- **The return code is not an error of KMIP**: a function that fails is a successful answer with another code than `CKR_OK`.
- **The correlation value has to be sent back**: the one an answer brings goes in the next request.
- **Not every server has it**: of the servers tested, keytend-kmip-server 0.10.0-rc.1, a server for tests, answers `C_Initialize`; Eviden KMS (formerly Cosmian KMS) 5.30.0 asks for a Crypto Officer that was not configured, Utimaco ESKM 8.54.9 and PyKMIP 0.11.0 do not have it, and what PQCToday KMIP 0.17.0 answers is not valid KMIP.

## Related

[Query](query.md).

<!-- /generated -->
