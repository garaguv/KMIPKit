# The keys of tapes, in Node.js

From 1.6.0 on. What each attribute is for, what the profile gives as limits and what is left to
your program are on the [page for every language](../tape.md).

`tape` has three functions. They ask nothing of the KMS, and so give no promise: two of them give a
list of attributes, for the `attributes` of the call. To make the key:

```ts
import { CryptographicUsageMask, tape, TapeFormat } from 'kmipkit';

// What the program writes on the tape: in LTO-6, at most 32 bytes that the drive does not
// authenticate, and 60 that it does. Here there are none of these.
const kad = Buffer.from('backup-00042');
const none = new Uint8Array();
const created = await client.createAesKey(256, {
  usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
  attributes: tape.attributesToCreate(TapeFormat.LTO6, kad, none, 'XXA012L6'),
});
```

When the tape is back in the drive, its KAD finds the key:

```ts
import { tape, TapeFormat } from 'kmipkit';

const kad = Buffer.from('backup-00042'); // read from the tape
const wanted = tape.attributesToLocate(TapeFormat.LTO6, kad, new Uint8Array());
const keys = (await client.locate({ attributes: wanted })).uniqueIdentifiers ?? [];
if (keys.length !== 1) throw new Error(`${keys.length} keys for this tape`);
```

| Function | What it gives |
|---|---|
| `tape.attributesToCreate(format, unauthenticatedKad, authenticatedKad, barcode)` | The *Alternative Name* and the *Application Specific Information*, as `Attributes` |
| `tape.attributesToLocate(format, unauthenticatedKad, authenticatedKad)` | Only the second |
| `tape.keyIdentifier(format, unauthenticatedKad, authenticatedKad)` | The text that the second has, `6261636B75702D3030303432` here: for a log, or for the table of tapes of the program |

`TapeFormat` is `LTO`, `LTO4`, `LTO5`, `LTO6` or `LTO7` ([the formats](../tape.md#the-formats)).

| Error | What happened |
|---|---|
| `InvalidArgument` | A KAD is longer than its format allows, both are empty, or the barcode is. The message says which. Nothing was sent |

`null` or `undefined` is a `TypeError`: give an empty `Uint8Array` for a KAD that the tape does not
have. [The example](../../bindings/node/examples/tape.ts) makes the key of a tape and finds it:

```sh
node bindings/node/examples/tape.ts
```
