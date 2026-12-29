# The keys of tapes, in Python

From 1.6.0 on. What each attribute is for, what the profile gives as limits and what is left to
your program are on the [page for every language](../tape.md).

`kmipkit.tape` has three functions. They ask nothing of the KMS: two of them give a list of
attributes, for the `attributes` of the call. To make the key:

```python
from kmipkit import tape
from kmipkit.constants import CryptographicUsageMask, TapeFormat

# What the program writes on the tape: in LTO-6, at most 32 bytes that the drive does not
# authenticate, and 60 that it does. Here there are none of these.
kad = b"backup-00042"
created = client.create_aes_key(
    256,
    usage=CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
    attributes=tape.attributes_to_create(TapeFormat.LTO6, kad, b"", "XXA012L6"),
)
```

When the tape is back in the drive, its KAD finds the key:

```python
from kmipkit import tape
from kmipkit.constants import TapeFormat

kad = b"backup-00042"  # read from the tape
wanted = tape.attributes_to_locate(TapeFormat.LTO6, kad, b"")
keys = client.locate(attributes=wanted).unique_identifiers or ()
if len(keys) != 1:
    raise LookupError(f"{len(keys)} keys for this tape")
```

| Function | What it gives |
|---|---|
| `tape.attributes_to_create(format, unauthenticated_kad, authenticated_kad, barcode)` | The *Alternative Name* and the *Application Specific Information*, as `Attributes` |
| `tape.attributes_to_locate(format, unauthenticated_kad, authenticated_kad)` | Only the second |
| `tape.key_identifier(format, unauthenticated_kad, authenticated_kad)` | The text that the second has, `6261636B75702D3030303432` here: for a log, or for the table of tapes of the program |

`TapeFormat` is `LTO`, `LTO4`, `LTO5`, `LTO6` or `LTO7` ([the formats](../tape.md#the-formats)).

| Exception | What happened |
|---|---|
| `InvalidArgument` | A KAD is longer than its format allows, both are empty, or the barcode is. The message says which. Nothing was sent |

`None` is a `TypeError`: give `b""` for a KAD that the tape does not have.
[The example](../../bindings/python/examples/tape_key.py) makes the key of a tape and finds it:

```sh
python bindings/python/examples/tape_key.py
```
