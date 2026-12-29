# The keys of tapes, in Rust

From 1.6.0 on. What each attribute is for, what the profile gives as limits and what is left to
your program are on the [page for every language](../tape.md).

The module `tape` has three functions. They ask nothing of the KMS: they give attributes, which
`with` adds to the call:

```rust
use kmipkit::spec::CryptographicUsageMask;
use kmipkit::tape::{self, TapeFormat};

// What the program writes on the tape: in LTO-6, at most 32 bytes that the drive does not
// authenticate, and 60 that it does. Here there are none of these.
let kad = b"backup-00042";
let attributes = tape::attributes_to_create(TapeFormat::Lto6, kad, &[], "XXA012L6")?;
let created = client
    .create_aes_key(256)
    .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
    .with(|create| create.attributes.extend(attributes))
    .send()?;
```

When the tape is back in the drive, its KAD finds the key:

```rust
use kmipkit::tape::{self, TapeFormat};

let kad = b"backup-00042"; // read from the tape
let attributes = tape::attributes_to_locate(TapeFormat::Lto6, kad, &[])?;
let found = client
    .locate()
    .with(|locate| locate.attributes.extend(attributes))
    .send()?;
let [key] = &found.unique_identifiers[..] else {
    return Err(format!("{} keys for this tape", found.unique_identifiers.len()).into());
};
let material = client.get(key).send()?.object;
```

| Function | What it gives |
|---|---|
| `tape::attributes_to_create(format, unauthenticated_kad, authenticated_kad, barcode)` | The *Alternative Name* and the *Application Specific Information*, as a `Vec<Attribute>` |
| `tape::attributes_to_locate(format, unauthenticated_kad, authenticated_kad)` | Only the second |
| `tape::key_identifier(format, unauthenticated_kad, authenticated_kad)` | The text that the second has, `6261636B75702D3030303432` here: for a log, or for the table of tapes of the program |

`TapeFormat` is `Lto`, `Lto4`, `Lto5`, `Lto6` or `Lto7` ([the formats](../tape.md#the-formats)).

A KAD longer than its format allows, two empty ones and an empty barcode are
`Error::InvalidRequest`, with the reason in the message. Nothing was sent.

With `kmipkit::aio` it is the same: the functions wait for nothing.
[The example](../../crates/kmipkit/examples/tape.rs) makes the key of a tape and finds it:

```sh
cargo run -p kmipkit --example tape
```
