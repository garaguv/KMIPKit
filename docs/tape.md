# The keys of tapes

From 1.6.0 on. An encrypted tape says which key it was written with in a few bytes of its
own format, its *Key Associated Data* (KAD). KMIP has a profile for the program that makes
those keys and finds them again, the *Tape Library Client* (KMIP Profiles, section 5.12, the
same in KMIP 2.0, 2.1 and 3.0). Each key has to have the first of these attributes, and
should have the second. KMIPKit writes both:

| Attribute of the key | What it has | What it is for |
|---|---|---|
| *Alternative Name*, of the type *Uninterpreted Text String* | The barcode of the cartridge, as a person reads it | The people who administer the KMS: which keys are of the cartridge that was lost |
| *Application Specific Information* | A namespace, such as `LIBRARY-LTO6`, and the **key identifier**: the KAD as a text | The program: which key is of the tape in the drive |

There are three functions. None asks the KMS: they give attributes, which the program adds to
the *Create* (or the *Register*) and to the *Locate* that it sends.

| Language | The key identifier | To create the key | To locate it |
|---|---|---|---|
| [Rust](rust/tape.md) | `tape::key_identifier` | `tape::attributes_to_create` | `tape::attributes_to_locate` |
| [C](c/tape.md) | `kmip_tape_key_identifier` | `kmip_tape_attributes_to_create` | `kmip_tape_attributes_to_locate` |
| [Java](java/tape.md) | `Tape.keyIdentifier` | `Tape.attributesToCreate` | `Tape.attributesToLocate` |
| [C#](csharp/tape.md) | `Tape.KeyIdentifier` | `Tape.AttributesToCreate` | `Tape.AttributesToLocate` |
| [C++](cpp/tape.md) | `Tape::key_identifier` | `Tape::attributes_to_create` | `Tape::attributes_to_locate` |
| [Python](python/tape.md) | `tape.key_identifier` | `tape.attributes_to_create` | `tape.attributes_to_locate` |
| [Go](go/tape.md) | `TapeKeyIdentifier` | `TapeAttributesToCreate` | `TapeAttributesToLocate` |
| [Node.js](node/tape.md) | `tape.keyIdentifier` | `tape.attributesToCreate` | `tape.attributesToLocate` |

From a terminal or a script, [`kmipkit tape`](cli/tape.md) shows these attributes, makes a key with them and
finds it.

KMIPKit does not speak to the tape drive. Your program writes the KAD on the tape and reads
it back.

## The key identifier

The KAD has two fields, one that the drive authenticates and one that it does not. The
identifier is each byte as two hexadecimal digits in upper case, first those of the
unauthenticated KAD and then those of the authenticated one:

| Unauthenticated KAD | Authenticated KAD | Key identifier |
|---|---|---|
| `00 0f a0 ff` | `0a 0b` | `000FA0FF0A0B` |

- **Give each field with the length it has on the tape**, not filled with zeros up to its
  maximum: those are other bytes, so another identifier, and the key is not found.
- One of the two can be empty.
- The same bytes in the other field give the same identifier if the other is empty. Which
  field they are in is not in the text.

## The formats

| Format | Namespace | Unauthenticated KAD | Authenticated KAD |
|---|---|---|---|
| LTO-4 | `LIBRARY-LTO4` | 32 bytes at most | 12 bytes at most |
| LTO-5 | `LIBRARY-LTO5` | 32 bytes at most | 60 bytes at most |
| LTO-6 | `LIBRARY-LTO6` | 32 bytes at most | 60 bytes at most |
| LTO-7 | `LIBRARY-LTO7` | the profile gives no limit | the profile gives no limit |
| Any other, or any LTO | `LIBRARY-LTO` | the profile gives no limit | the profile gives no limit |

KMIPKit checks the limits that the profile gives, and only those. In the last two **what the
drive takes is for the program to know**.
Look for a key in the namespace it was made in. In another one it is not found, and that is no
error.

## What is refused

Before anything is sent, and as each language says that an argument is wrong:

- a KAD longer than its format allows;
- two empty KADs, which identify nothing;
- a barcode that is empty, or has a zero byte.

## What is left to the program

- **A KAD that is not repeated.** The profile asks that an identifier be unique in its
  namespace. If two keys have the same, *Locate* gives both and nothing says which one is of
  the tape: take more than one as an error.
- **The attributes from the beginning.** The barcode has to be in the key the first time that
  it encrypts, so give both when you create it. The algorithm (AES, 256 bits), the usage and a
  *Name*, if you want one, are yours to add.
- **Never look for a key by its barcode.** The profile forbids it: a cartridge that is written
  again has the same barcode and another key.
- **Do not *Re-key* the key of a tape.** The new key takes the attributes of the old one, which
  keeps them too, and *Locate* finds both. What is written again has a new KAD, and so a new key,
  made with *Create*.
- **An attribute of a vendor with the barcode** (`x-Barcode`), which the profile allows, is not
  written: the *Alternative Name* has it.

[Crypto-agility](agility.md) writes its mark in another *Application Specific Information* of
the key, with a namespace of its own. KMIP lets a key have several, but not every KMS does
([what each one does](interop.md)): with one that does not, put the mark in another place.

## What the KMS has to do

Keep the two attributes, and find a key by its *Application Specific Information*. The servers
that the project has measured do both ([interop](interop.md)). These functions have been tried
with the test server of the repository and, the example of Rust, with Eviden KMS (formerly Cosmian
KMS) 5.31.0: it keeps the two attributes and finds the key by the second.

## The profile

A program that gives the key of each tape these attributes, and connects with the [TLS settings
of the profiles](client-profiles.md#the-tls-settings), does what the profile asks of a client.
[The client profiles](client-profiles.md#tape-library-client) says which tests show it.
