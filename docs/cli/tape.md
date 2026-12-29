# The keys of tapes, from the command line

From 1.6.0 on. The key of an encrypted tape has two attributes that the *Tape Library Client* profile of KMIP asks
for ([the guide](../tape.md)): the barcode of the cartridge, for people, and the *Key Associated Data* (KAD) that is
written on the tape, by which its key is found. These commands show them, make a key with them and find it.

They do not speak to the tape drive: the KAD is what your program writes on the tape and reads from it.

These options say which tape it is:

| Option | |
|---|---|
| `--format NAME` | `lto4`, `lto5`, `lto6`, `lto7`, or `lto` for any. Required. Look for a key with the format it was made with: with another it is not found |
| `--unauthenticated-kad HEX`, `--authenticated-kad HEX` | The two fields of the KAD, in hexadecimal, with the length that each has on the tape and not filled with zeros. One of the two is enough |
| `--barcode TEXT` | The barcode of the cartridge. Not in `tape find` |

A KAD that is longer than [its format](../tape.md#the-formats) allows is wrong usage, and so are two empty ones.

## `kmipkit tape attributes`

Shows the two attributes, without a server: what [`--attribute`](attribute.md) of any other command takes from
a file, or from the standard input as `@-`. It is for a key that `tape create-key` does not make, as one that you
already have in a file. Without `--barcode` it shows only the attribute of the KAD.

```text
$ kmipkit tape attributes --format lto6 --unauthenticated-kad 000fa0ff --barcode XXA012L6 > tape.json
$ cat tape.json
{"tag":"Attributes","value":[{"tag":"AlternativeName","value":[{"tag":"AlternativeNameValue","type":"TextString","value":"XXA012L6"},{"tag":"AlternativeNameType","type":"Enumeration","value":"UninterpretedTextString"}]},{"tag":"ApplicationSpecificInformation","value":[{"tag":"ApplicationNamespace","type":"TextString","value":"LIBRARY-LTO6"},{"tag":"ApplicationData","type":"TextString","value":"000FA0FF"}]}]}
$ kmipkit key import tape.key --attribute @tape.json
```

## `kmipkit tape create-key`

Makes the key of a tape, AES of 256 bits to encrypt and decrypt, with the two attributes from the beginning.
`--barcode` is required.

| Option | |
|---|---|
| `--name NAME` | A *Name*, if you want one |
| `--attribute NAME=VALUE` | Any other attribute, as in [`key create`](objects.md#kmipkit-key-create). Several times |
| `--activate` | Makes it *Active*, to be used from now on |
| `--dry-run` | Shows the request and does not send it |

```text
$ kmipkit tape create-key --format lto6 --unauthenticated-kad 000fa0ff --barcode XXA012L6 --activate
3f6c...  (Active)
```

It looks first for a key with that KAD, and if there is one it makes none and says which it is (exit status 1): with
two, nothing would say which is of the tape. Two programs that make the same one at the same moment are not
seen: the KAD has to be of one tape alone. A tape that is written again has a new KAD, and so a new key.

## `kmipkit tape find`

The identifier of the key of a tape, by the KAD that was read from it.

```text
$ kmipkit tape find --format lto6 --unauthenticated-kad 000fa0ff
3f6c...
```

The exit status is 0 only if there is one key. It is 3 if there is none, or if there are several, which are all
listed: then a person has to say which is of the tape. It is 1 if the server may have another that it does not give. An archived key is not found
([`key list --archived`](key.md#kmipkit-key-list)).

It does not take the barcode, and the profile forbids to look for the key of a tape by it: a cartridge that
is written again has the same barcode and another key.

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)).

| Command | Shape |
|---|---|
| `tape attributes` | `{"namespace", "key_identifier", "barcode"}`; `barcode` null if it is not given. The attributes as KMIP writes them are what it prints without `--json` |
| `tape create-key` | `{"id", "activated", "namespace", "key_identifier"}` |
| `tape find` | `{"namespace", "key_identifier", "ids": [...]}`, empty if there is none |
