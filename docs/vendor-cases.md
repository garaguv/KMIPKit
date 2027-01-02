# Cases of your own, without code

For the maker of a KMS that wants to try something KMIPKit has no check for: what the
product adds to KMIP, or a fault that must not come back. A case is a file with requests
and their right answers, in the format of the
[test cases that OASIS publishes](oasis-player.md). The program in Rust plays it:

```bash
cargo run -p kmipkit-verify -- --host kms.example.com --suite vendor --vendor-cases my-cases \
    --ca ca.pem --cert client-cert.pem --key client-key.pem
```

> [!WARNING]
> **The cases make objects on the server, and destroy those they made.** Run them on a server
> for tests ([what is destroyed](#what-is-destroyed-after)).

`my-cases` is a folder of yours, with folders inside if you want, and nothing of it has to be
published. Without `--suite`, the suite `kmip` runs too, and its result is apart. The files are
read before anything is sent: one that is wrong ends the program, and it says which and where.

If KMIPKit has [tables for the product](vendors.md), its cases can be in the repository, in
`verifications/vendors/<product>/cases/`: `--vendor` plays them.

## A case

[DESTROYED-1-21.xml](../verifications/vendors/kmipkit-test-server/cases/DESTROYED-1-21.xml) makes a
key with a name, finds it, destroys it and asks for it again. The file is
`*.xml` (or `*.txt`, as those of OASIS). Inside there is one element with a `RequestMessage`
and after it its `ResponseMessage`, as many times as needed, in the XML of the KMIP Profiles:

```xml
<KMIP>
  <RequestMessage>
    <RequestHeader>
      <ProtocolVersion>
        <ProtocolVersionMajor type="Integer" value="2"/>
        <ProtocolVersionMinor type="Integer" value="1"/>
      </ProtocolVersion>
      <BatchCount type="Integer" value="1"/>
    </RequestHeader>
    <BatchItem>
      <Operation type="Enumeration" value="Get"/>
      <RequestPayload>
        <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
      </RequestPayload>
    </BatchItem>
  </RequestMessage>
  <ResponseMessage>...</ResponseMessage>
</KMIP>
```

- **The version** is that of the requests. In a run of another one, the case is "not in this
  version". For two versions, write two files.
- **Its name** is that of the check in the report. The cases are played in the order of their names, and
  the numbers in them count as numbers: `WRAP-2` goes before `WRAP-10`. One that ends in
  `-SETUP` goes before the others of its name, and one in `-CLEANUP` after. The version at the
  end (`-20`, `-21`, `-30`) is not shown.
- **What has no name in KMIP** goes by its number: a value of an enumeration as
  `value="0x80000002"`, and a tag of your own as
  `<TTLV tag="0x540001" type="Structure">...</TTLV>`.

## What changes in each run

A value that starts with `$` is not sent as it is:

| Written | In a request | In a response |
|---|---|---|
| `$UNIQUE_IDENTIFIER_0`, or any other `$WORD` | What a response gave for that word. If none has, a new value, another in each run: a text with the word in small letters and a random number, or 16 random bytes | The first time, any value, which is kept. After that, or if a request had it, that same one, for an identifier. For any other word, any value of its type |
| `$NOW`, `$NOW-3600`, `$NOW+60` | The time now, and those seconds before or after | `$NOW`: any date. With seconds: that of the request |

Give each object the name `$KMIPKIT-INTEROP-NAME`: it is then
`kmipkit-interop-name-` and a number, so nobody has another with that name, and it starts as
everything this program makes.

A few things may differ without being written so, those that the Profiles permit: the order of the
attributes and others more than those of the case, the *Result Message*, the bytes of a key that the
server made and what is encrypted with it. [The list](oasis-player.md).
Any other thing in the answer must be in the case.

## One of two right answers

Write them one after the other, after the request. The answer has to be one of them, whole:

```xml
  <RequestMessage>...</RequestMessage>
  <ResponseMessage>... ItemNotFound ...</ResponseMessage>
  <ResponseMessage>... ObjectDestroyed ...</ResponseMessage>
```

The rest of the case is the same after each. If the answer is none of them, the report says how it
differs from the first.

## What is destroyed after

Everything the cases made and did not destroy, after the last one of the folder: an object a case
leaves is there for those after it. If it cannot be destroyed, the program says which it is and ends
with 1.

Your server may have objects of others, so some requests are never sent, and the case is then
"not run", with the reason:

- one that names an object the cases did not make, or that works with what a *Locate* finds if that
  is not only of the cases;
- *Set Defaults* and *Set Constraints*, without `--server-settings`, which goes with the suite
  `kmip` (`--suite kmip,vendor`);
- *Re-Provision*, *PKCS#11*, *Interop* but its *Begin* and *End*, and an operation that KMIP does not
  have: nobody knows here what it would change. To try one of these, see
  [the third way](verifying-your-server.md#what-your-product-adds-to-kmip).
