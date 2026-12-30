# Handling KMIP versions

KMIPKit supports KMIP **2.0**, **2.1** and **3.0** in one code base, and a
program written against it works with a server of any of the three. The
first part of this page is what a program sees; the second, from
[The model](#the-model) on, is how the library is built and the rules for
whoever changes it. It is the same in every language; the code is Rust.

KMIP 1.x is not supported. KMIP 3.0 is still a draft at OASIS, and what the
library has of it follows the draft.

## Which version a connection speaks

One connection speaks one version, from its first message to its last.

1. When connecting, the client asks the server which versions it speaks
   (*Discover Versions*) and takes the first of the server's list that the
   client also speaks. The server lists them in its order of preference:
   Eviden KMS (formerly Cosmian KMS) 5.30.0 and Utimaco ESKM 8.54.9 list the newest first, so
   with them that is the newest both have.
2. If the server has none of them, connecting fails
   (`Error::NoCommonVersion`, with the versions the server offered; or the
   one in which it refused the question with *Invalid Message* or *Unsupported Protocol Version*, if that is a
   version that this library does not speak). Another refusal is the server's
   (`Error::Server`): it does not know the client, for one.
3. When the connection is lost and opened again, it speaks the version
   agreed the first time, without asking again. The connections of a pool
   all speak the version the first one agreed.

```rust
use kmipkit::Version;

let mut client = Client::builder("kms.example.com").tls(tls).connect()?;
println!("speaking KMIP {}", client.version());

if client.version() >= Version::V2_1 {
    client.ping().send()?;      // Ping exists since 2.1
}
```

| Setting | What it does | When |
|---|---|---|
| `.versions([Version::V2_0, Version::V2_1])` | Agrees only on one of these. | The program must not speak one the library has. |
| `.version(Version::V2_1)` | Speaks this one, and asks nothing. | The server does not answer *Discover Versions*. |

## What a program sees of the differences

Nothing, most of the time: a call is written once, and the library writes
the message as the connection's version wants it. *Name* is a structure in
2.x and a text in 3.0, and a batch is laid out differently in 3.0: the same
`.name("backups")` and the same `client.batch()` produce each.

What does show:

| | What happens |
|---|---|
| An operation the version does not have (*Ping* in 2.0, *Deactivate* before 3.0) | The call fails before anything is sent: `Operation Deactivate does not exist in KMIP 2.1`. [Every call](rust/operations.md) says which versions have it. |
| A value the version does not have (an object type, an algorithm, a way to refer to an object by name) | The same: `a Name Reference does not exist in KMIP 2.1`. |
| A value the library does not know (a newer version's, or a vendor's) in a response | It is kept as its number; the response is read ([vendors.md](vendors.md)). |

The error is of the kind `InvalidRequest`: nothing was sent, and it says
which version the thing does not exist in. `call.validate()` makes the same
check without sending ([diagnostics.md](diagnostics.md#checking-and-previewing-a-request)).

What exists in which version can be asked of the library itself, without a
connection: [In code](#in-code).

---

The rest of this page is for contributors. Getting version
handling wrong is the easiest way to make the code unreadable, so it sets
firm rules. The reasoning is in
[decision 0004](decisions/0004-generic-enums-with-version-metadata.md).

## The model

- There is **one** type per KMIP concept, covering all versions: one `Tag`
  enum, one `ObjectType` enum, one `CreateRequest` struct. There are no
  per-version copies such as `v2_1::CreateRequest`.
- Every generated tag, enumeration value and mask bit carries a `VersionSet`
  saying in which versions it exists.
- Every encode and decode function receives the `Version` it works for, as an
  explicit argument. There is no global or implicit "current version".

## Where each kind of difference lives

| Kind of difference | Example | Where it is handled |
|---|---|---|
| A tag, value or mask bit exists only in some versions | `ObjectType::User` is 3.0 only | Generated `VersionSet`. Encoding a value outside its versions is an error. |
| A tag changes type between versions | *Name* is a Structure in 2.x and a Text String in 3.0; *Unique Identifier* is a Text String in 2.x and an Identifier in 3.0 | The type of that value in `protocol` (`attributes::Name`, `Identifier`), with an exhaustive `match` on `Version`. The specification's tag tables do not record types, so this is not generated. |
| A concept is modelled differently | 2.x has one *Link* attribute with a *Link Type*; 3.0 has one attribute per kind of link | Both models exist as they are in the specification (`Attribute::Link`, `Attribute::PublicKeyLink`, ...); each is only valid in its versions. Unifying them is the job of the fluent `client` layer. |
| An object exists only in some versions | The credential objects (*Password Credential*, ...) and the *Seed Private Key* key format are 3.0 only | Generated `VersionSet` of the object's tag and of the *Key Format Type* value; `protocol::objects` has no version comparison of its own. |
| A tag becomes reserved | *Batch Count* is reserved in 3.0 | Generated `VersionSet` (the tag simply is not in 3.0). `fields::Reader` and `fields::Writer` refuse to read or write a tag outside its versions, so most such differences need no code at all. |
| The message layout changes | 3.0 drops *Batch Count* and *Unique Batch Item ID* and matches batch items by position | `protocol::message`, and only there (its module documentation has the full table). |
| An operation's payload changes | *Unique Identifier* is optional in the requests of 2.x (ID Placeholder) and required in 3.0 | A field *kind* with an exhaustive `match` on `Version`, used in that operation's table: `Target` in `protocol/layout.rs` for this rule, which many operations share; a kind local to the operation's file otherwise (`Reason` in `revoke.rs`). |

## Rules

1. **No scattered version checks.** Do not write `if version.major() >= 3` in
   random places. Version logic goes in the location given by the table above.
2. **Match exhaustively.** When behaviour differs, `match` on `Version` and list
   every version. Adding a version must produce compile errors at every place
   that needs a decision.
3. **Cite every version.** Doc comments name the specification section for each
   version they implement.
4. **Fail clearly.** Using something unavailable in the negotiated version
   returns an error that says what does not exist and in which version, for
   example `Operation Deactivate does not exist in KMIP 2.1`.
5. **Unknown values are not fatal.** Servers may send values from newer
   versions or vendor extensions. Generated enums only list the values the
   specification defines (`ObjectType::from_value` returns `None` for others);
   the protocol layer keeps unknown values as raw numbers instead of failing to
   decode the whole message. Masks keep undefined bits.

## In code

```rust
use kmipkit::spec::{Enumeration, Operation, Tag};
use kmipkit::{Version, VersionSet};

assert_eq!(Operation::Ping.versions(), VersionSet::since(Version::V2_1));
assert!(!Tag::BatchCount.is_defined_in(Version::V3_0)); // reserved in 3.0
```

## Adding a new KMIP version

1. Add the variant to `Version` and fix every resulting compile error.
2. Add the specification documents and extract the tables into `spec/`.
3. Regenerate; review the diff of `VersionSet`s.
4. Walk through the specification's change log and update `protocol::message`
   and each affected operation.
