# Adding a KMIP operation

Each KMIP operation is one self-contained file in
`crates/kmipkit/src/protocol/operations/`, readable side by side with the
specification: the payloads are declared as tables, like the specification's
own. `revoke.rs` is a short complete example; `query.rs` shows nested
structures; `register.rs` shows a field without a tag of its own and a rule
between two fields; `poll.rs` shows a payload written by hand.

## Steps

1. **Read the specification** for the operation in every version (2.0, 2.1,
   3.0). Note the request and response payload tables, which fields are
   required in which version, and the error table.
2. **Look at the vectors**: which shapes of the payload appear in
   `tests/vectors/oasis/` (optional fields, value types). Where the vectors
   and the tables disagree, follow the more permissive of the two and say so
   in the module comment (for example, *Process* in `process.rs`).
3. **Create the file** `operations/<operation_name>.rs` with:
   - A module comment citing the section of the specification and saying how
     the versions differ.
   - The request and the response, each declared with `payload!`: one line per
     row of the specification's table, in the same order.
   - `operation!(XxxRequest, Xxx, XxxResponse)`, which names the operation's
     value and its response type.

   ```rust,ignore
   payload! {
       /// The request payload of *Revoke*.
       pub struct RevokeRequest in RequestPayload {
           /// *Unique Identifier* of the object to revoke.
           pub unique_identifier: Option<Identifier> = Target[UniqueIdentifier],
           /// *Revocation Reason*. Required in KMIP 2.x.
           pub revocation_reason: Option<RevocationReason> = Reason[RevocationReason],
           /// *Compromise Occurrence Date*.
           pub compromise_occurrence_date: Option<i64> = Optional<DateTime>[CompromiseOccurrenceDate],
       }
   }

   operation!(RevokeRequest, Revoke, RevokeResponse);
   ```

   Each line is `field: Rust type = kind[tag]`. It gives the code that writes
   and reads the field and its line of the description a program can ask for
   ([`protocol::description`](rust/requests.md#what-a-message-is-made-of)), whose
   text is the comment of the field. The kinds and encodings are in
   `protocol/layout.rs`:

   | Kind | Field | Rust type |
   |---|---|---|
   | `Required<E>` | always present | `T` |
   | `Optional<E>` | may be absent | `Option<T>` |
   | `Repeated<E>` | zero or more times | `Vec<T>` |
   | `Target` | the *Unique Identifier* of a request: optional in 2.x, required in 3.0 | `Option<Identifier>` |
   | `AnyObject`, without `[tag]` | a managed object, whose tag is its own | `ManagedObject` |
   | `Rest`, without `[tag]` | what no other field took: the items a vendor defines | `Vec<Ttlv>` |

   | Encoding `E` | Value `T` |
   |---|---|
   | `Integer`, `LongInteger`, `Interval`, `Boolean`, `TextString`, `ByteString`, `BigInteger`, `DateTime`, `DateTimeExtended` | the matching Rust type |
   | `SecretByteString` | `Secret<Vec<u8>>`: a Byte String whose tag can hold a secret (*Data*, a seed...), erased from memory when dropped. See [secrets.md](secrets.md) |
   | `SecretOf<E>` | the same for another encoding: `SecretOf<TextString>` is `Secret<String>` |
   | `Any` | `Value`: an item of any type |
   | `Enumerate<X>` | `Enumerated<X>`, for a generated enumeration `X` |
   | `ExtensionEnumeration` | `u32`, for enumerations KMIP does not list |
   | `BitMask<X>` | a generated mask `X` |
   | `Typed<X>` | any structure `X` (declared with `structure!`, or with a hand-written `Item` and its `description::Described`) |
   | `Attributes`, `OneAttribute`, `StorageMasks` | `Vec<Attribute>`, `Attribute`, `Vec<ProtectionStorageMask>` |

   An optional list is `Option<Vec<_>>`: an empty structure on the wire is
   not the same as none, and nothing is dropped.

   Structures that only this operation uses are declared in the same file
   with `structure!` (same syntax, without `in ...`); those shared by several
   operations live in `operations/data.rs`. Its name has to be that of a tag;
   one that has none says its name (`pub struct KeyInformation as
   "KeyInformation"`), and one whose `Debug` hides more than its `Secret`s is
   declared `without Debug`.

   A rule between two fields goes after the table: `check` and a function of
   the payload, called before it is written and after it is read (`register.rs`).
4. **Declare it** in `operations/mod.rs` (`mod` and `pub use`), and in the list
   of `protocol/description/mod.rs`: the crate does not compile
   while an operation of the specification is missing there.
5. **Handle version differences.** Fields that merely do not exist in a
   version need no code: `Reader` and `Writer` check every tag against its
   generated `VersionSet`. A field whose rule changes between versions gets
   its own kind: a small type implementing `layout::Field` with an exhaustive
   `match` on `Version` (see `Target` in `layout.rs`, or `Reason` in
   `revoke.rs`), which says the same in its `REQUIRED`, its `FORMS` or its
   `TAG_IN_3_0`; see [versioning.md](versioning.md).
6. **Write the payload by hand only if a table cannot express it**: one that
   belongs to another operation (*Poll*). Implement `Payload`
   with `fields::Reader` and `fields::Writer`, reusing the kinds for the
   ordinary fields, and `description::Table` with the same fields, and leave a
   comment saying why it is hand-written.
   A response written by hand also declares the fields `pub raw_ttlv`,
   `pub raw_json` and `pub raw_xml`, all `Raw` (the message it was read
   from; `payload!` adds them to the others), sets them to `Raw::default()`
   when decoding, and implements `Response` to give them (see `poll.rs`).
   It declares `pub extensions: Vec<Ttlv>` too: the fields with a vendor's
   tag, taken with `Reader::extensions` before `finish` and written back
   last ([vendors.md](vendors.md)).
7. **Add the fluent call** in the file of `client/calls/` for its group: a
   method of `Client` that takes what the operation always needs, and methods
   of `Call<'_, XxxRequest>` for what is asked most often. Every other field
   is reachable with `Call::with`. They only fill the request.
8. **Regenerate the code**: `cargo xtask generate`. The operation gets its C
   structures and its `kmip_<operation>` functions from the payloads just
   written ([c-abi.md](c-abi.md#how-it-is-made)); if a field has a type the
   ABI has no C form for, the command says so.
   The bindings get its request and its response in each language, without
   writing a line
   ([decision 0020](decisions/0020-the-bindings.md)).
9. **Test it:**
   - add the operation to the `implemented!` table of
     `crates/kmipkit/tests/oasis_operations.rs`: every payload of the
     operation in the vectors must then round-trip;
   - add its call to `call_everything` in `tests/client_calls.rs`, which
     fails while an operation of the specification has no call;
   - `cargo test -p kmipkit --lib description` builds payloads of the operation
     from its description, and gives the library each with one fault: what it
     says and what the code does have to be the same;
   - unit tests for what the vectors do not cover: fields they never use,
     rejection in versions that do not define the operation or a field;
   - if the fake server (`tests/fake/mod.rs`) can answer it in a few lines, a
     client test in `tests/client.rs`;
   - add its request and its response to the list at the end of
     `fuzz/fuzz_targets/payloads.rs`, so that the fuzzer reads them too
     (`cargo xtask check` fails while they are missing).
10. **Document it.** The doc comments of the payload are what C, Java,
    C#, C++, Python, Go and Node.js show too: they are copied into the generated code. The
    Rust guide lists the call of every operation in
    [`rust/operations.md`](rust/operations.md);
    `cargo xtask doc-examples --check` fails while a call is missing from
    it. Then give it its page in every language: write what it is for in
    [`docs/operations.yaml`](operations.yaml), run
    `cargo xtask operation-pages`, and write the two examples of each page
    it made ([how](testing.md#a-page-for-each-operation)).

## What not to do

- Do not write tags or enumeration values as numbers
  ([decision 0005](decisions/0005-no-hardcoded-protocol-constants.md));
  `cargo xtask check` fails if you do.
- Do not compare version numbers (`version >= ...`). Use the `VersionSet` of
  the tag or value, or an exhaustive `match`.
- Do not add a second way to send an operation. A request type, one client
  method and its `Call` methods are the whole surface
  ([decision 0006](decisions/0006-request-response-per-operation.md)).
