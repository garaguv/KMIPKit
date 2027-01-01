# Requests, responses, attributes and items

Part of the [C++ guide](../cpp.md).

## Request and response structs

Every KMIP operation has a generated `<Operation>Request` and
`<Operation>Response` struct in `kmipkit/generated/operations.hpp` (included by
`<kmipkit/kmipkit.hpp>`). Every struct supports C++20 designated initializers
and exposes `static constexpr spec::Operation operation` plus `wipe() noexcept`.

```cpp
kmipkit::CreateRequest req{};
req.object_type = kmipkit::spec::ObjectType::SymmetricKey;
req.attributes = kmipkit::Attributes{}
    .cryptographic_algorithm(kmipkit::spec::CryptographicAlgorithm::AES)
    .cryptographic_length(256)
    .usage(
        kmipkit::spec::CryptographicUsageMask::Encrypt
            | kmipkit::spec::CryptographicUsageMask::Decrypt)
    .name("app-key");

auto res = client.create(req);
std::cout << res.unique_identifier.text << '\n';
```

Every response also carries a `ResponseInfo info` field containing:

- `raw_ttlv`, `raw_json`, `raw_xml`: raw response bytes when available, each a
  `Secret` (they hold the same keys and data as the response).
- `extensions`: any vendor extension items returned by the server.
- `unread_attributes`: attributes preserved when `unreadable_attributes = UnreadableAttributes::Keep`.

## Identifiers (`Id`)

KMIP identifies objects by text string, by placeholder (inside a batch), by
batch item index, or, in KMIP 3.0, by name/reference:

```cpp
auto by_text = kmipkit::Id::of("key-1234");
auto placeholder = kmipkit::Id::placeholder(); // or another spec::UniqueIdentifier value
auto by_index = kmipkit::Id::at_index(0);
```

An identifier that is missing cannot be written in a shortcut, and is never
taken for the placeholder, which is said with `Id::placeholder()`; an empty text
(`Id::of("")`) is sent as it is, and the server says that there is no such object. In
a request written with its fields, a field that needs an `Id` and has none
(`Id{}`) is refused before it is sent.

`Id::by_name(name)` and `Id::reference(name)` are the two of KMIP 3.0: the
object that has that *Name*, and a reference. A server of KMIP 3.0 may name its objects by a
*Reference* in its answers, and take nothing else back. So give the next call the `Id` of the
response, and not its `text`; if you store the text, store its `kind` with it.

In the same way, the data of a cryptographic operation in a batch can be what
an earlier operation gave: `OperationData::output_of(spec::Data::Decrypt)`, or
`OperationData::output_of(index)` for the nth data of the batch, counting from 0; a negative number counts back. The shortcuts
`encrypt` and `decrypt` take one in place of the bytes, and from 1.3.0 on
`sign`, `signature_verify`, `mac` and `mac_verify` too. So that this
output does not leave the server either, mark the earlier request ephemeral
([batches](batches.md#keeping-an-output-on-the-server-ephemeral)).

Shortcut methods on `Client` and `AsyncPool` have overloads accepting both
`std::string_view` and `kmipkit::Id`.

## Attributes

`kmipkit::Attributes` is a fluent builder around KMIP attribute `Item`s:

```cpp
auto attrs = kmipkit::Attributes{}
    .name("signing-key")
    .cryptographic_algorithm(kmipkit::spec::CryptographicAlgorithm::ECDSA)
    .cryptographic_domain_parameters(kmipkit::spec::RecommendedCurve::P256)
    .usage(
        kmipkit::spec::CryptographicUsageMask::Sign
            | kmipkit::spec::CryptographicUsageMask::Verify)
    .extractable(false);
```

Typed fluent builders (`name`, `object_group`, `object_type`, `state`,
`unique_identifier`, `cryptographic_algorithm`, `cryptographic_length`,
`cryptographic_domain_parameters`, `cryptographic_parameters`, `usage`,
`sensitive`, `always_sensitive`, `extractable`, `never_extractable`,
`activation_date`, `deactivation_date`, `process_start_date`,
`protect_stop_date`, `lease_time`, `link`, `vendor_attribute`) and low-level TTLV helpers
(`add_integer`, `add_long_integer`, `add_enumeration`, `add_mask`,
`add_boolean`, `add_text`, `add_bytes`, `add_date_time`, `add_interval`,
`add_item`) cover every KMIP attribute.
`link(type, id, version)` takes the version of the client, since KMIP 3.0 has an
attribute for each type of link. `append(other)` adds the attributes of another
list, and `add_raw(item)` adds one that is sent without being checked.
Inspect attributes returned by *Get Attributes* via `attrs.items()`,
`attrs.at(index)`, `attrs.get(tag)` and `attrs.all(tag)`, or by name:
`attrs.name()`, `attrs.state()`, `attrs.usage()`, `attrs.object_type()`,
`attrs.cryptographic_algorithm()`, `attrs.cryptographic_length()` and
`attrs.unique_identifier()`, each empty if the list does not have it.
`attrs.is_raw(index)` says whether one was added with `add_raw`.

### Every attribute by its name

From 1.4.0 on, each attribute of KMIP also has a method that adds it, with the type of its
value, and one of the same name, without arguments, that reads it, so that no
tag is needed:

```cpp
kmipkit::types::UsageLimits usage_limits;
usage_limits.total = 1000;
usage_limits.unit = kmipkit::spec::UsageLimitsUnit::Object;
auto limited = kmipkit::Attributes{}
    .comment("rotated each quarter")
    .compromise_date(1767225600)
    .usage_limits(usage_limits);
if (const auto limits = limited.usage_limits()) {
    std::cout << limited.comment().value_or("") << " " << limits->total << "\n";
}
```

The first attribute of that name is read, and `std::nullopt` if the list has none, or
has it as another type than KMIP says: its item is still there, by tag. One that
is a structure throws what its `from_item` does ([below](#every-structure-of-kmip-by-its-fields)).
The links of KMIP 3.0 (*Private Key Link*, *Next Link*...) are each an
attribute that only 3.0 has; *Link* is the one of 2.0 and 2.1.

## Items: any structure of KMIP

Structures that KMIP allows to vary in shape (managed objects, cryptographic
parameters, revocation reasons, vendor extensions) are represented as
`kmipkit::Item`, a recursive value tree matching TTLV:

```cpp
auto item = kmipkit::Item::structure(
    kmipkit::spec::Tag::CryptographicParameters,
    {
        kmipkit::Item::enumeration(
            kmipkit::spec::Tag::BlockCipherMode,
            static_cast<std::uint32_t>(kmipkit::spec::BlockCipherMode::GCM)),
        kmipkit::Item::integer(kmipkit::spec::Tag::IVLength, 96),
        kmipkit::Item::integer(kmipkit::spec::Tag::TagLength, 16),
    });
```

Use `kmipkit::Structures` helpers for common KMIP objects (`key_block`,
`symmetric_key`, `public_key`, `private_key`, `certificate`, `secret_data`,
`opaque_object`, `revocation_reason`, `link`, `name`, `attribute_reference`,
`vendor_attribute`, `unique_identifier`, `username_password_credential`,
`key_wrapping_specification`, `cryptographic_domain_parameters`) and `kmipkit::CryptographicParameters` for
cipher/hash/padding parameters. Those with an identifier inside (`link`,
`unique_identifier`, `key_wrapping_specification`) take the KMIP version to
write it for, `client.version()`; `client.unique_identifier(tag, text)` makes an
identifier with another tag, for the version of that client.

Three more read an item: `object_type_of(object)` says which type of object it is,
and `link_type_of(link)` and `linked_object_of(link)`, the type of a *Link* and the
object it names. Each is empty if the item does not say.
In KMIP 3.0 a link may say the *Name* of the object instead of its identifier: `link_to` takes an `Id`
(`Id::by_name("new-key")`), and `linked_id_of(link)` gives one, with its kind. From 1.6.0 on.

The identifiers of KMIP 3.0 have types of their own (`Item::identifier`,
`Item::reference`, `Item::name_reference`); `as_text()` reads them as it reads
a Text String. Two items are equal (`==`) if their tag, type and value are; a *Big Integer* is its bytes, so `01` is not `00 01`.

`child(tag)` looks directly inside a structure and `find(tag)` at any depth;
`children_with(tag)` gives every direct child with that tag, and `count()` how
many items a structure has. `find`, `at(index)` and `children()` of an item
that is not `const` give the items inside to change in place, and `add(child)`
puts one more at the end.

The value is read with the function of its type: `as_integer`,
`as_long_integer`, `as_enumeration`, `as_mask`, `as_boolean`, `as_text`,
`as_bytes`, `as_date_time`, `as_interval` and `as_protocol_version`. Each is
empty if the item is of another type; `type()` says which it is, an
`ItemType`. Besides the constructors of the examples there are `Item::mask`,
`Item::boolean`, `Item::long_integer`, `Item::big_integer`, `Item::bytes`,
`Item::date_time`, `Item::date_time_extended` (in microseconds) and
`Item::interval`.

An item can be written and read outside a connection, in any of the three
encodings, and shown as text:

```cpp
const kmipkit::Item item =
    kmipkit::Item::text(kmipkit::spec::Tag::Comment, "billing-prod");
const std::vector<std::uint8_t> ttlv = item.encode(kmipkit::Encoding::Ttlv);
const kmipkit::Item back = kmipkit::Item::decode(kmipkit::Encoding::Ttlv, ttlv);
std::cout << back.describe() << '\n'; // for a log: key material is hidden
```

`Item::decode` reads TTLV of any size, and JSON or XML up to 16 MiB. Both take
a [`Naming`](settings.md#naming) for the forms of JSON and XML that are not
the standard's.

For bytes the program does not trust, `Item::decode(encoding, bytes, limits)`
reads within a `DecodeLimits`: `max_message_size`, the most bytes, in the three
encodings; `max_depth`, the deepest nesting (at most 128); and
`max_message_items`, the most items, counting each structure and each field. 0 is
the default of each: 16 MiB, for TTLV too, 64 levels, and 262,144 items, or one
for each 64 bytes of the first if that is more. What is beyond one throws
`LibraryError` of kind `InvalidArgument`. And `item.describe(naming)` writes what
is of the products in `naming.vendors` by its name instead of its number.

An item that cannot be written throws `InvalidArgumentError`, and nothing is
sent: an empty `Item` inside another, a tag that is not one, or a text that is
not UTF-8. The text of an item can have a zero character, from 1.4.0 on, so an
item that was read is written again as it was, but in XML, which has no such
character. A text field of a request or a structure still refuses one. In such a
field of a response it is given as U+FFFD; an `Item` has the text whole.

### Every structure of KMIP by its fields

`kmipkit::types` has a structure for each one of KMIP the Rust API has as a
type, with the same fields: `UsageLimits`, `KeyWrappingSpecification`,
`Digest`, `SplitKey`, `OpaqueObject`, `KeyBlock` and the rest.
`to_item()` makes the item that a request, a list of attributes or another
item takes, and `from_item(item)` reads the one of a response. One inside
another is given as it is, with no item in between:

```cpp
// Ask for a key wrapped with AES Key Wrap by the key `wrapping_key`.
kmipkit::types::KeyInformation with;
with.unique_identifier = kmipkit::Id::of(wrapping_key);
with.cryptographic_parameters = kmipkit::CryptographicParameters{
    .block_cipher_mode = kmipkit::spec::BlockCipherMode::NISTKeyWrap};
kmipkit::types::KeyWrappingSpecification how;
how.wrapping_method = kmipkit::spec::WrappingMethod::Encrypt;
how.encryption_key_information = with;

kmipkit::GetRequest wrapped_request{};
wrapped_request.unique_identifier = kmipkit::Id::of(key);
wrapped_request.key_wrapping_specification = how.to_item();
const auto got = client.get(wrapped_request);
const auto wrapped = kmipkit::types::SymmetricKey::from_item(got.object);
if (wrapped.key_block.wrapped_key_value) {
    std::cout << wrapped.key_block.wrapped_key_value->size() << " bytes of wrapped key\n";
}
```

From 2.0.0 on a structure can be given where an item is asked for, in a field of a
request, a shortcut or a list of attributes, with no `to_item()`; and each member of
a request and of a structure has a method, `with_` and its name, that returns the
object, to give several in a chain:

```cpp
kmipkit::types::RevocationReason superseded;
superseded.with_code(kmipkit::spec::RevocationReasonCode::Superseded).with_message("a newer one");
client.revoke(key, superseded).send();
```

What to look at in a program of before: a structure becomes an `Item` by itself, so
where the program has one function for `const Item&` and another for a type made from
anything (`const std::any&`), a call with a structure does not say which: give
`to_item()`, or the type.

What to know of them
([decision 0065](../decisions/0065-a-type-for-every-structure.md)):

- **A whole message.** `types::RequestMessage` and `types::ResponseMessage` are written in the version of their header.
  The library writes the *Batch Count* of KMIP 2.x, and a header on its own has none.
  Messages, headers and batch items each have `to_item()` and `from_item(item)`.
  The message that a request hook is given is read with
  `types::RequestMessage::from_item(message)`, and one that arrived with
  `types::ResponseMessage::from_item(Item::decode(Encoding::Ttlv, got.raw_ttlv))`.
  A payload is written as it is given: make it with the version of the header.
  A result that says *Operation Failed* and has no *Result Reason* is read, but it is an error to write it.
- **Other structures** are written as KMIP 2.1 writes them,
  or as 3.0 if they have fields only 3.0 has. A request sends each as its
  connection's version does, or fails if that version cannot say it. One of a
  response is read whatever its version.
- **Nothing is lost without a word.** A value of an enumeration the library
  does not know is its number. A field the structure has no place for, a
  required one that is absent or one repeated where it cannot be is an
  `InvalidArgumentError` that names it, and the item can still be read by tag.
- **The key of a `KeyBlock` is one of three**: `key_material`, the bytes of
  most formats; `key_material_structure`, an item that
  `TransparentRsaPrivateKey` and the other transparent formats make and read
  (and `SeedPrivateKey`); or `wrapped_key_value`, with `key_wrapping_data`.
- **Two of them have a `tag`**, because their item may have one of two.
  `KeyInformation` is an *Encryption Key Information* or, with
  `Tag::MACSignatureKeyInformation`, a *MAC/Signature Key Information*;
  `RngParameters` is *RNG Parameters* or, with `Tag::RandomNumberGenerator`,
  a *Random Number Generator*. Absent is the first. Reading an item fills
  it, so what is read is written with the same tag; inside another structure
  the field decides it.
- **A credential for a request's header** is `CredentialDevice`,
  `CredentialAttestation`, `CredentialOneTimePassword`,
  `CredentialHashedPassword`, `CredentialTicket`,
  `CredentialUsernameAndPassword` or, in KMIP 3.0 only, `CredentialPassword`
  and `CredentialCertificate`: its item goes in
  `ClientOptions::credentials` or `client.add_credential`. The credentials
  KMIP 3.0 stores as objects are `PasswordCredential`, `DeviceCredential`,
  `OtpCredential` and `HashedPasswordCredential`.
- **Keys and passwords are a `Secret`**, erased when it is destroyed;
  `wipe()` erases those of a structure before
  ([secrets](safety.md#secrets)).

### The key inside an object

`client.key_bytes(object)` gives the key or secret of an object that *Get*
returned, as a `Secret`, and `Structures::key_bytes(object, version)` does it
without a client. It throws `InvalidArgumentError`, saying why, if the object
has no key in bytes (a wrapped key, a certificate).

### The names of the specification

`tag_name`, `value_name`, `mask_describe`, `version_name` and `link_tag`
(`kmipkit/version.hpp`) say how the specification calls a number,
`tag_in_version(tag, version)` whether a version of KMIP has a tag, and
`library_version()` and `abi_version()` which `kmipkit_c` is running, and
`openssl_version()` (from 1.1.0 on) which OpenSSL it runs with, and `fips_state()`
(from 1.5.0 on) whether [its FIPS module is in use](diagnostics.md#whether-the-fips-module-is-in-use).

For a name that a program reads from its configuration,
`value_from_name(Tag::HashingAlgorithm, "SHA-256")` and
`tag_from_name("Unique Identifier")` take the name of the specification or that
of JSON and XML (`SHA_256`, `UniqueIdentifier`), as it is written there, and give
nothing if there is none; `value_in_version(tag, value, version)` says whether a
version of KMIP has a value. `tag_wire_name(tag)` and
`value_wire_name(tag, value)` give the name of JSON and XML; `all_tags()` is
every tag, and `values_of(tag)` every value of the enumeration a tag holds, or
every bit of its mask. A *PKCS#11 Function* and a *PKCS#11 Return Code* have the names of PKCS#11
(`C_Initialize`, `OK`), which a message has as their number. All this from 1.6.0 on.

## More than the fields: a call

To attach per-call overrides (asynchronous indicator, custom vendor extension
items, server-compatibility settings, or an exchange timeout), pass
`kmipkit::CallOptions` to `client.send(req, call_opts)` or
`client.send_raw(req, call_opts)`:

```cpp
kmipkit::CallOptions call{};
call.asynchronous = kmipkit::spec::AsynchronousIndicator::Optional;
call.extensions.push_back(kmipkit::Item::text(kmipkit::Tag{0x54A001}, "ticket-4711")); // a tag of the vendor's

auto res = client.send(req, call);
```

## A payload you write yourself

`client.send_operation` takes the number of an operation of KMIP, from 1.5.0 on,
and the fields of its *Request Payload* as you write them: for a field that its
own request does not have. The payload of the answer comes back as an item,
unread:

```cpp
kmipkit::Item answer = client.send_operation(
    kmipkit::spec::to_raw(kmipkit::spec::Operation::Get),
    {kmipkit::Item::text(kmipkit::Tag::UniqueIdentifier, key)});
if (const kmipkit::Item* found = answer.child(kmipkit::Tag::SymmetricKey)) {
    std::cout << found->describe() << '\n';
}
```

The fields are sent as given: the library checks none of them, and the server
says what is wrong with them. The rest is as in the operation's own request: the
credentials, the request hook, whether it is sent again, and that the answer is
about the object the payload names. An operation the KMIP version of the
connection does not have, and a number that is of no operation, are an
`ErrorKind::InvalidRequest`, and nothing is sent. `AsyncPool::send_operation`
does it without waiting, and `Batch::add_operation` in a batch, whose answer
`BatchResults::get` gives.

## A message already encoded

`client.exchange` sends a whole request message that the program encoded, in
TTLV, through the connection of the client, and gives the answer in TTLV: to
send again a message that was kept, or to see what a server does with one that
is not valid. From 1.5.0 on.

```cpp
kmipkit::Item send_kept(kmipkit::Client& client, std::span<const std::uint8_t> kept) {
    kmipkit::CallOptions call{};
    call.exchange_timeout = std::chrono::seconds(10);
    const kmipkit::Secret answer = client.exchange(kept, call);
    return kmipkit::Item::decode(kmipkit::Encoding::Ttlv, answer.span());
}
```

**The credentials of the client are not added**: the message has to have its
own, or the server has to know the client by its certificate. The message is
sent as it is, and the answer is not judged: a refusal of the server is an
answer as any other, not an exception. What is of the connection holds: its
limits of size, its time limits (`CallOptions::exchange_timeout` for this
message), its encoding (a connection in JSON or XML translates the two), opening
it again when it was lost, and the trace. A message that may have reached the
server is never sent again. The [request hook](request-hook.md) is shown it, and
lets it go or refuses it. `AsyncPool::exchange` does it without waiting.

### The payload as an item

The payload that goes in such a message is made from the typed request, and the one of an answer
is read as the typed response, both in the version of the message. From 1.6.0 on.

```cpp
kmipkit::GetResponse get(kmipkit::Client& client, const std::string& id) {
    kmipkit::GetRequest request{};
    request.unique_identifier = kmipkit::Id::of(id);
    const kmipkit::Item payload = request.to_item(client.version());
    const kmipkit::Item answer = client.send_operation(
        static_cast<std::uint32_t>(kmipkit::spec::Operation::Get), payload.children());
    return kmipkit::GetResponse::from_item(answer, client.version());
}
```

It works for every operation, both ways: a request from its item too, as a transport of the program
gets one or a [request hook](request-hook.md) sees one, and the item of a response, for a transport that
answers by itself. The `info.extensions` of a response go with it, and nothing else of its `info`. A request that the version cannot say is an `InvalidRequestError`, and an
item that is not the payload of that operation an `InvalidArgumentError`. The whole message, with its
header and its batch items, [has its types too](#every-structure-of-kmip-by-its-fields): `types::RequestMessage` and `types::ResponseMessage`.

## Payloads the library does not read

`client.send_raw(req)` and `client.send_raw(req, call)` execute any operation
and return the raw response payload as a `kmipkit::Item` without parsing it
into a typed response struct. The same method exists on `AsyncPool`.
