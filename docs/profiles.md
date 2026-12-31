# Server profiles and settings

KMIP servers differ: in the forms they read where KMIP allows two, and in
what they do where they do not follow KMIP. This library does what KMIP
says unless it is told otherwise, and keeps what each known server needs in
a **profile**: the settings that make the client work with one product at
one version, each with the reason.

The examples of this page use the profile of Eviden KMS (formerly Cosmian KMS) 5.30.0 because it
was the first one written. Nothing here is particular to it: any profile,
built in or loaded from a file, is used the same way.

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

- [Three levels](#three-levels): the call, the connection, the profile, the
  standard.
- [Profiles](#profiles): which exist, how to choose one, and what an unknown
  version does.
- [Detecting the profile of a server](#detecting-the-profile-of-a-server):
  asking the server what it is, and which profile there is for it.
- [Loading a profile at run time](#loading-a-profile-at-run-time): a
  profile in a file, for a server the library has none for.
- [Making a profile with the probe](#making-a-profile-with-the-probe):
  measuring a server there is no profile for.
- [Every point where servers differ](#every-point-where-servers-differ): the
  inventory, with the default, the setting, and who may change it.
- [Adding a profile](#adding-a-profile).

The decisions are [0022](decisions/0022-server-profiles-and-settings-precedence.md)
and [0031](decisions/0031-discovering-and-loading-server-profiles.md); the
format of a profile is [profiles/format.md](profiles/format.md); the
program that writes one is [probe.md](probe.md); what the
library does for each server it was tested against is in
[interop.md](interop.md#servers-tested).

## Three levels

What a message uses is decided, the most specific first, by:

1. **The call**: `Call` (`client.create_aes_key(256, KeyPurpose::Encrypt)?.mask_names(MaskNames::Number)`),
   `Batch` (`client.batch().mask_names(..)`), and `CallOptions` for a
   request built by hand (`send_with`, `send_raw`, `validate_request`,
   `preview_request`); the asynchronous client has the same. In C,
   `kmip_call` and `kmip_batch_set_call`.
2. **The connection**: `Client::builder(host)` and the pools made from it,
   or `Client::set_settings` later
   ([on a live connection](#changing-the-settings-of-a-live-connection)).
   In C, `kmip_options`, or `kmip_client_set_settings` later.
3. **The server's profile**, if the connection has one
   (`ClientBuilder::profile`; in C, `profile_product` and `profile_version`
   of `kmip_options`).
4. **The standard**, for what none of them says.

```rust
use kmipkit::client::{EnumerationNames, MaskNames};
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::{Client, profiles};

let mut client = Client::builder("kms.example.com")
    .tls(tls)
    // Cosmian KMS 5.30.0 reads masks and enumerations only as numbers in JSON.
    .profile(profiles::cosmian_kms("5.30.0")?)
    // The connection comes before the profile...
    .enumeration_names(EnumerationNames::ByName)
    .connect()?;
// ...and a call before the connection.
client
    .create_aes_key(256, KeyPurpose::Encrypt)?
    .mask_names(MaskNames::ByName)
    .send()?;
```

The result does not depend on the order in which a builder is told things:
`.mask_names(..)` before or after `.profile(..)` comes first either way.
`Settings` holds the same choices as values, for a program that reads them
from its configuration (`ClientBuilder::settings`, `Call::settings`,
`Settings::or` to merge two).

A program that talks to several servers makes one client for each, with
that server's profile, and the same calls go to all of them: it never asks
which server it is talking to.

## In each language

Every language has every setting, the profile, and the three levels; only
the spelling changes. Each value is an enumeration of the language; what is
not given (`null`, `None`, `0`) is left to the next level. The pages of each
language say more: [C](c/options.md#server-compatibility),
[Java](java/settings.md#server-compatibility),
[C#](csharp/settings.md#server-compatibility),
[C++](cpp/settings.md#server-compatibility),
[Python](python/settings.md#server-compatibility),
[Go](go/settings.md#server-compatibility),
[Node.js](node/settings.md#server-compatibility).

| | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|---|---|---|---|---|---|---|---|
| Every profile, built in and loaded | `profiles::tables()` (`profiles::ALL`: the built-in ones) | `kmip_profile_count()`, `kmip_profile_at(i)` | `Profile.all()` | `Profile.All()` | `Profile::all()` | `Profile.all()` | `kmipkit.Profiles()` | `Profile.all()` |
| A profile | `profiles::find(product, version)` | `kmip_profile_find(product, version, &profile, &error)`, or `kmip_profile_check` | `Profile.find(product, version)` | `Profile.Find(product, version)` | `Profile::find(product, version)` | `Profile.find(product, version)` | `kmipkit.FindProfile(product, version)` | `Profile.find(product, version)` |
| ...what it sets, and why | `profile.entries()`: `Entry`, `Note` | `kmip_profile_entry_count`, `kmip_profile_entry_at`: `kmip_profile_entry` | `profile.entries()`: `Profile.Entry`, `Profile.Note` | `profile.Entries()`: `ProfileEntry`, `ProfileNote` | `profile.entries()`: `ProfileEntry`, `ProfileNote` | `profile.entries()`: `ProfileEntry`, `ProfileNote` | `profile.Entries()`: `ProfileEntry`, `ProfileNote` | `profile.entries()`: `ProfileEntry`, `ProfileNote` |
| ...as settings | `profile.settings()`, `profile.negotiation()` | `kmip_profile_settings`, `kmip_profile_negotiation` | `profile.settings()`, `profile.negotiation()` | `profile.Settings()`, `profile.Negotiation()` | `profile.settings()`, `profile.negotiation()` | `profile.settings()`, `profile.negotiation()` | `profile.Settings()`, `profile.Negotiation()` | `profile.settings()`, `profile.negotiation` |
| ...its name and product | `profile.product_name()`, `profile.version()`, `profile.name()`, `profile.product()` | `kmip_profile_product`, `kmip_profile_version`, `kmip_profile_name`, `kmip_profile_vendor` | `product()`, `version()`, `name()`, `vendor()` | `Product`, `Version`, `Name`, `Vendor()` | `product()`, `version()`, `name()`, `vendor()` | `product`, `version`, `name()`, `vendor()` | `Product`, `Version`, `Name()`, `Vendor()` | `product`, `version`, `name`, `vendor` |
| ...where it comes from | `profile.table()`: `source`, `built_in`, `identifies` | `kmip_profile_source`, `kmip_profile_built_in`, `kmip_profile_identifies` | `source()`, `builtIn()`, `identifies()` | `Source`, `BuiltIn`, `Identifies()` | `source()`, `built_in()`, `identifies()` | `source`, `built_in`, `identifies` | `Source()`, `BuiltIn()`, `Identifies()` | `source`, `builtIn`, `identifies` |
| Which profile a server needs | `client.detect_profile()` (also `.await` on `aio::Client`), `profiles::identify(&answer)`: `Detected` | `kmip_profile_detect(client, &detected, &error)`, `kmip_async_detect_profile(pool, completion, user, &error)`, `kmip_profile_identify(&answer, &detected, &error)`: `kmip_detected` | `client.detectProfile()`, `pool.detectProfile()` (`AsyncPool`), `Profile.identify(answer)`: `Profile.Detected` | `client.DetectProfile()`, `pool.DetectProfileAsync()` (`AsyncPool`), `Profile.Identify(answer)`: `DetectedProfile` | `client.detect_profile()`, `pool.detect_profile()` (`AsyncPool`), `Profile::identify(answer)`: `DetectedProfile` | `client.detect_profile()`, `await pool.detect_profile()` (`AsyncPool`), `Profile.identify(answer)`: `DetectedProfile` | `client.DetectProfile()`, `pool.DetectProfile(ctx)` (`AsyncPool`), `kmipkit.IdentifyProfile(answer)`: `DetectedProfile` | `await client.detectProfile()`, `await pool.detectProfile()` (`AsyncPool`), `Profile.identify(answer)`: `DetectedProfile` |
| A profile from a file | `Profile::from_file(path, version)`, `Profile::from_str(text, version)`, `profiles::load_file`, `load_str`, `validate` (feature `profile-files`) | `kmip_profile_load_file`, `kmip_profile_load_text`, `kmip_profile_validate` | `Profile.fromFile`, `fromString`, `load`, `loadText`, `validate` | `Profile.FromFile`, `FromString`, `Load`, `LoadText`, `Validate` | `Profile::from_file`, `from_string`, `load`, `load_text`, `validate` | `Profile.from_file`, `from_text`, `load`, `load_text`, `validate` | `kmipkit.LoadProfile`, `ParseProfile`, `LoadProfileFile`, `LoadProfileText`, `ValidateProfile` | `Profile.fromFile`, `fromText`, `load`, `loadText`, `validate` |
| ...for a connection | `.profile(p)` | `profile_product`, `profile_version` of `kmip_options` | `ClientOptions.profile(p)` | `ClientOptions.WithProfile(p)` | `ClientOptions::with_profile(p)` | `Options(profile=p)` | `Options.Profile` | `profile` of the `Options` |
| The connection's settings | `Client::builder(host).mask_names(..)` | fields of `kmip_options` | `ClientOptions.maskNames(..)` | `ClientOptions.WithMaskNames(..)` | `ClientOptions::mask_names` | `Options(mask_names=..)` | `Options.MaskNames` | `maskNames` of the `Options` |
| A call's settings | `client.create(..).mask_names(..)`, `CallOptions` for `send_with`, `send_raw`, `validate_request`, `preview_request` | fields of `kmip_call` | `Call.maskNames(..)`, given to `send`, `sendRaw`, `validateRequest`, `previewRequest` (of `Client` and `AsyncPool`) | `Call.WithMaskNames(..)`, given to `Send`, `SendRaw` (of `Client`), `SendAsync`, `SendRawAsync` (of `AsyncPool`), `ValidateRequest`, `PreviewRequest` (of both) | `CallOptions::mask_names`, given to `send`, `send_raw`, `validate_request`, `preview_request` (of `Client` and `AsyncPool`) | `Call(mask_names=..)`, the `call=` of every operation and of `send`, `send_raw`, `validate_request`, `preview_request` | `CallOptions.MaskNames`, given to `SendWith`, `SendRaw`, `ValidateRequest`, `PreviewRequest`, and to `AsyncPool.Go`, `GoRaw`, `SendRaw` | `maskNames` of the `Call`: the `call` of every operation, and the last argument of `send`, `sendRaw`, `validateRequest`, `previewRequest` (of `Client` and `AsyncPool`) |
| A batch's settings | `client.batch().mask_names(..)` | `kmip_batch_set_call` | `Batch.maskNames(..)` | `Batch.WithMaskNames(..)` | `Batch::call_options(call)` | `Batch(mask_names=..)` | `Batch.MaskNames` | `new Batch({ maskNames })` |
| The settings as one value | `Settings`, `Settings::or` | `kmip_settings` | `Settings`, `Settings.or` | `Settings`, `Settings.Or` | `Settings`, `Settings::or_else` | `Settings`, `Settings.or_` | `Settings`, `Settings.Or` | `Settings`, a plain object: `{ ...b, ...a }` |
| ...given to a connection, a call, a batch | `.settings(s)` of the builder, `Call`, `Batch`, `CallOptions` | the fields of `kmip_options`, `kmip_call` | `ClientOptions.settings(s)`, `Call.settings(s)`, `Batch.settings(s)` | `ClientOptions.WithSettings(s)`, `Call.WithSettings(s)`, `Batch.WithSettings(s)` | `ClientOptions::with_settings(s)`, `CallOptions::with_settings(s)`, `Batch::settings(s)` | `Options.with_settings(s)`, `Call.with_settings(s)`, `Batch.set_settings(s)` | `Options.SetSettings(s)`, `CallOptions.SetSettings(s)`, `Batch.SetSettings(s)` | `withSettings(given, settings)`, `batch.setSettings(s)` |
| A client already connected | `client.set_settings(s)`, `client.settings()` | `kmip_client_set_settings`, `kmip_client_settings` | `client.setSettings(s)`, `client.settings()` | `client.SetSettings(s)`, `client.Settings()` | `client.set_settings(s)`, `client.settings()` | `client.set_settings(s)`, `client.settings()` | `client.SetSettings(s)`, `client.Settings()` | `await client.setSettings(s)`, `await client.settings()` |
| A listener's forms | `ListenerConfig::naming(Naming)` | `naming` of `kmip_listener_options` | `ListenerOptions.naming(Naming)` | `ListenerOptions.WithNaming(Naming)` | `ListenerOptions::naming` | `ListenerOptions(naming=Naming(..))` | `ListenerOptions.Naming` | `naming` of the `ListenerOptions` |
| Two servers, one with a profile, and a call with a setting of its own | [`profiles.rs`](../crates/kmipkit/examples/profiles.rs) | [`profiles.c`](../crates/kmipkit-ffi/examples/profiles.c) | [`Profiles.java`](../bindings/java/examples/Profiles.java) | [`Profiles.cs`](../bindings/csharp/examples/Profiles.cs) | [`profiles.cpp`](../bindings/cpp/examples/profiles.cpp) | [`profiles.py`](../bindings/python/examples/profiles.py) | [`examples/profiles`](../bindings/go/examples/profiles/main.go) | [`profiles.ts`](../bindings/node/examples/profiles.ts) |

The settings, with the values of each (the default first):

| Rust | C constants | Java | C# | C++ | Python | Go | Node.js |
|---|---|---|---|---|---|---|---|
| `tag_names`: `TagNames::{ByName, Hexadecimal}` | `KMIP_TAG_NAMES_*` | `tagNames`: `TagNames.{BY_NAME, HEXADECIMAL}` | `TagNames`: `TagNames.{ByName, Hexadecimal}` | `tag_names`: `TagNames::{ByName, Hexadecimal}` | `tag_names`: `TagNames.{BY_NAME, HEXADECIMAL}` | `TagNames`: `TagNames{ByName, Hexadecimal}` | `tagNames`: `TagNames.{BY_NAME, HEXADECIMAL}` |
| `enumeration_names`: `EnumerationNames::{ByName, Hexadecimal}` | `KMIP_ENUMERATION_NAMES_*` | `enumerationNames`: `EnumerationNames.{BY_NAME, HEXADECIMAL}` | `EnumerationNames`: `EnumerationNames.{ByName, Hexadecimal}` | `enumeration_names`: `EnumerationNames::{ByName, Hexadecimal}` | `enumeration_names`: `EnumerationNames.{BY_NAME, HEXADECIMAL}` | `EnumerationNames`: `EnumerationNames{ByName, Hexadecimal}` | `enumerationNames`: `EnumerationNames.{BY_NAME, HEXADECIMAL}` |
| `mask_names`: `MaskNames::{ByName, Number}` | `KMIP_MASK_NAMES_*` | `maskNames`: `MaskNames.{BY_NAME, NUMBER}` | `MaskNames`: `MaskNames.{ByName, Number}` | `mask_names`: `MaskNames::{ByName, Number}` | `mask_names`: `MaskNames.{BY_NAME, NUMBER}` | `MaskNames`: `MaskNames{ByName, Number}` | `maskNames`: `MaskNames.{BY_NAME, NUMBER}` |
| `extension_names`: `ExtensionNames::{Hexadecimal, ByName}` | `KMIP_EXTENSION_NAMES_*` | `extensionNames`: `ExtensionNames.{HEXADECIMAL, BY_NAME}` | `ExtensionNames`: `ExtensionNames.{Hexadecimal, ByName}` | `extension_names`: `ExtensionNames::{Hexadecimal, ByName}` | `extension_names`: `ExtensionNames.{HEXADECIMAL, BY_NAME}` | `ExtensionNames`: `ExtensionNames{Hexadecimal, ByName}` | `extensionNames`: `ExtensionNames.{HEXADECIMAL, BY_NAME}` |
| `json_numbers`: `JsonNumbers::{Number, Hexadecimal}` | `KMIP_JSON_NUMBERS_*` | `jsonNumbers`: `JsonNumbers.{NUMBER, HEXADECIMAL}` | `JsonNumbers`: `JsonNumbers.{Number, Hexadecimal}` | `json_numbers`: `JsonNumbers::{Number, Hexadecimal}` | `json_numbers`: `JsonNumbers.{NUMBER, HEXADECIMAL}` | `JSONNumbers`: `JSONNumbers{Number, Hexadecimal}` | `jsonNumbers`: `JsonNumbers.{NUMBER, HEXADECIMAL}` |
| `json_date_times`: `JsonDateTimes::{Text, Hexadecimal}` | `KMIP_JSON_DATE_TIMES_*` | `jsonDateTimes`: `JsonDateTimes.{TEXT, HEXADECIMAL}` | `JsonDateTimes`: `JsonDateTimes.{Text, Hexadecimal}` | `json_date_times`: `JsonDateTimes::{Text, Hexadecimal}` | `json_date_times`: `JsonDateTimes.{TEXT, HEXADECIMAL}` | `JSONDateTimes`: `JSONDateTimes{Text, Hexadecimal}` | `jsonDateTimes`: `JsonDateTimes.{TEXT, HEXADECIMAL}` |
| `structure_types`: `StructureTypes::{Omitted, Written}` | `KMIP_STRUCTURE_TYPES_*` | `structureTypes`: `StructureTypes.{OMITTED, WRITTEN}` | `StructureTypes`: `StructureTypes.{Omitted, Written}` | `structure_types`: `StructureTypes::{Omitted, Written}` | `structure_types`: `StructureTypes.{OMITTED, WRITTEN}` | `StructureTypes`: `StructureTypes{Omitted, Written}` | `structureTypes`: `StructureTypes.{OMITTED, WRITTEN}` |
| `xml_namespace`: `XmlNamespace::{Omitted, Written}` | `KMIP_XML_NAMESPACE_*` | `xmlNamespace`: `XmlNamespace.{OMITTED, WRITTEN}` | `XmlNamespace`: `XmlNamespace.{Omitted, Written}` | `xml_namespace`: `XmlNamespace::{Omitted, Written}` | `xml_namespace`: `XmlNamespace.{OMITTED, WRITTEN}` | `XMLNamespace`: `XMLNamespace{Omitted, Written}` | `xmlNamespace`: `XmlNamespace.{OMITTED, WRITTEN}` |
| `text_reading`: `TextReading::{Lenient, Strict}` | `KMIP_TEXT_READING_*` | `textReading`: `TextReading.{LENIENT, STRICT}` | `TextReading`: `TextReading.{Lenient, Strict}` | `text_reading`: `TextReading::{Lenient, Strict}` | `text_reading`: `TextReading.{LENIENT, STRICT}` | `TextReading`: `TextReading{Lenient, Strict}` | `textReading`: `TextReading.{LENIENT, STRICT}` |
| `unreadable_attributes`: `UnreadableAttributes::{Fail, Keep}` | `KMIP_UNREADABLE_ATTRIBUTES_*` | `unreadableAttributes`: `UnreadableAttributes.{FAIL, KEEP}` | `UnreadableAttributes`: `UnreadableAttributes.{Fail, Keep}` | `unreadable_attributes`: `UnreadableAttributes::{Fail, Keep}` | `unreadable_attributes`: `UnreadableAttributes.{FAIL, KEEP}` | `UnreadableAttributes`: `UnreadableAttributes{Fail, Keep}` | `unreadableAttributes`: `UnreadableAttributes.{FAIL, KEEP}` |
| `negotiation` (the connection only): `Negotiation::{UnreadableIsRefusal, OnlyRefusals}` | `KMIP_NEGOTIATION_*` | `negotiation`: `Negotiation.{UNREADABLE_IS_REFUSAL, ONLY_REFUSALS}` | `Negotiation`: `Negotiation.{UnreadableIsRefusal, OnlyRefusals}` | `negotiation`: `Negotiation::{UnreadableIsRefusal, OnlyRefusals}` | `negotiation`: `Negotiation.{UNREADABLE_IS_REFUSAL, ONLY_REFUSALS}` | `Negotiation`: `Negotiation{UnreadableIsRefusal, OnlyRefusals}` | `negotiation`: `Negotiation.{UNREADABLE_IS_REFUSAL, ONLY_REFUSALS}` |
| `identifier_check` (no profile sets it): `IdentifierCheck::{Match, Off}` | `KMIP_IDENTIFIER_CHECK_*` | `identifierCheck`: `IdentifierCheck.{MATCH, OFF}` | `IdentifierCheck`: `IdentifierCheck.{Match, Off}` | `identifier_check`: `IdentifierCheck::{Match, Off}` | `identifier_check`: `IdentifierCheck.{MATCH, OFF}` | `IdentifierCheck`: `IdentifierCheck{Match, Off}` | `identifierCheck`: `IdentifierCheck.{MATCH, OFF}` |
| `keep_unread_answer` (a number of bytes, for diagnosing; no profile sets it): `Some(0)` none, `Some(n)` up to n | `keep_unread_answer`, `int64_t`: 0 nothing said, negative none, positive up to that | `keepUnreadAnswer`: `Integer`, `null` nothing said, 0 none | `KeepUnreadAnswer`: `int?`, `null` nothing said, 0 none | `keep_unread_answer`: `std::optional<std::int64_t>`, empty nothing said, 0 none | `keep_unread_answer`: `int`, `None` nothing said, 0 none | `KeepUnreadAnswer`: `int`, 0 nothing said, negative none | `keepUnreadAnswer`: a number, left out nothing said, 0 none |

In Go the constants join the type and the value: `MaskNamesNumber`,
`JSONNumbersHexadecimal`, `NegotiationOnlyRefusals`. A `Naming` (for a
listener, and for encoding an item by hand) says the same with flags, as
`kmip_naming` does: `mask_numbers`, `hexadecimal_tags`... in each
language's spelling.

A value of an entry is the language's own: `Setting::MaskNames(MaskNames::Number)`
in Rust, `KMIP_MASK_NAMES_NUMBER` (with `value_name` `"Number"`) in C,
`MaskNames.NUMBER` in Java, Python and Node.js, `MaskNames.Number` in C#,
`MaskNames::Number` in C++, `MaskNamesNumber` in Go. The note is
the same text everywhere.

### Changing the settings of a live connection

`set_settings` (in each language's spelling) changes the settings of one
connection: what it says comes over what the connection had, what it does
not say stays, and a call still comes first. It applies to the calls that
start after it returns, and to the connections the client opens again.

- **A client** serves one call at a time. In C the caller keeps that rule,
  as for every function that takes a `kmip_client`; Java, C#, C++, Python, Go and Node.js
  hold a lock, so a change made from another thread waits for the call in
  progress and is never seen half-way by one.
- **A client lent by a pool** keeps the change until it goes back to the
  pool, which lends it again as the pool's options say: the next borrower
  never sees what the last one set.
- **A pool** has no settings to change once made. Its threads (tasks,
  goroutines) share them, and what a request would use would depend on when
  it ran. A request that needs other settings says so itself: a call, or a
  batch.
- **An asynchronous pool** can be changed: `aio::Pool::set_settings` in
  Rust, `kmip_async_pool_set_settings` in C, `AsyncPool.setSettings` in Java,
  `AsyncPool.set_settings` in Python, `AsyncPool::set_settings` in C++ and
  `AsyncPool.SetSettings` in C# and Go, `AsyncPool.setSettings` in Node.js. The
  change does not wait, and holds for the requests that take a connection
  after it; one already on a connection keeps what it had.

Negotiation is not among them: the version is agreed once, when the
connection opens.

## Profiles

The profiles built into the library:

| Function | Product | Versions known | Vendor tables | What it sets, and the server measured |
|---|---|---|---|---|
| `profiles::cosmian_kms(version)` | Cosmian KMS | 5.30.0 | `vendors::cosmian` | [Eviden KMS](interop/cosmian-kms-5.31.0.md#its-profile); 5.31.0 needs the same |
| `profiles::keytend_kmip_server(version)`, from 1.6.1 on | keytend-kmip-server | 0.10.0, measured in its release candidate 0.10.0-rc.1 | none | [Nothing](interop/keytend-kmip-server-0.10.0-rc.1.md#its-profile). In JSON and XML, a call that sends a *Rotate Name Type* or an *OTP Digest* says `EnumerationNames::Hexadecimal`: the server does not read those two by name |
| `profiles::pykmip(version)`, from 1.6.1 on | PyKMIP | 0.11.0 | none | [Nothing](interop/pykmip-0.11.0.md#its-profile) |
| `profiles::utimaco_eskm(version)` | Utimaco ESKM | 8.50.0, 8.54.9 | none | [Utimaco ESKM 8.54.9](interop/utimaco-eskm-8.54.9.md#its-profile) |

**A profile that sets nothing says that the server was measured and needs nothing beyond KMIP.** A connection
with it writes and reads as one without a profile. It is for a program whose configuration names the server, and
to know that it was measured: [the hints](diagnostics.md), which say what may help, do not name it.

A server that is not in the table gets its profile from a file
([loading one](#loading-a-profile-at-run-time)), which
[the probe](#making-a-profile-with-the-probe) writes.

`profiles::find(product, version)` finds one by the product's name, in any
case (`"Cosmian KMS"`), or by its name, in lower case with `_` between
its words (`"cosmian_kms"`, also the name of a built-in profile's
function): for a
program whose configuration names the server. It finds the profiles built
into the library and those [loaded](#loading-a-profile-at-run-time);
`profiles::tables()` lists them all, `profiles::ALL` the built-in ones.

**A profile knows only the versions it was prepared for.** Any other is an
error, `profiles::Error::UnknownVersion`, that lists the known ones and, if
there is an older one, says to ask for it explicitly:

```text
the profile of Cosmian KMS was not prepared for 5.31.0; it knows 5.30.0. If Cosmian KMS 5.31.0 behaves as 5.30.0 did, ask for the profile of 5.30.0
```

A newer server may have fixed what the profile works around, or broken
something else: only the program can decide to use the profile of another
version, and the library does not guess.

A profile is not about the items a vendor adds to KMIP, which are named by
their type where they are used ([vendors.md](vendors.md)). It may name its
product's vendor tables: the connection is then told the product, as
`.vendor(..)` would, so that their names are read in JSON and XML.

What each profile sets, and why, is on the page of its server
([tested KMS servers](interop/README.md)).

## Detecting the profile of a server

A program that does not know which server it talks to can ask it. The
server says who it is in its answer to *Query* (*Vendor Identification*,
and the *Server Name*, *Product Name* and *Server Version* of *Server
Information*); each profile says how its product names itself
(`identifies` in [its file](profiles/format.md#the-keys)).

```rust
use kmipkit::Client;

let mut client = Client::builder("kms.example.com").tls(tls.clone()).connect()?;
let detected = client.detect_profile()?;
println!("{detected}");
// the server is Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0
if let Some(profile) = detected.profile() {
    // The program decides: a new connection, with the profile.
    client = Client::builder("kms.example.com").tls(tls).profile(profile).connect()?;
}
```

**Detection only suggests.** It sends one *Query*, and the connection goes
on exactly as it was: no setting changes, no profile is applied, and no
connection ever asks the server what it is by itself. What it gives
(`Detected`; `kmip_detected` in C, [in each language](#in-each-language)):

| Field | |
|---|---|
| `vendor_identification`, `server_name`, `product_name`, `server_version` | What the server wrote, without the spaces around it. |
| `version` | The *Server Version*, when it is `major.minor.patch`. |
| `product` | The product a profile recognises in the answer, or none. |
| `profiles` (`profile()`, the first) | The profiles prepared for that product at that version: those [loaded](#loading-a-profile-at-run-time) first, then the built-in one. Mostly one. |
| `nearest` | When there is none for that version: the profile of the nearest **older** version known; of two for that version, the first in the order of `profiles` (loaded before built in). Never one for this server: a newer server may have fixed what it works around, or broken something else. Only the program can decide to try it, as with `UnknownVersion`. |

Texts are compared whole, without regard to ASCII case. A server whose
answer no profile recognises gives what it said, and no product. So it is
with three of the products of [the table](#profiles), whose profiles have no
`identifies`, since none says its version in *Server Version*: Utimaco ESKM,
keytend-kmip-server (its *Vendor Identification* is `keytend-kmip-server`) and
PyKMIP (`PyKMIP 0.11.0 Software Server`). The program names their profile. A
refusal of *Query*, or an answer that cannot be read, is the error of
that call. `profiles::identify(&answer)` does the same with an answer to
*Query* the program already has: over the asynchronous client, a pool, or
a *Query* of its own. The asynchronous client also has
`detect_profile().await`, and so has the asynchronous pool of each
language: `kmip_async_detect_profile` in C (its completion receives the
`kmip_detected`), `pool.detectProfile()` in Java (a future),
`await pool.DetectProfileAsync()` in C#, `pool.detect_profile()` in C++ (a future),
`await pool.detect_profile()` in Python, `pool.DetectProfile(ctx)` in Go,
`await pool.detectProfile()` in Node.js.

The [hints](diagnostics.md) say to detect: a request refused as malformed
(*Invalid Message*, *Invalid Field* or no reason) in JSON or XML, on a
connection without a profile, and every hint that names the profiles,
point to `client.detect_profile()`.

## Loading a profile at run time

A server the library has no profile for, or a version it has not
measured, gets a profile as a file, in the format of the built-in ones
([profiles/format.md](profiles/format.md)), loaded without building the
library again:

```rust
use kmipkit::{Client, profiles::Profile};

let profile = Profile::from_file("acme-kms.yaml", "2.4.1")?;
let client = Client::builder("kms.example.com").tls(tls).profile(profile).connect()?;
```

In Rust this is the feature `profile-files` (off by default, so that a
program that does not load profiles has no YAML parser); the C library and
the bindings always have it. Every language has the same functions
([in each language](#in-each-language)).

- **The file is checked as a built-in one is**, by the same code, and
  strictly: a file may come from anyone. A refusal names the file and,
  for what is wrong in its text, the line, the column and the key
  (`the profile acme-kms.yaml was refused: line 14, column 12:
  settings[0].value: mask_names is one of by_name, number, not "numbers"`).
  `validate` checks a text without loading it (and without comparing it
  with the profiles the library has).
- **Loading at a version** (`Profile::from_file(path, version)`) loads
  the whole file first: if the file has no such version the call fails,
  and the profile stays loaded at the versions it has.
- **A loaded profile belongs to the library**, for as long as the program
  runs: `find`, detection, the list of profiles and the hints see it as they
  see the built-in ones, and it is never freed nor changed. So a profile
  stays a small value that can be copied, and in C a pointer to it stays
  valid, from any thread.
- **Loading the same profile twice gives the first.** The file of a
  built-in profile, loaded, gives the built-in profile.
- **One profile per product and version.** A profile of a product and
  version the library already has (built in or loaded) is refused, unless
  it says exactly the same: a loaded profile never replaces one. The
  exception, from 1.6.1 on, is a built-in profile that says nothing, as that
  of PyKMIP (no setting, no vendor and no way to identify the server): the one
  that the program loads wins, and it is what `find` gives. Another
  version of the same product is another profile, found by the same name.
- **At most 256 profile files** are loaded in one program, since none is freed.
- **A profile sets only the settings above**, never TLS, credentials, the
  host, the port, the path, `identifier_check` or `keep_unread_answer`
  ([what a profile never sets](profiles/format.md#what-a-profile-never-sets)).

## Making a profile with the probe

[`kmipkit-probe`](probe.md) measures a server setting by setting and writes
its profile, ready to load, with a report of every request. Nine of the
eleven settings are measured without creating anything on the server; for
the other two it creates objects of its own and destroys them, and with
`--read-only` it skips those two. It comes with KMIPKit in every language,
as a command and as a function. [Its guide](probe.md) says how to install
and run it, what it leaves on the server and how to read what it
writes.

## Every point where servers differ

Every place where the client makes a choice that a server may need made
otherwise. "Per call" says whether a call can change it; what belongs to the
connection, which all its calls share, cannot. The C names are the fields
of `kmip_options` and `kmip_call` of the same name, with the constants
`KMIP_<SETTING>_<VALUE>` (`KMIP_MASK_NAMES_NUMBER`).

### How JSON and XML are written

The KMIP Profiles (2.1 §5.4 for XML, §5.5 for JSON) allow two forms of
these; a server must read both. The default is the form of KMIP's own
examples and test cases.

| Point | Standard default | Setting | Per call | Example: the profile of Eviden KMS 5.30.0 |
|---|---|---|---|---|
| Tags of KMIP (§5.4.1.3, §5.5.1.3) | by name: `"ActivationDate"` | `tag_names`: `TagNames::Hexadecimal` writes `"0x420001"`, in XML `<TTLV tag="0x420001" ...>` | yes | — |
| Enumeration values (§5.4.1.6.7, §5.5.1.6.7) | by name: `"SymmetricKey"`; from 1.6.1 on, in hexadecimal one that only a later version than that of the message defines | `enumeration_names`: `EnumerationNames::Hexadecimal` writes `"0x00000002"` | yes | `Hexadecimal` |
| Masks (§5.4.1.6.4, §5.5.1.6.4) | the names of the bits: `"Encrypt\|Decrypt"`, in XML `"Encrypt Decrypt"`; a bit without a name in the version of the message in hexadecimal, and a mask with no other in JSON as a number | `mask_names`: `MaskNames::Number` writes `12` | yes | `Number` |
| A vendor's items (§5.4.1.3, §5.5.1.3: no name of their own) | hexadecimal | `extension_names`: `ExtensionNames::ByName` writes the names of the declared products | yes | `ByName` |
| JSON: Integer, Long Integer, Interval, Date-Time Extended, Boolean (§5.5.1.6) | JSON numbers and booleans: `10`, `true` | `json_numbers`: `JsonNumbers::Hexadecimal` writes `"0x0000000A"`, `"0x0000000000000001"` | yes | — |
| JSON: Date-Time (§5.5.1.6.11) | ISO 8601 text in UTC | `json_date_times`: `JsonDateTimes::Hexadecimal` writes `"0x000000003A505520"` | yes | — |
| The type of a structure (§5.4.1.4, §5.5.1.4: optional) | left out | `structure_types`: `StructureTypes::Written` writes `"type":"Structure"`, `type="Structure"` | yes | — |
| XML namespace (§5.4: "if namespaces are required") | none | `xml_namespace`: `XmlNamespace::Written` puts the root element in `urn:oasis:tc:kmip:xmlns` | yes | — |

What allows two forms and is not a setting, and why:

| Point | Written | Why not a setting |
|---|---|---|
| JSON: a Long Integer or Date-Time Extended beyond ±2^52 | a hexadecimal string | A JSON number cannot hold it exactly; the Profiles give the string for that case. With `JsonNumbers::Hexadecimal` every one is a string. |
| JSON: Big Integer | a hexadecimal string | A JSON number cannot hold most of them exactly; the string is always valid. |
| JSON: an enumeration value as a JSON number | never: a name, or a hexadecimal string | The hexadecimal string is the form both encodings share, and every reader must read it. |
| The `name` that may go with a tag in hexadecimal | left out | It repeats the tag; nothing reads it. |
| Hexadecimal digits | upper case | Both cases are KMIP's and every reader must read both. |
| XML: Integer and the other numbers | decimal, as XML Schema says | XML has one form. |
| Spaces and line breaks | none in JSON; one element per line in XML | They mean nothing. |

### How a response is read

Whatever the settings say, every form the Profiles define is read.

| Point | Standard default | Setting | Per call | Example: the profile of Eviden KMS 5.30.0 |
|---|---|---|---|---|
| A name of a tag or of a value that differs from KMIP's only in underscores or in upper and lower case (`SHA256` for `SHA_256`, `CertificateSubjectCn` for `CertificateSubjectCN`), and a hexadecimal number with fewer digits than its width (`0x0000008`, as in the Profiles' own example of a mask) | read: neither can mean something else | `text_reading`: `TextReading::Strict` reads only the forms the Profiles define | yes | `Lenient` |
| An attribute not as KMIP defines it (a Text String where KMIP says Byte String, an attribute of another version) | the response fails: it is not KMIP | `unreadable_attributes`: `UnreadableAttributes::Keep` reads the rest and keeps those as they arrived, in `unread_attributes`; a raw send is never changed ([below](#what-a-raw-send-gives)) | yes | `Keep` |

`Lenient` is on by default because it only reads more: no server that
follows KMIP writes those forms, and reading them harms none
([decision 0022](decisions/0022-server-profiles-and-settings-precedence.md)).

### A response about another object

Not a point where servers differ either: KMIP says it, and a server that
follows KMIP never trips it. It is carried by the same levels so that a
server known to differ can be told apart:

| Point | Standard default | Setting | Per call | Example: the profile of Eviden KMS 5.30.0 |
|---|---|---|---|---|
| The response to an operation on one object (Get, Activate, Destroy, Encrypt...) names another object than its request did | the call fails with `Error::IdentifierMismatch` (kind `InvalidResponse`); in a batch, that request's result | `identifier_check`: `IdentifierCheck::Off` does not compare | yes, and per batch | — |

No profile sets it ([decision 0029](decisions/0029-a-response-names-the-object-of-its-request.md)).

### Seeing an answer that cannot be read

Not a point where servers differ, but carried by the same levels, so that
a call can ask for it alone:

| Point | Standard default | Setting | Per call | Example: the profile of Eviden KMS 5.30.0 |
|---|---|---|---|---|
| An answer that arrived whole and cannot be read (TTLV that is not valid, JSON or XML that is not KMIP) | nothing of it is kept: the error says what is wrong and where | `keep_unread_answer(bytes)`: keeps its start, up to 1 MiB, for `Error::unread_answer` ([diagnostics](diagnostics.md#an-answer-that-cannot-be-read)) | yes, and per batch | — |

**No profile sets it, and none can**: the reader of profiles refuses it,
with why, both for a built-in profile (`cargo xtask codegen` fails) and for
one loaded at run time. What it keeps
can hold secrets, so keeping it is a decision of whoever diagnoses a
server, never a property of the server
([decision 0024](decisions/0024-keeping-an-answer-that-cannot-be-read.md)).
A raw send keeps it as any other call does, as the settings of the call or
the connection say.

### What a raw send gives

A raw send (`Client::send_raw` in Rust, `kmip_send_raw` in C,
`Client.sendRaw` in Java and Node.js, `Client.SendRaw` in C# and Go,
`Client::send_raw` in C++, `Client.send_raw` in Python, and without waiting
`aio::Client::send_raw` in Rust, `kmip_async_send_raw` in C,
`AsyncPool.sendRaw` in Java and Node.js, `AsyncPool.SendRawAsync` in C#,
`AsyncPool::send_raw` in C++, `AsyncPool.send_raw` in Python,
`AsyncPool.SendRaw` and `AsyncPool.GoRaw` in Go) gives the payload of the response as the server sent it,
for a server the library will not read. No setting rewrites it, whoever
says it (the call, the connection, the pool or its profile):

| Setting | In a raw send |
|---|---|
| `unreadable_attributes` | does not apply: `Keep` sets nothing apart, and every attribute is where the server put it |
| `text_reading` | applies: it says how JSON and XML are read into items, and `Strict` refuses a form the Profiles do not define |
| The settings of how JSON and XML are written (`tag_names` to `xml_namespace`) | apply to the request, as in every call |
| `negotiation` | not a setting of a call: it is used only when the version is agreed |
| `identifier_check` | applies: the payload is not changed, but one about another object than the request named fails as in any other call |
| `keep_unread_answer` | applies: an answer the raw send cannot read either (JSON or XML that is not KMIP, TTLV that is not valid) is kept in the error as the call or the connection says |

So what a raw send gives differs from the message on the wire only by the
decoding of its encoding: in TTLV it is the bytes the server sent, read as
items; in JSON or XML, the items the text says. A text that does not say
items of KMIP (a name KMIP does not define, a document that is not JSON or
XML) fails in a raw send as in any other, with the same error
(`the server's answer is not KMIP in JSON: ...`); `keep_unread_answer` keeps
that answer in the error, and over TTLV, which has no names, a raw send of
the same request shows what the server answered.

### How the version is agreed

| Point | Standard default | Setting | Per call | Example: the profile of Eviden KMS 5.30.0 |
|---|---|---|---|---|
| The versions the client may agree on | 2.0, 2.1 and 3.0: the first of the server's list that is one of them | `versions([..])`, or `version(v)` without asking | no: the version is agreed once, for the connection | — |
| An answer to *Discover Versions* that cannot be read | a refusal of the version it was asked in: the next is tried | `negotiation`: `Negotiation::OnlyRefusals` ends the agreement with that error | no, as above | `UnreadableIsRefusal` |

`UnreadableIsRefusal` is the default because a server that speaks KMIP
answers a version it does not have with a refusal, which is read the same
either way: the default harms none, and lets the client agree with a server
that answers in a layout of its own.

### HTTP

| Point | Standard default | Setting | Per call | Profile |
|---|---|---|---|---|
| The path (HTTPS Profile: SHOULD be `/kmip`, SHALL be configurable) | `/kmip` | `https_path(path)` | no: the transport belongs to the connection | — |
| Keeping the connection | kept (`Connection: keep-alive`) | `connection(Connection::PerRequest)` | no | — |
| `Content-Type` (`application/octet-stream`, `text/xml`, `application/json`), `Content-Length`, `Cache-Control: no-cache` | as the HTTPS Profile says | none: the Profile says SHALL | — | — |
| `POST`, HTTP/1.1, `Host`, `Pragma: no-cache` | always | none: what every HTTP server reads | — | — |

### The rest of the connection

| Point | Standard default | Setting | Per call | Profile |
|---|---|---|---|---|
| The encoding | TTLV, which every server must offer | `encoding(Encoding::Json)`... | no | — |
| HTTPS or straight over TLS | straight over TLS, port 5696 | `https()`, `port(n)` | no | — |
| TLS: oldest version, cipher suites, verification | TLS 1.2, OpenSSL's suites, verified | `TlsConfig` ([configuration.md](configuration.md)) | no: TLS belongs to the connection | — |
| Which products the server is | none | `vendor(product)` | no | the product's vendor tables, if any |
| Whether the server may answer later | nothing said (Prohibited) | — | yes: `Call::asynchronous` | — |
| Fields of a vendor in a request | none | — | yes: `Call::extension_field` | — |

Everything else the client decides (timeouts, retries, pools, limits) is in
[configuration.md](configuration.md): those differ between programs, not
between servers.

## Adding a profile

A profile is data: one file, `profiles/<product>/profile.yaml`, in
[the format](profiles/format.md). The same file serves a program that loads
it at run time and, once contributed, the library, which builds it in.

1. **Measure the server** with [`kmipkit-probe`](probe.md), which tries
   every setting and writes the file and a report:

   ```bash
   kmipkit-probe --host kms.example.com \
       --ca ca.pem --cert client-cert.pem --key client-key.pem --out probe/
   ```

   It leaves no object on the server that can be used
   ([what it leaves](probe.md#what-it-leaves-on-the-server)).
2. **Read the file and the report.** The notes say what the server did,
   with the numbers of the requests in the report. Improve the text where
   you know more: the version that fixes it, the issue you opened. A file
   can also be written by hand: `product`, `versions` (those you measured),
   `source` (what you ran), `identifies` (what its answer to *Query* says:
   `client.detect_profile()` shows the raw texts), one row per setting
   with its note, and `vendor` if the library has the product's vendor
   tables.
3. **Use it.** `Profile::from_file(path, version)` (or its equivalent in
   your language), on the connections to that server. `validate` checks the
   file in a build or a test.
4. **Contribute it** ([CONTRIBUTING](../CONTRIBUTING.md#contributing-a-server-profile)):
   the file in `profiles/<name>/`, named after the product (`Acme KMS` is
   `acme-kms/`), and `cargo xtask generate` writes
   `crates/kmipkit/src/profiles/generated.rs` (a function `profiles::acme_kms`
   and its table) and the JSON Schema, with the same checks as the loader.
   The pull request has the report of the probe; tests of the settings
   it uses that run without the server, if the existing ones do not cover
   them; the table of [Profiles](#profiles); the page of the server among
   the [tested KMS servers](interop/README.md), with what the profile sets
   ([an example](interop/cosmian-kms-5.31.0.md#its-profile)); and the rows
   of [interop.md](interop.md#servers-tested).

A server that needs something no setting does is a reason for a new
setting, with the standard as its default, not for code that asks which
server it is.

The tests are in `crates/kmipkit/tests/profiles.rs` (every form on the wire,
for the connection and for a call, and which level wins),
`crates/kmipkit-ffi/tests/c/abi.c` (the same in C), and in each binding:
`ProfilesTest` in Java, `ProfilesAndProbeTest` in C#,
`tests/test_profiles_probe.cpp` in C++, `tests/test_profiles.py` in Python,
`profiles_test.go` in Go, `tests/client.test.ts` in Node.js. All of them send to a server that answers with the
request as it arrived (`kmipkit-test-server --echo`,
[testing.md](testing.md#the-fake-server)), so what they check is what
reached the wire.
