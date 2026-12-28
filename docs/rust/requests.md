# Requests, responses, attributes and items

Part of the [Rust guide](../rust.md). How a request is built and a response
read, for every operation alike; how an object is named; and how any
structure of KMIP is built when a request needs one. Most programs write
their requests with the [shortcuts](shortcuts.md); this page is the request
form underneath, which reaches every field of every operation
([decision 0006](../decisions/0006-request-response-per-operation.md)).

## Main types

| Type | What it is |
|---|---|
| `Client` | One connection to a server ([connecting](connecting.md)). |
| `client::Call` | A request being written: what a method of `Client` starts (`client.get(&key)`), refined by more methods, sent with `send`. It borrows the client. |
| `protocol::operations::GetRequest`, `CreateRequest`... | The request of an operation: a struct with a public field for each field KMIP gives it. Every one implements `Operation`. |
| `protocol::operations::GetResponse`, `CreateResponse`... | The response of an operation: the fields KMIP gives it, and the message it was read from. |
| `protocol::Identifier` | The name of a managed object in a request or a response ([below](#identifiers)). |
| `protocol::attributes::Attribute` | One attribute, a variant per attribute of KMIP ([keys: attributes](keys.md#attributes)). |
| `ttlv::Ttlv` | An item of a message: a tag and a value, or a structure of items ([below](#items-any-structure-of-kmip)). |
| `client::CallOptions` | What a request built by hand is sent with besides its fields ([below](#sending-any-request-send)). |

## Requests and shortcuts

A call holds the request it will send: `call.request()` borrows it, and
`call.into_request()` gives it, to keep, check, put in a batch or send
later. A field no method of the call covers is set with `.with`:

```rust
use kmipkit::protocol::Identifier;
use kmipkit::protocol::operations::GetRequest;
use kmipkit::spec::KeyFormatType;

// A field without a method of its own, on the call.
let got = client
    .get(&key)
    .with(|request| request.key_format_type = Some(KeyFormatType::Raw.into()))
    .send()?;

// The request a call would send, without the borrow of the client.
let request = client.get(&key).into_request();

// The same request written whole: every field is public, and `Default`
// leaves the optional ones out.
let written = GetRequest {
    unique_identifier: Some(Identifier::from("backups-2026")),
    ..Default::default()
};
let got = client.send(&written)?;
```

Both ways build the same request, and send the same message. A request
built by hand is checked as a call is, before anything is sent: a field or
value the connection's KMIP version does not have is refused with kind
`InvalidRequest` ([versioning](../versioning.md)).

## Identifiers

`Identifier` names an object. Each operation takes it where KMIP has a
*Unique Identifier*; a `&str` or a `String` converts into one, so
`client.get("backups-2026")` works.

| Variant | What it names | KMIP versions |
|---|---|---|
| `Id(text)` | The object of that unique identifier. | all |
| `Reference(text)` | The unique identifier of another object, as a reference to it. | 3.0 |
| `Name(text)` | The object that has that *Name*. | 3.0 |
| `Placeholder(..)` | An object produced earlier in the same batch; `Identifier::placeholder()` is the *ID Placeholder* ([batches](batches.md)). | all |
| `Index(n)` | The *n*th unique identifier of the response, counting from zero; negative values count back from the current batch item. | all |

A variant the connection's version does not have is refused before it is
sent.

## Fields of every response

Besides the fields of its operation, every response has:

| Field | What it holds |
|---|---|
| `raw_ttlv`, `raw_json`, `raw_xml` | The message the response was read from, as it arrived, in whichever is the connection's encoding: `bytes()`, and for JSON and XML `text()`. It holds every secret of the message, and is erased when the response is dropped ([diagnostics](diagnostics.md#the-raw-message)). |
| `extensions` | The fields of the payload with a vendor's tag, as they arrived ([vendors](vendors.md#receiving)). |
| `unread_attributes` | The attributes that are not as KMIP defines them, as they arrived, when the client was told to keep them (`UnreadableAttributes::Keep`) instead of failing. |

A response owns what it holds and borrows nothing: it can outlive the
client ([safety](safety.md#lifetimes)).

## Attributes

How attributes are given to a new object, read and changed is in
[keys: attributes](keys.md#attributes); a vendor's attribute, in
[vendors](vendors.md#vendor-attributes-by-vendor-and-name).

## Items: any structure of KMIP

A structure no type of the library has, or a field of a vendor, is built
from items. An item is a tag and a value of the type KMIP gives that tag;
a structure is a tag and the items inside it, in order:

```rust
use kmipkit::spec::Tag;
use kmipkit::ttlv::{Ttlv, Value};

let description = Ttlv::new(Tag::Description, Value::TextString("nightly backups".into()));
let attributes = Ttlv::structure(Tag::Attributes, vec![description]);

// Reading: the first child with a tag, or every one.
let found = attributes.child(Tag::Description);
// The first with a tag at any depth, itself or inside what is inside it.
let found = attributes.find(Tag::Description);
for item in attributes.children() {
    println!("{}", item.tag);
}
// As text, with every Byte String and Big Integer hidden: safe to log.
println!("{}", kmipkit::codec::describe(&attributes));
```

`codec::describe_naming(&item, &names)` is the same text with what is of
the vendors of a `codec::Naming` by its name instead of its number
([vendors](vendors.md#json-and-xml)).

An item is read from bytes with `ttlv::decode`, and from the text of JSON
or XML with `codec::json::decode` and `codec::xml::decode`: TTLV of any size
(from 1.4.0 on; 16 MiB before), JSON and XML within 16 MiB, and 64 levels of
nesting. For data the program does not trust,
`ttlv::decode_with(bytes, &limits)`, `json::decode_with(text, &limits)` and
`xml::decode_with(text, &limits)` read within a `ttlv::Limits` of the
program's own ([settings](settings.md#limits)): what is beyond either
bound is an error, as anything else that cannot be read.

The `Debug` form of an item shows everything, bytes included: print items
with `codec::describe` instead ([safety](safety.md#secrets)). An item is an
attribute as it is (`Attribute::Other(item)`), and the field of a call with
`.extension_field(item)` ([vendors](vendors.md#sending)).

## What a message is made of

A program that shows messages, or that draws a form for one, can ask the
library what each operation has, and needs none written by hand:
`protocol::description` gives the fields of a request and of its response, in a
version of KMIP.

```rust
use kmipkit::Version;
use kmipkit::protocol::description::{self, FieldDescription, MadeOf};
use kmipkit::spec::Enumeration;

/// Shows fields, and those of the structures in them.
fn show(fields: &[FieldDescription], version: Version, depth: usize) {
    for field in fields {
        // An object has no tag here: it is the name of each of its forms.
        let name = field.tag.map_or("(object)", |tag| tag.wire_name());
        let types: Vec<_> = field.forms.iter().map(|form| form.item_type.name()).collect();
        let must = if field.required { "required" } else { "optional" };
        println!("{:depth$}{name}: {}, {must}: {}", "", types.join(" or "), field.doc);
        for form in &field.forms {
            match form.made_of {
                MadeOf::Structure(structure) => show(&structure.fields(version), version, depth + 2),
                MadeOf::Enumeration(values) => {
                    println!("{:depth$}  one of {}", "", values.entries(version).len());
                }
                _ => {}
            }
        }
    }
}

let version = Version::V3_0;
for operation in description::operations(version) {
    println!("{}: {}", operation.operation.name(), operation.doc);
    show(&operation.request, version, 2);
}
```

| What | What it says |
|---|---|
| `description::operation(operation, version)`, `operations(version)` | An operation, or every one, with its `request` and its `response`: the fields, in the order they are written. |
| `description::attributes(version)` | Every attribute: what a field that is `MadeOf::Attributes` has any number of. |
| `FieldDescription` | The `tag` of a field, whether it is `required` and `repeated`, its `forms` and its `doc`, which is its documentation in this library. |
| `Form` | A type the value may have, what it is `made_of`, and whether it is a `secret`. |
| `MadeOf` | The values of an enumeration or of a mask (`entries`), the fields of a structure (`fields`), attributes, or nothing more. |

A managed object has no tag of its own in the table: each of its forms is a
structure with the name of its tag, and `ManagedObject::object_type_of` says its
*Object Type*. The key inside it is the same with its *Key Format Type*: a Byte
String, or the structure with the name of the format.

It says what the library writes and reads, which is what the standard has. What
it does not say: the rules between two fields (that an object is of the *Object
Type* beside it), what a server takes of all that, and how many of an attribute
an object may have.

## Sending any request: `send`

`Client::send(&request)` sends any type that implements `Operation`: the
request of every operation of KMIP. An operation of a vendor is sent with
`Client::send_operation` ([vendors](vendors.md#operations-of-a-vendor)). `Client::send_with` sends it with what a call
would add besides its fields, as `CallOptions`: the asynchronous indicator,
the fields of a vendor, the time limit (`timeout`) and the settings of that
one request
([settings](settings.md#per-call-and-per-batch-settings)):

```rust
use kmipkit::client::CallOptions;
use kmipkit::spec::AsynchronousIndicator;

let request = client.get(&key).into_request();
let options = CallOptions::new().asynchronous(AsynchronousIndicator::Optional);
let got = client.send_with(&request, &options)?;
```

`Client::validate_request` and `Client::preview_request` take the same two
and send nothing ([diagnostics](diagnostics.md#checking-and-previewing-a-request)).

## Payloads the library does not read: `send_raw`

`Client::send_raw` sends a request and gives the payload of its response as
an item, unread, with every attribute where the server put it: for a
server whose answer the library will not read
([profiles](../profiles.md#what-a-raw-send-gives)). The asynchronous client
has the same method.

```rust
use kmipkit::client::CallOptions;

let request = client.get_attributes(&key).into_request();
let payload = client.send_raw(&request, &CallOptions::new())?;
for field in payload.children() {
    println!("{}", field.tag);
}
```

## A payload you write yourself

`Client::send_operation` takes the number of an operation of KMIP, from 1.5.0
on, and the fields of its *Request Payload* as you write them: for a field
that its own request does not have. The payload of the answer comes back as an
item, unread:

```rust
use kmipkit::client::CallOptions;
use kmipkit::spec::{Enumeration, Operation, Tag};
use kmipkit::ttlv::{Ttlv, Value};

let named = Ttlv::new(Tag::UniqueIdentifier, Value::TextString(key.to_string()));
let answer =
    client.send_operation(Operation::Get.value(), vec![named], &CallOptions::new())?;
let object = answer.child(Tag::SymmetricKey);
```

The fields are sent as given: the library checks none of them, and the server
says what is wrong with them. The rest is as in the operation's own call: the
credentials, the request hook, whether it is sent again, and that the answer
is about the object the payload names. An operation the KMIP version of the
connection does not have, and a number that is of no operation, are an
`Error::InvalidRequest`, and nothing is sent. In a batch it is
`Batch::add_operation`; the asynchronous client has the same method.

## A message already encoded

`Client::exchange_message` sends a whole request message that the program
encoded, in TTLV, through the connection of the client, and gives the answer in
TTLV: to send again a message that was kept, or to see what a server does with
one that is not valid. From 1.5.0 on.

```rust
use kmipkit::client::CallOptions;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::spec::Operation;
use kmipkit::ttlv;

let query = RequestBatchItem::new(Operation::Query, vec![]);
let message = RequestMessage::new(client.version(), vec![query]).encode()?;
let answer = client.exchange_message(&ttlv::encode(&message)?, &CallOptions::new())?;
let answer = ttlv::decode(&answer)?;
```

**The credentials of the client are not added**: the message has to have its
own, or the server has to know the client by its certificate. The message is
sent as it is, and the answer is not judged: a refusal of the server is an
answer as any other, not an error. What is of the connection holds: its limits
of size, its time limits (`CallOptions::timeout` for this message), its
encoding (a connection in JSON or XML translates the two), opening it again
when it was lost, and the trace. A message that may have reached the server is
never sent again. The [request hook](request-hook.md) is shown it, and lets it
go or refuses it. `aio::Client` has the same method; without a client,
`Transport::exchange` does it over a connection the program opened.
