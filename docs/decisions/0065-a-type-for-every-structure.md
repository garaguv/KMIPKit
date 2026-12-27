# 0065. A type for every structure of KMIP, generated, in every language

**Status:** Accepted · 2026-12-25. Applies [0020](0020-the-bindings.md) (a
binding offers all that Rust offers) and adds to
[0019](0019-the-c-abi.md) and [0021](0021-versions-and-releases.md).

## Context

Rust has a type for every structure of KMIP and a method for every
attribute. The other seven languages had them for the ten structures almost
every program builds, written by hand in each, and an *item* (a tag and a
value) for the rest. An item can say anything, so nothing was impossible;
but a program that asks for a wrapped key, reads the usage limits of one or
registers a split key had to know the tags, the types and the order of the
specification, and found out about a mistake when it sent the request.

There are 76 structures and 122 attributes. Written by hand in seven
languages they would be more code than the bindings have.

## Decision

### 1. The Rust types are the source, and C is where they cross

`cargo xtask ffi` reads the declarations of the Rust types and writes a
structure of C for each, with the same fields as the ones it writes for the
requests: `kmip_usage_limits`, `kmip_split_key`. The list of them is `TYPES`
in `crates/xtask/src/ffi.rs`; a payload with a structure that is not in it
stops the generator.

**Three functions serve them all**: `kmip_type_to_item`,
`kmip_type_from_item` and `kmip_type_free`, which take the number of the type
(`KMIP_TYPE_*`: part of the ABI, so a new one goes at the end). C has a typed
`static inline` for each. A binding fills and reads those structures with the
code it already has for requests and responses, and gives each language its
own idiom. What the specification says of a structure (its tags, its order,
what is required, what each version has) is said once, in Rust.

The alternative was to write in each language the code that builds the items
from a table. It needs nothing of C, and says the rules of KMIP seven times.

A structure inside another is a structure, not an item: *Key Wrapping
Specification* takes a *Key Information*. The fields of requests and
responses that were released as an item stay an item: the type makes it and
reads it.

Java, C# and Python have a class for each, C++ and Go a structure, and
Node.js a plain object with a pair of functions (`types.usageLimits.toItem`
and `fromItem`): what each language has for data. In Go *Name* is
`ObjectName`, since `Name` was a function already.

With a C library older than 1.4.0, a type says that the library lacks it.
What a program of 1.3.0 already made goes by the function it went by, so it
works as it did.

What Rust has as a variant of an enumeration is a type of its own, since C
has no such thing: each transparent key (`TransparentRsaPrivateKey`), and
each credential of a request (`CredentialDevice`; the prefix tells it from
*Device Credential*, the object KMIP 3.0 stores). The *Key Block* has the key
in one of three fields: the bytes, the item of a structured format, or the
wrapped value.

### 2. No version is asked for

A structure does not know which connection it will go to, and KMIP 3.0
writes some otherwise (a *Unique Identifier*, a *Rotate Name*). The item is
written as KMIP 2.1 writes it, or as the first of 2.0 and 3.0 that can say all of
it. A request reads what it is given as its connection's version writes it or
as an earlier one does, and sends it as its own; what that version cannot say
is the error it always was. An item received is read as any of the versions
writes it.

### 3. What is not as expected

| What the item has | What happens |
|---|---|
| A value of an enumeration the library does not know, or of a vendor | It is its number, and is written back as it was |
| One of the two tags that *Key Information* and *RNG Parameters* may have | The field `tag` says which, and the item is written back with it |
| A field the structure has no place for: a later version's, a vendor's | An error that names it. The item is still there, whole, to be read by tag |
| A required field that is absent | An error that names it; the same when a program leaves one out |
| A field that may be repeated | A list, in the order received |
| A field repeated that may not be | An error that names it |
| Text with a zero byte, which C text cannot hold | An error, not a shorter text |

So a type either says all that the item says or is refused, and **nothing is
lost without a word**. It is not refused later than before: the library has
already read, by the same rules, every structure of a response it gives.

*Password* and *Certificate* are two types of credential that KMIP 3.0 names
without a layout for their value. They have the fields of the objects that
hold the same (*Password Credential*, "for the Credential Type of Password",
and *Certificate*, the other object *Create Credential* takes). One with
other fields is still read as before: a credential of another kind, whole.
The third way of saying the password of a *Password Credential*, *Password
Link*, is not a field of the structure but an attribute of the object: it goes
in the `attributes` of *Create Credential*, whose `credential` is then an empty
*Password Credential*.

### 4. Secrets

Rust says which fields are secret (`Secret<...>`), and the generators read
it. The copies the library makes for C are erased when they are freed, which
a binding does as soon as it has read them. What a language prints of a type
(`repr`, `toString`, `%v`, `console.log`) says that the field is there, or
leaves it out in Python, and never what it has. The copies in the memory of Java, C#, Python, Go and Node.js
are the language's: they cannot be erased with certainty, as
[memory](../c/memory.md) already says of the keys of a response.

### 5. How it is known to be right

`cargo xtask ffi` also chooses two values of every type, one with every field
and one with the required ones. Rust builds each and writes its bytes in
`crates/kmipkit-ffi/tests/types.txt`. The test of each language builds the
same value with its own types, compares the bytes, and reads them back field
by field.

### 6. The attributes

The table of attributes of the Rust library makes, in each language, a method
that adds each attribute and one that reads it (functions of the header in C,
properties in Python and Node.js). Each is one line over what adds or reads an
item of its type, so the C library has no function more.

- It reads the first attribute of its name, and says there is none when it is
  absent or of another type; the item is still in the list. One that is a
  structure is read as section 3 says.
- What had a method already (*Name*, in all of them; fifteen others in C++)
  keeps that one. *Cryptographic Usage Mask* has both.
- *Random Number Generator* has the fields of *RNG Parameters*, and its item
  the tag of the attribute.
- `crates/kmipkit-ffi/tests/attributes.txt` is to them what `types.txt` is to
  the structures.

### 7. The answer of *Poll*

It is the response of another operation, which only the program knows, so the
library gave its fields as items. `kmip_from_poll` takes them, the number of
that operation and the version of the connection, and fills its response structure, as
`kmip_type_from_item` does with a type. In the languages it
belongs to the response that is read (`CreateResponse.from_poll(polled, version)`), and
in Go to the answer (`polled.Into(&created, version)`), as `SendWith` takes a response there.
(1.4.0 did not ask for the version, and read the answer in the first that could.)

## Consequences

- A structure or a field added to Rust is in the eight languages when the
  generators run, and `--check` in CI fails if they did not.
- What there was before (`kmip_item_name`, `Structures` of Java and C#, the
  classes of Python...) is kept and does the same. Those classes of Python are
  generated now, with the order of their arguments, their errors and what an
  absent field reads as they were.
- What it weighs, measured before and after on Linux x86-64: the C library, 7.7 %
  more (10.1 MB to 10.9 MB stripped; 6.3 % compressed). The packages of Java, C#, Python and
  Node.js are mostly that library, and grow as it does. The part that is
  only their code grows more: Java 12 % (802 KB to 897 KB), C# 13 % (343 KB
  to 388 KB), Node.js 10 % (235 KB to 259 KB) and Python 8 % (191 KB to
  207 KB). The packages of source, which have no library, are 13 % bigger:
  Go, 208 KB to 234 KB, and C++, 182 KB to 205 KB.
