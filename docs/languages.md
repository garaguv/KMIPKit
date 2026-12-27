# What each language has

The record of what KMIPKit does and in which language. It says what is there
today in `main`, and what is still to be done: **every language has to have
everything in it**, unless its platform cannot, and then the note says so. A
change that adds something, or closes a gap, changes this page in the same pull
request.

- ✅ It is there.
- 🟡 In part, or in a longer way. The number says which.
- ❌ It is not there. The number says what there is instead.

A version already published may not have all of this: its changelog says
what it has. What each server accepts is another matter: [interop](interop.md).

## The operations of KMIP

The 66 operations of KMIP 2.0, 2.1 and 3.0. ✅ is a type for the request, with
all its fields, one for the response, and a call that sends it: with a client,
with the asynchronous pool and in a batch. *Notify* and *Put* are sent by the
server ([below](#requests-of-the-server)); a program can also send them.

| Operation of KMIP | Versions | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| *Create* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Create Key Pair* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Register* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Re-key* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Derive Key* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Certify* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Re-certify* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Locate* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Check* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Get* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Get Attributes* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Get Attribute List* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Add Attribute* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Modify Attribute* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Delete Attribute* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Obtain Lease* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Get Usage Allocation* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Activate* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Revoke* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Destroy* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Archive* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Recover* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Validate* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Query* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Cancel* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Poll* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Notify* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Put* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Re-key Key Pair* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Discover Versions* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Encrypt* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Decrypt* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Sign* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Signature Verify* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *MAC* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *MAC Verify* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *RNG Retrieve* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *RNG Seed* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Hash* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Create Split Key* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Join Split Key* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Import* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Export* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Log* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Login* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Logout* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Delegated Login* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Adjust Attribute* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Set Attribute* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Set Endpoint Role* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *PKCS#11* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Interop* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Re-Provision* | 2.0, 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Set Defaults* | 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Set Constraints* | 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Get Constraints* | 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Query Asynchronous Requests* | 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Process* | 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Ping* | 2.1, 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Create Group* | 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Obliterate* | 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Create User* | 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Create Credential* | 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Deactivate* | 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Encapsulate* | 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Decapsulate* | 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Messages

| Requests and responses | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Every field of every request and response: 325 fields in 132 payloads | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| One call for each operation, with the client and with the asynchronous pool | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A request sent by the blocking pool itself, without taking a client [(1)](#notes) | 🟡 | 🟡 | 🟡 | 🟡 | 🟡 | 🟡 | ✅ | 🟡 |
| A short way to write each common request [(2)](#notes) | ✅ | 🟡 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Several requests in one message (*Batch*), of any operation: continue, stop or undo on an error; *Ephemeral*; the *ID Placeholder* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The error of one request of a batch as a value, without an exception | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The payload of an answer of a batch that could not be read, by its receipt [(3)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same, of an answer that was read [(4)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A receipt of another batch is refused [(5)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A batch has its requests as they were when they were added [(6)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A batch that was sent cannot be sent again by mistake [(7)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A batch as new for other requests, without the options of the one before | 🟡 [(8)](#notes) | ✅ | ✅ | ✅ | 🟡 [(8)](#notes) | 🟡 [(8)](#notes) | 🟡 [(8)](#notes) | 🟡 [(8)](#notes) |
| A request that the KMIP version does not have is refused when it is added to a batch [(9)](#notes) | ✅ | 🟡 | 🟡 | 🟡 | 🟡 | 🟡 | 🟡 | 🟡 |
| An identifier that is an empty text is sent, and is never the *ID Placeholder* [(10)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An optional text that is given and empty is sent empty [(11)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A *Maximum Response Size* of zero, which no answer has, is refused [(12)](#notes) | ✅ | 🟡 | ✅ | ✅ | ✅ | ✅ | 🟡 | ✅ |
| A time limit of zero for one call, over before anything is sent, is refused [(13)](#notes) | ✅ | 🟡 | ✅ | ✅ | ✅ | 🟡 | 🟡 | 🟡 |
| A payload the program writes itself, for an operation of KMIP | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A message already encoded, sent through the library's own connection | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Asynchronous Indicator*, *Poll*, *Cancel*, *Process* and *Query Asynchronous Requests* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The answer of *Poll* as the response of the operation polled | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same with the fields of a vendor, the message as it arrived and the attributes not read, in the version of the connection | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Client Correlation Value* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Fields of a vendor in any request, and those of a response | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An operation of a vendor (`8XXXXXXX`), or a header field that only the program can say, such as *Maximum Response Size* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The answer as the server wrote it, beside the typed one, in TTLV, JSON or XML | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An item read from TTLV, JSON or XML within limits of the program's own: the most bytes and the deepest nesting | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same with no limit given: TTLV of any size, JSON and XML up to 16 MiB; a limit of 0 is its default | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A 0 told from a value that is not there, in the length of a *Key Block* and in the *Qlength* of the domain parameters [(14)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An item whose text has a zero character, read and written again in TTLV and JSON | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Checking and showing a request without sending it (`validate`, `preview`) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same with a pool for threads, without a connection [(15)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Tags, attributes and objects

Whatever has no type of its own is an item: a tag and a value, which is
checked as the rest. Nothing of KMIP is out of reach for that. *User* and
*Group* (KMIP 3.0) are made with *Create User* and *Create Group*, and in no
language have a type as objects.

| Tags, attributes and objects | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| The 414 tags and the 771 values of the 70 enumerations and masks of KMIP 2.0, 2.1 and 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A number KMIP does not define, sent and read | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A value of an enumeration that the KMIP version in use does not have, sent as given: in one request, with the client and with the asynchronous pool, and in a batch | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Any attribute, of KMIP or of a vendor, by its tag | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A method of its own for each attribute | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Any object or structure, as items [(16)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| With a type or a function of its own: *Certificate*, *Symmetric Key*, *Public Key*, *Private Key*, *Secret Data* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: *Opaque Object* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: *Split Key*, *PGP Key*, *Certificate Request*, and the credentials of KMIP 3.0 as objects (password, device, one-time password, hashed password) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: *Name*, *Link*, *Revocation Reason*, *Attribute Reference*, *Cryptographic Parameters*, *Cryptographic Domain Parameters* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: *Key Wrapping Specification* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: *Usage Limits*, *Alternative Name*, *Digest*, *Application Specific Information*, *Key Value Location*, *RNG Parameters*, the names of X.509... | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A *Key Block* whose key is bytes: *Raw*, *Opaque*, PKCS#1, PKCS#8, PKCS#12, X.509, *ECPrivateKey*... | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A *Key Block* that is wrapped, or whose key is transparent (RSA, DSA, DH, EC, symmetric) or a seed | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Reading an attribute the client does not understand: refused, or kept | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Credentials

| Credentials | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| *Username and Password*, in the options of the connection | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Any other, in the options of the connection | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Any, added to an open client or asynchronous pool, and taken away | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A type of its own for *Device*, *Attestation*, *One Time Password*, *Hashed Password* and *Ticket* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same for *Password* and *Certificate* (KMIP 3.0) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Connection

| Connection | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| KMIP 2.0, 2.1 and 3.0; the version agreed with the server, or fixed | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| TTLV, JSON and XML | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Straight over TLS, and over HTTPS; a path for HTTPS turns it on by itself | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Certificates and keys in PEM, from a file or from memory, and in PKCS#12; an encrypted key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Lowest and highest version of TLS, ciphers, groups, the name of the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Signature algorithms of TLS; the lists of revoked certificates | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The version, cipher and group of an open connection: client | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: asynchronous pool | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Time limits: connecting, each read, the whole exchange, waiting for the pool | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Opening the connection again, and retrying what is safe to send again | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Limits of the size and the depth of a message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A pool of connections | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An asynchronous pool | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The version an asynchronous pool speaks | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A pool of size zero is refused [(17)](#notes) | 🟡 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Closing a pool closes the clients it lent, each after its call [(18)](#notes) [(19)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A longest wait of zero between the attempts of a retry is no wait [(20)](#notes) | ✅ | 🟡 | ✅ | 🟡 | 🟡 | 🟡 | 🟡 | 🟡 |
| Cancelling a request that is under way [(21)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| What was cancelled says whether it had been sent [(22)](#notes) | 🟡 | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ |
| One client of an asynchronous pool kept for several calls | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A transport of the program's own, synchronous or asynchronous, for TTLV | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same, also with JSON or XML, its TLS details, a time limit for each call and requests of the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A transport of the program that says that nothing was sent, and is kept | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The size of the TTLV message that starts with a header, for a transport over a stream | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Servers that differ from the standard

| Servers that differ | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| The settings of [server compatibility](configuration.md#server-compatibility), for a connection, a batch or one call | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The profiles of the servers known, one from a file or a text, and finding which fits | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The tags and values of a vendor, by name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An item as text for a person, with what is of a vendor by its name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The list of them | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Measuring what a server needs ([probe](probe.md)) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Requests of the server

| Requests of the server | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Receiving *Put*, *Notify* and *Query* on the connection of the client | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A listener for them, over TLS or HTTPS, and the certificate of who calls | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Reading the *Message Extensions* of one of them, all at once | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The encoding of each request of a listener over HTTPS, and one that cannot be read given to the program | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Accepting a connection apart from its TLS handshake; the whole address of the listener | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Receiving and answering them one by one; the time and the limits of an answer | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Closing a connection from its own handler, and whether it ended because the program closed it | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether a listener was closed | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether the options of a listener ask whoever connects for a certificate | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Errors, logs and telemetry

| Errors and what is seen | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| The kind of error, whose it is, the status, reason and message of the server, a hint, whether nothing was sent, and an answer that cannot be read | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Every detail as a field: versions offered, tags not read, time waited, line of a wrong profile... | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether a field of a structure is missing or not expected, as values | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A cancelled call told from one that ran out of time [(21)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A hook that sees, fills or refuses each request [(23)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether OpenSSL's [FIPS module is in use](fips.md#asking-the-library), and which | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A log, and an event for each call and each wait [(23)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An adapter for OpenTelemetry | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The connections of a pool in it, and the reports of one pool stopped | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Its span for a call of a client, under the span of the program | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same for a call of an asynchronous pool | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Helpers

| Helpers | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Envelope encryption: values, files, streams, changing the key, data keys reused and kept [(24)](#notes) [(25)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Its limits as constants, and the key it seals with | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Envelope encryption with nonces made inside the cryptographic module (`suite` 2, from 1.5.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Blind index | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Signing JWT and JWS, and the public keys as a JWK Set | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Wrapping a key for AWS, Azure or Google (BYOK) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Moving keys from a server to another | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Retiring an object: *Revoke*, *Deactivate* and *Destroy*, as its version wants | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A key of the KMS that signs as a private key of the platform: RSA and EC | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Decrypting with it: RSA, OAEP | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same, with another hash in the mask than for the data | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same for signing: Ed25519 [(26)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A TLS server whose key stays in the KMS, on Linux [(27)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same, on Windows and macOS [(28)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Crypto-agility

| [Crypto-agility](agility.md) | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Policies in YAML, signed or not; from a file, a folder, a KMS or a central server; refreshed | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Reading them from a KMS over any connection | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A function of the program for each connection of a store, or of a check that a central server asks for: another password, certificate or host each time | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Refusing or reporting what the policy does not allow; tagging what is made [(23)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Keys by recipe and by name; rotating, migrating, encrypting again, two signatures | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The inventory of keys, with policies or without; CSV and CBOM, with the certificates | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The CSV and the CBOM of an inventory that the program filtered or changed [(29)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The certificates that end soon, and renewing them | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| These tasks, the certificates and the next row included, over the asynchronous pool, without a thread that waits [(30)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A task that is cancelled once the server made the key says which [(31)](#notes) | 🟡 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A task over the asynchronous pool that makes nothing: to cancel it ends the request under way | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A store that the program lets go goes on while one of its guards is in use; closing it ends it, from its own listener too | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The keys that a server of KMIP 3.0 names with a *Reference*: they say so in every result | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The key to verify, decrypt or renew with, as a *Reference* of KMIP 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether a server can make the keys of a policy | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The central server of policies, its commands and its state | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Its certificate in PKCS#12 or from memory | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Its limits: the time to read or write, to accept and for a whole message, each of them also without limit; the size and the depth of a message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Its status, field by field, and whether something in it needs a person [(32)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A time, a number or a size of zero is the default, as if it were not given | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| All its reports: address of each client, whether it listens, the object of each delivery, the policies it gives and the version of each | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| What is inside a recipe; limiting a policy with another (`Policy::under`); signing a policy with another digest (`sign_with`) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Examples

The programs in the folder `examples` of each language, one for each thing.

| Examples | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| The same examples, doing the same: the first request, connecting, the life of a key, encrypting, signing, a wrapped key, a certificate, the two pools, a batch, diagnostics, profiles, the probe and the listener | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

What plugs into the libraries of one language is not here: Spring Boot,
ASP.NET Core, the [encrypted columns of a database](field-encryption.md) and the
[secrets of a configuration](config-secrets.md).

## The tests of each row

<!-- Written by `cargo xtask common-tests` from tests/common/cases.txt. -->

The [common tests](testing.md#the-common-tests) are the same in the eight languages, under the same name.
These hold these rows; what the others say, each language tests in its own way.

- One call for each operation, with the client and with the asynchronous pool: `async_pool_with_many_at_once`.
- Several requests in one message: `batch_each_request_has_its_answer`, `batch_that_is_empty`.
- The payload of an answer of a batch that could not be read: `batch_answer_that_cannot_be_read`.
- A receipt of another batch is refused: `batch_with_the_receipt_of_another`.
- A batch has its requests as they were when they were added: `batch_with_the_request_as_it_was_added`.
- A batch that was sent cannot be sent again by mistake: `batch_is_sent_once`.
- An identifier that is an empty text is sent: `request_with_an_empty_identifier`.
- An item read from TTLV, JSON or XML within limits: `item_read_within_limits`.
- The same with no limit given: `item_read_within_limits`.
- An item whose text has a zero character: `item_written_and_read`, `request_with_a_zero_in_a_text`.
- Checking and showing a request without sending it: `secrets_are_not_shown`.
- The same with a pool for threads, without a connection: `pool_checks_without_a_connection`.
- A number KMIP does not define: `item_written_and_read`.
- Any object or structure, as items: `item_text_that_is_no_text`.
- A pool of connections: `pool_shared_by_threads`.
- An asynchronous pool: `async_pool_with_many_at_once`.
- The version an asynchronous pool speaks: `async_pool_says_its_version`.
- A pool of size zero is refused: `pool_of_size_zero`.
- Closing a pool closes the clients it lent: `pool_closed_with_a_client_lent`.
- Cancelling a request that is under way: `async_pool_after_a_cancel`.
- A transport of the program's own: `transport_that_throws`.
- Measuring what a server needs: `probe_scenarios`.
- The kind of error, whose it is: `nobody_listens`, `error_of_the_server`, `closed_says_so`.
- Every detail as a field: `error_of_the_server`.
- Whether a field of a structure is missing or not expected: `structure_missing_or_unexpected`.
- A cancelled call told from one that ran out of time: `async_pool_after_a_cancel`.
- A hook that sees, fills or refuses each request: `hook_refuses`, `hook_that_throws`.
- A log, and an event for each call and each wait: `trace_that_throws`.
- Envelope encryption: values: `envelope_vectors`, `envelope_streams_in_pieces`, `envelope_written_in_parts`, `envelope_writer_that_fails`, `envelope_reader_that_fails`, `envelope_of_a_large_file`, `envelope_same_file_twice`, `envelope_cleared_from_a_stream`, `envelope_time_under_a_millisecond`, `envelope_time_that_is_negative`.
- Its limits as constants: `envelope_limits`.
- Blind index: `blind_index_vectors`, `blind_index_with_a_new_key`.
- Signing JWT and JWS: `jwt_vectors`.
- Moving keys from a server to another: `transfer_of_a_key`.
- Policies in YAML: `agility_name_with_a_zero`.
- Refusing or reporting what the policy does not allow: `agility_listener_that_throws`.
- Keys by recipe and by name: `agility_two_policies_do_not_sign_together`.
- The CSV and the CBOM of an inventory that the program filtered: `agility_inventory_as_it_is_now`.
- A task that is cancelled once the server made the key: `agility_cancelled_rotation_keeps_the_new_key`.
- The key to verify, decrypt or renew with: `agility_reference_stays_one`.
- Its status, field by field: `agility_status_that_needs_a_person`.
- A time, a number or a size of zero is the default: `agility_page_of_size_zero`.
- What is inside a recipe: `agility_interval_of_a_recipe`.

## Notes

- **(1)** In the others the program takes a client of the pool, sends with it, and gives it back at the end of a block. The asynchronous pool sends by itself in the eight.
- **(2)** In C the program fills the structure of the request. There is a function for each one that fills more than its arguments ([shortcuts](c/shortcuts.md)).
- **(3)** In C++, Python and Node.js `get` gives it too, for a request added by the number of its operation. In the others only the function of the payload does.
- **(4)** In Rust and C, always. In the others, when the batch is told to keep them (`keep_payloads`, in the case of each language), as each is then read twice, which made a batch up to 17 % slower.
- **(5)** In C, once `kmip_batch_set_own_receipts` asks for it: without it a receipt is the place of the request, which programs of 1.3.0 may count on. In Go, of the batches of `NewBatchOnce`: a receipt of `NewBatch` is the place too.
- **(6)** In Go, with `NewBatchOnce`: a batch of `NewBatch` reads its requests when it is sent, as its guide says since 1.3.0. In Python, Go and Node.js a `bytearray`, a `[]byte` or a `Buffer` is the program's own, not a copy, for it to be erased.
- **(7)** In Rust, C, Java, C# and C++ a batch is spent, or empty, once sent. The guides of 1.3.0 of Python, Go and Node.js say that it can be sent again, so there the program asks for one that is sent once: `Batch(once=True)`, `NewBatchOnce()`, `new Batch({ once: true })`.
- **(8)** Make another batch. In Rust and C++ one that was sent is spent, and nothing is carried to the next. In Python, Go and Node.js the options are fields of the batch, which another batch does not have. In C, Java and C# a batch that was sent is used again and keeps its options, until `kmip_batch_reset`, `reset()` or `Reset()`.
- **(9)** In the others it is refused when the batch is sent, before anything is. In C, Java and C# the batch is then empty, and in C++ it is spent, as their pages say since 1.3.0; in Python, Go and Node.js it keeps its requests. The validate function of each language tells it before. The next major version can refuse it in `add`.
- **(10)** One not given is another matter. In C a text left null, and in Go `ID{}`, is one not given: `ID{Text: ""}` in Go too, so write `TextID("")`.
- **(11)** In C one not given is null. In Go it is "", so an empty one is `kmipkit.EmptyText`.
- **(12)** In C and Go a zero is one not given, and none is sent.
- **(13)** In C, Python, Go and Node.js a zero is one not given: what the connection says, as their guides say. In Python and Node.js the next major version can refuse it.
- **(14)** In Python and Go the field itself is 0 for both, as since 1.3.0, and another beside it says that the 0 is there: `cryptographic_length_is_zero`, `CryptographicLengthIsZero`.
- **(15)** In Go with `ValidateRequestOffline` and `PreviewRequestOffline`: `ValidateRequest` of a pool takes one of its connections, as in 1.3.0.
- **(16)** A text that is not Unicode is refused in every language, and never changed for another. In Rust it cannot be made: a `String` is always UTF-8.
- **(17)** In Rust a pool of size zero has one connection: `Pool::new` returns the pool and not a `Result`, and its page says "at least one". The next major version can refuse it.
- **(18)** In Rust with `Pool::close`, since dropping the pool leaves the clients it lent working; in C with `kmip_pool_close`, and `kmip_pool_free` goes last, once each client was freed; in Go with `CloseAll`, since `Close` leaves them working, as its guide says since 1.3.0. Closing an asynchronous pool closes the clients taken from it and waits for the requests in flight; in Rust and C, where a pool is dropped or freed, a client that is still kept goes on working until it is given back.
- **(19)** What is closed says so: a call of it fails with an error that has its name, and closing it twice is no error. In Rust and C there is nothing to say it, but for the pool: a client or an envelope that is closed was moved or dropped in Rust, and the program does not compile; in C it was freed, and using it is a fault of the program.
- **(20)** In C, C++, Python, Go and Node.js a zero is one not given: 30 seconds. In C# it is one millisecond, as its guide says. No `delay`, the default, is no wait in every language, so another way of saying it would add nothing; the next major version can tell a zero from one not given.
- **(21)** Of the asynchronous pools (in Rust, of the asynchronous client), in the eight: the time limit of the exchange ends one of a blocking client. In no language is what the server did undone.
- **(22)** Rust: the program that cancels drops the future, and there is nobody left to tell; the trace tells of it. Java: a `CompletableFuture` is complete the moment `cancel` returns, before the library knows. Take what does not say as sent. In Go `Pending.Cancel` says it, and the error of a context does with `Options.CancelledError`. In Python it is the `__cause__` of the `CancelledError`.
- **(23)** In C a function of the program does not throw: the hook refuses with `kmip_verdict_refuse`, a transport fails with `kmip_reply_fail`, and the trace and the listener of findings return nothing. In the others, what a hook throws refuses the request, and what a trace or a listener throws does not touch the call.
- **(24)** In Java, C# and Node.js a stream takes all it is given, or fails: it has no way to say that it took a part. In C the function that writes takes the whole piece or fails, by its contract.
- **(25)** A time below zero is refused, except in Rust and C, where the type of a time has no negative ones. In C and C++ a time is a whole number of milliseconds; in the others one under a millisecond is rounded up, and never down to zero, which is off.
- **(26)** .NET has no class for such a key, so in C# it is a type of KMIPKit. It signs data, certificates and revocation lists, and from .NET 10 on the requests and certificates of its own key; what takes an `RSA` or an `ECDsa` by its type, as `CmsSigner` and `SignedXml` do, has no place for it. For a JWT, `JwsKey`. [More](csharp/platform-keys.md#ed25519).
- **(27)** Rust, Java and Go, with the key above. C and C++, with it in the TLS libraries that sign through a callback, and with the [PKCS#11 module](pkcs11.md) in OpenSSL. C# (.NET 9 or later), Python and Node.js, with that module.
- **(28)** Rust, Java and Go, as on Linux. C and C++, with BoringSSL, whose key is a callback, and which the tests run there. C#, with the TLS of Bouncy Castle: `SslStream`, and so Kestrel and `HttpClient`, takes no such key on those systems. Python and Node.js, with the PKCS#11 module as a provider of their OpenSSL ([PKCS#11](pkcs11.md#as-a-provider-of-openssl)).
- **(29)** In C an inventory is its JSON, which the program filters: `kmip_agility_inventory_export` writes the JSON it is given. In the others it writes the keys that the value has.
- **(30)** In C the program sends each request of the task with the pool, and gives its answer: `kmip_agility_steps_next` and `kmip_agility_steps_answer`. In the others one call does it.
- **(31)** In a task that makes a key or a certificate the request under way is waited for, and the task gives its result, with what was left to do in its `problems`. In Python the error of the cancellation has it. In Rust, a future that is dropped says nothing: [spawn it](rust/agility.md#with-a-pool-and-with-the-asynchronous-client).
- **(32)** In C the status is its JSON, and `kmip_agility_status_has_trouble` says whether it needs a person.

## How it is known

Checked whole on 2026-12-24 against the code of `main` (`a15f260f`), not against the
documentation. What changed after was checked in the pull request that changed its row.

- **The operations, their fields, the tags and the values**: a script took them
  from the tables of [`spec/`](../spec/README.md) and from the Rust types, and
  looked for each one in the public source of the eight languages. None is
  missing.
- **That they go out**: the 66 requests were made with the Python binding and
  sent through the C library, which the seven languages share, to a transport
  that kept the bytes. Each had the number of its operation. The other
  languages were not run for this.
- **The behaviour of the rows [above](#the-tests-of-each-row)**: tests of the same
  name in the eight languages ([the common tests](testing.md#the-common-tests)).
- **The rest**: each row was looked for by name in the public source of each
  language, and what was not found was read by hand.
- **The tasks of crypto-agility over the asynchronous pool, in Node.js**: on
  2026-12-26, [a test](../bindings/node-agility/tests/pool.test.ts) does each one
  with a pool and compares it with the client's, and counts that those of a
  key take no thread of the addon.

It does not say that a server was tried with each: that is in
[interop](interop.md) and in [`verifications/`](../verifications/README.md).

## The verification programs

The eight programs of [`verifications/`](../verifications/README.md) have the same
options, the same suites and the same report, so that a server can be tried from
any language. Four suites are only in the program of Rust: `oasis`, `security`,
`load` and `tools`. They measure the server, or a program that is made in Rust,
and the language that asks changes nothing in the answer: seven more copies would
say the same ([decision 0082](decisions/0082-the-verification-in-suites.md)).
