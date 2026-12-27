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
| Several requests in one message (*Batch*), of any operation: continue, stop or undo on an error; *Ephemeral*; the *ID Placeholder* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The payload of an answer of a batch that could not be read, by its receipt | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same, of an answer that was read [(36)](#notes) | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| A receipt of another batch is refused [(28)](#notes) | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ |
| A batch has its requests as they were when they were added [(29)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 🟡 | ✅ |
| A batch that was sent cannot be sent again by mistake [(30)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ |
| An identifier that is an empty text is sent, and is never the *ID Placeholder* [(31)](#notes) | ✅ | ✅ | ✅ | ✅ | 🟡 | ✅ | ✅ | ✅ |
| A payload the program writes itself, for an operation of KMIP [(32)](#notes) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| A message already encoded, sent through the library's own connection [(33)](#notes) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| *Asynchronous Indicator*, *Poll*, *Cancel*, *Process* and *Query Asynchronous Requests* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The answer of *Poll* as the response of the operation polled | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Client Correlation Value* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Fields of a vendor in any request, and those of a response | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An operation of a vendor (`8XXXXXXX`), or a header field that only the program can say, such as *Maximum Response Size* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The answer as the server wrote it, beside the typed one, in TTLV, JSON or XML | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An item read from TTLV, JSON or XML within limits of the program's own: the most bytes and the deepest nesting | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same with no limit given: TTLV of any size, JSON and XML up to 16 MiB; a limit of 0 is its default | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A 0 told from a value that is not there, in the length of a *Key Block* and in the *Qlength* of the domain parameters [(27)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | 🟡 | 🟡 | ✅ |
| An item whose text has a zero character, read and written again in TTLV and JSON | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Checking and showing a request without sending it (`validate`, `preview`) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same with a pool for threads, without a connection [(37)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | 🟡 | ✅ |

## Tags, attributes and objects

Whatever has no type of its own is an item: a tag and a value, which is
checked as the rest. Nothing of KMIP is out of reach for that. *User* and
*Group* (KMIP 3.0) are made with *Create User* and *Create Group*, and in no
language have a type as objects.

| Tags, attributes and objects | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| The 414 tags and the 771 values of the 70 enumerations and masks of KMIP 2.0, 2.1 and 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A number KMIP does not define, sent and read | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Any attribute, of KMIP or of a vendor, by its tag | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A method of its own for each attribute | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Any object or structure, as items | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| With a type or a function of its own: *Certificate*, *Symmetric Key*, *Public Key*, *Private Key*, *Secret Data* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: *Opaque Object* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: *Split Key*, *PGP Key*, *Certificate Request*, and the credentials of KMIP 3.0 as objects (password, device, one-time password, hashed password) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: *Name*, *Link*, *Revocation Reason*, *Cryptographic Parameters*, *Cryptographic Domain Parameters* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: *Attribute Reference* [(42)](#notes) | ✅ | ✅ | 🟡 | ✅ | ✅ | 🟡 | 🟡 | 🟡 |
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
| Straight over TLS, and over HTTPS | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Certificates and keys in PEM, from a file or from memory, and in PKCS#12; an encrypted key | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Lowest and highest version of TLS, ciphers, groups, the name of the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The version, cipher and group of an open connection: client | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: asynchronous pool | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Time limits: connecting, each read, the whole exchange, waiting for the pool | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Opening the connection again, and retrying what is safe to send again | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Limits of the size and the depth of a message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A pool of connections | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An asynchronous pool | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The version an asynchronous pool speaks | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A pool of size zero is refused [(38)](#notes) | 🟡 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Closing a pool closes the clients it lent, each after its call [(39)](#notes) | 🟡 | 🟡 | ✅ | ✅ | ✅ | ✅ | 🟡 | ✅ |
| A longest wait of zero between the attempts of a retry is no wait [(40)](#notes) | ✅ | 🟡 | 🟡 | 🟡 | 🟡 | 🟡 | 🟡 | 🟡 |
| Cancelling a request that is under way [(9)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| What was cancelled says whether it had been sent [(34)](#notes) | 🟡 | ✅ | ❌ | ✅ | ✅ | ❌ | 🟡 | ✅ |
| One client of an asynchronous pool kept for several calls [(35)](#notes) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| A transport of the program's own, synchronous or asynchronous, for TTLV | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same, also with JSON or XML, its TLS details, a time limit for each call and requests of the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The size of the TTLV message that starts with a header, for a transport over a stream | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Servers that differ from the standard

| Servers that differ | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| The settings of [server compatibility](configuration.md#server-compatibility), for a connection, a batch or one call | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The profiles of the servers known, one from a file or a text, and finding which fits | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The tags and values of a vendor, by name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same, of a vendor that this library does not know [(41)](#notes) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| An item as text for a person, with what is of a vendor by its name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The list of them | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Measuring what a server needs ([probe](probe.md)) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Requests of the server

| Requests of the server | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Receiving *Put*, *Notify* and *Query* on the connection of the client | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A listener for them, over TLS or HTTPS, and the certificate of who calls | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Reading a *Message Extension* in them | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Accepting a connection apart from its TLS handshake; the whole address of the listener | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether a listener was closed | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether the options of a listener ask whoever connects for a certificate | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Errors, logs and telemetry

| Errors and what is seen | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| The kind of error, whose it is, the status, reason and message of the server, a hint, whether nothing was sent, and an answer that cannot be read | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Every detail as a field: versions offered, tags not read, time waited, line of a wrong profile... | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether a field of a structure is missing or not expected, as values | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A cancelled call told from one that ran out of time [(9)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A hook that sees, fills or refuses each request | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A log, and an event for each call and each wait | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An adapter for OpenTelemetry | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The connections of a pool in it, and the reports of one pool stopped | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Its span for a call of a client, under the span of the program | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same for a call of an asynchronous pool | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Helpers

| Helpers | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Envelope encryption: values, files, streams, changing the key, data keys reused and kept | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Its limits as constants, and the key it seals with | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Blind index | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Signing JWT and JWS, and the public keys as a JWK Set | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Wrapping a key for AWS, Azure or Google (BYOK) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Moving keys from a server to another | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Retiring an object: *Revoke*, *Deactivate* and *Destroy*, as its version wants | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A key of the KMS that signs as a private key of the platform: RSA and EC | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Decrypting with it: RSA, OAEP | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same, with another hash in the mask than for the data | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same for signing: Ed25519 [(19)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A TLS server whose key stays in the KMS, on Linux [(20)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same, on Windows and macOS [(21)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Crypto-agility

| [Crypto-agility](agility.md) | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Policies in YAML, signed or not; from a file, a folder, a KMS or a central server; refreshed | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Reading them from a KMS over any connection | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A function of the program that opens each connection of a store, or of a check that a central server asks for [(26)](#notes) | ✅ | 🟡 | 🟡 | 🟡 | 🟡 | 🟡 | 🟡 | 🟡 |
| Refusing or reporting what the policy does not allow; tagging what is made | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Keys by recipe and by name; rotating, migrating, encrypting again, two signatures | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The inventory of keys, with policies or without; CSV and CBOM, with the certificates | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The CSV and the CBOM of an inventory that the program filtered or changed [(22)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The certificates that end soon, and renewing them | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| These tasks, the certificates and the next row included, over the asynchronous pool, without a thread that waits [(23)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A task that is cancelled once the server made the key says which [(24)](#notes) | 🟡 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The key to verify, decrypt or renew with, as a *Reference* of KMIP 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether a server can make the keys of a policy | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The central server of policies, its commands and its state | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Its certificate in PKCS#12 or from memory | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Its limits: the time to read or write, to accept and for a whole message, each of them also without limit; the size and the depth of a message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Its status, field by field, and whether something in it needs a person [(25)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A time, a number or a size of zero is the default, as if it were not given [(43)](#notes) | 🟡 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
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

## What is done in another way

Every language does what the tables above say. Here is where the same setting, or
the same call, does not behave the same in all, and what to do about it.

What a value at the edge means. The times of a connection, the wait for a pool,
the size of a pool and the times of a listener are in
[Zero, and not given](configuration.md#timeouts).

| Value | Rust | Java, C# | C++ | C | Python, Node.js | Go |
|---|---|---|---|---|---|---|
| A `port` of 0 | Refused when connecting | 5696 | 5696 | 5696 | 5696 | 5696 |
| One version in the list of versions | The server is asked, and connecting fails if it does not have it. `version(v)` does not ask. | Spoken without asking | Spoken without asking | Spoken without asking | Spoken without asking | Spoken without asking |
| No version for a client, or an asynchronous pool, over a transport of the program | It has to be given; `negotiate` asks the server | `null` asks the server | 2.1; `std::nullopt` asks the server | 0 asks the server | Asks the server | 0 asks the server |
| `keep_unread_answer` of 0, for a call or a batch | Keeps nothing | Keeps nothing | Keeps nothing | What the connection says | What the connection says | What the connection says |
| The same, negative | Cannot be written | Refused | Keeps nothing | Keeps nothing | Keeps nothing | Keeps nothing |
| `maximum_response_size` of 0 | Refused | Refused | Refused | Not given | Refused | Not given |
| `backoff` of 0, in a retry | Waits `delay` once, and then not at all | The default, 2 | The default, 2 | The default, 2 | The default, 2 | The default, 2 |
| A retry without its `attempts` | Cannot be written | Cannot be written | Never tries again | Never tries again | Never tries again | Never tries again |
| An empty text in the options, a call or the fields of the header | It is given, as it is | It is given | It is given | It is given; null is not given | It is given | Not given |
| An empty `https_path`, in a client over HTTPS | Refused, nothing sent | Refused, nothing sent | Refused, nothing sent | Refused, nothing sent | Refused, nothing sent | `/kmip` |
| No address for a listener | It has to be given | It has to be given | `127.0.0.1:0`: this machine only, any free port | Refused | Refused | Refused |

An answer that is kept can hold secrets. To be sure that a call keeps nothing,
give 0 in Rust, Java, C# and C++, and -1 in C, Python, Go and Node.js.

The other differences:

| What | Which languages | What to do instead |
|---|---|---|
| Enumeration values sent as given (`values_as_given`) in a batch | All but Rust refuse it. Rust has no such option: `protocol::as_received` around `Batch::add`, or around a call of the blocking client. | Send that request alone, with the option of its call. In Rust with the asynchronous client, put it in a batch. |
| An empty *Client Correlation Value*, *Server Correlation Value* or password | Go cannot send one: `""` is not given | For the password, a *Credential* item in `Credentials`. For the other two there is no way: give a text. |
| When a batch refuses a request that the version does not have | Rust, in `add`: the batch keeps the others. The rest, when it is sent: nothing goes out. C, Java and C# leave the batch empty, C++ leaves it spent, and Python, Go and Node.js keep its requests. | Check each request with `validate_request` before making the batch |
| The kind of error of an empty batch | Go: `StatusInvalidArgument`. The rest: `InvalidRequest`. | Look at whether it is empty before sending it |
| The error of one request of a batch | C++ throws it from `get`, and has no function that gives it | Catch `Error` around each `get` |
| The answer of *Poll* read as that of its operation | Rust takes the version, and gives neither the fields of a vendor, nor the attributes not read, nor the message as it arrived. The rest need no version, and give them. | In Rust they are in the `PollResponse`: `extensions`, `unread_attributes`, `raw_ttlv`, `raw_json`, `raw_xml` |
| Looking for an item at any depth (`find`) | Rust looks only among the children of an item: `child`, `children_with` | Go down with `children` |
| Several files of authorities | Rust takes as many as are given. The rest take one file and one PEM in memory, together. | Put the certificates one after another in one PEM |
| An `https_path` without `https` | Rust: it turns HTTPS on. The rest do not look at it. | Set both |
| An asynchronous pool opens its first connection | Rust, when it is first used: until then `version` is the newest that the options allow. The rest, when it is made, and that is what fails if the server is not there. The blocking pool opens none when it is made, in any language. | In Rust, take a client and give it back when the program starts |
| The TLS details of an asynchronous pool | Rust gives none while every connection is in use, or before the first. The rest give those of the one used last. | In Rust, ask the client that is lent |
| How many requests of an asynchronous pool are not finished (`in_flight`) | Rust does not say: `in_use` is how many connections are lent | Count them in the program |
| Sending with a pool, without taking a client from it | The blocking pool: Go only. The asynchronous pool: all but Rust. | Take a client with `get` and give it back |
| The longest wait for the blocking pool | Node.js: 24 days, whatever `poolWaitMs` says | No limit, if it has to be longer |
| A transport of the program that fails without harm to its connection | Rust can say so, with `Configuration`, `Encoding` or `DecodeText`. In the rest every failure is of the kind `Connection`, and closes the transport. | Make another client over a new transport |
| The TLS details of a transport of the program | Rust asks for them each time. The rest ask once, when the client or the pool is made. | Open the connection before making the client |
| The time limit of an asynchronous transport of the program | Rust sets none, and asks the transport (`limit_next_exchange`) for a call that has its own. The rest give each exchange 120 seconds, or what the call says, and do not tell the transport. | In Rust, put the limit in the transport |
| The size of what a transport of the program receives as requests of the server | Rust: what `Responder::limits` says. The rest: 16 MiB and 64 levels. | Refuse it in the transport |
| Answering one message of a listener's connection at a time | Rust only: `receive` and `reply`. The rest have `serve`, which goes on until the connection ends. | Read the messages from a connection of the program's own, and answer each with `respond` |
| The time and the limits of `respond` | Rust takes them (`s2c::respond_with`). The rest use the clock, and 16 MiB and 64 levels. | Look at the size of the message before |
| What a handler gets of the *Message Extensions* | Rust: those of a request, all at once. The rest: one at a time, with one answer at most for each. | Keep them in the handler until the request comes |
| Closing a connection from its own handler | Rust (`closer`) and C can. The rest refuse it. | Close it from another thread, goroutine or task, and do not wait for that in the handler |
| Whether `serve` ended because the program closed the connection | Rust says so (`listener::is_closed_here`). In the rest it is an error of the kind `Connection`, as when it is lost. | Set a flag of the program before closing it |
| The port and the address of a listener after closing it | Rust and C still give them. Java, C# and Python fail. C++ and Go give 0 and an empty text. Node.js gives the port, and fails for the address. | Read them before closing |
| The version of a client or an asynchronous pool after closing it | Go and Node.js still give it. Java, C#, C++ and Python fail. | Read it before closing |
| How many connections a pool has, after closing it | C++ and Go give 0. Java, C#, Python and Node.js fail. | Read it before closing |
| A mistake of the program, as a value that cannot be or an object that is closed | Java, C#, Python and Node.js use the exceptions of the platform, which are no `KmipException` or `KmipError`. In C, C++ and Go it is an error of the library, of the kind `InvalidArgument`. | Do not count on the class of the library's errors to catch them: [Java](java/errors.md#exceptions-that-are-not-kmipexception), [C#](csharp/errors.md#exceptions-that-are-not-kmipexception), [Python](python/errors.md#the-programs-mistakes), [Node.js](node/errors.md#the-programs-mistakes) |
| The classes of the errors in C++ | `CancelledError` is a `TimeoutError`. `ServerError` is not the class of every error of the server, nor `LibraryError` of every one of the library. | Catch `CancelledError` first, and ask `from_server()` or `from_library()` |
| A detail of an error that is 0 | Go: the time waited, the tags and the types are 0 also if the error does not have them. C and C#: the tags and the types. | Look at the kind of the error first |
| The encoding of an answer that cannot be read | Rust always says it. The rest, only if the answer is kept. | Set `keep_unread_answer` |
| A text with a zero byte, apart from an item | Rust takes it. The rest refuse it as an identifier, in a link or in an option, and the *text* of an answer that cannot be read ends there. | Make the item, and read the bytes of that answer |
| Whether two items are equal | Python and Node.js compare them as TTLV writes them: a *Big Integer* `01` is equal to `00 01`, and an item that cannot be written is equal to no other. Rust, Java, C# and C++ compare the values as they are. | Compare the bytes of the value |
| The mask of RSA-OAEP, if nothing says its hash | The `Cipher` of Java uses SHA-1, as the JDK. Python asks for it. The rest use the hash of the data. | Say it: [Java](java/platform-keys.md#decrypting) |
| The log that the environment turns on (`KMIPKIT_LOG`) | All but Rust, where the program installs the logger | [The library's logs](diagnostics.md#the-librarys-logs) |
| Where the log goes | Java, Python and Go: to a logger of the platform, not to a function of the program | Give that logger a handler |
| A pool observed twice by the adapter for OpenTelemetry | C and C++ report it twice. The rest, once, under its last name. | End the first observation |
| A pool that is closed while it is observed | C++ reports zeros. Java, C#, Python, Go and Node.js report nothing. | End the observation before closing it |
| A server of KMIP 3.0 that answers with a *Reference* where it names a key (crypto-agility) | Rust keeps it as one. The rest give its text, without saying that it is one. In Java, C#, C++, Python, Go and Node.js `create_key` fails, although the key is made, and `Encrypted.of` refuses the answer. | Look for the key by its name before making another, and fill `Encrypted` with its `reference` |
| When a guard or a store calls its listener | Node.js: a moment after the call that caused it. The rest: before that call ends. | Do not count on having been told when the call returns |
| Taking the listener of a guard or a store away | Rust cannot | Give it a function that does nothing |
| A store of policies that the program lets go while it has guards | Rust, and C when it is freed, stop refreshing it, and the guards keep the policies they have. The rest go on while a guard uses it. | Close the store |
| Closing a store from its own listener | Rust, C++ and Node.js can. Java, C#, Python and Go refuse it, and in C it is not allowed. | Close it from another thread or goroutine |
| The mode of a guard, if the program gives none | Python and Node.js: `ENFORCE`. The rest ask for it. | Say it |
| The providers of OpenTelemetry | C uses the global ones only | Install them before `kmip_otel_new` |
| The version of KMIPKit in the meter and the tracer | Rust and C# give it | Put it in the resource of the program |

## Notes

A note keeps its number when another goes, so some are missing.

- **(9)** Of the asynchronous pools (in Rust, of the asynchronous client), in the eight: the time limit of the exchange ends one of a blocking client. In no language is what the server did undone.
- **(19)** .NET has no class for such a key, so in C# it is a type of KMIPKit. It signs data, certificates and revocation lists, and from .NET 10 on the requests and certificates of its own key; what takes an `RSA` or an `ECDsa` by its type, as `CmsSigner` and `SignedXml` do, has no place for it. For a JWT, `JwsKey`. [More](csharp/platform-keys.md#ed25519).
- **(20)** Rust, Java and Go, with the key above. C and C++, with it in the TLS libraries that sign through a callback, and with the [PKCS#11 module](pkcs11.md) in OpenSSL. C# (.NET 9 or later), Python and Node.js, with that module.
- **(21)** Rust, Java and Go, as on Linux. C and C++, with BoringSSL, whose key is a callback, and which the tests run there. C#, with the TLS of Bouncy Castle: `SslStream`, and so Kestrel and `HttpClient`, takes no such key on those systems. Python and Node.js, with the PKCS#11 module as a provider of their OpenSSL ([PKCS#11](pkcs11.md#as-a-provider-of-openssl)).
- **(22)** In C an inventory is its JSON, which the program filters: `kmip_agility_inventory_export` writes the JSON it is given. In the others it writes the keys that the value has.
- **(23)** In C the program sends each request of the task with the pool, and gives its answer: `kmip_agility_steps_next` and `kmip_agility_steps_answer`. In the others one call does it. In Rust the call takes a client of the pool (`pool.get().await`), and has it until the task ends.
- **(24)** The request under way is waited for (in C# and Node.js, only if it may make a key or a certificate), and the task gives its result, with what was left to do in its `problems`. In Python the error of the cancellation has it. In Rust, a future that is dropped says nothing: [spawn it](rust/agility.md#with-a-pool-and-with-the-asynchronous-client).
- **(25)** In C the status is its JSON, and `kmip_agility_status_has_trouble` says whether it needs a person. In Python and Node.js it is that JSON already read, a `dict` or an object, without a type of its own. The text of a `status.json` read with the `JSON.parse` of Node.js loses digits of a number over 2^53.
- **(26)** Only Rust calls a function of the program each time (`Source::kmip`, `Source::central`, `Store::check_with`). The others take a description of the connection, with every option of a client but the hooks, and open each one as it says. The files of the certificate, the key and the authorities are read again each time, so one renewed on disk is used; a host, a password or a certificate in memory is the one the program gave, until it makes another store, or registers the check again.
- **(27)** In Python and Go a 0 in these two is one that is not there. A structure that has to have the 0 is made, or read, as an [item](python/requests.md). In the others the 0 is told apart in the structures (`KeyBlock`, `CryptographicDomainParameters`): the short functions of C, Java, C#, C++ and Node.js that make one from a few arguments leave a 0 out.
- **(28)** In C and Go a receipt is a public number, the place of the request in its batch, with no room for which batch it is of. One of another batch gives the answer of the request in the same place.
- **(29)** Go reads a request when the batch is sent, as its guide says since 1.3.0. In Python and Node.js a `bytearray` or a `Buffer` is the program's own, not a copy, for it to be erased.
- **(30)** In Rust, C, Java, C# and C++ a batch is spent, or empty, once sent. The guides of 1.3.0 of Python, Go and Node.js say that it can be sent again: it repeats every request it has.
- **(31)** One not given is another matter. In C a text left null, and in Go `ID{}`, is one not given: `ID{Text: ""}` in Go too, so write `TextID("")`. In C++ an empty text is one not given where the identifier is not optional (*Deactivate*, *Decapsulate*, *Encapsulate*, *Import*, *Notify*, *Obliterate*, *Put*) and in a list (*Derive Key*, *Join Split Key*, *Validate*): the call fails with `InvalidArgumentError`, and nothing is sent.
- **(32)** In the others, `send_raw` gives an answer unread, the fields of a vendor go in any request, and an operation of a vendor takes any payload.
- **(33)** `Transport::exchange` and that of the asynchronous transport. In the others a transport of the program's own can send any bytes, over a connection of its own.
- **(34)** Rust: the future is dropped, and only the trace tells of it. Go: `Pending.Cancel` does, and the error of a context does not. Java and Python complete with the platform's own cancellation, which has no place for it. Take what does not say as sent.
- **(35)** `aio::Pool::get`. In the others each call takes whichever connection is free; what has to go together goes in one batch, or in a client of the blocking pool.
- **(36)** Reading each payload twice made a batch up to 17 % slower. In the others, `send_raw` gives the payload of a request sent alone, and the whole message is in the results of the batch.
- **(37)** In Go the pool takes one of its connections for the check, waiting for it as `Acquire` does, and sends nothing on it. A program without a server cannot check a request with its pool.
- **(38)** In Rust a pool of size zero has one connection.
- **(39)** In Rust and Go a client that is lent goes on working after the pool is closed, until it is given back. In C the clients have to be given back before the pool is freed.
- **(40)** In C, C++, Python, Go and Node.js a zero is one not given: 30 seconds. In Java and C# it is one millisecond. No `delay`, the default, is no wait in every language.
- **(41)** Rust takes [a table of the program's own](rust/vendors.md#defining-your-own-vendor). In the others write its tags and values as numbers. In JSON and XML a message that has them by name cannot be read: have the server write them in hexadecimal, or use TTLV.
- **(42)** The shortcuts of Java, Python, Go and Node.js take the tag itself. A field of a request that is an *Attribute Reference*, as in *Adjust Attribute*, takes an item made by hand: an Enumeration with the tag *Attribute Reference* whose value is the tag of the attribute.
- **(43)** In Rust the times of a central server that go in its `ListenerConfig` have no such zero: `timeout` and `message_timeout` are refused, and `accept_timeout` does not wait, which keeps a thread busy. Leave them out for the default.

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
- **The rest**: each row was looked for by name in the public source of each
  language, and what was not found was read by hand.
- **The tasks of crypto-agility over the asynchronous pool, in Node.js**: on
  2026-12-26, [a test](../bindings/node-agility/tests/pool.test.ts) does each one
  with a pool and compares it with the client's, and counts that those of a
  key take no thread of the addon.

- **What is done in another way**: on 2026-12-27 each difference was read in the code of the
  languages it names. A few were also run, in Python.

It does not say that a server was tried with each: that is in
[interop](interop.md) and in [`verifications/`](../verifications/README.md).
