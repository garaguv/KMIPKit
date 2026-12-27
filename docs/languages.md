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
| An identifier that is an empty text is sent, and is never the *ID Placeholder* [(31)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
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
| An item as text for a person, with what is of a vendor by its name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The list of them | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Measuring what a server needs ([probe](probe.md)) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Requests of the server

| Requests of the server | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Receiving *Put*, *Notify* and *Query* on the connection of the client | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A listener for them, over TLS or HTTPS, and the certificate of who calls | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Reading a *Message Extension* in them | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The encoding of each request of a listener over HTTPS, and one that cannot be read given to the program [(41)](#notes) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Accepting a connection apart from its TLS handshake; the whole address of the listener | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The socket of a connection before its TLS handshake [(42)](#notes) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Answering requests of HTTP that are not of KMIP on a listener [(43)](#notes) | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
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

## Notes

A note keeps its number when another goes, so some are missing.

- **(9)** Of the asynchronous pools (in Rust, of the asynchronous client), in the eight: the time limit of the exchange ends one of a blocking client. In no language is what the server did undone.
- **(19)** .NET has no class for such a key, so in C# it is a type of KMIPKit. It signs data, certificates and revocation lists, and from .NET 10 on the requests and certificates of its own key; what takes an `RSA` or an `ECDsa` by its type, as `CmsSigner` and `SignedXml` do, has no place for it. For a JWT, `JwsKey`. [More](csharp/platform-keys.md#ed25519).
- **(20)** Rust, Java and Go, with the key above. C and C++, with it in the TLS libraries that sign through a callback, and with the [PKCS#11 module](pkcs11.md) in OpenSSL. C# (.NET 9 or later), Python and Node.js, with that module.
- **(21)** Rust, Java and Go, as on Linux. C and C++, with BoringSSL, whose key is a callback, and which the tests run there. C#, with the TLS of Bouncy Castle: `SslStream`, and so Kestrel and `HttpClient`, takes no such key on those systems. Python and Node.js, with the PKCS#11 module as a provider of their OpenSSL ([PKCS#11](pkcs11.md#as-a-provider-of-openssl)).
- **(22)** In C an inventory is its JSON, which the program filters: `kmip_agility_inventory_export` writes the JSON it is given. In the others it writes the keys that the value has.
- **(23)** In C the program sends each request of the task with the pool, and gives its answer: `kmip_agility_steps_next` and `kmip_agility_steps_answer`. In the others one call does it.
- **(24)** The request under way is waited for, and the task gives its result, with what was left to do in its `problems`. In Python the error of the cancellation has it. In Rust, a future that is dropped says nothing: [spawn it](rust/agility.md#with-a-pool-and-with-the-asynchronous-client).
- **(25)** In C the status is its JSON, and `kmip_agility_status_has_trouble` says whether it needs a person.
- **(26)** Only Rust calls a function of the program each time (`Source::kmip`, `Source::central`, `Store::check_with`). The others take a description of the connection, with every option of a client but the hooks, and open each one as it says. The files of the certificate, the key and the authorities are read again each time, so one renewed on disk is used; a host, a password or a certificate in memory is the one the program gave, until it makes another store, or registers the check again.
- **(27)** In Python and Go a 0 in these two is one that is not there. A structure that has to have the 0 is made, or read, as an [item](python/requests.md).
- **(28)** In C and Go a receipt is a public number, the place of the request in its batch, with no room for which batch it is of. One of another batch gives the answer of the request in the same place.
- **(29)** Go reads a request when the batch is sent, as its guide says since 1.3.0. In Python and Node.js a `bytearray` or a `Buffer` is the program's own, not a copy, for it to be erased.
- **(30)** In Rust, C, Java, C# and C++ a batch is spent, or empty, once sent. The guides of 1.3.0 of Python, Go and Node.js say that it can be sent again: it repeats every request it has.
- **(31)** One not given is another matter. In C a text left null, and in Go `ID{}`, is one not given: `ID{Text: ""}` in Go too, so write `TextID("")`.
- **(32)** In the others, `send_raw` gives an answer unread, the fields of a vendor go in any request, and an operation of a vendor takes any payload.
- **(33)** `Transport::exchange` and that of the asynchronous transport. In the others a transport of the program's own can send any bytes, over a connection of its own.
- **(34)** Rust: the future is dropped, and only the trace tells of it. Go: `Pending.Cancel` does, and the error of a context does not. Java and Python complete with the platform's own cancellation, which has no place for it. Take what does not say as sent.
- **(35)** `aio::Pool::get`. In the others each call takes whichever connection is free; what has to go together goes in one batch, or in a client of the blocking pool.
- **(36)** Reading each payload twice made a batch up to 17 % slower. In the others, `send_raw` gives the payload of a request sent alone, and the whole message is in the results of the batch.
- **(37)** In Go the pool takes one of its connections for the check, waiting for it as `Acquire` does, and sends nothing on it. A program without a server cannot check a request with its pool.
- **(38)** In Rust a pool of size zero has one connection.
- **(39)** In Rust and Go a client that is lent goes on working after the pool is closed, until it is given back. In C the clients have to be given back before the pool is freed.
- **(40)** In C, C++, Python, Go and Node.js a zero is one not given: 30 seconds. In Java and C# it is one millisecond. No `delay`, the default, is no wait in every language.
- **(41)** `Connection::encoding` and `ListenerConfig::hand_over_unreadable`. In the others the answer goes in the encoding of its request all the same, and one that cannot be read is answered `400 Bad Request`.
- **(42)** `Incoming::stream`, for the header of a balancer (the PROXY protocol). The other languages give no socket of the library.
- **(43)** `Connection::receive_http` and `Connection::reply_http`, for a server written with the library that has a page or an API of its own. A listener of the other languages answers KMIP alone.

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

It does not say that a server was tried with each: that is in
[interop](interop.md) and in [`verifications/`](../verifications/README.md).
