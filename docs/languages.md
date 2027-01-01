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
| A request sent by the blocking pool itself, without taking a client [(1)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Each common request from the few values it needs, without writing its items by hand [(2)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Cryptographic Parameters* ready to use for AES, ChaCha20-Poly1305, RSA, ECDSA, HMAC, CMAC, ML-DSA and SLH-DSA, and the post-quantum algorithms by their security category | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A key, or a pair, of one kind made in one call, with the usage that its purpose needs and nothing else, and *Active* in the same request | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A structure by its fields where an item is asked for, in a request and in a shortcut [(33)](#notes) | ✅ | ❌ (33) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A key or a certificate that a file has in PEM or DER, registered in one call with the attributes that KMIP requires, and what a server gives written in PEM or DER | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Several requests in one message (*Batch*), of any operation: continue, stop or undo on an error; *Ephemeral*; the *ID Placeholder* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The error of one request of a batch as a value, without an exception | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The payload of an answer of a batch that could not be read, by its receipt [(3)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same, of an answer that was read [(4)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A receipt of another batch is refused | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A batch has its requests as they were when they were added | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A batch is sent once, and stays as it was if nothing was sent | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The settings of a batch taken back after an attempt that sent nothing [(25)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A request that the KMIP version does not have is refused when it is added to a batch, which keeps the others | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An identifier that is an empty text is sent, and is never the *ID Placeholder* [(5)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An identifier that KMIP 3.0 requires and is not given is an error before anything is sent; in 2.0 and 2.1 it is the *ID Placeholder* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An optional text that is given and empty is sent empty [(6)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A *Maximum Response Size* of zero, which no answer has, is never sent [(7)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A time limit of zero for one call never sends a request that has no time for its answer [(8)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A payload the program writes itself, for an operation of KMIP | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A message already encoded, sent through the library's own connection | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Asynchronous Indicator*, *Poll*, *Cancel*, *Process* and *Query Asynchronous Requests* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Waiting for the answer of a request that the server performs asynchronously, with a client, a pool and an asynchronous pool: how long, how often, and stopping it (from 2.0.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Data encrypted and decrypted in one call, with AES-GCM or ChaCha20-Poly1305: the nonce is made by the server, and decrypting takes back what encrypting gave (from 2.0.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An object by its name: none, one or several, told apart (from 2.0.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An AES key derived from another or from a password, with HKDF or PBKDF2 (from 2.0.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A key wrapped with another, read, registered and imported (from 2.0.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A certificate from a certificate request (CSR) in PEM or DER (from 2.0.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether a server is ready for post-quantum cryptography, as far as it says so (from 2.0.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Post-quantum signatures, from the pair to the verification: ML-DSA, HashML-DSA and SLH-DSA, with contexts | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A secret agreed with a post-quantum key, and a key derived from it on both sides: ML-KEM, and its hybrids with X25519 and P-256 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A post-quantum private key by its seed: a pair made from it, registered, imported, and taken out (from 2.0.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A post-quantum key, registered from a file and written to one (from 2.0.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A key that says for how many years it has to protect, and what the server keeps of it (from 2.0.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| What a call of several requests that stopped had done, and what it left in the server, as values (from 2.0.0 on) [(35)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Data in several requests, one part after another, with a client and without blocking: checked, and never sent twice (from 2.0.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Destroying an object and all trace of it, KMIP 3.0: a plan that only reads, and a purge that does what it says if the server and the object are still those of the plan (from 2.0.0 on) [(34)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An AES key that two sides have from a KEM (*Encapsulate*, *Decapsulate* and *Derive Key* in one call), with a client and without blocking; only tried on test servers (from 2.0.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The answer of *Poll* as the response of the operation polled | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same, read in the version of the connection, which the program gives | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same with the fields of a vendor, the message as it arrived and the attributes not read, in the version of the connection | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| *Client Correlation Value* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Fields of a vendor in any request, and those of a response | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A Message Extension of a request, and those of its answer | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An operation of a vendor (`8XXXXXXX`), or a header field that only the program can say, such as *Maximum Response Size* [(32)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The answer as the server wrote it, beside the typed one, in TTLV, JSON or XML | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An item read from TTLV, JSON or XML within limits of the program's own: the most bytes, the deepest nesting and the most items | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same with no limit given: TTLV of any size, JSON and XML up to 16 MiB; a limit of 0 is its default | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A function or a return code of PKCS#11 read by its name in JSON and XML (`C_Initialize`, `OK`), and written as its number | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A 0 told from a value that is not there, in the length of a *Key Block* and in the *Qlength* of the domain parameters | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Finding an item in another by its tag, at any depth | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The payload of any request or response as an item, and an item as a request or a response | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A whole message, with its header, written and read by the program ([how in each](#what-is-done-in-another-way)) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An item whose text has a zero character, read and written again in TTLV and JSON | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same text as an identifier, in a link or in an option is refused, and nothing is sent [(26)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether two items are equal: the tag, the type and the value of each and of all that is inside [(27)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Checking and showing a request without sending it (`validate`, `preview`) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same with a pool for threads, without a connection | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Tags, attributes and objects

Whatever has no type of its own is an item: a tag and a value, which is
checked as the rest. Nothing of KMIP is out of reach for that. *User* and
*Group* (KMIP 3.0) are made with *Create User* and *Create Group*, and in no
language have a type as objects.

| Tags, attributes and objects | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| The 414 tags and the 771 values of the 70 enumerations and masks of KMIP 2.0, 2.1 and 3.0 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A tag of KMIP, and a value of an enumeration or a bit of a mask, from its name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether a version of KMIP has a value of an enumeration or a bit of a mask | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The name in JSON and XML of a tag, and of a value of an enumeration or a bit of a mask | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| All the tags of KMIP, and all the values of an enumeration or the bits of a mask, as a list | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The names of the functions and of the return codes of PKCS#11, asked for by their tag, as those of an enumeration of KMIP | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A number KMIP does not define, sent and read | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A value of an enumeration that the KMIP version in use does not have, sent as given: in one request, with the client and with the asynchronous pool, and in a batch | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Any attribute, of KMIP or of a vendor, by its tag | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A vendor attribute, by its name (its vendor and its name): set, asked for, read and deleted | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A method of its own for each attribute | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Any object or structure, as items [(9)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| With a type or a function of its own: *Certificate*, *Symmetric Key*, *Public Key*, *Private Key*, *Secret Data* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: *Opaque Object* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: *Split Key*, *PGP Key*, *Certificate Request*, and the credentials of KMIP 3.0 as objects (password, device, one-time password, hashed password) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: *Name*, *Link*, *Revocation Reason*, *Cryptographic Parameters*, *Cryptographic Domain Parameters* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: *Attribute Reference* | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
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
| A user name goes before the other credentials of the options, also in the command line and in the PKCS#11 module | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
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
| The authorities to trust in several files, for a client and for a listener | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Lowest and highest version of TLS, ciphers, groups, the name of the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Signature algorithms of TLS; the lists of revoked certificates, from a file or from memory | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Reusing the TLS session of an earlier connection, or not | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Taking the name of the server from the *Common Name* of its certificate, if it has no host name in its *Subject Alternative Name*; without that, only from the second, with every version of OpenSSL | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Checking the settings of TLS without connecting, and which one is wrong ([the words](tls-recipes.md#which-setting-is-wrong)) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The version, cipher and group of an open connection: client | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The version, the cipher and the group, the three of one connection, also over a transport that connects again meanwhile | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same: asynchronous pool | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Time limits: connecting, each read, the whole exchange, waiting for the pool | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Opening the connection again, and retrying what is safe to send again | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Limits of the size, the depth and the items of a message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A pool of connections | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An asynchronous pool | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The version an asynchronous pool speaks | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A pool of size zero is refused | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The counts of a pool, also once it is closed: its size, none idle and none in use | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Closing a pool closes the clients it lent, each after its call [(10)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Closing a pool without waiting, or waiting, for the calls under way [(28)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Opening an asynchronous pool without holding the thread, and ending it [(29)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The attempts of a retry, without a wait between them [(11)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Cancelling a request that is under way [(12)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| What was cancelled says whether it had been sent [(13)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether a cancelled call was sent, in the trace | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| One client of an asynchronous pool kept for several calls | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A transport of the program's own, synchronous or asynchronous, for TTLV | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same, also with JSON or XML, its TLS details, a time limit for each call and requests of the server | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A transport of the program that says that nothing was sent, and is kept | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The kind of error of a transport of the program: out of time, of TLS, of HTTP, or an answer that is not KMIP | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The time of an exchange of an asynchronous transport of the program, if its call does not say | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The size of the TTLV message that starts with a header, for a transport over a stream | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Servers that differ from the standard

| Servers that differ | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| The settings of [server compatibility](configuration.md#server-compatibility), for a connection, a batch or one call | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| How a client writes and reads JSON and XML, for an item or a listener, from its settings | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The profiles of the servers known, one from a file or a text, and finding which fits | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The tags, values, bits of masks and vendor attributes of a product, by name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A vendor the library does not know, from its file | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| All that is wrong in the file of a vendor, in one error | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| All that is wrong in the file of a vendor, one by one, as values | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Checking the file of a vendor without loading it | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The values of an enumeration of a vendor's own, by name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An item as text for a person, with what is of a vendor by its name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The list of them | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Measuring what a server needs ([probe](probe.md)) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Requests of the server

| Requests of the server | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Receiving *Put*, *Notify* and *Query* on the connection of the client | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Answering *Query*, *Discover Versions* and *Set Endpoint Role* oneself, with what KMIP has in the answer of a client | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A listener for them, over TLS or HTTPS, and the certificate of who calls | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Reading the *Message Extensions* of one of them, all at once | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The encoding of each request of a listener over HTTPS, and one that cannot be read given to the program | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Accepting a connection apart from its TLS handshake; the whole address of the listener | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Reading what comes before the TLS handshake, for the header of a balancer | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The socket of a connection that came in, before its TLS handshake [(30)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A client that comes back to a listener and offers it a TLS session, let in by a whole handshake | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The names of the servers a listener lets in, whoever signed their certificates | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The revocation lists of a listener, from a file read again for each connection and from memory | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A server that connects to a listener and says nothing holds no other, and how many may at once | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Receiving and answering them one by one; the time and the limits of an answer | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Closing a connection from its own handler, and whether it ended because the program closed it | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether a listener was closed | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether the options of a listener ask whoever connects for a certificate | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Errors, logs and telemetry

| Errors and what is seen | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| The kind of error, whose it is, the status, reason and message of the server, a hint, whether nothing was sent, and an answer that cannot be read | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The encoding of an answer that cannot be read, kept or not | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An error of what the server gave (a key that does not sign, a signature that cannot be checked here), or of an envelope or a transfer after the server was asked, does not say that nothing was sent; one that came before any request does | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Every detail as a field: versions offered, tags not read, time waited, line of a wrong profile... | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether a field of a structure is missing or not expected, as values | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The operation, the encoding, the settings and the profile of a request that the server refused, as values | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A cancelled call told from one that ran out of time [(12)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A hook that sees, fills or refuses each request [(14)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether OpenSSL's [FIPS module is in use](fips.md#asking-the-library), and which | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A log, and an event for each call and each wait [(14)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| An adapter for OpenTelemetry | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The connections of a pool in it, and the reports of one pool stopped | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Its span for a call of a client, under the span of the program | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same for a call of an asynchronous pool | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Helpers

| Helpers | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Envelope encryption: values, files, streams, changing the key, data keys reused and kept [(15)](#notes) [(16)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Its limits as constants, and the key it seals with | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Envelope encryption with nonces made inside the cryptographic module (`suite` 2, from 1.5.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Blind index | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The sealed key of a blind index is of one column, and one of 1.5 is still read and can be bound to its own (from 1.6.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Signing JWT and JWS, and the public keys as a JWK Set | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Wrapping a key for AWS, Azure or Google (BYOK) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Those (envelope, tokens, keys of the platform, BYOK) and *retire* with the identifier the server gave, a *Reference* of KMIP 3.0 too | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The attributes of the key of a tape, as the *Tape Library Client* profile asks (from 1.6.0 on) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Moving keys from a server to another | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Retiring an object: *Revoke*, *Deactivate* and *Destroy*, as its version wants | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A key of the KMS that signs as a private key of the platform: RSA and EC | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Decrypting with it: RSA, OAEP | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same, with another hash in the mask than for the data | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same for signing: Ed25519 [(17)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A TLS server whose key stays in the KMS, on Linux [(18)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same, on Windows and macOS [(19)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

## Crypto-agility

| [Crypto-agility](agility.md) | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| Policies in YAML, signed or not; from a file, a folder, a KMS or a central server; refreshed [(24)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A store that remembers the serials of its policies in a file, the highest of each key that signed them | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Reading them from a KMS over any connection | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A function of the program for each connection of a store, or of a check that a central server asks for: another password, certificate or host each time | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A store with a client of the program: its trace, its request hook, its credentials, its transport [(31)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A vendor or a server profile that the program loaded, in the connection of a store: a file is loaded once, for the core and for crypto-agility | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Refusing or reporting what the policy does not allow; tagging what is made [(14)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Keys by recipe and by name; rotating, migrating, encrypting again, two signatures | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Encrypting again only what the program, or the links of the server, say: the old keys, and the parameters of their data | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A new key is asked for once, whatever is said of what is sent again: the mark of a request, and of a batch | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The key in use, or a new one if there is none: also when two programs, a migration or a lost answer are in the way | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| What a migration would do, and the trial of the new pair before it gets the name, for [those that are tried](agility.md#the-trial-of-a-new-pair) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The inventory of keys, with policies or without; CSV and CBOM, with the certificates | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The CSV and the CBOM of an inventory that the program filtered or changed [(20)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The certificates that end soon, and renewing them | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| These tasks, the certificates included, and whether a server can make the keys of a policy, over the asynchronous pool, without a thread that waits [(21)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The same tasks a request at a time, which the program sends its own way: in a queue of its own, or the next one later ([how](agility.md#a-task-a-request-at-a-time)) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A task that is cancelled once the server made the key says which [(22)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A task over the asynchronous pool that makes nothing: to cancel it ends the request under way | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A store that the program lets go goes on while one of its guards is in use; closing it ends it, from its own listener too | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The keys that a server of KMIP 3.0 names with a *Reference*: they say so in every result | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The key to verify, decrypt or renew with, as a *Reference* of KMIP 3.0, and the pairs of a server that names them so | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The certificate, the key or the pair that a link of KMIP 3.0 leads to by a *Name Reference*, when it is renewed, migrated or signs with another | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whether a server can make the keys of a policy | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The report of a KMS, the answers of the programs, what a central server knows of a connection, and the keys and the certificates of a server, each as [the same JSON](agility.md#the-reports-as-json) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The central server of policies, its commands and its state | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| How many connections one client may have with a central server, and when the server wrote its status | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Whom a central server lets in: the revocation lists, the names of the certificates; and the most items of a message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Its certificate in PKCS#12 or from memory | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Its limits: the time to read or write, to accept and for a whole message, each of them also without limit; the size and the depth of a message | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Its status, field by field, and whether something in it needs a person [(23)](#notes) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| A time, a number or a size of zero is the default, as if it were not given, in the options of a store, of a central server (those of its listener too) and of an inventory | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The defaults of a store and of a central server, by name | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| The log of crypto-agility, where that of the library goes | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| How long an inventory, or the list of the certificates, may take in all | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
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

Every language does what the tables above say. Here is where the same call does not
behave the same in all, because of what the platform of each gives, and what to do about it. What a zero, an empty value or none
means in each language is in the notes and in [Zero, and not given](configuration.md#timeouts).

| What | In which languages | What to do |
|---|---|---|
| A mistake of the program: a value that cannot be, or an object that is closed | Python and Node.js use the exceptions of the platform, which are no `KmipError`, for nearly all. Java and C# use them for an object that is closed and for a value out of its range, and a `KmipException` of the kind `InvalidArgument` for a field left out or a text that C cannot hold. In C, C++ and Go it is an error of the library, of the kind `InvalidArgument`; in C a pool that is closed, and the clients it lent, give `Configuration`. In Rust most do not compile, and what it sees only when it runs, as a KAD longer than its tape allows, is `InvalidRequest`. | Do not count on one class to catch them: the page of errors of each language has the list |
| Where the library's log goes | Rust: to the logger the program installs, and `KMIPKIT_LOG` does nothing. Java, Python and Go: to a logger of the platform. C, C++, C# and Node.js: to a function of the program. | [The library's logs](diagnostics.md#the-librarys-logs) |
| The hash of the mask of RSA-OAEP, if nothing says it | The `Cipher` of Java uses SHA-1, as the JDK. Python asks for it. The rest use the hash of the data. | Say it: [Java](java/platform-keys.md#decrypting) |
| The type of a whole message | Rust: `RequestMessage` and `ResponseMessage`, with their header and its batch items, which refuse a message that is not well formed. The rest: the message is an item. Its parts have a type: the payload ([`to_item` and `from_item`](java/requests.md#the-payload-as-an-item), or as each language names them), the credentials of *Authentication*, the *Nonce* and the *Message Extension*; the other fields of the header are a number, a text or a date each, added and read by its tag. | To write one: a *Request Header* with the *Protocol Version* and the fields it needs, in the order of the specification, with the *Batch Count* (KMIP 2.x) last, and a *Batch Item* for each request, with its *Operation* and its payload. To read one: `child` with the tag of each field; a field that is not there is null, and it is the program that says whether it was needed. The common test `message_with_its_header` of each language does both with every field |
| A request hook that waits for something else | Node.js: the hook may be `async`, and the request waits for it without holding the event loop. The rest: the hook answers before it returns, on the thread of the request or, in an asynchronous pool, on the one of the pool. | Get what has to be waited for before the request: a hook that waits in an asynchronous pool stops the others |
| When a guard or a store calls its listener | Node.js: a moment after the call that caused it. The rest: before that call ends. | Do not count on having been told when the call returns. The listener of a store is not changed in the function that gives the store its connection: Rust, C and C++ let it be done, and the rest fail |
| A mistake in what begins a task [a request at a time](agility.md#a-task-a-request-at-a-time), such as a guard that is closed | Go and Rust: the function that begins the task gives no error. In Go the first `Next` gives no request, and `Result` has the error; in Rust `next` gives it. The rest: the function that begins the task fails. | In Go look at `Result` as soon as `Next` gives no request |
| The vendor tables (`vendor`) of a cleanup of the [probe](probe.md#if-a-run-is-cut) | Rust, and the command, read the answers with them. The rest do not look at the field: a C program may have freed what it points at. | Nothing: a cleanup only asks for objects of the probe's own, which have none of a vendor's items but the attributes that a server adds. If a server that speaks only JSON or XML adds one and its answer is not read, use `kmipkit-probe --cleanup --vendor` |
| The whole command `kmipkit-probe`, inside a program | Rust (`kmipkit_probe::command::run`) and C (`kmip_probe_command`), for a program that has a command of its own. The rest have the functions that measure and clean up, with their options. | Run the command `kmipkit-probe`, which every system can have |
| Where the native library is looked for, if the program names none | Java, C#, Python and Node.js: the package's own, then one installed on the system, and never one of the working directory. C, C++ and Go are linked with it: the loader of the system finds it when the program starts. Rust has none. | Name it, or link with its directory: the page of installation of each language |

## The tests of each row

<!-- Written by `cargo xtask common-tests` from tests/common/cases.txt. -->

The [common tests](testing.md#the-common-tests) are the same in the eight languages, under the same name.
Those that any server will do for are checks of the eight [verification programs](../verifications/README.md).
These hold these rows; what the others say, each language tests in its own way.

- *RNG Retrieve*: `operations_in_every_form`.
- *RNG Seed*: `operations_in_every_form`.
- *Adjust Attribute*: `adjustment_of_each_type`.
- *Re-Provision*: `request_of_re_provision`.
- *Ping*: `operations_in_every_form`.
- One call for each operation, with the client and with the asynchronous pool: `operations_in_every_form`, `operations_refused_by_a_version`, `operations_in_json_and_xml`, `operations_polled`, `async_pool_with_many_at_once`.
- A request sent by the blocking pool itself: `pool_sends_by_itself`.
- Each common request from the few values it needs: `shortcut_of_each_operation`.
- *Cryptographic Parameters* ready to use: `parameters_ready_to_use`, `parameters_in_a_request`.
- A key, or a pair, of one kind made in one call: `keys_made_for_one_thing`, `usage_and_date_said_again`, `shortcut_attributes_said_twice`.
- A structure by its fields where an item is asked for: `structure_where_an_item_is_asked`, `structure_that_is_registered`.
- A key or a certificate that a file has in PEM or DER: `keys_and_certificates_registered`, `objects_as_files`.
- Several requests in one message: `batch_each_request_has_its_answer`, `batch_that_names_by_index`, `batch_that_is_empty`.
- The payload of an answer of a batch that could not be read: `batch_answer_that_cannot_be_read`.
- A receipt of another batch is refused: `batch_with_the_receipt_of_another`.
- A batch has its requests as they were when they were added: `batch_with_the_request_as_it_was_added`.
- A batch is sent once: `batch_is_sent_once`.
- The settings of a batch taken back: `batch_setting_taken_back`, `batch_that_may_be_answered_later`.
- An identifier that is an empty text is sent: `request_with_an_empty_identifier`.
- An identifier that KMIP 3.0 requires and is not given: `operations_without_an_identifier`.
- An optional text that is given and empty is sent empty: `request_with_an_empty_text`.
- A *Maximum Response Size* of zero, which no answer has, is never sent: `request_with_limits_of_zero`.
- A time limit of zero for one call never sends a request that has no time for its answer: `request_with_limits_of_zero`.
- Waiting for the answer of a request that the server performs asynchronously: `wait_gives_the_answer`, `wait_ends_with_the_value`, `wait_says_a_lost_answer`, `wait_of_zero`, `wait_stopped_keeps_the_value`.
- Data encrypted and decrypted in one call: `shortcut_data_in_one_call`, `shortcut_data_of_a_vector`, `shortcut_data_that_is_not_whole`, `shortcut_data_with_something_else_said`.
- An object by its name: `shortcut_object_by_its_name`.
- An AES key derived from another or from a password: `shortcut_key_derived`, `shortcut_key_derived_refused`.
- A key wrapped with another, read, registered and imported: `shortcut_key_wrapped_with_another`, `shortcut_key_that_is_not_wrapped`.
- A certificate from a certificate request: `shortcut_certificate_of_a_request`.
- Whether a server is ready for post-quantum cryptography: `shortcut_ready_for_post_quantum`.
- Post-quantum signatures, from the pair to the verification: `post_quantum_signatures`.
- A secret agreed with a post-quantum key, and a key derived from it on both sides: `post_quantum_secret_for_two`.
- A post-quantum private key by its seed: `post_quantum_key_by_its_seed`, `post_quantum_seed_refused`.
- A post-quantum key, registered from a file and written to one: `post_quantum_key_in_a_file`.
- A key that says for how many years it has to protect: `protected_for_years`.
- What a call of several requests that stopped had done, and what it left: `interrupted_says_what_is_left`, `purge_says_what_was_done`.
- Data in several requests, one part after another: `parts_give_what_one_request_gives`, `parts_of_nothing`, `parts_closed_by_an_error`, `parts_decrypted_are_unverified`, `parts_say_a_missing_result`, `parts_refuse_the_client_meanwhile`, `parts_closed_by_a_cancellation`, `parts_closed_by_what_was_not_added`.
- Destroying an object and all trace of it: `purge_does_what_the_plan_says`, `purge_refuses_a_changed_object`, `purge_of_a_key_with_a_new_name_refused`, `purge_says_what_was_done`, `purge_cancelled_says_what_was_done`, `purge_refused_by_an_older_version`.
- An AES key that two sides have from a KEM: `kem_key_the_same_on_both_sides`, `kem_key_says_what_is_left`, `kem_key_refused_before_sending`, `kem_key_of_fixed_bytes`.
- A Message Extension of a request, and those of its answer: `message_extensions`.
- An operation of a vendor: `header_fields_over_others`.
- An item read from TTLV, JSON or XML within limits: `item_read_within_limits`.
- The same with no limit given: `item_read_within_limits`.
- A function or a return code of PKCS#11 read by its name: `item_of_pkcs11_by_its_name`.
- A 0 told from a value that is not there, in the length of a *Key Block*: `structure_with_a_zero`.
- The payload of any request or response as an item, and an item as a request or a response: `operations_as_items`, `payload_as_an_item`.
- A whole message, with its header, written and read by the program: `message_with_its_header`.
- An item whose text has a zero character: `item_written_and_read`, `request_with_a_zero_in_a_text`.
- The same text as an identifier: `request_with_a_zero_in_a_text`.
- Whether two items are equal: `item_equal_to_another`.
- Checking and showing a request without sending it: `secrets_are_not_shown`.
- The same with a pool for threads, without a connection: `pool_checks_without_a_connection`.
- A tag of KMIP, and a value of an enumeration or a bit of a mask, from its name: `names_of_the_standard`.
- Whether a version of KMIP has a value of an enumeration or a bit of a mask: `names_of_the_standard`.
- The name in JSON and XML of a tag, and of a value of an enumeration or a bit of a mask: `names_in_json_and_xml`.
- All the tags of KMIP, and all the values of an enumeration or the bits of a mask: `names_in_json_and_xml`.
- A number KMIP does not define: `item_written_and_read`.
- A vendor attribute, by its name: `vendor_attribute_by_its_name`.
- Any object or structure, as items: `item_text_that_is_no_text`.
- The same: *Name*, *Link*: `link_to_a_name`, `object_type_of_an_item`.
- The same: *Attribute Reference*: `attribute_reference_of_a_tag`.
- A user name goes before: `credentials_in_their_order`.
- Any, added to an open client or asynchronous pool, and taken away: `client_changed_while_open`.
- TTLV, JSON and XML: `naming_of_an_item`, `names_of_another_version`.
- Lowest and highest version of TLS, ciphers, groups: `tls_suite_that_openssl_does_not_have`.
- Signature algorithms of TLS; the lists of revoked certificates: `revocation_lists_from_text`.
- Reusing the TLS session of an earlier connection, or not: `tls_session_reused`.
- Taking the name of the server from: `server_named_by_its_common_name`.
- Checking the settings of TLS without connecting: `tls_checked_without_connecting`, `tls_suite_that_openssl_does_not_have`.
- The version, the cipher and the group, the three of one connection: `tls_details_of_one_connection`.
- Opening the connection again, and retrying what is safe to send again: `retry_as_it_was_said`.
- Limits of the size, the depth and the items of a message: `message_of_too_many_items`, `respond_to_so_many_items`, `listener_that_takes_so_many_items`.
- A pool of connections: `pool_shared_by_threads`.
- An asynchronous pool: `async_pool_with_many_at_once`.
- The version an asynchronous pool speaks: `async_pool_says_its_version`.
- A pool of size zero is refused: `pool_of_size_zero`.
- The counts of a pool, also once it is closed: `pool_counts_after_closing`.
- Closing a pool closes the clients it lent: `pool_closed_with_a_client_lent`.
- Closing a pool without waiting, or waiting: `pool_closed_at_once`, `async_pool_closed_at_once`, `async_pool_closed_by_its_hook`, `async_pool_closed_with_parts_kept`.
- Opening an asynchronous pool without holding the thread, and ending it: `async_pool_opening_that_is_ended`.
- The attempts of a retry, without a wait between them: `retry_without_a_wait`.
- Cancelling a request that is under way: `async_pool_after_a_cancel`.
- Whether a cancelled call was sent, in the trace: `trace_of_a_cancelled_call`.
- A transport of the program's own: `transport_that_throws`.
- The kind of error of a transport of the program: `transport_that_says_its_error`.
- The time of an exchange of an asynchronous transport of the program: `async_transport_with_a_time_of_its_own`, `async_transport_with_a_wait_of_its_own`.
- The settings of [server compatibility](configuration.md#server-compatibility): `settings_in_each_place`.
- How a client writes and reads JSON and XML, for an item or a listener: `settings_as_a_naming`.
- The profiles of the servers known, one from a file or a text: `profile_that_is_refused`, `profile_without_settings`.
- A vendor the library does not know, from its file: `vendor_of_the_program`.
- All that is wrong in the file of a vendor, in one error: `vendor_of_the_program`.
- All that is wrong in the file of a vendor, one by one: `vendor_file_that_is_checked`.
- Checking the file of a vendor without loading it: `vendor_file_that_is_checked`.
- The values of an enumeration of a vendor's own, by name: `vendor_of_the_program`.
- An item as text for a person: `item_shown_to_a_person`.
- Measuring what a server needs: `probe_scenarios`, `probe_with_a_connection_for_each_request`.
- Answering *Query*, *Discover Versions* and *Set Endpoint Role* oneself: `answers_of_a_handler`.
- The encoding of each request of a listener over HTTPS: `listener_that_reads_what_it_cannot`.
- Reading what comes before the TLS handshake: `listener_behind_a_balancer`.
- A client that comes back to a listener and offers it a TLS session: `listener_whose_client_comes_back`.
- The names of the servers a listener lets in: `listener_that_knows_its_servers`.
- The revocation lists of a listener: `listener_that_looks_for_what_was_revoked`.
- A server that connects to a listener and says nothing: `listener_that_nobody_holds`.
- The kind of error, whose it is: `nobody_listens`, `error_with_a_long_identifier`, `error_of_the_server`, `closed_says_so`.
- The encoding of an answer that cannot be read: `unread_answer_says_its_encoding`.
- An error of what the server gave: `envelope_stream_fails_with_another_call`, `key_error_after_the_server_was_asked`, `transfer_that_cannot_begin`.
- Every detail as a field: `error_of_the_server`.
- Whether a field of a structure is missing or not expected: `structure_missing_or_unexpected`.
- The operation, the encoding, the settings and the profile of a request that the server refused: `refusal_in_another_version`, `refusal_says_how_it_was_sent`.
- A cancelled call told from one that ran out of time: `async_pool_after_a_cancel`.
- A hook that sees, fills or refuses each request: `hook_refuses`, `later_request_refused`, `hook_that_throws`, `agility_later_request_refused`.
- A log, and an event for each call and each wait: `trace_that_throws`.
- Envelope encryption: values: `envelope_vectors`, `envelope_streams_in_pieces`, `envelope_written_in_parts`, `envelope_writer_that_fails`, `envelope_reader_that_fails`, `envelope_of_a_large_file`, `envelope_same_file_twice`, `envelope_cleared_from_a_stream`, `envelope_cleared_while_calls_run`, `envelope_time_under_a_millisecond`, `envelope_time_that_is_negative`, `envelope_rewrapped_alone`, `made_by_an_older_version`.
- Its limits as constants: `envelope_limits`.
- Blind index: `blind_index_vectors`, `blind_index_key_of_a_column`, `blind_index_with_a_new_key`, `made_by_an_older_version`.
- The sealed key of a blind index is of one column: `blind_index_key_of_a_column`.
- Signing JWT and JWS: `jwt_vectors`.
- Wrapping a key for AWS, Azure or Google (BYOK): `interrupted_says_what_is_left`.
- Those (envelope, tokens, keys of the platform, BYOK) and *retire*: `helpers_take_a_reference`.
- The attributes of the key of a tape: `tape_key_attributes`, `tape_key_refused`.
- Moving keys from a server to another: `transfer_of_a_key`, `transfer_journal_of_an_older_version`, `transfer_that_says_nothing`.
- Policies in YAML: `agility_name_with_a_zero`, `agility_values_of_a_rule`, `agility_empty_list_of_signers`, `agility_policy_signed_by_an_older_version`.
- A store that remembers the serials of its policies: `agility_serials_of_each_key`.
- Reading them from a KMS over any connection: `agility_settings_of_a_connection`.
- A store with a client of the program: `agility_store_with_a_client_of_the_program`.
- A vendor or a server profile that the program loaded, in the connection of a store: a file is loaded once, for the core and for crypto-agility: `agility_vendor_of_the_program`.
- Refusing or reporting what the policy does not allow: `agility_listener_that_throws`.
- Keys by recipe and by name: `agility_two_policies_do_not_sign_together`.
- Encrypting again only what the program, or the links of the server, say: `agility_old_keys_of_a_reencryption`.
- A new key is asked for once, whatever is said of what is sent again: `agility_new_key_is_asked_for_once`, `agility_step_that_is_sent_once`.
- The key in use, or a new one if there is none: `agility_key_or_create_finds`, `agility_key_or_create_makes`, `agility_key_or_create_several`, `agility_key_or_create_during_a_migration`, `agility_key_or_create_stopped`, `agility_key_or_create_at_once`, `agility_key_or_create_after_a_lost_answer`.
- What a migration would do, and the trial of the new pair: `agility_migration_plan_changes_nothing`, `agility_migration_tries_the_new_pair`.
- The CSV and the CBOM of an inventory that the program filtered: `agility_inventory_as_it_is_now`.
- The same tasks a request at a time: `agility_task_a_request_at_a_time`.
- A task that is cancelled once the server made the key: `agility_cancelled_rotation_keeps_the_new_key`.
- A task over the asynchronous pool that makes nothing: `agility_cancelled_check_ends_its_request`.
- The key to verify, decrypt or renew with: `agility_reference_stays_one`, `agility_renewal_of_a_reference`.
- The certificate, the key or the pair that a link of KMIP 3.0 leads to by a *Name Reference*: `agility_link_by_name`.
- The report of a KMS, the answers of the programs: `agility_reports_as_json`.
- Whom a central server lets in: `agility_central_that_looks_at_who_comes`.
- Its limits: the time to read or write: `agility_central_server_with_a_depth`.
- Its status, field by field: `agility_status_that_needs_a_person`.
- A time, a number or a size of zero is the default: `agility_page_of_size_zero`, `agility_listener_with_times_of_zero`.
- The defaults of a store and of a central server, by name: `agility_defaults_by_name`.
- The log of crypto-agility: `agility_log_of_the_program`.
- How long an inventory: `agility_inventory_ends_in_time`.
- What is inside a recipe: `agility_interval_of_a_recipe`.

## Notes

- **(1)** It takes a client, sends, and gives it back, also after an error. In C it is `kmip_pool_send_with`, with the number of the operation, as `kmip_send_with`. In Go the pool also has a method for each operation. For several requests in a row, take a client.
- **(2)** In the others there is a method for each, on the client. In Go there is a function for each that makes the request, as `NewEncryptRequest`, and the method of its operation sends it ([shortcuts](go/shortcuts.md)). In C the program fills the structure of the request, for every operation, which is as short. There is a function only for each one that fills more than its arguments ([shortcuts](c/shortcuts.md)).
- **(3)** In C++, Python and Node.js `get` gives it too, for a request added by the number of its operation. In the others only the function of the payload does.
- **(4)** In Rust and C, always. In the others, when the batch is told to keep them (`keep_payloads`, in the case of each language), as each is then read twice, which takes longer.
- **(5)** One not given is another matter. In C a text left null, and in Go `ID{}`, is one not given: `ID{Text: ""}` in Go too, so write `TextID("")`.
- **(6)** In C one not given is null. In Go it is "" in the options and in the header, so an empty one there is `kmipkit.EmptyText`; in the fields of a request that are a `*string`, one not given is nil.
- **(7)** It is refused before anything is sent. In C and Go a zero is one not given: the request has the one of the connection, or none.
- **(8)** It is refused before anything is sent. In C and Go a zero is one not given: the request has the time that the connection says.
- **(9)** A text that is not Unicode is refused in every language, and never changed for another. In Rust it cannot be made: a `String` is always UTF-8.
- **(10)** What is closed says so: a call of it fails with an error that has its name, and closing it twice is no error. In Rust and C a pool, a listener and a connection say it, and for the rest there is nothing to say it: a client or an envelope that is closed was moved or dropped in Rust, and the program does not compile; in C it was freed, and using it is a fault of the program.
- **(11)** With no `delay`, which is the default. A longest wait of zero says the same, but in C and Go, where a zero is one not given: 30 seconds.
- **(12)** Of the asynchronous pools (in Rust, of the asynchronous client), in the eight: the time limit of the exchange ends one of a blocking client. In no language is what the server did undone.
- **(13)** Rust: the program that cancels drops the future, and the trace is told: `sent` of `Event::Cancelled`. Java: `AsyncPool.wasSent(future)` says it soon after `cancel`, which answers before the library knows. In Go it is `NothingWasSent` of the error: that of the `Pending` that `Cancel` ended, or that of a context that ended. In Python it is the `__cause__` of the `CancelledError`.
- **(14)** In C a function of the program does not throw: the hook refuses with `kmip_verdict_refuse`, a transport fails with `kmip_reply_fail`, and the trace and the listener of findings return nothing. In the others, what a hook throws refuses the request, and what a trace or a listener throws does not touch the call.
- **(15)** In Java, C# and Node.js a stream takes all it is given, or fails: it has no way to say that it took a part. In C the function that writes takes the whole piece or fails, by its contract.
- **(16)** A time below zero is refused, except in Rust and C, where the type of a time has no negative ones. In C and C++ a time is a whole number of milliseconds, and in Rust it is as given; in the others one under a millisecond is rounded up, and never down to zero, which is off.
- **(17)** .NET has no class for such a key, so in C# it is a type of KMIPKit. It signs data, requests, certificates and revocation lists; what takes an `RSA` or an `ECDsa` by its type, as `CmsSigner` and `SignedXml` do, has no place for it. For a JWT, `JwsKey`. [More](csharp/platform-keys.md#ed25519).
- **(18)** Rust, Java and Go, with the key above. C and C++, with it in the TLS libraries that sign through a callback, and with the [PKCS#11 module](pkcs11.md) in OpenSSL. C#, Python and Node.js, with that module.
- **(19)** Rust, Java and Go, as on Linux. C and C++, with BoringSSL, whose key is a callback, and which the tests run there. C#, with the TLS of Bouncy Castle: `SslStream`, and so Kestrel and `HttpClient`, takes no such key on those systems. Python and Node.js, with the PKCS#11 module as a provider of their OpenSSL ([PKCS#11](pkcs11.md#as-a-provider-of-openssl)).
- **(20)** In C an inventory is its JSON, which the program filters: `kmip_agility_inventory_export` writes the JSON it is given. In the others it writes the keys that the value has.
- **(21)** In C the end comes to a function of the program: `kmip_agility_run_async` does those of a guard, and the inventory, the certificates and the renewal of one have their own.
- **(22)** In a task that makes a key or a certificate the request under way is waited for, and the task gives its result, with what was left to do in its `problems`. In Python the error of the cancellation has it. In Rust a future that is dropped waits for nothing: the function given to `Guard::on_new_key` has the new key of a rotation or a migration once the server has answered it, and does not say what was left to do. Dropped before that answer, [nobody knows](rust/agility.md#with-a-pool-and-with-the-asynchronous-client), and the key is looked for by its name.
- **(23)** In C the status is its JSON, and `kmip_agility_status_has_trouble` says whether it needs a person.
- **(24)** A list of the keys that sign policies with no key in it is refused: it would ask for no signature. In C it is a pointer that is not null with a count of 0. Rust and C++ cannot tell it from one that is not given: in Rust each key is given with a call of its own, and in C++ the number of keys says it. There the program has to look at whether it has any.
- **(25)** In Python, Go and Node.js the settings of a batch are fields, and those of now are the ones that are sent. In Rust, C, Java, C# and C++ each is told by a call that adds to those before, and one call takes them all back: `clear_settings`, `kmip_batch_clear_settings`, `clearSettings`, `ClearSettings`.
- **(26)** In C a text ends at its zero, and the library cannot see what comes after. An item can have a zero in its text, in every language, and is sent whole: the payload of `send_operation`, or the *Attribute Value* of a vendor attribute. An answer whose identifier has one is given by Rust, and in the others it cannot be read (`InvalidResponse`): the payload as an item has it.
- **(27)** A *Big Integer* is its bytes: `01` is not `00 01`, though TTLV may write both alike.
- **(28)** In Rust, `Pool::close_now` does not wait and `Pool::close_and_wait` does, and the same in `aio`. In C, `kmip_pool_close_now` and `kmip_pool_close_and_wait`; of an asynchronous pool, `kmip_async_pool_close_now` does not wait and `kmip_async_pool_free` does. In the others `close` (`Dispose` in C#) waits, and `closeNow`, as each language writes it, does not. Without waiting, the calls under way end as they would, and those that wait for a connection are not sent. No closing waits for the one who calls it: one that waits is an error, and closes nothing, in a function that it would wait for (a request hook, a trace, a transport), where Rust and C, which do not look, must not call it; that of an asynchronous pool that does not wait can be called from anywhere, those functions too, and is never an error.
- **(29)** In Rust the opening is a future, and dropping it ends it. In C the program calls `kmip_async_pool_new` in a thread of its own, and `kmip_async_opening_cancel` ends it. In Java it is `AsyncPool.openAsync`, whose future is cancelled; in C#, `OpenAsync` with its token; in C++, `open_async` with a `std::stop_token`; in Python, `AsyncPool.connect`, whose task is cancelled; in Go, `NewAsyncPoolContext`, in a goroutine; in Node.js, `AsyncPool.connect` with a `signal`. While the system looks for the address of the host, the thread that opens it goes on until the system answers.
- **(30)** In Rust it is the `TcpStream`. In the others it is its number, for what sets an option of a socket: Python, Go, C# and C++ have it (`socket.socket(fileno=...)`, `syscall.SetsockoptInt`, `Socket`, `setsockopt`). Java and Node.js have none for a socket they did not open: in Java, `setsockopt` is called with `java.lang.foreign`; in Node.js, from a native module.
- **(31)** The function that gives each connection gives a client. In C, with `kmip_agility_connecting_client`; in the other languages a trace and a request hook may also be in the options of the store, which makes such a client of them each time. The client may be used, and closed, a moment after the store is closed. In Rust it is a client like any other, since there is only one library.
- **(32)** In C and Node.js the fields of a header are a structure and a plain object, and the program joins two of them by itself: field by field in C, and `{ ...others, ...fields }` in Node.js.
- **(33)** In C a structure is made an item by `kmip_<structure>_to_item`, or by the functions of the common ones (`kmip_item_revocation_reason`).
- **(34)** Only over a connection that is kept: a client with one for each request is refused before anything is sent, and a server that closes after each answer is not purged. There a program destroys the object, looks at its *State* and asks for *Obliterate* by itself ([destroying an object](shortcuts.md#destroying-an-object-and-all-trace-of-it)).
- **(35)** One that is cancelled as its good answer comes: in C, C++, C#, Go and Node.js it gives the answer. In Java `cancel` gives `false`, and the future has it. In Python the cancellation always goes up, and for a wait and a purge its `__cause__` has the answer (`AnswerKept`); a part of data in parts that had ended well is cancelled, and its parts are closed. In Rust a future that is dropped gives nothing.

## How it is known

Checked whole on 2026-12-24 against the code of `main` (`a15f260f`), not against the
documentation. What changed after was checked in the pull request that changed its row.
On 2026-12-27 a second reader followed the rows that 1.5.0 added or changed, half of the others
and every note to the function, its test and its page in each language.

- **The operations, their fields, the tags and the values**: a script took them
  from the tables of [`spec/`](../spec/README.md) and from the Rust types, and
  looked for each one in the public source of the eight languages. None is
  missing.
- **That they go out, and are read**: each of the eight languages sends every
  request, with every field that each version of KMIP has, to a server of the
  tests that answers only to the bytes that are expected, and looks at every
  field of the answer ([every operation, with every
  field](testing.md#every-operation-with-every-field)). The bytes are those that
  the Rust library writes: it is not a real server, nor another implementation
  of KMIP.
- **The behaviour of the rows [above](#the-tests-of-each-row)**: tests of the same
  name in the eight languages, or the same check in the eight verification programs
  ([the common tests](testing.md#the-common-tests)).
- **The rest**: each row was looked for by name in the public source of each
  language, and what was not found was read by hand.
- **The tasks of crypto-agility over the asynchronous pool, in Node.js**: on
  2026-12-26, [a test](../bindings/node-agility/tests/pool.test.ts) does each one
  with a pool and compares it with the client's, and counts that those of a
  key take no thread of the addon.
- **What is done in another way**: on 2026-12-27 each row was read in the code of the languages it
  names.

It does not say that a server was tried with each: that is in
[interop](interop.md) and in [`verifications/`](../verifications/README.md).

## The verification programs

The eight programs of [`verifications/`](../verifications/README.md) have the same
options, the same suites and the same report, so that a server can be tried from
any language. Four suites are only in the program of Rust: `oasis`, `security`,
`load` and `tools`. They measure the server, or a program that is made in Rust,
and the language that asks changes nothing in the answer: seven more copies would
say the same ([decision 0082](decisions/0082-the-verification-in-suites.md)).
Above each check, in the eight, a comment says what it tries and the message it sends
([how to read it](../verifications/README.md#the-comment-above-each-check)). Which of them have passed
against a real server, in which language and when, is in
[the table of the verifications](verification-table.md).
