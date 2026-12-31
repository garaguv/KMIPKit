# Secrets in memory

Freeing memory does not clear it. A key that the library held in a `Vec<u8>`
stays in the process until something else overwrites it, and can end up in a
core dump, in swap, or in the answer to a bug that reads memory it should not.
KMIPKit overwrites with zeros the memory it controls that may hold a secret,
using the [`zeroize`](https://docs.rs/zeroize) crate so that the compiler
cannot optimize the write away. The reasons are in
[decision 0011](decisions/0011-erase-secrets-with-zeroize.md).

This reduces how long a secret lives in memory. It does not make the process
safe to inspect while it runs: see [What is not erased](#what-is-not-erased).

It is the same in every language, because the memory is the library's. A
binding copies a secret into its own language's memory when the program
asks for it (a `byte[]`, a `bytes`), and that copy is the program's: each
language's guide says what it offers for it.

What a program needs to know is short:

- Nothing has to be called. A key, a plaintext or a password held by the
  library is overwritten when the value that holds it is let go.
- A copy the program makes is the program's to erase.
- Secrets do not show in what the library prints: a `Secret` prints as
  `<redacted>`, and traces, previews and the library's own logs, at any
  level, leave out every byte string
  ([diagnostics.md](diagnostics.md#what-a-trace-never-shows)). Two things
  do show everything and are not for a log: the message as it arrived
  (`raw_ttlv`, `raw_json`, `raw_xml`) and, in Rust, the debug form of a raw
  tree ([what shows in logs](rust/safety.md#secrets)). A third does when a
  program asks for it: the answer that could not be read, kept in the error
  by `keep_unread_answer` (off by default) and given only by
  `unread_answer` ([below](#an-answer-kept-because-it-could-not-be-read)).
- An error never quotes a value that can be a key. When a JSON or XML
  message cannot be read, the error says where and why: for a Byte String
  or a Big Integer, its type, its length and the first character that is
  wrong, never the value; for any other value, the value only if it has at
  most 24 characters (twelve bytes in hexadecimal), and otherwise its
  length; text found where none belongs, only its length. A line that is not
  the HTTP it should be is shown as such a value: it can be a piece of a message.
- TTLV keeps fewer copies than JSON or XML ([below](#what-is-not-erased)).

## What is erased, and when

| Where | What | How |
|---|---|---|
| `protocol` types | The fields listed below | They are `Secret<Vec<u8>>` or `Secret<String>` (`src/secret.rs`), erased when dropped. |
| `ttlv` | Every Byte String, Big Integer and string of every tree | `impl Drop for Value`. A tree cannot tell a key from a certificate, so it erases them all. |
| `ttlv::encode` | — | Allocates the buffer once, at its final size: a buffer that grows leaves copies behind. |
| `client` | The encoded request | `Zeroizing<Vec<u8>>` in `Client::round_trip`. |
| `client` | The text of a trace or a preview ([diagnostics.md](diagnostics.md)) | Not erased, because no secret is in it: `codec::describe` leaves out every Byte String and Big Integer, what a credential holds, and the texts and numbers that KMIP does not say what they are (a vendor's). |
| `client` | The response message as the server sent it, which every response keeps in `raw_ttlv`, `raw_json` or `raw_xml` | `Raw` (`protocol/operations/raw.rs`) holds it in a shared `Secret`: erased when the last response read from that message is dropped. The copies made on the way (the TTLV a JSON or XML message is converted to, the HTTP body) are erased as soon as they are read. |
| `client` | The start of an answer that could not be read, kept in the error when the call was told to (`keep_unread_answer`) | `UnreadAnswer` holds it in a `Secret<Vec<u8>>`, and `text()` returns a `Secret<String>` written once at its final size: erased when the error is dropped. Its `Debug` shows its encoding and sizes, and the bytes as redacted. In C, the `kmip_error` keeps the bytes and the text in `Secret`s, erased by `kmip_error_free`. |
| `s2c` | The encoded request received from the server | `Zeroizing<Vec<u8>>` in `s2c::serve`. |
| `transport` | What is read from the connection: a TTLV message, a JSON or XML document read from TLS, the body of an HTTP response or request | `Zeroizing<Vec<u8>>` from the first byte, also when reading fails or an asynchronous call is cancelled. A buffer that grows (a document, a chunked body) moves to a larger one through `transport::reserve_erasing`, which erases the old one, so it leaves no copy behind; a body whose length is known is allocated once. |
| `transport` | What is written to the connection; the JSON or XML text received | `Encoding::write` returns `Zeroizing`; `Encoding::read` erases the text. A text that cannot be read is erased too; its start, up to 1 MiB, goes in `transport::Error::DecodeText` as an `UnreadAnswer`, which the client erases at once unless its setting keeps it (a listener and `Client::serve` never keep it). |
| `transport` | The PEM data and PKCS#12 archive of the TLS identity, its password, and the passphrase of an encrypted PEM key | `Zeroizing` in `TlsConfig` and `ListenerConfig`, and in every copy read from them. `Debug` says only whether they are set. |
| `encoded` | A private key read from PEM or DER, its passphrase, and the PEM or DER of one that a server gave | The key that OpenSSL reads is erased by it. The PKCS#8 that is sent, and the PEM and the DER given, are `Secret`; the passphrase is written straight into the memory of OpenSSL. What the program gives stays its own. |

### The secret fields

A field is a `Secret` if its **tag** can hold a secret, whoever sends it:

| Type | Fields |
|---|---|
| `KeyMaterial` | `Bytes`; the private numbers of the transparent keys (`key`, `x`, `d`, `private_exponent`, `p` and `q` of RSA, `prime_exponent_p`, `prime_exponent_q`, `crt_coefficient`); `seed` and `key` of *Seed Private Key*. Public numbers and domain parameters are plain `Vec<u8>`. |
| `OpaqueObject` | `opaque_data_value` |
| `PasswordCredential`, `OtpCredential`, `HashedPasswordCredential` | `password`, `salted_password`, `otp_seed`, both hashes |
| `Credential`, `Ticket` | every `password`, `one_time_password`, `hashed_password`, `ticket_value` |
| `Data` and every *Data* field of a payload | the data of *Encrypt*, *Decrypt*, *Sign*, *MAC*, *Hash*, *RNG Retrieve*, *RNG Seed*, *Encapsulate*, *Decapsulate*... in both directions. A ciphertext is erased too: the tag does not say which it is. |
| `KeyValue::Wrapped` | the bytes of a wrapped key: with the *Wrapping Method* *MAC/sign* they are not encrypted |
| `DerivationParameters` | `derivation_data` |
| `CreateKeyPairRequest` | `seed` |
| `CryptographicParameters` | `input_key_material`, `random` |
| `ResponseHeader` | `server_hashed_password` |
| `Pkcs11Request`, `Pkcs11Response` | the input and output parameters (they can carry a PIN) |

Initialization vectors, signatures, MACs, salts,
certificates and correlation values are not secrets and stay `Vec<u8>`.

## An answer kept because it could not be read

A program diagnosing a server can ask for the answer it cannot read to be
kept in the error (`keep_unread_answer`, [configuration](configuration.md#tracing-and-diagnostics)).
That answer is the server's message as it arrived: whatever keys,
passwords or plaintext it carries are in it, and nothing tells them apart.
So:

- It is **off by default**, and no profile turns it on.
- It is **never printed** by the library: not in the error's message,
  `Display`, `Debug` or `repr`, not in its hint or detail, not in a trace or a log. Only the
  accessor gives it: `Error::unread_answer` in Rust,
  `kmip_error_unread_answer` and `kmip_error_unread_answer_text` in C, the
  exception's or error's own in each binding.
- The library's copy is **erased** with the error, as a `Secret` is.
- What a binding copies into its language is the program's, like any
  other secret it reads: Java, C#, C++ and Go offer to erase their
  copy (`UnreadAnswer.erase()`, `Erase()`, `erase()`, `Wipe()`), in Node.js its
  `data` is a `Buffer` the program can erase (`fill(0)`), and a `String` or `str`
  made from it (Java, C#, Python, Go, Node.js) cannot be erased; Python's `bytes`
  cannot either. Each language's safety page says what it has.
- It is **capped**: the limit the program gives, and never more than
  1 MiB.

Keep it while finding out why a server's answers are not read, and do not
send it to a log that others read.

## Using a `Secret`

```rust
let key = client.get(&id).send()?.object;      // erased when `key` is dropped
let bytes: &[u8] = key.key_bytes().unwrap();   // borrow: no copy

let plaintext = client.decrypt(&id, ciphertext).send()?.data.unwrap();
plaintext.len();                               // reads like a Vec<u8>
let copy = plaintext.to_vec();                 // a copy: yours to erase
```

A `Secret` dereferences to the value inside for reading only, prints as
`<redacted>` and compares in constant time. It cannot be changed in place
(there is no `DerefMut`): a value that could be changed could be moved out
(`std::mem::take`) or grown, and a buffer that grows leaves its old copy in
freed memory, unerased. To change a secret, make a new one.

Anything that takes `impl Into<Secret<Vec<u8>>>` accepts a `Vec<u8>`
(which it takes over and erases), a slice (which it copies: the original is
the caller's) or an array. An array is taken by value and erased once
copied, but arrays are `Copy`: the array the caller still holds, or the
bytes a move left behind on its stack, are the caller's to erase.

## What is not erased

- **Copies the application makes**: `to_vec()`, `clone()` of the inner value,
  the slice a `Secret` was built from, and the caller's own copy of an
  array (the array passed by value is erased).
- **OpenSSL's memory**: TLS records and the parsed private key. OpenSSL
  cleanses its own buffers when it frees them.
- **The copy the `openssl` crate makes of a PKCS#12 password**: it turns it
  into a `CString` to give it to OpenSSL, and frees it without erasing it.
  Avoiding it would need `unsafe` code that handles a password, which the library
  does not have ([security](evaluating/security.md)). The passphrase of a
  PEM key has no such copy: the library writes it straight into OpenSSL's
  buffer, which OpenSSL cleanses.
- **JSON and XML**: the text is built in strings that grow, and parsed by
  `serde_json`, which copies a text that has escapes, and `roxmltree`, which
  keeps copies of its own. The final text
  is erased; those intermediate copies are not. Use TTLV where this matters.
- **HTTPS**: the buffer of the HTTP reader (`BufReader`, up to 8 KiB of the
  last message read). The body itself is erased.
- **Strings that are not secrets by type** but could be by content, outside
  a TTLV tree: for example a *Name* attribute. Inside a tree they are erased.
- **What a transport of the program's own is handed** (`Client::over`, a
  binding's `Transport` or `AsyncTransport`): the request message, key material included. The
  library erases its own buffer; the copy a binding makes in its language
  is erased by Java and C# (the `byte[]`) and Go (the `[]byte`) when `exchange`
  returns, throws or panics (in Java's `AsyncTransport` and C#'s
  `IAsyncTransport`, when its stage or task ends or the transport is closed), and cannot be by Python, whose `bytes` are
  immutable. Node.js does not erase the `Buffer` it gives to `exchange`: the
  transport can, with `request.fill(0)`, when it is done. C++ makes none: its transports read the library's own buffer,
  during `exchange` only.
  What the transport keeps, and the response it builds, are the program's.
- **The stack and registers**, and anything the operating system copied
  (swap, hibernation). Lock memory or disable swap and core dumps at the
  deployment level if the threat model needs it.

## For contributors

When you add a field, use `SecretByteString` instead of `ByteString` in the
layout (or `Secret<...>` as the field type in hand-written code;
`fields::bytes` and `fields::text` return whichever the field is) if its tag
is in the table of [the secret fields](#the-secret-fields) or belongs in it,
and add it there.
