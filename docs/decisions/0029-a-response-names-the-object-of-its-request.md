# 0029. A response must name the object its request named

**Status:** Accepted · 2026-12-10

## Context

A message of one request carries nothing that ties its response to it
beyond the connection it travels on. When a connection is reused after a
request was abandoned (a cancelled asynchronous call, a timeout, a client
over a transport of its own that kept a broken connection), the next call
can read the late answer to the request before it. An audit reproduced
exactly that: a *Get* of `fake-2` accepted the response to a *Get* of
`fake-1`, and the program went on with the wrong key. The connection is
now dropped in those cases, but a server that mixes up two requests, or a
transport of a program's own that does, would still go unnoticed.

KMIP gives two ways to tell:

- a *Unique Batch Item ID* that the server echoes. It is optional, changes
  what goes on the wire, and not every server sends it back;
- the response itself. For every operation that acts on one object, the
  *Response Payload* of the specification says its *Unique Identifier* is
  "the Unique Identifier of the object" (KMIP 2.0, 2.1 and 3.0): *Get*,
  *Get Attributes*, *Get Attribute List*, *Activate*, *Revoke*,
  *Destroy*, *Archive*, *Recover*, *Add*, *Set*, *Modify*, *Adjust* and
  *Delete Attribute*, *Obtain Lease*, *Get Usage Allocation*, *Check*,
  *Export*, *Deactivate*, and the cryptographic operations (*Encrypt*,
  *Decrypt*, *Sign*, *Signature Verify*, *MAC*, *MAC Verify*), whose
  response names the key used.

## Decision

- **The client compares the second.** When a request names its object by
  a *Unique Identifier* and its operation is one of those above, the
  response must carry the same one; otherwise the call fails with
  `Error::IdentifierMismatch { requested, answered }`, of kind
  `InvalidResponse` (`KMIP_STATUS_INVALID_RESPONSE` in C), whose message
  names both: the first 128 characters of each and, if it has more, how
  many (added 2026-12-28); the fields of the error have them whole. The
  request was sent: the server may have done it to either object, and the
  hint says to check before going on.
- **Nothing changes on the wire.** No *Unique Batch Item ID* is added to a
  message of one request; the comparison is made on what the response
  already says. It works with every server that follows KMIP, with no
  verification against each.
- **The ID Placeholder and batches are respected.** A request with no
  identifier, or one that names an earlier request's result (the *ID
  Placeholder* enumeration in 3.0, an index), must be answered about an
  object an earlier request of the same batch was answered with (its
  *Unique Identifier*, or the *Private* or *Public Key Unique Identifier*
  of a key pair); when there is none, nothing is compared. Operations
  that name a new object (*Create*, *Register*, *Re-key*, *Certify*,
  *Derive Key*...) or none, and identifiers given by name or reference in
  KMIP 3.0, are not compared. In a batch, the mismatch is that request's
  own result, as any other failure of one request is.
- **A multi-part operation goes on with its own key.** In KMIP 2.x a
  request that continues a multi-part cryptographic operation (*Encrypt*,
  *Decrypt*, *Sign*, *MAC*... with a *Correlation Value*) may leave out the
  *Unique Identifier*: "On subsequent requests: Provide the Correlation
  Value from the response to the first request" (KMIP 2.1 §6.1, the
  introduction to the operations) asks for nothing else, and the
  operation it continues, maybe begun in another batch, says which key it
  uses. Such a request is not compared: taking it for one by the ID
  Placeholder would fail a batch that creates a key and then goes on with
  an operation begun on another (added 2026-12-10, after an external
  audit). With a *Unique Identifier*, or the *ID Placeholder* written out,
  it is compared as any other.
- **An answer is one identifier, as text.** When the request named its
  object by its identifier, an answer that names one by a *Name*, an index
  or an enumeration, or that has several, says nothing of which object it
  is about, and is a mismatch too (added 2026-12-16).
- **In a batch of KMIP 2.x, the *Unique Batch Item ID* is required back.**
  The client sends one with each of several requests, as KMIP requires, and
  the server must return it ("REQUIRED if present in Request Batch Item").
  A batch with an answer without it fails, because nobody can tell whose it
  is; a failure without it keeps its position, since it is often the one
  answer to a message the server could not read. `Off` takes the answers in
  the order of the requests, as KMIP 3.0 does (added 2026-12-16), unless the
  batch let the server choose the order: then the position of an answer says
  nothing, and one without its identifier fails the batch, a failure too when
  it is not the only answer (added 2026-12-26).
- **It is a setting, on by default** ([decision 0017](0017-client-decisions-are-settings.md)):
  `identifier_check(IdentifierCheck::Match | Off)`, in `Settings`, on the
  builder, a call, a batch and `CallOptions`, the most specific first
  ([decision 0022](0022-server-profiles-and-settings-precedence.md)). `Off`
  is for a server known to write identifiers in a form of its own. It is
  on by default because KMIP says it: a server that follows the standard
  never trips it ([decision 0013](0013-standard-first-flexible-on-request.md)).
  No profile sets it; one could, if a product were found that needs it.
- **It applies to a raw send** too: the payload is given unchanged, but
  one about another object fails as in any other call.

## Consequences

- `Error` gains `IdentifierMismatch` (a non-exhaustive enum: additive), and
  `IdentifierCheck` is a new setting type.
- The C ABI gains `identifier_check` at the end of `kmip_options`,
  `kmip_call` and `kmip_settings`, with `KMIP_IDENTIFIER_CHECK_MATCH` and
  `KMIP_IDENTIFIER_CHECK_OFF`; 0 says nothing. `KMIP_ABI_VERSION` stays 1:
  a structure sized by its first field reads 0 for what an older program
  does not have.
- Every binding has the setting ([decision 0020](0020-the-bindings.md)):
  Java `identifierCheck(IdentifierCheck)`, Python `identifier_check`, Go
  `IdentifierCheck`. `kmipkit-test-server --other-identifier` is the
  server their tests send to: it answers about `id-other` whatever `id`
  was asked for.
- A response that names the object in another form than the request did
  (the same object, another spelling) fails until the setting is `Off`
  for that server. None is known; the verification programs would show
  one.
