# 0062. Moving the keys of a server to another: a transfer, in one function of the core

**Status:** Accepted · 2026-12-23

## Context

A change of vendor, a consolidation of two KMS or a copy for disaster recovery need every key of a
KMIP server in another one, with its attributes, its state and its links, and a table of what each
identifier became. All the requests existed in the library. What each program had to find out
again is their order, what is lost, and how to go on after a cut.

What the specification gives (2.0, 2.1 and 3.0 were read on 2026-12-23):

| | *Export* and *Import* | *Get* and *Register* |
|---|---|---|
| Where | *Export*: 2.0 and 2.1 §6.1.18, 3.0 §6.1.24. *Import*: 2.0 §6.1.24, 2.1 §6.1.25, 3.0 §6.1.31 | *Get*: 2.1 §6.1.19. *Register*: 2.0 §6.1.39, 2.1 §6.1.43, 3.0 §6.1.50 |
| Attributes | *Export* gives "all of the object's Attributes". For *Import* the rules of who sets each one "SHALL NOT be enforced as all attributes MUST be set to the supplied values rather than any server generated values" | Those a client may set. The others (*Initially set by*: Server, in §4) are the target's: *Initial Date*, *Compromise Date*, *Always Sensitive*, *Never Extractable*, *Revocation Reason*, *Rotate Generation*... The count of *Usage Limits* begins again |
| State | It is an attribute, given | *Activate*, then *Revoke* or, in 3.0, *Deactivate* (§6.1.14; there *Revoke*, §6.1.51, is only for a compromise). Their dates are those of the run. An *Activation Date* that is past makes the object Active at once, or is refused, "depending on server policy" (2.1 §4.57, 3.0 §4.67) |
| Identifier | Given. The answer has it, or one "assigned by the server" | The server's. In 3.0 a client may give one, which the server has to take if it is a UUID |
| A wrapped key | *Key Wrap Type*: *Not Wrapped* has the server unwrap it before it is stored; *As Registered* stores it as it comes | It is stored as it comes, and linked to its wrapping key |
| An identifier that exists | An error, unless *Replace Existing* is true | An error in 3.0 |

Neither has a *key check value*: that is not in KMIP. What says that two servers have the same key
without giving it is *Digest* (2.1 §4.21, 3.0 §4.24), of the same hash and *Key Format Type*, if each
server made its own.

## Decision

1. **It is called a transfer** (`kmipkit::transfer`, `kmip_transfer`, `kmipkit transfer`).
   `kmipkit-agility` already has a *migration*, of the data from an old key to a new one under a
   policy, in one server. A transfer moves keys between two servers and touches no data. The pages of
   both say it.
2. **It is in the core**, beside the envelope and `byok`: it needs two clients and no policy. In
   `kmipkit-agility` it would make those who have no policies carry them. A policy guard that is the
   request hook of the client of the target judges its requests all the same.
3. **One function, `transfer(source, target, source name, journal, options)`**, and a report. The
   rehearsal is one of its options, so that it takes the same decisions as the run. No callback:
   `rewrap_files` has none, and the journal can be read while it runs.
4. **Reading and writing are chosen apart.** The attributes are read with *Get Attributes*, and the
   material with *Export* if the *Query* of the source lists it, or with *Get* if it does not or *Export* is
   refused: a server may give with one what it refuses with the other. It is written with *Import* if the
   target lists it, or with *Register*. `register_only` is for a server whose *Import* is listed and is
   not usable.
5. **The material goes wrapped, or the user says that it may go in clear.** With `wrapping_key`, the
   same AES key in both servers, the source wraps (AES Key Wrap with Padding, RFC 5649, *No
   Encoding*), its identifier is changed for that of the target, and *Import* with *Not Wrapped* unwraps it.
   Without it nothing secret is moved unless `allow_clear_material`. An answer that came in clear when it was
   asked for wrapped is erased and is not sent, also with that option, and the run stops: the source would do the same
   with the others. With a wrapping key, what goes in clear, if
   allowed, is what KMIP cannot wrap: an *Opaque Object* has no *Key Block*.
6. **Every object that is made says where it came from**: an *Alternative Name*
   (`kmipkit-transfer:NAME:OLD-IDENTIFIER`), which the specification defines as what is "used to identify and
   locate the object" (2.1 and 3.0 §4.2), which a client sets and of which there may be several. It is
   standard, not a vendor attribute. *Application Specific Information* would do too, and was not chosen
   because two of the three servers measured take one instance of it, and
   `kmipkit-agility` uses it. The name of the source is required, so that two servers with the same
   identifiers can go to one. Any client can give an object that name, so it only finds it: from 1.6.0 on, without a
   line of the journal, the object is taken for the one that was moved if its *Digest* or its use shows it, and
   the marks that the objects of the source have are not copied.
7. **The journal has a line before each object is made and one after it is as in the source**, each
   written to the disk before going on. It has identifiers and nothing else. A run that finds the first
   without the second looks for the object by its mark, and finishes it. If the target is not known to keep marks,
   it says that it does not know, instead of making a second one. Of a target whose *Locate* does not look at the mark
   and gives other objects, as Cosmian KMS 5.30.0, the marks are read in all of its objects, once in each run.
8. **What an earlier run ended is only compared**, never changed: from then on it belongs to the target,
   where it may be in use. Links that are missing are the exception, since the object they point to may
   have been moved later.
9. **Links are written at the end**, when every new identifier is known, so that the order of the
   objects does not matter. It does for a key that is stored wrapped: it goes after the one it is
   wrapped with.
10. **The attributes that say something and decide nothing are added afterwards, one by one** (contact,
    comments, groups, the second *Name*...). A server that refuses one then keeps the object, and the report
    names the attribute. Those that protect the key (*Sensitive*, *Extractable*, the usage mask) go with it, and one
    that is another in the target makes the object differ, where any other is only told as lost.
11. **What is lost is what is seen**: after each object both servers are asked, and what the target does not
    say is in the report. Only the rehearsal deduces it from the specification. **The *Digest* of the source is
    never sent**, though *Import* would take it as any other attribute: the target would keep it, and comparing it
    would compare the source with itself. When the target gives no *Digest* of its own that can be compared,
    the report says that the material was not, and only the check of use tells.
12. **The check of use does not touch the target's data nor needs the source's key to protect
    anything**: the target encrypts or signs, and the key of the source decrypts or verifies, which is what an old key
    may still do. Only if asked.
13. **An object that fails stops no other; a connection that fails stops the run**, because the rest would
    wait for the same timeout one by one.

## What was considered and left out

- **An operation that puts the wrapping key in both servers.** It takes an RSA pair in the target and a source
  that wraps with RSA-OAEP, which two of the three servers measured refuse. The example of Rust does it
  and the page tells the other ways.
- **Falling back to clear when the wrapping fails.** It is the silent fallback the user has to
  be free of.
- **Retiring the keys of the source.** It is another decision, taken later, with the means there are.
- **Writing in the source** that an object was moved: the source is only read.
- **Keeping two servers alike.** A run copies what is missing; it does not follow changes.
- **Asynchronous calls**: it is run by an operator, as the envelope's `rewrap_files`.

## Consequences

- **Of the real servers, it has run on Cosmian KMS 5.30.0 and Utimaco ESKM 8.54.9 only** (2026-12-23). The tests are between two fake servers that do what the
  specification says of these operations, and some of it badly, as the reports of `docs/interop` say of real
  ones. What a pair of servers does is known with a rehearsal and a few objects.
- The mark stays in the objects of the target. It can be deleted, once no other run is needed.
- The verifications say of a server whether *Import* keeps the state, the dates, the identifier and the
  mark, and whether it unwraps; and whether *Register* keeps the dates and the mark, and *Locate* finds the
  object by it. Whether *Register* takes the identifier in 3.0 is told by a rehearsal and one object.
- `serde_json`, which the crate had, writes the report and the journal. There is no new dependency.
