# 0093. A plan before destroying an object and all trace of it

**Status:** Accepted · 2026-12-31, for KMIPKit 2.0.0.

## Context

*Destroy* leaves the record of an object, and KMIP 3.0 has *Obliterate* to erase it. To do both by hand is up to
four requests that depend on the state, and nothing can be undone or, after the last, even looked at. The object
can be another than the one the program thinks: a key that came back into use, the same identifier in another
server, a name that was moved.

## Decision

1. **Two calls.** `plan_purge` only reads, and gives as data and as text who the server is, what the object is and
   the steps; `purge` does those steps, all of them and no other. No call does both, none takes a list, and none
   follows a link.
2. **A plan is of one moment.** Before the first step `purge` reads again: the version, the three things a server
   says of itself that do not change, and the type, the *Initial Date*, the *State* and the names of the object.
   Anything else than in the plan is `PlanChanged`, an error of its own kind, and nothing was touched. A name more
   is a change, since a migration that failed gives its name back to the old key; a name less is not. What cannot
   be read is not known to be the same.
3. **After a doubt it reads and stops.** Each step is sent once. If one is refused or its answer is lost no other
   is sent; the object is read once, and the error says what was done and whether it is sure. To go on is another
   plan.
4. ***Destroy* always goes before *Obliterate***, which has no rule of state: only *Destroy* says that the material
   is destroyed (KMIP 3.0 §6.1.20). Between them the object has to be seen destroyed.
5. **A step goes on the connection that was looked at**, and does not open another: if it is lost, the
   server and the object are looked at again. A client that waits for a server to come back and then
   destroys acts on what it read before, or on another server. After the third loss nothing else is sent, and
   a client with a connection for each request is refused: a look on one connection says nothing of who is at the
   other end of the next. The plan is read on one connection too: if it is lost between who the server is and
   what the object is, both are asked again.
6. **`confirmed` only if *Obliterate* went well and the server then says that there is no such object.** Not found
   at any other moment is not taken for destroyed: a server says so of what a client may not see.
7. **KMIP 3.0 only**, refused before anything is sent in another version.

## Consequences

- KMIP has no request that compares and destroys, so there is a moment between the last reading and *Destroy* in
  which another program can act. More readings would make it shorter, not zero. The documentation says it where the
  calls are, with what is lost.
- In C and in the bindings the plan is plain values and the bytes of the plan, which are all that a purge reads:
  there is nothing to free but the structure, and to change a value changes nothing of what is done.
- A server restored from a copy says the same of itself and of its objects: it passes the check.
- KMIP has no link from a key to what it wrapped or encrypted. The plan says that no links is not that nothing
  depends on it.
- A cluster whose nodes have a serial number each needs the plan and the purge on one node.

## What was considered and left out

- **To ask for a guarantee that identifiers are not used again.** KMIP has no way to give it nor to ask for it.
- **To go on by itself after a lost answer.** The rest would be done to an object that is not known to be the same.
- **To compare the *Last Change Date*.** Reading may change it, and not every server gives it.
