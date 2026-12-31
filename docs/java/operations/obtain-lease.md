# Obtain Lease (Java)

<!-- generated: about -->

Part of the [Java guide](../../java.md): [every operation](../operations.md).

For a program that keeps a copy of a key: the answer says for how long
it may use it (*Lease Time*) and when the object last changed. When the
time is over, the copy is not used until another lease is obtained.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.obtainLease` |
| Request | `ObtainLeaseRequest` |
| Response | `ObtainLeaseResponse` |

<!-- /generated -->

## Basic example

Asks for how long the program may use its copy of a key, and when the key
last changed.

```java
ObtainLeaseResponse lease = client.send(new ObtainLeaseRequest().uniqueIdentifier(key));
System.out.println("the copy may be used for " + lease.leaseTime() + " seconds");
System.out.println("last change: " + java.time.Instant.ofEpochSecond(lease.lastChangeDate()));
```

## Advanced example

A copy of a key in memory that follows the rules of the server. While the
lease lasts the copy is used as it is. When it ends, the program asks for
another, and reads the key again only if it changed.

```java
static final class LeasedKey {
    private final String id;
    private byte[] material;
    private long changed;
    private long ends;                            // of System.nanoTime

    LeasedKey(String id) {
        this.id = id;
    }

    synchronized byte[] bytes(Client client) {
        if (material != null && System.nanoTime() - ends < 0) {
            return material;
        }
        long asked = System.nanoTime();
        ObtainLeaseResponse lease = client.send(new ObtainLeaseRequest().uniqueIdentifier(id));
        if (material == null || lease.lastChangeDate() != changed) {
            material = client.keyBytes(client.get(id).send().object());
            changed = lease.lastChangeDate();
        }
        // 0 is no limit: this still looks for changes once an hour.
        long seconds = lease.leaseTime() == 0 ? 3600 : lease.leaseTime();
        ends = asked + Duration.ofSeconds(seconds).toNanos();
        if (System.nanoTime() - ends >= 0) {
            throw new IllegalStateException("the lease ended before the key arrived");
        }
        return material;
    }
}
```

If *Obtain Lease* fails, `bytes` throws: without a lease the copy must not
be used.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object to lease. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `uniqueIdentifier` | `Id` | *Unique Identifier* of the object. |
| `leaseTime` | `int` | *Lease Time*: how long the client may use the object, in seconds. |
| `lastChangeDate` | `long` | *Last Change Date*: when the object or its attributes last changed, in seconds since the Unix epoch. |

## What can go wrong

- **A lease of zero is not a refusal**: it means there is no limit.
- **The object changed**: if the *Last Change Date* is later than the copy, read the object again.
- **Nobody enforces it**: keeping to the lease is up to the program.

## Related

[Get](get.md), [Check](check.md), [Get Usage Allocation](get-usage-allocation.md).

<!-- /generated -->
