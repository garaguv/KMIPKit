# Checking requests before they leave

What a request hook is, what it sees and its rules are the same in every
language and are explained once in [request-hook.md](../request-hook.md);
this page is how it is written and given in Java.

> **A building block, not where policies are written.** To allow only some
> algorithms, or to say how every key is made, write a policy file for
> [`kmipkit-agility`](../agility.md) ([in Java](agility.md)): it reads the
> file and gives the client its hook, `guard.hook()`, with no code of
> yours. Write a hook yourself for what a policy does not cover: a
> rule of your own program, or a log of what it sends.

## The function

A request hook is a `RequestHook`: a function that is given the request
message as an `Item`, without the credentials of its header, and returns a
`Verdict`:

| It returns | What happens |
|---|---|
| `Verdict.send()` | The message is sent as it is. |
| `Verdict.refuse(reason)` | The call throws a `KmipLibraryException` of the kind `ErrorKind.REFUSED`, whose message carries `reason`; nothing is sent. |
| `Verdict.fill(message)` | This message is sent instead: the same one with fields added ([the rules](../request-hook.md#filling)). |

An exception thrown in the hook, or a null it returns, refuses the request
too, with what went wrong as its reason: a request the rule could not judge
is not sent. `Verdict` is a sealed interface (`Verdict.Send`,
`Verdict.Refuse`, `Verdict.Fill`), so a `switch` over one needs no
`default`.

## Refusing

This hook refuses every *Destroy*:

```java
static Verdict noDestroy(Item message) {
    // Refuses every Destroy: this program never destroys keys.
    for (Item item : message.childrenWith(Tag.BATCH_ITEM)) {
        Item operation = item.child(Tag.OPERATION);
        if (operation != null && operation.enumerationValue() == Operation.DESTROY) {
            return Verdict.refuse("this program never destroys keys");
        }
    }
    return Verdict.send();
}
```

The call throws `ErrorKind.REFUSED` (a `KmipLibraryException`,
`nothingWasSent()` true), and nothing is sent:

```java
// From now on, every Destroy of this client is refused before it leaves.
client.setRequestHook(Guide::noDestroy);
try {
    client.destroy(key).send();
} catch (KmipException error) {
    // Nothing was sent: the hook's reason is in the message.
    System.err.println("error: " + error.getMessage());
    System.err.println("hint: " + error.hint());
}
```

<!-- error: request-hook -->
```text
error: KMIPKit: the request was refused before it was sent: this program never destroys keys
hint: a function given to the client (`ClientOptions.requestHook`) decided not to send it; its reason is in the message. That request did not reach the server.
```

## Filling

An `Item` cannot change. A hook that adds fields builds the message to
send, keeping the parts it does not change, and returns it with
`Verdict.fill`. This one puts the key of every *Create* in a group, unless the program
named one
(*Object Group*, which KMIP 3.0 does not have:
[a request with it fails](../request-hook.md#filling)):

```java
static Item withGroup(Item item, String group) {
    // A copy of item with an Object Group in every Attributes that has none.
    if (item.type() != ItemType.STRUCTURE) {
        return item;
    }
    List<Item> children = new ArrayList<>();
    for (Item child : item.children()) {
        children.add(withGroup(child, group));
    }
    Item copy = Item.structure(item.tag(), children);
    if (item.tag() == Tag.ATTRIBUTES && item.child(Tag.OBJECT_GROUP) == null) {
        copy = copy.with(Item.text(Tag.OBJECT_GROUP, group));
    }
    return copy;
}

static Verdict grouped(Item message) {
    // Puts the key of every Create in the group "by-policy", if the program named none.
    List<Item> filled = new ArrayList<>();
    for (Item item : message.children()) {
        Item operation = item.child(Tag.OPERATION);
        boolean creates = operation != null && operation.enumerationValue() == Operation.CREATE;
        filled.add(creates ? withGroup(item, "by-policy") : item);
    }
    return Verdict.fill(Item.structure(message.tag(), filled));
}
```

A message that changes or takes away what the program wrote makes the
call throw `ErrorKind.REFUSED` ([the rules](../request-hook.md#filling)).

## Giving it to a client

Where the client is made, in its `ClientOptions`; every client of a `Pool`
made with them, and an `AsyncPool`, asks it too:

```java
try (Client policed = Client.connect(options.requestHook(Guide::grouped))) {
    // What would be sent shows the group, without sending anything.
    System.out.println(policed.previewRequest(new CreateRequest()
        .objectType(ObjectType.SYMMETRIC_KEY)
        .attributes(new Attributes()
            .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256))));
}
```

On a client that exists, `client.setRequestHook(hook)` sets another from
its next request, and `client.setRequestHook(null)` stops asking. A client
lent by a pool gets the pool's back when it is closed.
`pool.setRequestHook(hook)` does it on an `AsyncPool`, while requests run
([changing the pool](concurrency.md#changing-the-asynchronous-pool)): it is
how one made with `AsyncPool.over`, without options, gets a hook.

## The rules in Java

Those of [every hook](../request-hook.md#the-rules-of-a-hook), and:

- **It runs in the thread that makes the call**, inside it: every client
  of a `Pool`, perhaps several at once, so it must be safe for threads.
- **With an `AsyncPool` it runs on the library's thread** (in
  `validateRequest` and `previewRequest`, on the one that calls them, perhaps
  at the same time): it must not block, nor wait for a future of the pool.
- **The message holds the request's values**, key material included for a
  *Register*: the bytes it was read from are erased when the hook returns,
  but the `Item` stays in memory until it is collected.

## A whole program

A rule for the keys the program asks the server to create: *Create* only with
AES, and in a group; *Create Key Pair* never. **It is not a rule for every
key**: *Register*, *Import*, *Derive Key*, *Re-key*, *Re-key Key Pair*, *Create
Split Key* and *Join Split Key* also make keys, and this hook lets them
through. A rule that has to be complete looks at them too. It runs against any
server, and against the
[test server](../../bindings/java/examples/README.md#running-them):

<!-- java-example: bindings/java/examples/RequestHookExample.java -->
```java
import io.github.kmipkit.Attributes;
import io.github.kmipkit.Client;
import io.github.kmipkit.ClientOptions;
import io.github.kmipkit.CreateRequest;
import io.github.kmipkit.ErrorKind;
import io.github.kmipkit.Id;
import io.github.kmipkit.Item;
import io.github.kmipkit.KeyPurpose;
import io.github.kmipkit.KmipException;
import io.github.kmipkit.Verdict;
import io.github.kmipkit.spec.CryptographicAlgorithm;
import io.github.kmipkit.spec.ItemType;
import io.github.kmipkit.spec.ObjectType;
import io.github.kmipkit.spec.Operation;
import io.github.kmipkit.spec.Tag;
import java.util.ArrayList;
import java.util.List;

/**
 * A rule for the keys the program asks the server to create, in one place: a
 * function that sees each request before it leaves
 * ({@code ClientOptions.requestHook}). This one refuses a <em>Create</em> of
 * any algorithm but AES, or of none, and every <em>Create Key Pair</em>, and
 * puts the key of a <em>Create</em> in a group when the program did not name
 * one. <em>Register</em>, <em>Import</em>, <em>Derive Key</em>,
 * <em>Re-key</em>, <em>Re-key Key Pair</em>, <em>Create Split Key</em> and
 * <em>Join Split Key</em> also make keys, and it lets them through: a rule
 * that has to be complete looks at them too.
 */
public final class RequestHookExample {
    /** The group the rule puts new keys in. */
    static final String GROUP = "kmipkit-example-by-policy";

    private RequestHookExample() {}

    /** A copy of {@code item} with the group in every Attributes that has none. */
    static Item withGroup(Item item) {
        if (item.type() != ItemType.STRUCTURE) {
            return item;
        }
        List<Item> children = new ArrayList<>();
        for (Item child : item.children()) {
            children.add(withGroup(child));
        }
        Item copy = Item.structure(item.tag(), children);
        if (item.tag() == Tag.ATTRIBUTES && item.child(Tag.OBJECT_GROUP) == null) {
            copy = copy.with(Item.text(Tag.OBJECT_GROUP, GROUP));
        }
        return copy;
    }

    /**
     * The rule: given every request message (without the credentials of its
     * header), says to send it as it is, to refuse it, or to send another
     * message, the same with fields added. A batch is one message: every
     * request in it is looked at. An item cannot change: the message to send
     * is built anew.
     */
    static Verdict policy(Item message) {
        List<Item> filled = new ArrayList<>();
        for (Item item : message.children()) {
            Item operation = item.child(Tag.OPERATION);
            if (operation != null && operation.enumerationValue() == Operation.CREATE_KEY_PAIR) {
                return Verdict.refuse("key pairs are not allowed, only AES keys");
            }
            if (operation == null || operation.enumerationValue() != Operation.CREATE) {
                filled.add(item);
                continue;
            }
            Item algorithm = item.find(Tag.CRYPTOGRAPHIC_ALGORITHM);
            if (algorithm == null) {
                return Verdict.refuse("the request does not say the algorithm: only AES is allowed");
            }
            if (algorithm.enumerationValue() != CryptographicAlgorithm.AES) {
                // Refused, not changed: the program asked for this algorithm.
                String named = Common.nameOf(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm.enumerationValue());
                return Verdict.refuse(named + " keys are not allowed, only AES");
            }
            filled.add(withGroup(item));
        }
        return Verdict.fill(Item.structure(message.tag(), filled));
    }

    static void example(Client client) {
        // 1. A key the rule lets through, filled with the group. What would
        //    be sent shows it, without sending anything.
        CreateRequest request = new CreateRequest()
            .objectType(ObjectType.SYMMETRIC_KEY)
            .attributes(new Attributes()
                .addEnumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                .addInteger(Tag.CRYPTOGRAPHIC_LENGTH, 256));
        if (client.previewRequest(request).contains(GROUP)) {
            System.out.println("the request carries the group " + GROUP + ", which the program did not write");
        }
        Id key = client.create(request).uniqueIdentifier();
        System.out.println("created " + key);
        try {
            // 2. A key the rule refuses: nothing reaches the server.
            try {
                Id refused = client.createSymmetricKey(CryptographicAlgorithm._3DES, 192, KeyPurpose.ENCRYPT)
                    .send().uniqueIdentifier();
                System.err.println("the rule let a Triple DES key through");
                Common.retire(client, refused);
            } catch (KmipException error) {
                if (error.kind() != ErrorKind.REFUSED) {
                    throw error;
                }
                System.out.println("refused: " + error.getMessage());
            }

            // 3. Without the rule, requests go as the program wrote them.
            client.setRequestHook(null);
        } finally {
            Common.retire(client, key);
        }
        System.out.println("destroyed " + key);
    }

    public static void main(String[] arguments) {
        // Given where the client is made: every request of this client, and
        // of every client of a pool made with these options, passes through it.
        ClientOptions options = Common.options().requestHook(RequestHookExample::policy);
        try (Client client = Client.connect(options)) {
            example(client);
        } catch (KmipException error) {
            System.exit(Common.report(error));
        }
    }
}
```

<!-- output: RequestHookExample -->
```text
the request carries the group kmipkit-example-by-policy, which the program did not write
created fake-1
refused: KMIPKit: the request was refused before it was sent: 3DES keys are not allowed, only AES
destroyed fake-1
```
