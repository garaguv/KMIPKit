# Checking requests before they leave

Part of the [C guide](../c-abi.md). What a request hook is, what it sees
and its rules are the same in every language and are explained once in
[request-hook.md](../request-hook.md); this page is how it is written and
given from C.

> **A building block, not where policies are written.** To allow only some
> algorithms, or to say how every key is made, write a policy file for
> [`kmipkit-agility`](../agility.md) ([in C](agility.md)): it reads the
> file and gives the client its hook, `kmip_agility_hook`, with no code of
> yours. Write a hook yourself for what a policy does not cover: a
> rule of your own program, or a log of what it sends.

## The function

A request hook is a `kmip_request_hook`:

```c
void hook(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict);
```

`message` is the request message in TTLV, `len` bytes long, without the
credentials of its header; `kmip_item_decode` reads it into a tree.
`verdict` is what the hook says. Left alone, the message is sent as it is.
Both live only during the call.

## Refusing

`kmip_verdict_refuse` refuses the request, with a reason. This hook
refuses every *Destroy*:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#hook-refuse -->
```c
/* Refuses every Destroy: this program never destroys keys. */
static void no_destroy(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    (void)user;
    kmip_item *request = NULL;
    if (kmip_item_decode(KMIP_ENCODING_TTLV, message, len, NULL, &request, NULL) != KMIP_STATUS_OK) {
        kmip_verdict_refuse(verdict, "the request could not be read", NULL);
        return;
    }
    for (size_t i = 0; i < kmip_item_count(request); i++) {
        const kmip_item *item = kmip_item_at(request, i);
        uint32_t operation = 0;
        if (kmip_item_tag(item) == KMIP_TAG_BATCH_ITEM &&
            kmip_item_get_enumeration(kmip_item_child(item, KMIP_TAG_OPERATION), &operation) &&
            operation == KMIP_OPERATION_DESTROY) {
            kmip_verdict_refuse(verdict, "this program never destroys keys", NULL);
        }
    }
    kmip_item_free(request);
}
```

The call fails with `KMIP_STATUS_REFUSED`, and nothing is sent:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#hook-change -->
```c
/* From now on, every Destroy of this client is refused before it leaves. */
kmip_status status = kmip_client_set_request_hook(client, no_destroy, NULL, &error);
kmip_destroy_request destroying = KMIP_DESTROY_REQUEST_INIT;
destroying.unique_identifier.text = id;
kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
if (status == KMIP_STATUS_OK) { /* without the hook, this would destroy the key */
    status = kmip_destroy(client, &destroying, &destroyed, &error);
}
if (status != KMIP_STATUS_OK) {
    /* REFUSED: nothing was sent, and the hook's reason is in the message. */
    printf("%s: %s\n", kmip_status_name(status), kmip_error_message(error));
    kmip_error_free(error);
    error = NULL;
}
kmip_response_free(&destroyed);
```

<!-- c-output: guide#hook-refused -->
```text
REFUSED: KMIPKit: the request was refused before it was sent: this program never destroys keys
```

## Filling

`kmip_verdict_fill` sends another message in its place: the same one with
fields added, as TTLV. The bytes are read before it returns, so a buffer
can be freed right after. To add a field to the tree that
`kmip_item_decode` gave, `kmip_item_at_mut` and `kmip_item_find_mut` find
its structures as items that can be changed, and `kmip_item_add` adds to
them. An item they give lasts until a structure that holds it is changed:
adding to a structure may move the items in it, so find an item again
after adding beside it. This hook puts the key of every *Create* in a group, unless
the program named one
(*Object Group*, which KMIP 3.0 does not have:
[a request with it fails](../request-hook.md#filling)):

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#hook-fill -->
```c
/* Puts the key of every Create in the group `user` points to, if the program did not say one. */
static void grouped(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    const char *group = user;
    kmip_item *request = NULL;
    if (kmip_item_decode(KMIP_ENCODING_TTLV, message, len, NULL, &request, NULL) != KMIP_STATUS_OK) {
        kmip_verdict_refuse(verdict, "the request could not be read", NULL);
        return;
    }
    bool added = false;
    for (size_t i = 0; i < kmip_item_count(request); i++) {
        kmip_item *item = kmip_item_at_mut(request, i);
        uint32_t operation = 0;
        if (kmip_item_tag(item) != KMIP_TAG_BATCH_ITEM ||
            !kmip_item_get_enumeration(kmip_item_child(item, KMIP_TAG_OPERATION), &operation) ||
            operation != KMIP_OPERATION_CREATE) {
            continue;
        }
        kmip_item *attributes = kmip_item_find_mut(item, KMIP_TAG_ATTRIBUTES);
        if (attributes != NULL && kmip_item_child(attributes, KMIP_TAG_OBJECT_GROUP) == NULL) {
            added |= kmip_item_add(attributes, kmip_item_text(KMIP_TAG_OBJECT_GROUP, group));
        }
    }
    if (added) {
        kmip_buffer filled = KMIP_BUFFER_INIT;
        kmip_error *error = NULL;
        if (kmip_item_encode(request, KMIP_ENCODING_TTLV, NULL, &filled, &error) == KMIP_STATUS_OK) {
            /* Read before this returns: the buffer is freed right after. */
            kmip_verdict_fill(verdict, filled.data, filled.len, NULL);
        } else {
            kmip_verdict_refuse(verdict, kmip_error_message(error), NULL);
            kmip_error_free(error);
        }
        kmip_buffer_free(&filled);
    }
    kmip_item_free(request);
}
```

A message that changes or takes away what the program wrote fails the
call with `KMIP_STATUS_REFUSED`
([the rules](../request-hook.md#filling)). Bytes that are not a KMIP
request message, or a null message, make `kmip_verdict_fill` fail with
`KMIP_STATUS_INVALID_ARGUMENT`, and the request is then refused, not sent
as it was. The same for `kmip_verdict_refuse` with a null reason or one
that is not UTF-8: the request is refused all the same, with a reason of
the library's.

## Giving it to a client

Where the client is made, in its options; every client of a pool made
with them, and an asynchronous client or pool, asks it too:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#hook-set -->
```c
options.request_hook = grouped;
options.request_hook_user = "by-policy"; /* given back to `grouped` as `user` */
```

`request_hook_user` is given back to the hook as `user`, and must stay
valid as long as the client or the pool. On a client that exists,
`kmip_client_set_request_hook(client, hook, user, &error)` sets another
from its next request, and a null `hook` stops asking.
`kmip_async_pool_set_request_hook(pool, hook, user, &error)` does it on an
asynchronous pool, from any thread and while requests run; it says when the
old hook and its `user` can be freed ([changing the
pool](pools.md#changing-the-pool)). It is how a pool over a transport, made
without options, gets a hook.

A client with the hook above previews the group it adds
(`kmip_request_preview`), and the trace shows it in the message sent.

## The rules in C

Those of [every hook](../request-hook.md#the-rules-of-a-hook), and:

- **`kmip_verdict_refuse` and `kmip_verdict_fill` are for the verdict of
  the call**, during the call. The last of them called is what the hook
  says.
- **The hook is called by several threads at once** when it is given to a
  pool: what `user` points to is protected if the hook writes to it.
- **It never unwinds**: a C function cannot throw into the library.
- **One that says nothing lets the request go.** Where the function of the hook may
  end before its first line, as a callback of a language whose exceptions come
  at any moment, give `kmip_request_hook_answered` as the hook, from 1.6.0 on. It calls the
  one its `user` points to, with that same `user`, and refuses the request if
  that one has not called `kmip_verdict_send`, `kmip_verdict_refuse` or
  `kmip_verdict_fill`:

```c
struct rule {
    kmip_request_hook hook; /* first: what kmip_request_hook_answered calls */
    const char *team;
};

/* `rule` has its hook, and lives as long as the client. */
static void judge_with(struct rule *rule, kmip_options *opts)
{
    opts->request_hook = kmip_request_hook_answered;
    opts->request_hook_user = rule;
}
```

## A whole program

A rule for the keys the program asks the server to create: *Create* only with
AES, and in a group; *Create Key Pair* never. **It is not a rule for every
key**: *Register*, *Import*, *Derive Key*, *Re-key*, *Re-key Key Pair*,
*Create Split Key* and *Join Split Key* also make keys, and this hook lets them
through. A rule that has to be complete looks at them too. It runs against any server, and against the
[test server](../../crates/kmipkit-ffi/examples/README.md):

<!-- c-example: crates/kmipkit-ffi/examples/request_hook.c -->
```c
/*
 * A rule for the keys the program asks the server to create, in one place: a
 * function that sees each request before it leaves (kmip_options.request_hook).
 * This one refuses a Create of any algorithm but AES, or of none, and every
 * Create Key Pair, and puts the key of a Create in a group when the program did
 * not name one. Register, Import, Derive Key, Re-key, Re-key Key Pair, Create
 * Split Key and Join Split Key also make keys, and it lets them through: a rule
 * that has to be complete looks at them too.
 *
 *   ./request_hook
 */

#include "common.h"

/* The group the rule puts new keys in. */
#define GROUP "kmipkit-example-by-policy"

/*
 * The rule: asked about every request message, as TTLV without the
 * credentials of its header. Left alone, the verdict sends the message as
 * it is; kmip_verdict_refuse refuses it, kmip_verdict_fill sends another.
 * The message and the verdict live only during the call.
 */
static void policy(void *user, const uint8_t *message, size_t len, kmip_verdict *verdict)
{
    (void)user;
    kmip_item *request = NULL;
    if (kmip_item_decode(KMIP_ENCODING_TTLV, message, len, NULL, &request, NULL) != KMIP_STATUS_OK) {
        kmip_verdict_refuse(verdict, "a request this policy cannot read", NULL);
        return;
    }
    bool added = false;
    bool refused = false;
    /* A batch is one message: every request in it is looked at. */
    for (size_t i = 0; i < kmip_item_count(request) && !refused; i++) {
        kmip_item *item = kmip_item_at_mut(request, i);
        uint32_t operation = 0;
        if (kmip_item_tag(item) != KMIP_TAG_BATCH_ITEM ||
            !kmip_item_get_enumeration(kmip_item_child(item, KMIP_TAG_OPERATION), &operation)) {
            continue;
        }
        if (operation == KMIP_OPERATION_CREATE_KEY_PAIR) {
            kmip_verdict_refuse(verdict, "key pairs are not allowed, only AES keys", NULL);
            refused = true;
        }
        if (operation != KMIP_OPERATION_CREATE) {
            continue;
        }
        kmip_item *attributes = kmip_item_find_mut(item, KMIP_TAG_ATTRIBUTES);
        uint32_t algorithm = 0;
        if (!kmip_item_get_enumeration(
                kmip_item_child(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM), &algorithm)) {
            kmip_verdict_refuse(verdict, "the request does not say the algorithm, only AES is allowed",
                                NULL);
            refused = true;
        } else if (algorithm != KMIP_CRYPTOGRAPHIC_ALGORITHM_AES) {
            /* Refused, not changed: the program asked for this algorithm. */
            char reason[128];
            snprintf(reason, sizeof reason, "%s keys are not allowed, only AES",
                     common_value_name(KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, algorithm));
            kmip_verdict_refuse(verdict, reason, NULL);
            refused = true;
        } else if (kmip_item_child(attributes, KMIP_TAG_OBJECT_GROUP) == NULL) {
            added |= kmip_item_add(attributes, kmip_item_text(KMIP_TAG_OBJECT_GROUP, GROUP));
        }
    }
    if (added && !refused) {
        kmip_buffer filled = KMIP_BUFFER_INIT;
        kmip_error *error = NULL;
        if (kmip_item_encode(request, KMIP_ENCODING_TTLV, NULL, &filled, &error) == KMIP_STATUS_OK) {
            /* Read before this returns: the buffer can be freed right after. */
            kmip_verdict_fill(verdict, filled.data, filled.len, NULL);
        } else {
            kmip_verdict_refuse(verdict, kmip_error_message(error), NULL);
            kmip_error_free(error);
        }
        kmip_buffer_free(&filled);
    }
    kmip_item_free(request);
}

static kmip_status example(kmip_client *client, kmip_error **error)
{
    /* 1. A key the rule lets through, filled with the group. What would be
     *    sent shows it, without sending anything. */
    kmip_attributes *attributes = kmip_attributes_new();
    kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
    kmip_status status = kmip_create_request_set_aes_key(&create, attributes, 256, KMIP_KEY_PURPOSE_ENCRYPT, error);
    char *preview = NULL;
    if (status == KMIP_STATUS_OK) {
        status = kmip_request_preview(client, KMIP_OPERATION_CREATE, &create, NULL, &preview,
                                      error);
    }
    if (status == KMIP_STATUS_OK && strstr(preview, GROUP) != NULL) {
        printf("the request carries the group %s, which the program did not write\n", GROUP);
    }
    kmip_string_free(preview);
    kmip_id key = {0};
    kmip_create_response created = KMIP_CREATE_RESPONSE_INIT;
    if (status == KMIP_STATUS_OK) {
        status = kmip_create(client, &create, &created, error);
    }
    if (status == KMIP_STATUS_OK) {
        key = common_copy_id(created.unique_identifier);
        printf("created %s\n", key.text);
    }
    kmip_response_free(&created);
    kmip_attributes_free(attributes);
    if (status != KMIP_STATUS_OK) {
        return status;
    }

    /* 2. A key the rule refuses: nothing reaches the server. */
    attributes = kmip_attributes_new();
    kmip_attributes_add_enumeration(attributes, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                    KMIP_CRYPTOGRAPHIC_ALGORITHM_3DES);
    kmip_attributes_add_integer(attributes, KMIP_TAG_CRYPTOGRAPHIC_LENGTH, 192);
    kmip_create_request des = KMIP_CREATE_REQUEST_INIT;
    des.object_type = KMIP_OBJECT_TYPE_SYMMETRIC_KEY;
    des.attributes = attributes;
    kmip_create_response refused = KMIP_CREATE_RESPONSE_INIT;
    kmip_error *why = NULL;
    status = kmip_create(client, &des, &refused, &why);
    if (status == KMIP_STATUS_REFUSED) {
        printf("refused: %s\n", kmip_error_message(why));
    } else if (status == KMIP_STATUS_OK) {
        fprintf(stderr, "the rule let a Triple DES key through\n");
        common_retire(client, refused.unique_identifier);
    } else {
        common_print_error(status, why);
    }
    kmip_error_free(why);
    kmip_response_free(&refused);
    kmip_attributes_free(attributes);

    /* 3. Without the rule, requests go as the program wrote them. */
    status = kmip_client_set_request_hook(client, NULL, NULL, error);
    common_retire(client, key);
    printf("destroyed %s\n", key.text);
    common_free_id(key);
    return status;
}

int main(void)
{
    kmip_options options = common_options();
    /* Given where the client is made: every request of this client, and of
     * every client of a pool made with these options, passes through it. */
    options.request_hook = policy;
    options.request_hook_user = NULL;
    kmip_client *client = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_connect(&options, &client, &error);
    if (status == KMIP_STATUS_OK) {
        status = example(client, &error);
    }
    kmip_client_free(client);
    return status == KMIP_STATUS_OK ? EXIT_SUCCESS : common_report(status, error);
}
```
