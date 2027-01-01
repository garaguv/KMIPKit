# Several requests at once: pools

Part of the [C guide](../c-abi.md). A client is one connection, and one
connection carries one request at a time. A program that talks to the
server from several places at once shares a pool of connections. There
are two:

| | `kmip_pool` | `kmip_async_pool` |
|---|---|---|
| A request | Blocks the thread that sends it until the answer arrives. | Returns at once; the answer is given to a function of yours. |
| Threads | Yours: one per request in flight. | One, of the library, for every request in flight. |
| The functions | The same as for one client: `kmip_<operation>`, `kmip_retire`. | `kmip_async_<operation>`, `kmip_async_retire` ([retiring](shortcuts.md#retiring-an-object-kmip_retire)). |
| Needs | Nothing more. | The feature `async` of the library, which is on unless it was built without ([building](building.md#without-the-asynchronous-pool-or-the-probe)). |

What both do when a connection is lost, and what is sent again, is the
same as for one client: [connections.md](../connections.md).

## A pool for several threads

`kmip_pool_new` makes a pool of at most so many connections, from the
same `kmip_options` as `kmip_connect`. Nothing is opened yet: connections
are made when first needed.

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#pool -->
```c
kmip_pool *pool = NULL;
/* At most four connections, opened when first needed. */
if (kmip_pool_new(&options, 4, &pool, &error) == KMIP_STATUS_OK) {
    pthread_t threads[8];
    for (int i = 0; i < 8; i++) {
        pthread_create(&threads[i], NULL, worker, pool);
    }
    for (int i = 0; i < 8; i++) {
        pthread_join(threads[i], NULL);
    }
    printf("a pool of %zu connections\n", kmip_pool_size(pool));
    /* Once every client it lent has been freed. */
    kmip_pool_free(pool);
}
```

Each thread takes a client, uses it for one unit of work and gives it
back:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#pool-worker -->
```c
static void *worker(void *argument)
{
    kmip_pool *pool = argument; /* the pool is shared; a client is not */
    for (int i = 0; i < 3; i++) {
        kmip_client *client = NULL;
        kmip_error *error = NULL;
        /* Waits if every connection is in use. */
        if (kmip_pool_acquire(pool, &client, &error) != KMIP_STATUS_OK) {
            fprintf(stderr, "%s\n", kmip_error_message(error));
            kmip_error_free(error);
            return NULL;
        }
        /* One unit of work with it, as with any other client. */
        kmip_discover_versions_request request = KMIP_DISCOVER_VERSIONS_REQUEST_INIT;
        kmip_discover_versions_response response = KMIP_DISCOVER_VERSIONS_RESPONSE_INIT;
        kmip_discover_versions(client, &request, &response, NULL);
        kmip_response_free(&response);
        /* Back to the pool, still connected. */
        kmip_client_free(client);
    }
    return NULL;
}
```

<!-- c-output: guide#pool -->
```text
a pool of 4 connections
```

| Function | What it does |
|---|---|
| `kmip_pool_acquire` | Takes a connection, waiting for one if all are in use. Once 30 seconds pass without any coming back, or what `pool_wait_ms` of the options says, it fails with `KMIP_STATUS_POOL_TIMEOUT`. |
| `kmip_pool_try_acquire` | The same without waiting: if every connection is in use it succeeds and `client` receives null. |
| `kmip_pool_turn_new` | For a program with a loop of its own: `kmip_pool_acquire` in two parts. It takes a turn (`kmip_pool_turn`) in the same queue as every other call and does not wait in a thread. `told` (`kmip_turn_told`, or null) is called, from any thread, when what it waits for has come. From 2.0.0 on. |
| `kmip_pool_turn_left_ms` | How long that call may still wait: 0 once `kmip_pool_turn_take` has a connection or an error for it; negative, it has no limit. Ask it at once, when `told` is called, and when that time passes. |
| `kmip_pool_turn_take` | Gives the connection, which it may have to open, or the error, and frees the turn. |
| `kmip_pool_turn_free` | Leaves the queue. |
| `kmip_client_free` | Gives a client of a pool back to it, still connected. |
| `kmip_pool_send_with` | Sends one request without taking a client, as `kmip_send_with`: the pool takes one for it, waiting as `kmip_pool_acquire`, and has it back at the end, also after an error. For several requests one after another, take a client. From 1.5.0 on. |
| `kmip_pool_size` | How many connections the pool may have, also after `kmip_pool_close_now`. |
| `kmip_pool_idle` | How many nobody is using. One that was closed, after a failure, a cancelled request or each request, counts too: its next request opens it again. |
| `kmip_pool_in_use` | How many it has lent and not had back. From 1.2.0 on. |
| `kmip_pool_request_validate`, `kmip_pool_request_preview` | Check and describe a request as a client of the pool would send it ([diagnostics](diagnostics.md#checking-and-previewing-a-request)), without a connection: none is opened or waited for. The version of KMIP is the one the first connection agreed on; before it, the newest of `versions`. From 1.4.0 on. |
| `kmip_pool_close_now` | Closes the pool and the clients it lent, each after the call it is in, from any thread. From then on `kmip_pool_acquire`, one that waits too, and every call of those clients fail with `KMIP_STATUS_CONFIGURATION`, and nothing is sent. The clients, and then the pool, are still to be freed. It does not wait for the calls under way. From 1.5.0 on. |
| `kmip_pool_close_and_wait` | The same, and returns once no request of the clients it lent is under way. Not from a function that a request waits for (a trace, a request hook, a transport). From 1.6.0 on. |
| `kmip_pool_is_closed` | Whether it was closed. From 1.6.0 on. |
| `kmip_pool_free` | Closes the pool, as `kmip_pool_close_now` does, and frees it: no other call may be using the pool. A client it lent may be freed before or after; until then its calls fail with `KMIP_STATUS_CONFIGURATION`. |

- The pool itself can be used by every thread at once. A client taken
  from it is, like any client, for one thread at a time.
- The first connection agrees the KMIP version with the server; the
  others speak it without asking.
- A client whose connection fails is not thrown away: it connects again
  by itself when next used.
- Hold a client for one unit of work, not for the life of a thread, or
  the other threads wait.
- What was changed on a lent client (a trace, a credential, a vendor,
  its settings) ends when it goes back: the pool lends every connection as it made it.

[`pool.c`](../../crates/kmipkit-ffi/examples/pool.c) is a complete
program: eight threads encrypt through three connections.

## Without waiting: the asynchronous pool

`kmip_async_<operation>` returns as soon as the request is read. The
answer is given to a *completion function* of yours, on a thread the pool
owns, where all the requests in flight advance: a hundred requests are one
thread, not a hundred.

The completion functions, and what they share with the rest of the
program:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#async-functions -->
```c
struct tally {
    pthread_mutex_t lock;
    const kmip_async_pool *pool;
    int created;
    int destroyed;
    int failed;
};

static void count(struct tally *tally, int *what)
{
    /* The functions run on the pool's thread; the program reads on its own. */
    pthread_mutex_lock(&tally->lock);
    (*what)++;
    pthread_mutex_unlock(&tally->lock);
}

static void on_key_destroyed(void *user, kmip_status status, const void *response,
                             const kmip_error *error)
{
    struct tally *tally = user;
    (void)response;
    (void)error;
    count(tally, status == KMIP_STATUS_OK ? &tally->destroyed : &tally->failed);
}

static void on_key_created(void *user, kmip_status status, const void *response,
                           const kmip_error *error)
{
    struct tally *tally = user;
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "%s\n", kmip_error_message(error));
        count(tally, &tally->failed);
        return;
    }
    count(tally, &tally->created);
    /* A completion function may give the pool more to do. */
    const kmip_create_response *created = response;
    kmip_destroy_request destroy = KMIP_DESTROY_REQUEST_INIT;
    destroy.unique_identifier = created->unique_identifier;
    if (kmip_async_destroy(tally->pool, &destroy, on_key_destroyed, tally, NULL) !=
        KMIP_STATUS_OK) {
        count(tally, &tally->failed);
    }
}
```

And the program that sends twenty requests and waits for them all:

<!-- c-example: crates/kmipkit-ffi/tests/c/guide.c#async -->
```c
kmip_async_pool *async_pool = NULL;
/* Opens the first of at most four connections, and starts the thread. */
if (kmip_async_pool_new(&options, 4, NULL, &async_pool, &error) == KMIP_STATUS_OK) {
    struct tally tally = {.pool = async_pool};
    pthread_mutex_init(&tally.lock, NULL);
    for (int i = 0; i < 20; i++) {
        /* Returns as soon as the request is read. */
        if (kmip_async_create(async_pool, &request, on_key_created, &tally, &error) !=
            KMIP_STATUS_OK) {
            /* Not sent, and `on_key_created` will not be called for it. */
            kmip_error_free(error);
            error = NULL;
        }
    }
    /* Waits for every answer, and for the functions they call. */
    kmip_async_pool_free(async_pool);
    printf("%d created, %d destroyed, %d failed\n", tally.created, tally.destroyed,
           tally.failed);
    pthread_mutex_destroy(&tally.lock);
}
```

<!-- c-output: guide#async -->
```text
20 created, 20 destroyed, 0 failed
```

A completion function has this shape, whatever the operation
(`kmip_completion`):

```c
static void on_answer(void *user, kmip_status status, const void *response,
                      const kmip_error *error);
```

| Argument | What |
|---|---|
| `user` | The pointer given with the request. It must stay valid until the function has been called. |
| `status` | How it went: what the blocking function would have returned. |
| `response` | If it went well, the response structure of the operation: cast it to `const kmip_<operation>_response *` (its `size`, set by the library, says which fields it has). For `kmip_async_send_raw` and `kmip_async_send_operation`, the payload: a `const kmip_item *`; for `kmip_async_exchange`, the answer: a `const kmip_bytes *`; for `kmip_async_detect_profile`, a `const kmip_detected *`. Otherwise null. |
| `error` | If it did not, the details. Otherwise null. |

The rules a completion function lives by:

| | |
|---|---|
| It is called exactly once for each request that was accepted | If `kmip_async_<operation>` itself fails (a request the library cannot read), the function is never called for it, and the error is returned the usual way. If the library loses a request it accepted (a defect: it panicked), the function is still called, with `KMIP_STATUS_INTERNAL`. |
| It runs on the pool's thread, not on yours | What it shares with the rest of the program needs a lock, as `count` above has. |
| `response` and `error` are lent | They live only during the call. Copy what is kept (`kmip_error_clone` for the error) and free nothing ([memory](memory.md#what-is-lent)). |
| It may send more requests | `kmip_async_<operation>` from inside it is fine, as `on_key_created` does. |
| It must not block for long | Every other answer waits for it. |
| It must not call `kmip_async_pool_free` | It waits for the pool, which is waiting for the function; so it is in the `close` and the `tls_details` of a transport, also when they run on a thread of the program. `kmip_async_request_validate`, `kmip_async_request_preview` and the functions that [change the pool](#changing-the-pool) are fine: they need no connection. |

| Function | What it does |
|---|---|
| `kmip_async_pool_new` | Makes the pool and starts its thread. It opens the first connection now, to agree the KMIP version: if the server cannot be reached, this is what fails. It holds the thread that calls it until then: a program that must not wait calls it in another. Another thread can end it, if it is given a `kmip_async_opening`, from `kmip_async_opening_new` (null: none): after `kmip_async_opening_cancel` it fails with `KMIP_STATUS_CANCELLED`, also if it is called later. While the system looks for the address of the host it returns once the system has answered. `kmip_async_opening_free` frees the opening, once `kmip_async_pool_new` has returned. |
| `kmip_async_pool_over` | The same over [a transport of yours](#a-transport-of-your-own). |
| `kmip_async_pool_free` | Waits until every request given has been answered and its function has returned, closes the connections and stops the thread. This is how a program waits for everything it sent. |
| `kmip_async_pool_close_now` | Closes the pool and does not wait, from any thread, a completion function too. The requests under way end as they would. Those that wait for a connection, and every one given later, fail with `KMIP_STATUS_CONFIGURATION` and are not sent. The pool is still to be freed, and `kmip_async_pool_free` waits for the requests under way. From 1.6.0 on. |
| `kmip_async_pool_is_closed` | Whether `kmip_async_pool_close_now` was called. From 1.6.0 on. |
| `kmip_async_pool_cancel` | Cancels the requests in flight given with a `user` ([below](#cancelling-a-request)). From 1.4.0 on. |
| `kmip_async_pool_version` | The KMIP version the pool speaks. |
| `kmip_async_pool_size`, `kmip_async_pool_idle`, `kmip_async_pool_in_use`, `kmip_async_pool_in_flight` | How many connections it may have, how many nobody is using, how many are lent to requests now (from 1.2.0 on), and how many requests are not finished: one counts until its completion function has returned, not only until its answer arrives. |
| `kmip_async_send`, `kmip_async_send_with` | What every `kmip_async_<operation>` calls: the operation as a number, and with a `kmip_call` ([more than the fields of a request](messages.md#more-than-the-fields-of-a-request)). |
| `kmip_async_send_raw` | `kmip_send_raw` through the pool: the completion's `response` is the payload as the server sent it, a `const kmip_item *` lent for the call ([diagnostics](diagnostics.md#the-payload-as-the-server-wrote-it)). |
| `kmip_async_send_operation`, `kmip_async_exchange` | A payload the program writes, and a message it encoded itself ([messages](messages.md#a-payload-you-write-yourself)). |
| `kmip_async_pool_acquire` | A client of the pool to keep for several calls ([below](#keeping-one-connection)). From 1.5.0 on. |
| `kmip_async_request_validate`, `kmip_async_request_preview` | Check and describe a request as the pool would send it, in the version of KMIP the pool speaks ([diagnostics](diagnostics.md#checking-and-previewing-a-request)). They need no connection: they neither open one nor wait for one, send nothing, and may be called from any thread, a completion function included. |
| `kmip_async_batch_new`, `kmip_async_batch_send` | A batch through the pool ([batches](batches.md#without-waiting)). |
| `kmip_async_retire` | `kmip_retire` through the pool: its requests are sent one after the other on one of its connections, and the completion receives the `kmip_destroy_response` ([retiring an object](shortcuts.md#retiring-an-object-kmip_retire)). |
| `kmip_async_detect_profile` | `kmip_profile_detect` through the pool: the completion's `response` is the `const kmip_detected *`, lent for the call; the profiles it gives live as long as the program, its texts are copied to be kept, and it is not freed ([detecting the server's profile](options.md#loading-a-profile-and-detecting-the-servers)). Only a suggestion: the pool goes on as it was. |

The pool can be used by every thread at once. More requests than
connections is fine: the ones that do not have a connection yet wait for
one inside the pool, without blocking the caller.

There is no way to be told from another event loop (a file descriptor to
poll): the completion function is the only notification. A program with its own
event loop has the function wake it up.

### Cancelling a request

`kmip_async_pool_cancel` cancels the requests in flight that were given with a
`user`, and returns how many: give each request a `user` of its own to cancel
one alone. It returns 0 if they had all been answered.

- The completion function is still called once, on the pool's thread, soon
  after; it is what says that `user` can be freed. Its status is
  `KMIP_STATUS_CANCELLED`, unless the answer arrived first.
- A request that was waiting for a connection, or whose request hook was being
  asked, is not sent, and `kmip_error_nothing_was_sent` says so. The connection
  of one already sent is closed before its completion function is called, and
  the next request opens another. **The server may have done it all
  the same**, or be doing it: cancelling undoes nothing there. To find
  out, *Locate* what it made by the name it was given, or read the state of what
  it changed, before you send it again
  ([was anything sent](errors.md#was-anything-sent)).
- A batch and a `kmip_async_retire` are cancelled the same way; the requests
  that a retire had not sent yet are not sent, nor is its hook asked about them.
- A connection with nothing under way stays in the pool: that of a request its
  hook cancelled, or of a retire between two of its requests. So does a
  transport of your own.
- Never give the `user` of a request whose function has returned: a new request
  may have the same address.

A `kmip_client` and a `kmip_pool` have no way to: the request is bounded by
`exchange_timeout_ms`.

### Keeping one connection

Each request takes whichever connection is free. For several that have to go
over the same one, such as a session that the server ties to its connection,
take a client from the pool and give it back at the end. From 1.5.0 on.

```c
static void on_queried(void *user, kmip_status status, const void *response,
                       const kmip_error *error)
{
    const kmip_query_response *queried = response;
    (void)user;
    if (status == KMIP_STATUS_OK) {
        printf("%zu operations\n", queried->operations.count);
    } else {
        fprintf(stderr, "%s\n", kmip_error_message(error));
    }
}

static void on_client(void *user, kmip_status status, kmip_async_client *client,
                      const kmip_error *error)
{
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "%s\n", kmip_error_message(error));
        return;
    }
    /* What every kmip_async_* function takes in the place of the pool. */
    const kmip_async_pool *kept = kmip_async_client_pool(client);
    kmip_query_request query = KMIP_QUERY_REQUEST_INIT;
    kmip_async_query(kept, &query, on_queried, user, NULL);
    kmip_async_query(kept, &query, on_queried, user, NULL);
    /* No call is left to give: the pool has it back after the second. */
    kmip_async_client_free(client);
}
```

`kmip_async_pool_acquire(pool, on_client, user, &error)` asks for it. The function
it takes is a `kmip_async_client_completion`: as any completion, but **the
client is yours**, to free with `kmip_async_client_free`, also if you had
stopped waiting for it.

- **Its calls go one after the other**, however many you give at once.
- **It is one connection less for the others** until it is freed. If all are in
  use, `kmip_async_pool_acquire` waits for one, as long as `pool_wait_ms` says; it
  is a request in flight, which `kmip_async_pool_cancel` ends. A cancel that
  comes too late does not lose the client: the function is called with it.
- **What you change through it is its own** (a credential, the settings, the
  trace, the request hook) and ends when it goes back.
- **If its connection is lost**, or a call of it is cancelled half way, its next
  call opens another, as in a pool. What the server kept of the first is gone.
- `kmip_async_client_free` never waits, and may be called in a completion
  function: the calls in flight end first. But not in the `tls_details` of a
  transport for the client that is asking, nor in its `close` for the client that
  is being freed: what called that function still uses the client.
- `kmip_async_pool_free` closes the clients too: from then on their calls fail
  with `KMIP_STATUS_CONFIGURATION`, and nothing is sent. It does not wait for
  them to be freed: their connections are closed before it returns, and the
  thread of the pool ends when the last of them is freed. Free them before, for
  nothing to be left.

### Changing the pool

What the options said can be changed while the pool is used:

| Function | What it changes |
|---|---|
| `kmip_async_pool_add_credential`, `kmip_async_pool_remove_credential` | The credentials sent with every request: a ticket that is renewed, for one. |
| `kmip_async_pool_add_vendor` | One more product the server is ([vendors](vendors.md)). |
| `kmip_async_pool_set_settings` | How messages are written and read, as one `kmip_settings`; a field that is 0 stays as it was. `kmip_async_pool_settings` reads them back. |
| `kmip_async_pool_set_trace` | The function told what the requests do; null removes it. |
| `kmip_async_pool_set_request_hook` | The function asked about every request before it leaves ([checking requests](request-hook.md)); null removes it. A pool [over a transport](#a-transport-of-your-own), which has no options, is given its hook here. |

Each takes what the function of the same name for a client takes
([changing a connected client](connecting.md#changing-a-connected-client)).

- Any thread may call them, a completion function included. They do not
  wait and send nothing.
- A change holds for the requests that take a connection after it, over a
  connection that was already open or a new one. A request already on a
  connection keeps what it had. `kmip_async_request_validate` and
  `kmip_async_request_preview` see the change at once.
- **The old trace function** may still be called by the requests sent before
  `kmip_async_pool_set_trace` returned, each until its completion function is
  called. After the last of those completions, the old function and its
  `user` can be freed. `kmip_async_pool_in_flight` saying 0 once, after the
  change, is enough to know; so is `kmip_async_pool_free` having returned.
- **The old request hook** is free at the same moment as an old trace, and
  not before the `kmip_async_request_validate` and
  `kmip_async_request_preview` in progress have returned, which call it too.
  Until then it judges the requests that were already on a connection: no
  request is sent unjudged because of the change.

```c
static kmip_status renew(const kmip_async_pool *pool, const kmip_item *old_ticket,
                         const kmip_item *new_ticket, kmip_error **error)
{
    /* First the new one, so that no request goes without a ticket. */
    kmip_status status = kmip_async_pool_add_credential(pool, new_ticket, error);
    if (status == KMIP_STATUS_OK) {
        status = kmip_async_pool_remove_credential(pool, old_ticket, NULL, error);
    }
    return status;
}
```

### A transport of your own

`kmip_async_pool_over` makes a pool of one connection that carries its
messages through functions of yours, as `kmip_client_over` does for a client
([custom transports](connecting.md#custom-transports)), without blocking:
`exchange` starts sending and returns, and the answer is given later.

```c
struct tunnel;
/* Queues the bytes, copying them; when the answer comes, the thread of the
 * tunnel calls answered() with `reply`. Written by the program. */
bool tunnel_send(struct tunnel *tunnel, const uint8_t *request, size_t len,
                 kmip_async_reply *reply);
void tunnel_close(void *tunnel);

static void exchange(void *user, const uint8_t *request, size_t len, kmip_async_reply *reply)
{
    if (!tunnel_send(user, request, len, reply)) {
        kmip_async_reply_fail(reply, "the tunnel is down"); /* KMIP_STATUS_CONNECTION */
    }
}

static void answered(kmip_async_reply *reply, const uint8_t *response, size_t len)
{
    kmip_async_reply_set(reply, response, len); /* copied; `reply` is gone */
}

static kmip_status pool_over(struct tunnel *tunnel, kmip_async_pool **pool, kmip_error **error)
{
    kmip_async_transport transport = KMIP_ASYNC_TRANSPORT_INIT;
    transport.user = tunnel;
    transport.exchange = exchange;
    transport.close = tunnel_close;
    /* A version, or 0 to ask the server which. */
    return kmip_async_pool_over(&transport, KMIP_VERSION_2_1, pool, error);
}
```

| | |
|---|---|
| `exchange` | Called on the pool's thread, once for each message, one at a time. It must not block: no other answer is delivered meanwhile. |
| The bytes of the request | Live only until `exchange` returns. Copy what is needed later, and erase the copy: it can carry a key or a password. |
| `reply` | Yours from the moment `exchange` is called. Give it back **exactly once**, with `kmip_async_reply_set`, `kmip_async_reply_fail`, `kmip_async_reply_fail_with` or `kmip_async_reply_fail_unsent`, inside `exchange` or later, from any thread. They free it. |
| Nothing was sent | `kmip_async_reply_fail_unsent` says it, for what the transport finds before it writes: the call fails with `KMIP_STATUS_CONFIGURATION`, and the pool keeps the transport for the next one. From 1.5.0 on. |
| Another kind of failure | `kmip_async_reply_fail` is `KMIP_STATUS_CONNECTION`. `kmip_async_reply_fail_with` says another, as [`kmip_reply_fail_with`](connecting.md#custom-transports) does for a client. The pool closes the transport after either. From 1.6.0 on. |
| An answer that comes late | If the call ran out of time or was cancelled, or the pool was freed, the answer is ignored and the reply is freed. A late reply must still be given, or it leaks. |
| An answer that never comes | The call fails with `KMIP_STATUS_TIMEOUT` after the `exchange_timeout_ms` of its `kmip_call`; if that says none, after that of the transport (from 1.6.0 on); and if neither does, after 120 seconds. Until then `kmip_async_pool_free` waits for it. A call with no limit (negative) waits until the reply is given, and so does the free. |
| `close` | Called once, when no more messages will be given: when an exchange fails, runs out of time or is cancelled, before that request's completion function; when the pool is freed, before `kmip_async_pool_free` returns; or by `kmip_async_pool_over` when it fails after taking the transport. It runs on the pool's thread, or on the one that frees or makes the pool. It must not wait for a lock that the thread in `kmip_async_pool_free` holds, which waits for it. Not called if the structure is refused (a `size` not set, no `exchange`). May be null. |
| `user` | Must stay valid until `close` has been called. A reply still not given does not need it. |
| `encoding`, `tls_version`, `tls_cipher_suite`, `tls_group` | As in [`kmip_transport`](connecting.md#custom-transports): messages in JSON or XML, and what `kmip_async_pool_copy_tls_details` says. From 1.4.0 on. |
| `tls_details` | As in `kmip_transport`: called each time `kmip_async_pool_copy_tls_details` asks while no request is under way, on its thread, and once when the pool is made. As `close`, it must not wait for a lock that the thread in `kmip_async_pool_free` holds. From 1.5.0 on. |
| `pool_wait_ms` | How long a request waits while another has the transport, as `pool_wait_ms` of the options: 0, until 30 seconds pass without the end of any; negative, no limit; `KMIP_NO_WAIT`, it does not wait. From 2.0.0 on. |
| `limit_next_exchange` | Told, before the `exchange` of a call with an `exchange_timeout_ms` of its own, the milliseconds that exchange may take (negative: no limit). For a transport that passes it on: the pool ends the exchange by itself. On the pool's thread; it must not block. May be null. From 1.5.0 on. |
| `exchange_timeout_ms` | How long an exchange may take if its call does not say. 0: 120 seconds; negative: no limit. From 1.6.0 on. |
| The version | With 0, `kmip_async_pool_over` asks the server and waits for the answer: it must not depend on the thread that made the call (an event loop of yours, for one). |

The pool cannot open the transport again. After `close`, every later request
fails with `KMIP_STATUS_CONNECTION` without sending anything: free the pool
and make another over a new transport.

[`async_pool.c`](../../crates/kmipkit-ffi/examples/async_pool.c) is a
complete program, with a condition variable to wait for the answers
without freeing the pool.
