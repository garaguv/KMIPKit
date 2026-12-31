# Goroutines, pools and contexts

Part of the [Go guide](../go.md). How to use a server from many goroutines,
what a `context.Context` does and does not stop, and what waiting in C
costs. The programs are
[`examples/pool`](../../bindings/go/examples/pool/main.go) and
[`examples/async_pool`](../../bindings/go/examples/async_pool/main.go).

| | What it is | Shared by goroutines | While a request waits |
|---|---|---|---|
| `*Client` | One connection | yes: they take turns | the calling goroutine is in C, on an OS thread of its own |
| `*Pool` | Up to *n* connections, lent one at a time | yes: up to *n* at once | the same, one thread per request in flight |
| `*AsyncPool` | Up to *n* connections, driven by one thread of the library | yes: hundreds in flight | the goroutine waits on a channel, in Go; no thread is held |

The three have the same methods for the operations (`Create`, `Get`,
`Encrypt`...) with the same requests and responses: code written against
one works with another. An interface of your own with the methods you use
lets the program choose:

```go
// keyServer is what this program needs of a server: a Client, a Pool and an
// AsyncPool all have it.
type keyServer interface {
	Encrypt(ctx context.Context, request *kmipkit.EncryptRequest) (*kmipkit.EncryptResponse, error)
	Decrypt(ctx context.Context, request *kmipkit.DecryptRequest) (*kmipkit.DecryptResponse, error)
}

var (
	_ keyServer = (*kmipkit.Client)(nil)
	_ keyServer = (*kmipkit.Pool)(nil)
	_ keyServer = (*kmipkit.AsyncPool)(nil)
)
```

## One client, one connection

A `Client` is one connection, which carries one request at a time. Its
methods may be called from several goroutines: they take turns, each
waiting for the one before (a `sync.Mutex` inside). That is right for a
program that sends now and then; one that sends from many goroutines at
once wants a pool.

`Close` takes the same turn: it waits for the request in progress, then
closes. A client closed while others wait makes them fail with
`KMIPKit: the client is closed`.

## What a context does

The context is the first argument of every call, as everywhere in Go, and
it is honoured as far as the library can be stopped:

| Call | Context done before the call | Context done during the call |
|---|---|---|
| `Client`: every operation, `Send`, `SendRaw`, `Send` of a `Batch` | fails with [`StatusCancelled`](#whether-it-had-been-sent); nothing sent | **not noticed**: the request goes on until it is answered or `Options.Timeout` (a read or write) or `Options.ExchangeTimeout` (the whole exchange) passes |
| `Pool`: every operation, `Send` | fails with [`StatusCancelled`](#whether-it-had-been-sent); nothing sent | **not noticed** while waiting for a free connection (`Options.PoolWait` bounds that), but looked at again once there is one: the same error, and nothing sent. **Not noticed** while the request is out |
| `Pool.Acquire` | the same error | **not noticed** while waiting: `Options.PoolWait` |
| `AsyncPool`: every operation, `Send`, `SendRaw`, `Send` of a `Batch`, `Retire`, `DetectProfile` | fails with [`StatusCancelled`](#whether-it-had-been-sent); nothing sent | **fails with it at once** and leaves the response as it was; **the request is abandoned**: one that waits for a connection is not sent, the connection of one already sent is closed, and one with nothing under way stays open |
| `Connect`, `NewPool`, `NewAsyncPool`, `Listen` | take no context | `Options.ConnectTimeout` and `Options.Timeout`; `Options.ConnectRetry` tries again a first connection that fails |

The error is always a `*kmipkit.Error` of kind `StatusCancelled`, and
`errors.Is(err, context.Canceled)` (or `context.DeadlineExceeded`) is true of
it; `err == context.Canceled` is not:

<!-- go-error: canceled -->
```text
error: KMIPKit: the request was cancelled: context canceled
```

Why not more in a `Client`: its request is in C, in the middle of a TLS
exchange, on the thread that called. So a request that is out there is
bounded by time, not by a context:

- **`Options.Timeout`** bounds each wait for the server (30 seconds by
  default); a request that times out is a `StatusTimeout` error and the
  connection is closed and opened again for the next one
  ([connections.md](../connections.md#timeouts)).
- **`Options.ExchangeTimeout`** bounds a whole exchange, the request
  written and the whole answer read (120 seconds by default; negative: no
  bound beyond `Timeout`): a server that answers a few bytes at a time cannot
  stretch it. It is a `StatusTimeout` error too.
- **`Options.ConnectTimeout`** bounds opening a connection.
- **`Options.PoolWait`** bounds waiting for a free connection of a pool:
  `StatusPoolTimeout` when it passes (30 seconds without any coming back by default; `kmipkit.NoWait`
  does not wait).

A program that serves requests with deadlines sets `Timeout` below them,
or uses an `AsyncPool`, whose requests end with the context. Even then
nothing is undone on the server: **a *Create* that was abandoned may have
created the key**, or be creating it. To find
out, *Locate* what it made by the name it was given, or read the state of what
it changed, before you send it again
([was anything sent](errors.md#was-anything-sent)). **`AsyncPool.Retire`** is up to
three requests: those not sent yet are not sent, and the object may be left revoked (or
deactivated) and not destroyed. `Retire` again goes on from there. What `Go`, `GoRaw` and `GoBatch` gave,
which take no context, is abandoned with `Pending.Cancel`: its `Pending` is
still sent on `Done`, with an `Err` of kind `StatusCancelled`, whose
`NothingWasSent` says whether the request had not left. If a
[request hook](request-hook.md) is running, its end is waited for, because it
decides whether the request leaves. The server's own *Cancel* is for
asynchronous operations ([batches](batches.md#asynchronous-operations)).

### Whether it had been sent

`NothingWasSent` of that error says whether the request can be sent again
without doing anything twice:

```go
func createWithDeadline(ctx context.Context, pool *kmipkit.AsyncPool) error {
	_, err := pool.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("backups"))
	var failure *kmipkit.Error
	if errors.Is(err, context.DeadlineExceeded) && errors.As(err, &failure) && failure.NothingWasSent {
		return nil // no key was made: ask again later
	}
	return err // nil, or perhaps the key exists: Locate it by its name
}
```

`failure.Unwrap()` gives the context's error. The call returns once the library
has let the request go, at once, and not when the server answers; if the answer
arrived first, the call returns it.

## What blocks in C

Every call that reaches the server is a cgo call that waits there: the
goroutine stays on its OS thread until it returns, and the Go scheduler
starts another thread for the other goroutines. Which calls:

| Waits in C | For |
|---|---|
| `Connect`, `NewAsyncPool` | the TCP connection, TLS, *Discover Versions*: `NewAsyncPool` opens its first connection to agree on the version. `NewPool` opens nothing. |
| Every operation of a `Client` or a `Pool`, their `Send` and `SendWith`; `SendRaw` and `Serve` of a `Client`, and `Send` of its `Batch` | the answer, up to `Options.Timeout` per read or write and `Options.ExchangeTimeout` in all |
| `Pool.Acquire` (and the methods of a `Pool` that send) | a free connection, up to `Options.PoolWait`, then the request |
| `Client.Close` | the TLS close, a short write |
| `AsyncPool.Close` | every request in flight to be answered |
| `Listener.Accept` | the next connection, up to `ListenerOptions.AcceptTimeout` (5 minutes by default), which `Listener.Close` interrupts within a few milliseconds, with its TLS handshake made |
| `Connection.Serve` | the server's requests, until it ends the connection |
| **Not** in C | `AsyncPool.Go`, `AsyncPool.Send`, `AsyncPool.GoRaw`, `AsyncPool.SendRaw` (wait on a channel), `ValidateRequest` and `PreviewRequest` of a `Client` or a `Pool`, building requests, `Encode`, `Decode` (short C calls that return at once) |

So: **a goroutine waiting in a `Client` or `Pool` call holds an OS thread.**
A thousand goroutines sending through a `Pool` of ten connections are ten
threads sending and up to 990 threads waiting in `Pool.Acquire`, each a
real thread with its stack. Go allows 10 000 threads by default
(`runtime/debug.SetMaxThreads`) and stops the program beyond that.

To keep the number of threads bounded, either use the `AsyncPool`, whose
waits are on channels and whose requests in flight are advanced by one
thread of the library whatever their number, or bound the goroutines that
call with a semaphore the size of the pool, so that the waiting happens in
Go:

```go
// boundedPool lets at most as many goroutines into the pool as it has
// connections: the others wait here, in Go, holding no thread.
type boundedPool struct {
	pool  *kmipkit.Pool
	slots chan struct{}
}

func newBoundedPool(options *kmipkit.Options, size int) (*boundedPool, error) {
	pool, err := kmipkit.NewPool(options, size)
	if err != nil {
		return nil, err
	}
	return &boundedPool{pool: pool, slots: make(chan struct{}, size)}, nil
}

func (b *boundedPool) Encrypt(ctx context.Context, request *kmipkit.EncryptRequest) (*kmipkit.EncryptResponse, error) {
	select {
	case b.slots <- struct{}{}: // the context is honoured while waiting here
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-b.slots }()
	return b.pool.Encrypt(ctx, request)
}
```

The same semaphore makes the wait for a connection honour the context.
`golang.org/x/sync/semaphore` does the same with weights.

## Several goroutines: a pool

```go
func encryptMany(ctx context.Context, options *kmipkit.Options, key kmipkit.ID, messages [][]byte) error {
	// Nothing is opened yet: connections are made when first needed.
	pool, err := kmipkit.NewPool(options, 4)
	if err != nil {
		return err
	}
	defer pool.Close()
	var group sync.WaitGroup
	failures := make([]error, len(messages))
	for n, message := range messages {
		group.Add(1)
		go func() {
			defer group.Done()
			// The pool's own methods borrow a connection for one request and
			// give it back; they wait while all four are in use.
			_, failures[n] = pool.Encrypt(ctx, kmipkit.NewEncryptRequest(key, message))
		}()
	}
	group.Wait()
	return errors.Join(failures...)
}
```

`NewPool(options, size)` takes the same `Options` as `Connect`, and opens
up to `size` connections as they are needed. Its methods take a
connection, send, and give it back. For several requests in a row on one
connection (a batch, a *Login* followed by what it allows), take a client:

```go
func createAndActivate(ctx context.Context, pool *kmipkit.Pool, request *kmipkit.CreateRequest) (kmipkit.ID, error) {
	client, err := pool.Acquire(ctx) // waits for a free connection
	if err != nil {
		return kmipkit.ID{}, err
	}
	defer client.Close() // gives the connection back
	created, err := client.Create(ctx, request)
	if err != nil {
		return kmipkit.ID{}, err
	}
	_, err = client.Activate(ctx, kmipkit.NewActivateRequest(created.UniqueIdentifier))
	return created.UniqueIdentifier, err
}
```

A `Pool` has the methods of the [shortcuts](shortcuts.md) that send
(`pool.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, ...)`, `pool.CreateSymmetricKey(...)`,
`pool.Retire(ctx, id, reason)`), and
takes the requests the others build, as a `Client` does.

- **`Acquire`** waits as long as `Options.PoolWait` says (30 seconds
  without any coming back by default), then fails with `StatusPoolTimeout`
  ([troubleshooting](troubleshooting.md#the-pool-has-no-free-connection)).
  **`TryAcquire`** does not wait: it returns `nil` and no error when every
  connection is in use.
- **`Close` of a lent client gives its connection back.** A client that is
  never closed is given back when the garbage collector finds it, which
  may be much later: until then the pool has one connection fewer.
- **`Size`** is the most connections the pool may have, **`Idle`** how
  many nobody is using, and **`InUse`** (from 1.2.0 on) how many are lent. Once the pool is
  closed, `Size` is as before and the other two are 0.
  **`Closed`** (from 1.3.0 on) is whether it is.
- **`ValidateRequest` and `PreviewRequest`** are those of a client
  ([diagnostics](diagnostics.md#checking-and-previewing-a-request))
  for a request that would go through the pool. They take no connection, send
  nothing and do not wait: the request is checked for the version the pool's
  first connection agreed on.
- **`Pool.Close`** closes the pool and the clients it lent, each after the call
  it is in, which it waits for. Every later call of theirs fails with
  `kmipkit.ErrClosed`, as an `Acquire` that was waiting does, and nothing is
  sent.
- **`Pool.CloseNow`**, from 1.6.0 on, does not wait: the calls under way end as
  they would, and what the pool has is freed then, in another goroutine. Every
  other call fails with `kmipkit.ErrClosed`. A `Close` after it waits.
- **What is changed on a lent client** (`SetSettings`, `SetTrace`,
  `SetRequestHook`, `AddCredential`...) is that borrower's until `Close`: the next one gets
  the connection as the pool's `Options` say. The pool itself, which all
  its goroutines share, has no settings to change once made; a request
  that needs others says so in its `CallOptions`
  ([settings](settings.md#changing-a-connected-client)).

When a connection breaks, which requests are sent again, and how a pool
opens new ones is in
[connections.md](../connections.md#a-pool-for-several-threads).

## The asynchronous pool

```go
func encryptAsync(ctx context.Context, options *kmipkit.Options, key kmipkit.ID, message []byte) ([]byte, error) {
	pool, err := kmipkit.NewAsyncPool(options, 3)
	if err != nil {
		return nil, err
	}
	defer pool.Close()
	// As any sender: waits for the answer, and stops waiting when the
	// context ends.
	encrypted, err := pool.Encrypt(ctx, kmipkit.NewEncryptRequest(key, message))
	if err != nil {
		return nil, err
	}
	return encrypted.Data, nil
}
```

Its methods are those of a `Client`, the [shortcuts](shortcuts.md)
`CreateAESKey` and `CreateSymmetricKey` among them, and `Retire`, whose
requests the pool sends one after the other on one of its connections;
`Go` takes the request a shortcut builds as any other.

The `AsyncPool` hands each request to the library, which advances all of
them over its connections on one thread of its own (a tokio runtime in the
native library); the answer is handed back to Go when it arrives. In Go a
waiting goroutine is cheap, so the pool is used as any other sender: its
methods wait, on a channel, and honour the context while they do.

**Many requests at once, from one goroutine**: `Go` sends without waiting,
as `net/rpc`'s `Client.Go` does, and returns a `*kmipkit.Pending`, which is
sent on a channel when the answer arrives:

```go
func encryptAll(pool *kmipkit.AsyncPool, key kmipkit.ID, messages [][]byte) ([][]byte, error) {
	// Buffered for every request in flight: the pool's thread never waits
	// for this goroutine.
	done := make(chan *kmipkit.Pending, len(messages))
	responses := make([]kmipkit.EncryptResponse, len(messages))
	for n, message := range messages {
		request := kmipkit.NewEncryptRequest(key, message)
		if _, err := pool.Go(request, &responses[n], nil, done); err != nil {
			return nil, err // nothing was sent for this one; earlier ones are in flight
		}
	}
	var failures []error
	for range messages {
		pending := <-done // in the order they are answered
		failures = append(failures, pending.Err)
	}
	if err := errors.Join(failures...); err != nil {
		return nil, err
	}
	out := make([][]byte, len(messages))
	for n := range responses {
		out[n] = responses[n].Data
	}
	return out, nil
}
```

- **`done` must be buffered**, with room for every request that shares it:
  the answer is sent from the pool's thread, which must not wait for the
  program. `Go` panics on an unbuffered channel; `nil` makes a channel of
  one for that request (`pending.Done`).
- **A `Pending`** has the `Request`, the `Response` that was filled, `Err`,
  and for a batch its `Results`. Printing it names the operation and says
  how it went, never what it holds.
- **`Go` returns an error** only for a request the library cannot read:
  then nothing was sent, and nothing arrives on `done`. Otherwise its
  `Pending` always arrives: a request the library loses (a panic inside
  it) arrives with an error of kind `StatusInternal`.
- **The request is read before `Go` returns**: it can be changed or
  reused at once. The response is written by the pool's thread before the
  `Pending` is sent: read it after receiving.
- **`GoBatch`, and `Send` of a batch,** do the same for a [batch](batches.md).
- **`DetectProfile`** is that of a client
  ([a server's profile](connecting.md#detecting-the-profile-of-a-server)):
  its *Query* goes on a connection of the pool, and it waits as `Send`
  does. Only a suggestion: the pool goes on as it was.
- **`Exchange`** and **`GoExchange`** send [a message already
  encoded](requests.md#a-message-already-encoded), and **`Acquire`** takes [one
  connection to keep](#keeping-one-connection).
- **`InFlight`** is how many requests are in flight, **`Size`**,
  **`Idle`**, **`InUse`** and **`Closed`** as for a `Pool`,
  **`Version`** the KMIP version agreed when
  the pool was made. `ValidateRequest` and `PreviewRequest` are those of a
  client ([diagnostics](diagnostics.md#checking-and-previewing-a-request)),
  against that version: they need no connection of the pool, so they do
  not wait while every connection is in use.
- **`Close`** closes the clients taken with `Acquire`, and waits for the requests in
  flight to be answered or to fail:
  longer than `Options.Timeout`, which bounds each read and write, since a
  request may wait for a connection, take up to its `ExchangeTimeout`, and be
  [sent again](settings.md#which-timeout-applies-where). Then it closes the
  connections and stops the thread.
  A request given after `Close` fails with
  `the asynchronous pool is closed`.
- **`CloseNow`**, from 1.6.0 on, does not wait, and may be called from anywhere.
  The requests under way end as they would; those that wait for a connection
  fail with the kind `StatusConfiguration` and are not sent; those given later,
  with `kmipkit.ErrClosed`.
- **`kmipkit.NewAsyncPoolContext(ctx, options, size)`**, from 1.6.0 on, is
  `NewAsyncPool` until `ctx` ends: then the opening ends too, with an error of
  kind `StatusCancelled` in which `errors.Is` finds that of `ctx`.

### Keeping one connection

Each request takes whichever connection is free. For several that have to go
over the same one, such as a session that the server ties to its connection,
`pool.Acquire(ctx)` gives an `AsyncClient`. `Close` it to give the connection
back. From 1.5.0 on.

```go
func overOneConnection(ctx context.Context, pool *kmipkit.AsyncPool, key kmipkit.ID) error {
	client, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer client.Close()
	if _, err := client.Encrypt(ctx, kmipkit.NewEncryptRequest(key, []byte("first"))); err != nil {
		return err
	}
	_, err = client.Encrypt(ctx, kmipkit.NewEncryptRequest(key, []byte("second")))
	return err
}
```

- **It is an `AsyncPool` of one connection**, with every method of a pool. Its
  requests go one after the other, however many you send at once.
- **It is one connection less for the others** until it is closed. If all are in
  use, `Acquire` waits for one, as long as `Options.PoolWait` says.
- **A context that ends** while `Acquire` waits loses no connection: a client
  that was already on its way goes back by itself.
- **What you change on it is its own** (a credential, the settings, the trace,
  the request hook) and ends when it is closed.
- **If its connection is lost**, or a request of it is cancelled half way, the
  next one opens another, as in a pool. What the server kept of the first is
  gone.
- **Closing it does not wait**, and may be done in a function the library calls,
  but for the request hook that its own `ValidateRequest` or `PreviewRequest`
  asks: its requests in flight end first. One that is lost without closing goes
  back when the garbage collector finds it.

### Changing the asynchronous pool

What the `Options` said can be changed while the pool is used, with the
methods of a connected client: `AddCredential`, `RemoveCredential`,
`AddVendor`, `SetSettings`, `Settings`,
`SetTrace` and `SetRequestHook`
([what each does](settings.md#changing-a-connected-client)). To renew a
ticket, for one:

```go
func renewTicket(pool *kmipkit.AsyncPool, old, renewed *kmipkit.Item) error {
	// First the new one, so that no request goes without a ticket.
	if err := pool.AddCredential(renewed); err != nil {
		return err
	}
	_, err := pool.RemoveCredential(old)
	return err
}
```

- They send nothing and do not wait, whatever is in flight. Any goroutine
  may call them, and so may the pool's trace. `SetTrace` and
  `SetRequestHook` wait for the `ValidateRequest` and `PreviewRequest` in
  progress, which ask the hook.
- A change holds for the requests that take a connection after it, whoever
  sends them. A request already on a connection keeps what it had.
- The old trace may still be called by the requests sent before `SetTrace`
  returned, until each is answered. Then it is let go. So it is with the old
  request hook: no request is sent unjudged because of the change.

### The asynchronous pool over a transport of your own

`kmipkit.AsyncPoolOver(transport, version)` is `ClientOver` for an
`AsyncPool`, with the same [`Transport`](connecting.md#custom-transports).
Version 0 asks the other end.

```go
func poolOver(tunnel kmipkit.Transport) (*kmipkit.AsyncPool, error) {
	return kmipkit.AsyncPoolOver(tunnel, kmipkit.Version21)
}
```

- The pool has one connection. `Exchange` is called for one request at a
  time, in a goroutine of its own, so it may block: the other goroutines go
  on. It cannot close the pool, which waits for it: `Close` is an error there. The slice it is given is erased when it returns.
- An exchange that is not answered in the time that `ExchangeTimeout() time.Duration` of the transport (from 1.6.0 on; without it, or 0, 120 seconds; negative, no limit)
  says, or in the
  `ExchangeTimeout` of its `CallOptions`, fails with `StatusTimeout`.
  `Exchange` is not interrupted: the transport's `Close` should make it
  return. What it returns then is dropped. `LimitNextExchange`, if the
  transport has it, is told that limit before `Exchange`, on the pool's thread.
- An `*Error` of kind `StatusConfiguration` that `Exchange` returns says that
  nothing was sent: the request fails with that kind, its `NothingWasSent` is
  true, and the transport stays for the next one. From 1.5.0 on.
- `Close`, if the transport has it, is called once: when an exchange fails,
  runs out of time or is abandoned, before its request is answered, or when the pool is
  closed. It runs on the pool's thread, or in the pool's `Close`: it must not
  wait for long.
- The pool cannot open the transport again: after a failure every request
  fails with `StatusConnection` without sending anything. Make a new pool
  over a new transport.

The `AsyncPool` exists only when the native library was built with its
asynchronous pool (the default) and the package without the tag
`kmipkit_no_async` ([build tags](install.md#the-build-tags)). The
background, and how it compares with the other languages, is in
[connections.md](../connections.md#from-asynchronous-code).

## Which goroutine runs your functions

The library calls Go in four places: `Options.Trace`,
`Options.RequestHook`, a `Transport`'s `Exchange`, and the functions of a
`Handler`.

| Function | Runs on |
|---|---|
| `Options.Trace` of a `Client`, a `Pool`'s clients | the goroutine that made the call, inside it |
| `Options.Trace` of an `AsyncPool` | the pool's thread (a C thread Go adopts for the call) |
| `Options.RequestHook` of a `Client`, a `Pool`'s clients | the goroutine that made the call, inside it, before the request is sent |
| `Options.RequestHook` of an `AsyncPool` | the pool's thread; in `ValidateRequest` and `PreviewRequest`, the goroutine that calls them |
| `Transport.Exchange` of a `Client` | the goroutine that made the call, inside it |
| `Transport.Exchange` of an `AsyncPool` | a goroutine of its own for each exchange |
| `Handler` functions | the goroutine that called `Serve` |

They may run at the same time on several goroutines when several calls do;
a function shared between them protects what it shares. While it runs,
the call that called it waits, and with it the client's turn: a trace
must not call the same client (it would wait for itself). What these
functions may and may not do, and what becomes of a panic in them, is in
[safety](safety.md#functions-the-library-calls).
