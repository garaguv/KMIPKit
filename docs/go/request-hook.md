# Checking requests before they leave

What a request hook is, what it sees and its rules are the same in every
language and are explained once in [request-hook.md](../request-hook.md);
this page is how it is written and given in Go.

> **A building block, not where policies are written.** To allow only some
> algorithms, or to say how every key is made, write a policy file for
> [`kmipkit-agility`](../agility.md) ([in Go](agility.md)): it reads the
> file and gives the client its hook, `guard.Hook()`, with no code of
> yours. Write a hook yourself for what a policy does not cover: a
> rule of your own program, or a log of what it sends.

## The function

A request hook is a `kmipkit.RequestHook`, `func(message *kmipkit.Item)
kmipkit.Verdict`. It is given the request message as an `Item`, without the
credentials of its header, and returns a `Verdict`:

| It returns | What happens |
|---|---|
| `kmipkit.Send()` | The message is sent as it is. |
| `kmipkit.Refuse(reason)` | The call fails with an `*Error` of `StatusRefused`, whose message carries `reason`; nothing is sent. |
| `kmipkit.Fill(message)` | This message is sent instead: the same one with fields added ([the rules](../request-hook.md#filling)). |
| `kmipkit.FillAndWipe(message)` | The same, and `message` is wiped once it is written: for one made for this request, which may carry a key. An item in it that the program uses elsewhere is wiped too. |

Anything else refuses the request too, with what went wrong as its reason:
a panic in the hook, the zero `Verdict` (a hook that says nothing) and
`Fill(nil)`. A request the rule could not judge is not sent.

## Refusing

This hook refuses every *Destroy*:

```go
// noDestroy refuses every Destroy: this program never destroys keys.
func noDestroy(message *kmipkit.Item) kmipkit.Verdict {
	for _, item := range message.Children(kmipkit.TagBatchItem) {
		operation, _ := item.Child(kmipkit.TagOperation).AsEnumeration()
		if kmipkit.Operation(operation) == kmipkit.OperationDestroy {
			return kmipkit.Refuse("this program never destroys keys")
		}
	}
	return kmipkit.Send()
}
```

The call fails with `StatusRefused` (`OriginLibrary`, `NothingWasSent`
true), and nothing is sent:

```go
func destroyRefused(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	// From now on, every Destroy of this client is refused before it leaves.
	if err := client.SetRequestHook(noDestroy); err != nil {
		return err
	}
	_, err := client.Destroy(ctx, kmipkit.NewDestroyRequest(key))
	if errors.Is(err, kmipkit.StatusRefused) {
		// Nothing was sent: the hook's reason is in the message.
		fmt.Println("error:", err)
	}
	return err
}
```

<!-- go-error: request-hook -->
```text
error: KMIPKit: the request was refused before it was sent: this program never destroys keys
hint: a function given to the client (`Options.RequestHook`) decided not to send it; its reason is in the message. That request did not reach the server.
```

## Filling

The `Item` the hook is given is its own, decoded for it: the hook can
change it and return it in `Fill`, or build another. This one puts the key
of every *Create* in a group, unless the program named one
(*Object Group*, which KMIP 3.0 does not have:
[a request with it fails](../request-hook.md#filling)):

```go
// withGroup puts the group in every Attributes inside item that has none.
func withGroup(item *kmipkit.Item, group string) {
	for _, child := range item.Items {
		withGroup(child, group)
	}
	if item.Tag == kmipkit.TagAttributes && item.Child(kmipkit.TagObjectGroup) == nil {
		item.Add(kmipkit.Text(kmipkit.TagObjectGroup, group))
	}
}

// grouped puts the key of every Create in the group "by-policy", if the program named none.
func grouped(message *kmipkit.Item) kmipkit.Verdict {
	for _, item := range message.Children(kmipkit.TagBatchItem) {
		operation, _ := item.Child(kmipkit.TagOperation).AsEnumeration()
		if kmipkit.Operation(operation) == kmipkit.OperationCreate {
			withGroup(item, "by-policy")
		}
	}
	return kmipkit.Fill(message)
}
```

A message that changes or takes away what the program wrote makes the
call fail with `StatusRefused` ([the rules](../request-hook.md#filling)).

## Giving it to a client

Where the client is made, in its `Options`; every client of a `Pool` made
with them, and an `AsyncPool`, asks it too:

```go
func connectPoliced(options kmipkit.Options) (*kmipkit.Client, error) {
	options.RequestHook = grouped
	return kmipkit.Connect(&options)
}
```

On a client that exists, `client.SetRequestHook(hook)` sets another from
its next request, and `client.SetRequestHook(nil)` stops asking. A client
lent by a pool gets the pool's back when it is given back.
`pool.SetRequestHook(hook)` does it on an `AsyncPool`, while requests run
([changing the pool](concurrency.md#changing-the-asynchronous-pool)): it is
how one made with `AsyncPoolOver`, without `Options`, gets a hook.

## The rules in Go

Those of [every hook](../request-hook.md#the-rules-of-a-hook), and:

- **It runs on the goroutine that makes the call**, inside it: every
  goroutine using a `Pool`, perhaps several at once, so what it shares must
  be safe for them. The client that asks it cannot be used in it: an error of
  kind `StatusInvalidArgument`. Another client can.
- **With an `AsyncPool` it runs on the pool's thread**: it must not block,
  nor wait for a `Pending` of the pool. `ValidateRequest` and
  `PreviewRequest` ask it on the goroutine that calls them, so it does not
  use the pool at all.
- **The message holds the request's values**, key material included for a
  *Register*: the bytes it was decoded from are erased when the hook
  returns, but the `Item` stays in memory until it is collected
  (`item.Wipe()` erases it before; the hook of a `Guard` does).

## A whole program

A rule for the keys the program asks the server to create: *Create* only with
AES, and in a group; *Create Key Pair* never. **It is not a rule for every
key**: *Register*, *Import*, *Derive Key*, *Re-key*, *Re-key Key Pair*, *Create
Split Key* and *Join Split Key* also make keys, and this hook lets them
through. A rule that has to be complete looks at them too. It runs against any
server, and against the
[test server](../../bindings/go/examples/README.md):

<!-- go-example: bindings/go/examples/request_hook/main.go -->
```go
// A rule for the keys the program asks the server to create, in one place:
// a function that sees each request before it leaves (Options.RequestHook).
// This one refuses a Create of any algorithm but AES, or of none, and every
// Create Key Pair, and puts the key of a Create in a group when the program
// did not name one. Register, Import, Derive Key, Re-key, Re-key Key Pair,
// Create Split Key and Join Split Key also make keys, and it lets them
// through: a rule that has to be complete looks at them too.
//
//	go run ./examples/request_hook
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

// group is the group the rule puts new keys in.
const group = "kmipkit-example-by-policy"

// withGroup puts the group in every Attributes inside item that has none.
func withGroup(item *kmipkit.Item) {
	for _, child := range item.Items {
		withGroup(child)
	}
	if item.Tag == kmipkit.TagAttributes && item.Child(kmipkit.TagObjectGroup) == nil {
		item.Add(kmipkit.Text(kmipkit.TagObjectGroup, group))
	}
}

// policy is the rule: given every request message (without the credentials
// of its header), it says to send it as it is (kmipkit.Send), to refuse it
// (kmipkit.Refuse) or to send it with fields added (kmipkit.Fill). A batch
// is one message: every request in it is looked at. The message is the
// hook's own: what it changes counts only if it is returned in Fill.
func policy(message *kmipkit.Item) kmipkit.Verdict {
	for _, item := range message.Children(kmipkit.TagBatchItem) {
		operation, _ := item.Child(kmipkit.TagOperation).AsEnumeration()
		if kmipkit.Operation(operation) == kmipkit.OperationCreateKeyPair {
			return kmipkit.Refuse("key pairs are not allowed, only AES keys")
		}
		if kmipkit.Operation(operation) != kmipkit.OperationCreate {
			continue
		}
		algorithm, ok := item.Find(kmipkit.TagCryptographicAlgorithm).AsEnumeration()
		if !ok {
			return kmipkit.Refuse("the request does not say the algorithm: only AES is allowed")
		}
		if kmipkit.CryptographicAlgorithm(algorithm) != kmipkit.CryptographicAlgorithmAES {
			// Refused, not changed: the program asked for this algorithm.
			return kmipkit.Refuse(fmt.Sprintf("%v keys are not allowed, only AES",
				kmipkit.CryptographicAlgorithm(algorithm)))
		}
		withGroup(item)
	}
	return kmipkit.Fill(message)
}

func example(ctx context.Context, client *kmipkit.Client) error {
	// 1. A key the rule lets through, filled with the group. What would be
	//    sent shows it, without sending anything.
	request, err := kmipkit.NewAESKeyRequest(256, kmipkit.KeyPurposeEncrypt)
	if err != nil {
		return err
	}
	preview, err := client.PreviewRequest(request, nil)
	if err != nil {
		return err
	}
	if strings.Contains(preview, group) {
		fmt.Printf("the request carries the group %s, which the program did not write\n", group)
	}
	created, err := client.Create(ctx, request)
	if err != nil {
		return err
	}
	key := created.UniqueIdentifier
	fmt.Printf("created %s\n", key)
	defer func() {
		common.Retire(ctx, client, key)
		fmt.Printf("destroyed %s\n", key)
	}()

	// 2. A key the rule refuses: nothing reaches the server.
	refused, err := client.CreateSymmetricKey(ctx, kmipkit.CryptographicAlgorithmTripleDES, 192, kmipkit.KeyPurposeEncrypt)
	var failure *kmipkit.Error
	switch {
	case err == nil:
		fmt.Fprintln(os.Stderr, "the rule let a Triple DES key through")
		common.Retire(ctx, client, refused.UniqueIdentifier)
	case errors.As(err, &failure) && failure.Kind == kmipkit.StatusRefused:
		fmt.Printf("refused: %s\n", failure.Message)
	default:
		return err
	}

	// 3. Without the rule, requests go as the program wrote them.
	return client.SetRequestHook(nil)
}

func main() {
	// Given where the client is made: every request of this client, and of
	// every client of a pool made with these options, passes through it.
	options := common.Options()
	options.RequestHook = policy
	client, err := kmipkit.Connect(options)
	if err == nil {
		err = example(context.Background(), client)
		client.Close()
	}
	common.Exit(err)
}
```

<!-- go-output: request_hook -->
```text
the request carries the group kmipkit-example-by-policy, which the program did not write
created fake-1
refused: KMIPKit: the request was refused before it was sent: 3DES keys are not allowed, only AES
destroyed fake-1
```
