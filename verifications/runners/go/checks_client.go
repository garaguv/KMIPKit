package main

// What the library does between the program and the server, against a real
// one: pools, cancelling, batches, what is sent again, hooks, the log and the
// errors (docs/decisions/0082, suite client). Nothing here is of KMIP: a
// failure is of the library, or says what a program meets with this server.
//
// The counterpart of verifications/runners/rust/src/checks/client.rs.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// needsKeys is what making a key, reading it and destroying it needs.
var needsKeys = []string{"Create", "Get", "Destroy"}

// noSuch is an object no server has.
var noSuch = kmipkit.TextID("kmipkit-no-such-object")

// concurrency is how many goroutines, or calls at once.
func concurrency() int { return int(numberOption("concurrency", 8, maxConcurrency, "a number")) }

func checksClient(s *session) {
	// The common case pool_shared_by_threads.
	// [client-pool/shared-by-threads]
	// More threads than connections take turns: each makes, reads and destroys its keys, and at the
	// end no connection is in use.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//     </Attributes>
	//   </RequestPayload>
	s.checkIf(areaPool, "Pool: shared by threads", "--concurrency threads over 2 connections, 3 keys each",
		"Create; Get; Destroy (each thread, 3 times)", needsKeys, poolShared)
	// The common case pool_closed_with_a_client_lent.
	// [client-pool/closed-with-a-client-lent]
	// A pool that is closed while a client of it is lent refuses to lend another, and that client
	// cannot send either.
	// No message here: nothing may be sent.
	s.check(areaPool, "Pool: closed with a client lent", "a pool of 2 connections",
		"Discover Versions, which must not be sent", poolClosedWithAClientLent)

	// The common case async_pool_with_many_at_once.
	// [client-async/many-calls-at-once]
	// Many calls at once over two connections: each has the answer to its own request.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//     </Attributes>
	//   </RequestPayload>
	s.checkIf(areaAsync, "Asynchronous pool: many calls at once", "--concurrency calls over 2 connections",
		"Create (all at once); Get (all at once); Destroy (all at once)", needsKeys, asyncManyAtOnce)
	// [client-async/one-client-kept-for-several-calls]
	// A client that is kept makes several calls in order, and its connection goes back to the pool.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//     </Attributes>
	//   </RequestPayload>
	s.checkIf(areaAsync, "Asynchronous pool: one client kept for several calls", "a key made, read and destroyed",
		"Create; Get; Destroy", needsKeys, asyncOneClient)
	// The common case async_pool_after_a_cancel. It only reads: what is
	// cancelled may have been done.
	// [client-cancel/the-pool-goes-on-after-it]
	// Of six requests at once, three are cancelled: the others have their answers, and the pool
	// still works.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="DiscoverVersions"/>
	//   <RequestPayload/>
	s.check(areaCancel, "Cancel: the pool goes on after it", "3 of 6 requests over 1 connection",
		"Discover Versions (6 at once, 3 of them cancelled); Discover Versions", cancelAndGoOn)

	// The common case batch_each_request_has_its_answer.
	// [client-batches/each-request-has-its-answer]
	// Three requests in one message: the second one fails, and its error is that of the server,
	// while the first and the third have their keys.
	// KMIP: Request Batch Item (8.3 in 2.0 and 2.1, 8.1.3 in 3.0); Batch Error Continuation Option
	// (9.6 in 2.0 and 2.1, 9.5 in 3.0).
	// It sends, in KMIP 2.1:
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <BatchErrorContinuationOption type="Enumeration" value="Continue"/>
	//       <BatchCount type="Integer" value="3"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="256"/>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Get"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
	//       <RequestPayload>
	//         <UniqueIdentifier type="TextString" value="kmipkit-no-such-object"/>
	//       </RequestPayload>
	//     </BatchItem>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="128"/>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.checkIf(areaBatches, "Batch: each request has its answer",
		"two keys of other lengths and, between them, an object that is not there",
		"Create (AES-256), Get and Create (AES-128) in a message (Batch Error Continuation Option: Continue); "+
			"Get (each key)",
		needsKeys, batchEachItsAnswer)

	// [client-retry/a-connection-that-was-closed-is-opened]
	// The other end closes the connection between two requests. The library opens another by
	// itself, and the second is answered.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.checkIf(areaRetry, "Retry: a connection that was closed is opened again",
		"closed by the other end between two requests", "Create; Get, over a new connection",
		needsKeys, retryClosedConnection)
	// [client-retry/a-get-whose-answer-was-lost-is-sent]
	// The answer to a Get is lost. The library sends it again, because reading twice changes
	// nothing.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.checkIf(areaRetry, "Retry: a Get whose answer was lost is sent again", "closed once the server has answered",
		"Create; Get (twice: the first answer is lost)", needsKeys, retryLostAnswer)
	// [client-retry/a-create-that-may-have-arrived-is-not]
	// The connection is lost when a Create is sent. The library does not send it again, because
	// there could be two keys: the error says that it may have arrived.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//   </RequestPayload>
	s.checkIf(areaRetry, "Retry: a Create that may have arrived is not sent again",
		"closed when it is sent, before the server has it",
		"Create; Create, which is lost; Get (the first key)", needsKeys, retryNotACreate)

	// The common case hook_refuses.
	// [client-hooks/refuses-a-request]
	// A function of the program refuses a Destroy: it is never sent, and the error has the reason
	// that the program gave.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//   </RequestPayload>
	s.checkIf(areaHooks, "Hook: refuses a request", "every Destroy",
		"Create; Destroy, which is refused here; Destroy", needsKeys, hookRefuses)
	// [client-hooks/fills-a-field]
	// A function of the program writes a Name in every Create that has none, and the key has it.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//   </RequestPayload>
	s.checkIf(areaHooks, "Hook: fills a field", "a Name in every Create",
		"Create, without a Name; Get Attributes (Name)",
		[]string{"Create", "Get Attributes", "Destroy"}, hookFills)
	// [client-hooks/an-event-for-each-call]
	// The program is told of each of four calls, with its operation, and which one failed.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.checkIf(areaHooks, "Telemetry: an event for each call", "4 calls, one of them refused",
		"Create; Get; Destroy; Get, which fails", needsKeys, telemetryOfEachCall)
	// [client-hooks/no-secret-in-it]
	// With everything logged, a password that is registered and read is in no line.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SecretData"/>
	//     <Attributes>
	//       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <SecretData>
	//       <SecretDataType type="Enumeration" value="Password"/>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="Raw"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(23 bytes)"/>
	//         </KeyValue>
	//       </KeyBlock>
	//     </SecretData>
	//   </RequestPayload>
	s.checkIf(areaHooks, "Log: no secret in it", "a password registered and read, with everything logged",
		"Register (Secret Data); Get; Destroy", []string{"Register", "Get", "Destroy"}, logWithoutSecrets)

	// The common case error_of_the_server.
	// [client-errors/what-the-server-refuses]
	// The error of a Get of an object that is not there says that the server refused it, with its
	// status and its reason.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Result Reason (9.18 in 2.0 and 2.1, 9.16 in
	// 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="kmipkit-no-such-object"/>
	//   </RequestPayload>
	s.checkIf(areaErrors, "Error: what the server refuses", "an object that is not there", "Get",
		[]string{"Get"}, errorOfTheServer)
	// The common case closed_says_so.
	// [client-errors/what-was-closed]
	// A client, a pool or an envelope that the program closed refuses to do more, with an error
	// that says so, and closing it again is no error. Rust has none of this: what is closed there
	// cannot be named.
	// No message here: nothing may be sent.
	s.check(areaErrors, "Error: what was closed",
		"a client, a pool, an asynchronous pool and an envelope, closed twice", "nothing", errorOfWhatWasClosed)

	// [client-calls/what-is-shown-is-what-is-sent]
	// The library shows a Create as text without sending it, and the message that is sent then is
	// that one.
	// It sends, in KMIP 2.1:
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <BatchCount type="Integer" value="1"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Create"/>
	//       <RequestPayload>
	//         <ObjectType type="Enumeration" value="SymmetricKey"/>
	//         <Attributes>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//           <CryptographicLength type="Integer" value="256"/>
	//           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//         </Attributes>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.checkIf(areaCalls, "Call: what is shown is what is sent", "a Create", "Create; Destroy", needsKeys,
		callShownIsSent)
	// [client-calls/a-message-already-encoded]
	// The library sends the bytes of a message that the program wrote, and reads the answer.
	// KMIP: Request Message (8.1 in 2.0 and 2.1, 8.1.1 in 3.0).
	// It sends, in KMIP 2.1:
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <BatchCount type="Integer" value="1"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="DiscoverVersions"/>
	//       <RequestPayload/>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(areaCalls, "Call: a message already encoded", "written by the program in TTLV", "Discover Versions",
		callAlreadyEncoded)
	// [client-calls/the-answer-as-the-server-wrote-it]
	// The library gives the payload of an answer as the items that the server wrote, without
	// reading them.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="State"/>
	//   </RequestPayload>
	s.checkIf(areaCalls, "Call: the answer as the server wrote it", "the payload of a Get Attributes",
		"Create; Get Attributes (State), which the answer has to have", []string{"Create", "Get Attributes", "Destroy"}, callRawAnswer)
	// [client-calls/an-object-retired]
	// One call takes an Active key out of use and destroys it, with the operations that the version
	// of KMIP has for it.
	// KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Deactivate (6.1.14 in 3.0);
	// Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Destroy"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.checkIf(areaCalls, "Call: an object retired", "an Active key",
		"Create; Activate; Get Attributes (State); Revoke, or Deactivate in KMIP 3.0; Destroy",
		[]string{"Create", "Activate", "Get Attributes", "Destroy"}, callRetire)

	// [client-listener/a-notify-or-a-put-of-the-server]
	// A server that is set to do it tells the program, at --listen, that a key changed. Without
	// that option the check is not run.
	// KMIP: Notify (6.2.2); Put (6.2.3).
	// No message here: the message of this check is the one of the server.
	s.checkIf(areaListener, "Listener: a Notify or a Put of the server", "at --listen, 30 seconds after a key changes",
		"Create; Activate; Revoke; Destroy, and the server sends Notify or Put",
		[]string{"--listen", "--cert", "--key", "--ca"}, listenerIsTold)

	// [client-profile/the-one-that-fits]
	// The library says which of its profiles is of this server, by the name and the version that
	// the server gives. One it has no profile for is not run.
	// No message here: the message is a Query of the Server Information.
	s.check(areaProfile, "Profile: the one that fits", "by what the server says it is",
		"Query (Query Server Information)",
		func(s *session) bool { return s.profileOfTheServer() != nil })
	// [client-profile/a-key-with-it]
	// With that profile, a key is made, read and destroyed.
	// No message here: it is sent only to a server that KMIPKit has a profile for: a Query, a
	// Create, a Get and a Destroy.
	s.checkIf(areaProfile, "Profile: a key with it", "a key made, read and destroyed",
		"Query (Query Server Information); Create; Get; Destroy", needsKeys, profileUsed)
}

// ---- Pools -------------------------------------------------------------------------

func poolShared(s *session) bool {
	pool, ok := s.newPool(2)
	if !ok {
		return false
	}
	threads := concurrency()
	// Destroyed by its goroutine, and by the check if that failed.
	var lock sync.Mutex
	var made []string
	work := func() error {
		for range 3 {
			client, err := pool.Acquire(ctx)
			if err != nil {
				return err
			}
			err = func() error {
				defer client.Close()
				created, err := client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt)
				if err != nil {
					return err
				}
				lock.Lock()
				made = append(made, created.UniqueIdentifier.Text)
				lock.Unlock()
				// The client compares: an answer of another goroutine is an
				// error.
				if _, err := client.Get(ctx, kmipkit.NewGetRequest(created.UniqueIdentifier)); err != nil {
					return err
				}
				_, err = client.Destroy(ctx, kmipkit.NewDestroyRequest(created.UniqueIdentifier))
				return err
			}()
			if err != nil {
				return err
			}
		}
		return nil
	}
	ended := make([]error, threads)
	var all sync.WaitGroup
	for index := range ended {
		all.Add(1)
		go func() {
			defer all.Done()
			ended[index] = work()
		}()
	}
	all.Wait()
	for _, id := range made {
		s.track(id)
	}
	for _, err := range ended {
		if !s.settle("a thread of the pool", err) {
			return false
		}
	}
	return s.allOther(made, threads*3) &&
		s.ensure(pool.InUse() == 0 && pool.Idle() <= 2, "%d connections in use and %d idle", pool.InUse(), pool.Idle())
}

func poolClosedWithAClientLent(s *session) bool {
	pool, ok := s.newPool(2)
	if !ok {
		return false
	}
	client, err := pool.Acquire(ctx)
	if !s.settle("connect", err) {
		return false
	}
	defer client.Close()
	if !s.settle("close the pool", pool.Close()) {
		return false
	}
	_, err = client.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{})
	if !s.saysClosed("a request of the client that was lent", err) {
		return false
	}
	_, err = pool.Acquire(ctx)
	return s.saysClosed("asking the pool for another", err)
}

func (s *session) saysClosed(what string, err error) bool {
	if err == nil {
		return s.failWrong("%s works with it closed", what)
	}
	return s.ensure(errors.Is(err, kmipkit.ErrClosed), "%s says \"%v\", and not that it is closed", what, err)
}

func (s *session) allOther(ids []string, expected int) bool {
	other := map[string]bool{}
	for _, id := range ids {
		other[id] = true
	}
	return s.ensure(len(other) == expected, "%d other keys, not %d", len(other), expected)
}

// ---- The asynchronous pool -----------------------------------------------------------

func (s *session) newAsyncPool(size int) (*kmipkit.AsyncPool, bool) {
	pool, err := kmipkit.NewAsyncPool(s.options(), size)
	if !s.settle("connect", err) {
		return nil, false
	}
	s.keep(func() { pool.Close() })
	return pool, true
}

// atRest waits for the pool to have nothing in use: a connection that was
// abandoned is closed on the thread of the pool.
func (s *session) atRest(pool *kmipkit.AsyncPool) bool {
	for range 3000 {
		if pool.InUse() == 0 {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return s.failWrong("%d connections in use, 30 seconds later", pool.InUse())
}

// newAESKey is the request of an AES key to encrypt, which only fails for a length that AES
// does not have.
func newAESKey(length int32) *kmipkit.CreateRequest {
	request, err := kmipkit.NewAESKeyRequest(length, kmipkit.KeyPurposeEncrypt)
	if err != nil {
		panic(err)
	}
	return request
}

func asyncManyAtOnce(s *session) bool {
	pool, ok := s.newAsyncPool(2)
	if !ok {
		return false
	}
	many := concurrency()
	// all starts a request for each, at once, and waits for all: the first
	// error.
	all := func(request func(index int) (kmipkit.Request, kmipkit.Response)) error {
		started := make([]*kmipkit.Pending, 0, many)
		var first error
		for index := range many {
			asked, answer := request(index)
			pending, err := pool.Go(asked, answer, nil, nil)
			if err != nil {
				first = err
				break
			}
			started = append(started, pending)
		}
		for _, pending := range started {
			if <-pending.Done; pending.Err != nil && first == nil {
				first = pending.Err
			}
		}
		return first
	}
	created := make([]kmipkit.CreateResponse, many)
	err := all(func(index int) (kmipkit.Request, kmipkit.Response) {
		return newAESKey(256), &created[index]
	})
	// Every one that was made, before the first failure ends it.
	made := make([]string, many)
	for index := range created {
		made[index] = created[index].UniqueIdentifier.Text
		s.track(made[index])
	}
	if !s.settle("Create", err) {
		return false
	}
	got := make([]kmipkit.GetResponse, many)
	if !s.settle("Get", all(func(index int) (kmipkit.Request, kmipkit.Response) {
		return kmipkit.NewGetRequest(kmipkit.TextID(made[index])), &got[index]
	})) {
		return false
	}
	for index := range got {
		if !s.ensure(got[index].UniqueIdentifier.Text == made[index], "a Get has the key that another asked for") {
			return false
		}
	}
	return s.settle("Destroy", all(func(index int) (kmipkit.Request, kmipkit.Response) {
		return kmipkit.NewDestroyRequest(kmipkit.TextID(made[index])), nil
	})) && s.atRest(pool) &&
		s.ensure(pool.Idle() <= 2, "%d idle connections", pool.Idle()) &&
		s.allOther(made, many)
}

func asyncOneClient(s *session) bool {
	pool, ok := s.newAsyncPool(2)
	if !ok {
		return false
	}
	client, err := pool.Acquire(ctx)
	if !s.settle("connect", err) {
		return false
	}
	defer client.Close()
	created, err := client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt)
	if !s.settle("Create", err) {
		return false
	}
	id := created.UniqueIdentifier
	s.track(id.Text)
	if _, err = client.Get(ctx, kmipkit.NewGetRequest(id)); !s.settle("Get", err) ||
		!s.ensure(pool.InUse() == 1 && pool.Idle() == 0, "%d connections in use and %d idle", pool.InUse(), pool.Idle()) {
		return false
	}
	_, err = client.Destroy(ctx, kmipkit.NewDestroyRequest(id))
	return s.settle("Destroy", err) && s.settle("give the client back", client.Close()) && s.atRest(pool)
}

func cancelAndGoOn(s *session) bool {
	pool, ok := s.newAsyncPool(1)
	if !ok {
		return false
	}
	var started []*kmipkit.Pending
	for range 6 {
		pending, err := pool.Go(&kmipkit.DiscoverVersionsRequest{}, nil, nil, nil)
		if !s.settle("Discover Versions", err) {
			return false
		}
		started = append(started, pending)
	}
	for index := 0; index < len(started); index += 2 {
		started[index].Cancel()
	}
	for index, pending := range started {
		<-pending.Done
		// One that was cancelled may have ended before.
		if index%2 == 0 && errors.Is(pending.Err, kmipkit.StatusCancelled) {
			continue
		}
		if !s.settle("Discover Versions", pending.Err) {
			return false
		}
	}
	_, err := pool.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{})
	return s.settle("Discover Versions after the cancelled ones", err) && s.atRest(pool)
}

// ---- Batches ---------------------------------------------------------------------------

func batchEachItsAnswer(s *session) bool {
	batch := s.newBatch()
	if batch == nil {
		return false
	}
	batch.ErrorContinuation = kmipkit.BatchErrorContinuationOptionContinue
	var made [2]kmipkit.CreateResponse
	first := s.addTo(batch, newAESKey(256), &made[0])
	none := s.addTo(batch, kmipkit.NewGetRequest(noSuch), &kmipkit.GetResponse{})
	last := s.addTo(batch, newAESKey(128), &made[1])
	results, ok := s.sendBatch("send the batch", batch)
	if !ok {
		return false
	}
	for index := range made {
		s.track(made[index].UniqueIdentifier.Text)
	}
	err := results.Err(none)
	if err == nil {
		return s.failWrong("a Get of what is not there has an object")
	}
	if failure(err).Kind != kmipkit.StatusServer {
		return s.settle("the Get between them", err)
	}
	for index, receipt := range []kmipkit.Receipt{first, last} {
		if !s.settle("Create in the batch", results.Err(receipt)) {
			return false
		}
		bits := []int{256, 128}[index]
		key, ok := s.getBytes(made[index].UniqueIdentifier.Text)
		if !ok || !s.ensure(len(key)*8 == bits, "the key of %d bits has %d", bits, len(key)*8) {
			return false
		}
	}
	return true
}

// ---- Connections that are lost -----------------------------------------------------------

// What a relay does with the next bytes.
const (
	relayPass int32 = iota
	// relayCutRequest closes the connection when the client sends, and the
	// server gets nothing.
	relayCutRequest
	// relayCutAnswer closes it when the server answers, and the client gets
	// nothing.
	relayCutAnswer
)

// relay is a relay of this program, on its own machine, between the client and
// the server: it passes the bytes as they are, and closes the connection when
// a check says. No server is asked to misbehave, and a Create is cut before
// the server has it, so that no key is left that nobody knows of.
type relay struct {
	listener net.Listener
	to       string
	next     atomic.Int32
	// connections is how many it has had.
	connections atomic.Int32

	mu   sync.Mutex
	open []net.Conn
}

func newRelay(to string) (*relay, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	r := &relay{listener: listener, to: to}
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return // It was closed.
			}
			server, err := net.Dial("tcp", to)
			if err != nil {
				client.Close()
				continue
			}
			r.connections.Add(1)
			r.mu.Lock()
			r.open = append(r.open, client, server)
			r.mu.Unlock()
			go r.pass(client, server, relayCutRequest)
			go r.pass(server, client, relayCutAnswer)
		}
	}()
	return r, nil
}

// pass passes bytes from one end to the other, until it is told to cut.
func (r *relay) pass(from, to net.Conn, cut int32) {
	defer from.Close()
	defer to.Close()
	data := make([]byte, 1<<14)
	for {
		read, err := from.Read(data)
		if err != nil || r.next.CompareAndSwap(cut, relayPass) {
			return
		}
		if _, err := to.Write(data[:read]); err != nil {
			return
		}
	}
}

// closeAll closes every connection it has now.
func (r *relay) closeAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, end := range r.open {
		end.Close()
	}
	r.open = nil
}

func (r *relay) close() {
	r.listener.Close()
	r.closeAll()
}

// throughRelay is a client through a relay, and a key made with it.
func (s *session) throughRelay() (*relay, string, bool) {
	// A connection for each request has none to lose between two.
	if option("connection") == "per-request" {
		return nil, "", s.failNotRun("needs --connection persistent")
	}
	r, err := newRelay(net.JoinHostPort(option("host"), strconv.Itoa(int(s.config.transport.port()))))
	if err != nil {
		return nil, "", s.failWrong("the relay of this program: %v", err)
	}
	s.keep(r.close)
	_, port, _ := net.SplitHostPort(r.listener.Addr().String())
	number, _ := strconv.ParseUint(port, 10, 16)
	s.reachAs(reach{address: "127.0.0.1", port: uint16(number)})
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return nil, "", false
	}
	if _, ok = s.get(id); !ok {
		return nil, "", false
	}
	if r.connections.Load() != 1 {
		return nil, "", s.failNotRun("the server closes the connection after each answer")
	}
	return r, id, true
}

func (s *session) hadConnections(r *relay, expected int32) bool {
	had := r.connections.Load()
	return s.ensure(had == expected, "the client opened %d connections, not %d", had, expected)
}

func retryClosedConnection(s *session) bool {
	r, id, ok := s.throughRelay()
	if !ok {
		return false
	}
	r.closeAll()
	_, ok = s.get(id)
	return ok && s.hadConnections(r, 2)
}

func retryLostAnswer(s *session) bool {
	r, id, ok := s.throughRelay()
	if !ok {
		return false
	}
	r.next.Store(relayCutAnswer)
	_, ok = s.get(id)
	return ok && s.hadConnections(r, 2)
}

func retryNotACreate(s *session) bool {
	r, id, ok := s.throughRelay()
	if !ok {
		return false
	}
	r.next.Store(relayCutRequest)
	// Not through the session, which would open another connection.
	made, err := s.client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt)
	if err == nil {
		s.track(made.UniqueIdentifier.Text)
		return s.failWrong("the Create was sent again")
	}
	lost := failure(err)
	if !s.ensure(lost.ConnectionFailure, "it is not told as a connection that was lost: %v", err) ||
		!s.ensure(!lost.NothingWasSent, "the error says that nothing was sent") ||
		!s.hadConnections(r, 1) {
		return false
	}
	// The client is as good as before.
	_, ok = s.get(id)
	return ok && s.hadConnections(r, 2)
}

// ---- Hooks, events and the log ---------------------------------------------------------------

// withHook runs send with a request hook on the client of the session.
func (s *session) withHook(hook kmipkit.RequestHook, send func(client *kmipkit.Client) error) (error, bool) {
	client := s.connection()
	if client == nil || !s.settle("set the hook", client.SetRequestHook(hook)) {
		return nil, false
	}
	err := send(client)
	return err, s.settle("take the hook away", client.SetRequestHook(nil))
}

func hookRefuses(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	err, ok := s.withHook(func(message *kmipkit.Item) kmipkit.Verdict {
		for _, item := range message.Children(kmipkit.TagBatchItem) {
			if childEnumeration(item, kmipkit.TagOperation) == uint32(kmipkit.OperationDestroy) {
				return kmipkit.Refuse("not on a friday")
			}
		}
		return kmipkit.Send()
	}, func(client *kmipkit.Client) error {
		_, err := client.Destroy(ctx, kmipkit.NewDestroyRequest(kmipkit.TextID(id)))
		return err
	})
	if !ok {
		return false
	}
	if err == nil {
		return s.failWrong("the Destroy was sent")
	}
	refused := failure(err)
	return s.ensure(refused.Kind == kmipkit.StatusRefused && strings.Contains(err.Error(), "not on a friday"),
		"the error is not of the hook: %v", err) &&
		s.ensure(refused.NothingWasSent, "the error does not say that nothing was sent") &&
		s.send("Destroy", kmipkit.NewDestroyRequest(kmipkit.TextID(id)), &kmipkit.DestroyResponse{})
}

func hookFills(s *session) bool {
	name := s.newName()
	given := makeName(name)
	if s.version() == kmipkit.Version30 {
		// What a hook adds is sent as it is: see nameText.
		given = kmipkit.Text(kmipkit.TagName, name)
	}
	created := &kmipkit.CreateResponse{}
	err, ok := s.withHook(func(message *kmipkit.Item) kmipkit.Verdict {
		for _, item := range message.Children(kmipkit.TagBatchItem) {
			if childEnumeration(item, kmipkit.TagOperation) != uint32(kmipkit.OperationCreate) {
				continue
			}
			attributes := item.Child(kmipkit.TagRequestPayload).Child(kmipkit.TagAttributes)
			if attributes == nil {
				return kmipkit.Refuse("a Create that cannot be read")
			}
			attributes.Add(given)
		}
		return kmipkit.Fill(message)
	}, func(client *kmipkit.Client) (err error) {
		created, err = client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt)
		return err
	})
	if created != nil {
		s.track(created.UniqueIdentifier.Text)
	}
	if !ok || !s.settle("Create", err) {
		return false
	}
	has, ok := s.attribute(created.UniqueIdentifier.Text, kmipkit.TagName)
	if !ok {
		return false
	}
	value := ""
	if has != nil {
		value, _ = nameText(has)
	}
	return s.ensure(value == name, "the key has the name %s, and not the one of the hook", maybeLine(has))
}

// traced is a client of its own, closed when the check ends, whose events of
// this kind go to seen.
func (s *session) traced(kind kmipkit.EventKind, seen func(kmipkit.Event)) (*kmipkit.Client, bool) {
	options := s.options()
	connected := false
	options.Trace = func(event kmipkit.Event) {
		// Those of the connection itself are not of the program.
		if connected && event.Kind == kind {
			seen(event)
		}
	}
	client, err := kmipkit.Connect(options)
	if !s.settle("connect", err) {
		return nil, false
	}
	s.keep(func() { client.Close() })
	connected = true
	return client, true
}

func telemetryOfEachCall(s *session) bool {
	var events []string
	client, ok := s.traced(kmipkit.EventCall, func(event kmipkit.Event) {
		events = append(events, fmt.Sprintf("%s %t", event.Operation, event.ErrorKind == 0))
	})
	if !ok || !s.keyWith(client) {
		return false
	}
	_, err := client.Get(ctx, kmipkit.NewGetRequest(noSuch))
	return s.ensure(err != nil, "a Get of what is not there works") &&
		s.ensure(slices.Equal(events, []string{"Create true", "Get true", "Destroy true", "Get false"}),
			"the events are %q", events)
}

// keyWith makes a key with a client that is not the one of the session, reads
// it and destroys it.
func (s *session) keyWith(client *kmipkit.Client) bool {
	created, err := client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt)
	if !s.settle("Create", err) {
		return false
	}
	s.track(created.UniqueIdentifier.Text)
	if _, err = client.Get(ctx, kmipkit.NewGetRequest(created.UniqueIdentifier)); !s.settle("Get", err) {
		return false
	}
	_, err = client.Destroy(ctx, kmipkit.NewDestroyRequest(created.UniqueIdentifier))
	return s.settle("Destroy", err)
}

// logLines keeps the lines of the library's log, as a slog.Handler.
type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) Enabled(context.Context, slog.Level) bool { return true }
func (l *logLines) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *logLines) WithGroup(string) slog.Handler            { return l }

func (l *logLines) Handle(_ context.Context, line slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, line.Message)
	return nil
}

// A made-up password: the check looks for it in what is logged. SonarCloud S2068.
const loggedPassword = "kmipkit-hunter2-hunter2" // NOSONAR

func logWithoutSecrets(s *session) bool {
	if os.Getenv("KMIPKIT_LOG") != "" {
		return s.failNotRun("the log of this run goes where KMIPKIT_LOG says")
	}
	log := &logLines{}
	kmipkit.EnableLogging(kmipkit.LevelTrace, slog.New(log))
	done := passwordRegisteredAndRead(s)
	kmipkit.DisableLogging() // No line is on its way when it returns.
	if !done || !s.ensure(len(log.lines) > 0, "the library logged nothing") {
		return false
	}
	hexadecimal := hex.EncodeToString([]byte(loggedPassword))
	shown := slices.ContainsFunc(log.lines, func(line string) bool {
		return strings.Contains(line, loggedPassword) || strings.Contains(strings.ToLower(line), hexadecimal)
	})
	// Not which: the report must not show it either.
	return s.ensure(!shown, "a line of the log has the password")
}

func passwordRegisteredAndRead(s *session) bool {
	id, ok := s.register(objPasswordObject(kmipkit.KeyFormatTypeRaw, []byte(loggedPassword)),
		kmipkit.NewAttributes().Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
			kmipkit.CryptographicUsageMaskDeriveKey)))
	if !ok {
		return false
	}
	read, ok := s.bytesOf(id, kmipkit.ObjectTypeSecretData)
	return ok && s.ensure(string(read) == loggedPassword, "the password read is not the one registered") &&
		s.send("Destroy", kmipkit.NewDestroyRequest(kmipkit.TextID(id)), &kmipkit.DestroyResponse{})
}

// ---- Errors --------------------------------------------------------------------------------------

func errorOfTheServer(s *session) bool {
	client := s.connection()
	if client == nil {
		return false
	}
	_, err := client.Get(ctx, kmipkit.NewGetRequest(noSuch))
	if err == nil {
		return s.failWrong("a Get of what is not there works")
	}
	failed := failure(err)
	if !s.ensure(!failed.NothingWasSent, "the error says that nothing was sent") {
		return false
	}
	if failed.Kind != kmipkit.StatusServer {
		return s.settle("Get", err)
	}
	if !s.ensure(failed.ResultStatus == kmipkit.ResultStatusOperationFailed, "the Result Status is %s",
		enumName(kmipkit.TagResultStatus, uint32(failed.ResultStatus))) ||
		!s.ensure(failed.ResultReason != 0, "the error has no Result Reason") {
		return false
	}
	// KMIP lets a server leave it out.
	if failed.ResultMessage == "" {
		s.note("the server gives no Result Message")
	}
	return true
}

func errorOfWhatWasClosed(s *session) bool {
	client, err := kmipkit.Connect(s.options())
	if !s.settle("connect", err) {
		return false
	}
	pool, ok := s.newPool(1)
	if !ok {
		return false
	}
	async, ok := s.newAsyncPool(1)
	if !ok {
		return false
	}
	envelope, ok := s.envelopeOf("a-key")
	if !ok {
		return false
	}
	for range 2 {
		for _, one := range []interface{ Close() error }{client, pool, async, envelope} {
			if !s.settle(fmt.Sprintf("close a %T", one), one.Close()) {
				return false
			}
		}
	}
	ask := &kmipkit.DiscoverVersionsRequest{}
	_, ofClient := client.DiscoverVersions(ctx, ask)
	_, ofPool := pool.Acquire(ctx)
	_, ofAsync := async.DiscoverVersions(ctx, ask)
	return s.saysClosed("a request of a client", ofClient) &&
		s.saysClosed("asking a pool for a client", ofPool) &&
		s.saysClosed("a request of an asynchronous pool", ofAsync) &&
		s.saysClosed("a setting of an envelope", envelope.Accept(kmipkit.TextID("another")))
}

// ---- Calls written by the program -------------------------------------------------------------------

func callShownIsSent(s *session) bool {
	var sent []string
	client, ok := s.traced(kmipkit.EventRequest, func(event kmipkit.Event) { sent = append(sent, event.Message) })
	if !ok {
		return false
	}
	request := newAESKey(256)
	if !s.settle("validate the request", client.ValidateRequest(request, nil)) {
		return false
	}
	shown, err := client.PreviewRequest(request, nil)
	if !s.settle("show the request", err) || !s.ensure(len(sent) == 0, "showing it sent it") {
		return false
	}
	created, err := client.Create(ctx, request)
	if !s.settle("Create", err) {
		return false
	}
	s.track(created.UniqueIdentifier.Text)
	return s.ensure(slices.Equal(sent, []string{shown}), "what was shown is not what was sent: %s / %q", shown, sent)
}

func callAlreadyEncoded(s *session) bool {
	client := s.connection()
	if client == nil {
		return false
	}
	var major, minor int32
	if _, err := fmt.Sscanf(s.version().String(), "%d.%d", &major, &minor); err != nil {
		return s.failWrong("the message of this check: %v", err)
	}
	header := kmipkit.Structure(kmipkit.TagRequestHeader,
		kmipkit.Structure(kmipkit.TagProtocolVersion,
			kmipkit.Integer(kmipkit.TagProtocolVersionMajor, major),
			kmipkit.Integer(kmipkit.TagProtocolVersionMinor, minor)))
	if kmipkit.TagBatchCount.InVersion(s.version()) {
		header.Add(kmipkit.Integer(kmipkit.TagBatchCount, 1))
	}
	message, err := kmipkit.Encode(kmipkit.Structure(kmipkit.TagRequestMessage, header,
		kmipkit.Structure(kmipkit.TagBatchItem,
			kmipkit.Enumeration(kmipkit.TagOperation, kmipkit.OperationDiscoverVersions),
			kmipkit.Structure(kmipkit.TagRequestPayload))), kmipkit.EncodingTTLV)
	if err != nil {
		return s.failWrong("the message of this check: %v", err)
	}
	sent, err := client.Exchange(ctx, message, nil)
	if !s.settle("send the message", err) {
		return false
	}
	answer, err := kmipkit.Decode(kmipkit.EncodingTTLV, sent)
	if err != nil {
		return s.failWrong("the message of this check: %v", err)
	}
	items := answer.Children(kmipkit.TagBatchItem)
	return s.ensure(len(items) == 1 && items[0].Child(kmipkit.TagResultStatus) != nil &&
		childEnumeration(items[0], kmipkit.TagResultStatus) == uint32(kmipkit.ResultStatusSuccess),
		"the answer is not one Success: %s", itemsLine(items))
}

func callRawAnswer(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	client := s.connection()
	if client == nil {
		return false
	}
	payload, err := client.SendRaw(ctx, &kmipkit.GetAttributesRequest{
		UniqueIdentifier:    kmipkit.TextID(id),
		AttributeReferences: []*kmipkit.Item{makeReference(kmipkit.TagState)},
	}, nil)
	return s.settle("Get Attributes", err) &&
		s.ensure(payload.Child(kmipkit.TagUniqueIdentifier) != nil, "the payload has no Unique Identifier") &&
		s.ensure(payload.Child(kmipkit.TagAttributes).Child(kmipkit.TagState) != nil, "the payload has no State")
}

func callRetire(s *session) bool {
	id, ok := s.activeAES(256, cipherUsage)
	if !ok {
		return false
	}
	client := s.connection()
	if client == nil {
		return false
	}
	reason, err := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}.ToItem()
	if !s.settle("write the reason", err) {
		return false
	}
	_, err = client.Retire(ctx, kmipkit.TextID(id), reason)
	if !s.settle("retire the key", err) {
		return false
	}
	// Gone, or known only as destroyed.
	state, ok := s.state(id)
	if !ok {
		if !s.wasGone() {
			return false
		}
		s.forgive()
		return true
	}
	return s.ensure(state == kmipkit.StateDestroyed || state == kmipkit.StateDestroyedCompromised,
		"the key that was retired is %s", enumName(kmipkit.TagState, uint32(state)))
}

// ---- What the server sends ----------------------------------------------------------------------------

// listenFor is how long the server has to send something.
const listenFor = 30 * time.Second

func listenerIsTold(s *session) bool {
	listener, err := kmipkit.Listen(&kmipkit.ListenerOptions{
		Address:         option("listen"),
		CertificateFile: option("cert"),
		KeyFile:         option("key"),
		CAFile:          option("ca"),
		AcceptTimeout:   time.Second,
		// A server may keep its connection open after what it said.
		Timeout: 5 * time.Second,
	})
	if err != nil {
		return s.failWrong("the listener of this program: %v", err)
	}
	defer listener.Close()
	id, ok := s.activeAES(256, cipherUsage)
	if !ok {
		return false
	}
	if !s.revoke(id, kmipkit.RevocationReasonCodeCessationOfOperation) {
		s.forgive()
	}
	if !s.send("Destroy", kmipkit.NewDestroyRequest(kmipkit.TextID(id)), &kmipkit.DestroyResponse{}) {
		return false
	}
	var heard []string
	handler := &kmipkit.Handler{
		OnPut: func(put *kmipkit.PutRequest) *kmipkit.Refusal {
			heard = append(heard, "Put of "+put.UniqueIdentifier.Text)
			return nil
		},
		OnNotify: func(notification *kmipkit.NotifyRequest) *kmipkit.Refusal {
			heard = append(heard, "Notify of "+notification.UniqueIdentifier.Text)
			return nil
		},
	}
	last := ""
	for until := time.Now().Add(listenFor); len(heard) == 0 && time.Now().Before(until); {
		connection, err := listener.Accept()
		if err != nil {
			if failure(err).Kind != kmipkit.StatusTimeout {
				last = fmt.Sprintf("the last connection failed: %v", err)
			}
			continue
		}
		if _, err := connection.Serve(handler); err != nil {
			last = fmt.Sprintf("the last connection ended so: %v", err)
		}
		connection.Close()
	}
	for _, one := range heard {
		s.note("%s", one)
	}
	if len(heard) > 0 {
		return true
	}
	nothing := fmt.Sprintf("the server sent nothing in %d seconds", int(listenFor.Seconds()))
	// KMIP does not say when a server tells: one that was silent did nothing
	// wrong. One that came and could not be served did.
	if last != "" {
		return s.failWrong("%s; %s", nothing, last)
	}
	return s.failNotRun(nothing)
}

// ---- The profile of the server ---------------------------------------------------------------------------

// profileOfTheServer is the profile there is for this server, or nil, and why
// the check is not run.
func (s *session) profileOfTheServer() *kmipkit.Profile {
	client := s.connection()
	if client == nil {
		return nil
	}
	detected, err := client.DetectProfile()
	if !s.settle("Query", err) {
		return nil
	}
	s.note("%s", detected)
	profile := detected.Profile()
	switch {
	case profile != nil:
	case detected.Product != "":
		s.failNotRun("KMIPKit has no profile for that version of this server")
	default:
		s.failNotRun("KMIPKit has no profile of its own for this server")
	}
	return profile
}

func profileUsed(s *session) bool {
	profile := s.profileOfTheServer()
	if profile == nil {
		return false
	}
	options := s.options()
	options.Profile = profile
	client, err := kmipkit.Connect(options)
	if !s.settle("connect with the profile", err) {
		return false
	}
	defer client.Close()
	return s.keyWith(client)
}
