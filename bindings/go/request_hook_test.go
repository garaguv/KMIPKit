package kmipkit_test

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// operationsOf are the operations of the batch items of a request message.
func operationsOf(message *kmipkit.Item) []uint32 {
	var found []uint32
	for _, item := range message.Children(kmipkit.TagBatchItem) {
		operation, _ := item.Child(kmipkit.TagOperation).AsEnumeration()
		found = append(found, operation)
	}
	return found
}

func noDestroy(message *kmipkit.Item) kmipkit.Verdict {
	for _, operation := range operationsOf(message) {
		if operation == uint32(kmipkit.OperationDestroy) {
			return kmipkit.Refuse("this program never destroys keys")
		}
	}
	return kmipkit.Send()
}

// withGroup adds an Object Group to every Attributes inside item.
func withGroup(item *kmipkit.Item) {
	for _, child := range item.Items {
		withGroup(child)
	}
	if item.Tag == kmipkit.TagAttributes {
		item.Add(kmipkit.Text(kmipkit.TagObjectGroup, "by-policy"))
	}
}

func refusedError(t *testing.T, err error) *kmipkit.Error {
	t.Helper()
	var failure *kmipkit.Error
	if !errors.As(err, &failure) || failure.Kind != kmipkit.StatusRefused {
		t.Fatalf("not refused: %v", err)
	}
	return failure
}

func TestTheHookSeesEachRequestWithoutCredentials(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.Username = "ana"
	options.Password = "secret"
	var seen []*kmipkit.Item
	options.RequestHook = func(message *kmipkit.Item) kmipkit.Verdict {
		seen = append(seen, message)
		return kmipkit.Send()
	}
	client := s.connect(t, options)
	id := createKey(t, client, "go-hook-sees")
	destroy(t, client, id)
	expect(t, len(seen) == 2, "two requests")
	expect(t, operationsOf(seen[0])[0] == uint32(kmipkit.OperationCreate), "create")
	expect(t, operationsOf(seen[1])[0] == uint32(kmipkit.OperationDestroy), "destroy")
	for _, message := range seen {
		expect(t, message.Child(kmipkit.TagRequestHeader).Find(kmipkit.TagCredential) == nil, "no credential")
	}
}

func TestARefusedRequestFailsAndIsNotSent(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.RequestHook = noDestroy
	client := s.connect(t, options)
	id := createKey(t, client, "go-hook-refused")
	_, err := client.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.TextID(id)})
	failure := refusedError(t, err)
	expect(t, errors.Is(err, kmipkit.StatusRefused) && errors.Is(err, kmipkit.ErrLibrary), "errors.Is")
	expect(t, failure.NothingWasSent && failure.Origin() == kmipkit.OriginLibrary, "nothing was sent")
	expect(t, failure.Message == "KMIPKit: the request was refused before it was sent: this program never destroys keys",
		failure.Message)
	expect(t, strings.Contains(failure.Hint, "Options.RequestHook"), failure.Hint)
	// Not sent: the key is still there.
	_, err = client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)})
	expect(t, err == nil, "still there")
	expect(t, client.SetRequestHook(nil) == nil, "clear")
	destroy(t, client, id)
}

func TestAFilledRequestIsSentAndPreviewedWithWhatWasAdded(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.RequestHook = func(message *kmipkit.Item) kmipkit.Verdict {
		withGroup(message)
		return kmipkit.Fill(message)
	}
	client := s.connect(t, options)
	preview, err := client.PreviewRequest(aesKey("go-hook-filled"), nil)
	expect(t, err == nil && strings.Contains(preview, "by-policy"), "the preview shows the group")
	id := createKey(t, client, "go-hook-filled")
	expect(t, client.SetRequestHook(nil) == nil, "clear")
	preview, err = client.PreviewRequest(aesKey("go-hook-filled"), nil)
	expect(t, err == nil && !strings.Contains(preview, "by-policy"), "without the hook")
	destroy(t, client, id)
}

func TestAHookThatChangesWhatWasWrittenOrPanicsRefuses(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, s.options())
	shorter := func(message *kmipkit.Item) kmipkit.Verdict {
		message.Find(kmipkit.TagCryptographicLength).Number = 128
		return kmipkit.Fill(message)
	}
	notAMessage := func(message *kmipkit.Item) kmipkit.Verdict {
		message.Items = message.Items[:1]
		return kmipkit.Fill(message)
	}
	panics := func(*kmipkit.Item) kmipkit.Verdict { panic("the policy is not loaded") }
	saysNothing := func(*kmipkit.Item) kmipkit.Verdict { return kmipkit.Verdict{} }
	fillsNil := func(*kmipkit.Item) kmipkit.Verdict { return kmipkit.Fill(nil) }
	emptyReason := func(*kmipkit.Item) kmipkit.Verdict { return kmipkit.Refuse("") }
	for _, c := range []struct {
		hook kmipkit.RequestHook
		says string
	}{
		{shorter, "changes what the program wrote"},
		{notAMessage, "not a KMIP request message"},
		{panics, "the policy is not loaded"},
		{saysNothing, "returned no Verdict"},
		{fillsNil, "no message to fill"},
		{emptyReason, "refused before it was sent"},
	} {
		expect(t, client.SetRequestHook(c.hook) == nil, "set")
		_, err := client.Create(ctx, aesKey("go-hook-wrong"))
		failure := refusedError(t, err)
		expect(t, strings.Contains(failure.Message, c.says), failure.Message)
	}
}

func TestEveryClientOfAPoolAsksTheHook(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.RequestHook = noDestroy
	pool, err := kmipkit.NewPool(options, 2)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()
	var group sync.WaitGroup
	for number := range 4 {
		group.Add(1)
		go func() {
			defer group.Done()
			client, err := pool.Acquire(ctx)
			if err != nil {
				t.Errorf("acquire: %v", err)
				return
			}
			defer client.Close()
			created, err := client.Create(ctx, aesKey(fmt.Sprint("go-hook-pool-", number)))
			if err != nil {
				t.Errorf("create: %v", err)
				return
			}
			id := created.UniqueIdentifier
			_, err = client.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: id})
			if !errors.Is(err, kmipkit.StatusRefused) {
				t.Errorf("not refused: %v", err)
			}
			// Until the client is given back to the pool.
			if err := client.SetRequestHook(nil); err != nil {
				t.Errorf("clear: %v", err)
			}
			if _, err := client.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: id}); err != nil {
				t.Errorf("destroy: %v", err)
			}
		}()
	}
	group.Wait()
}

// The message a hook made for one request may carry a key; one it keeps
// for others stays as it is.
func TestAMessageToWipeIsWipedOnceWritten(t *testing.T) {
	for _, wipes := range []bool{false, true} {
		transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
		client, err := kmipkit.ClientOver(transport, kmipkit.Version21)
		expect(t, err == nil, "over")
		defer client.Close()
		var given *kmipkit.Item
		expect(t, client.SetRequestHook(func(message *kmipkit.Item) kmipkit.Verdict {
			given = message
			withGroup(message)
			if wipes {
				return kmipkit.FillAndWipe(message)
			}
			return kmipkit.Fill(message)
		}) == nil, "set")
		_, _ = client.Create(ctx, aesKey("go-hook-wiped"))
		expect(t, strings.Contains(string(transport.last), "by-policy"), "sent as filled")
		bytes, err := kmipkit.Encode(given, kmipkit.EncodingTTLV)
		expect(t, err == nil, "the item is still one")
		expect(t, strings.Contains(string(bytes), "go-hook-wiped") != wipes, fmt.Sprint("wipes: ", wipes))
	}
}

// inTime runs f, which must not wait for ever.
func inTime(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("it waits for itself")
	}
}

// A function a client calls cannot use that client: an error, not a wait
// for ever. It can use another.
func TestAFunctionOfAClientThatUsesItIsAnError(t *testing.T) {
	over := func() *kmipkit.Client {
		client, err := kmipkit.ClientOver(&loopBack{handler: &kmipkit.Handler{}}, kmipkit.Version21)
		expect(t, err == nil, "over")
		return client
	}
	client, other := over(), over()
	defer client.Close()
	defer other.Close()
	var used, closed, another error
	uses := func() {
		_, used = client.Query(ctx, serverQuery)
		closed = client.Close()
		_, another = other.Query(ctx, serverQuery)
	}
	inTime(t, func() {
		expect(t, client.SetRequestHook(func(*kmipkit.Item) kmipkit.Verdict {
			uses()
			return kmipkit.Send()
		}) == nil, "set the hook")
		_, err := client.Query(ctx, serverQuery)
		expect(t, err == nil && another == nil, fmt.Sprint("the hook: ", err, another))
	})
	expect(t, errors.Is(used, kmipkit.StatusInvalidArgument) && errors.Is(closed, kmipkit.StatusInvalidArgument),
		fmt.Sprint("the hook: ", used, closed))
	used, closed = nil, nil
	inTime(t, func() {
		expect(t, client.SetRequestHook(nil) == nil, "no hook")
		expect(t, client.SetTrace(func(kmipkit.Event) { uses() }) == nil, "set the trace")
		_, err := client.Query(ctx, serverQuery)
		expect(t, err == nil && another == nil, fmt.Sprint("the trace: ", err, another))
	})
	expect(t, errors.Is(used, kmipkit.StatusInvalidArgument) && errors.Is(closed, kmipkit.StatusInvalidArgument),
		fmt.Sprint("the trace: ", used, closed))
	// Another goroutine only waits its turn.
	inTime(t, func() {
		expect(t, client.SetTrace(nil) == nil, "no trace")
		var group sync.WaitGroup
		for range 8 {
			group.Add(1)
			go func() {
				defer group.Done()
				_, err := client.Query(ctx, serverQuery)
				expect(t, err == nil, "its turn")
			}()
		}
		group.Wait()
	})
}
