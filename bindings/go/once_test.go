package kmipkit_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// A batch sends its requests as they were added, once, and its receipts are of
// no other batch.
func TestABatchIsSentOnce(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, s.options())
	id := createKey(t, client, "go-batch-once")
	defer func() { destroy(t, s.connect(t, s.options()), id) }()

	batch, other := client.NewBatch(), client.NewBatch()
	list := kmipkit.NewAttributes().AddName("go-batch-once", kmipkit.NameTypeUninterpretedTextString)
	locate := &kmipkit.LocateRequest{Attributes: list}
	get := &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)}
	var located kmipkit.LocateResponse
	var got kmipkit.GetResponse
	first, second := added(batch.Add(locate, &located)), added(batch.Add(get, &got))
	list.AddName("another", kmipkit.NameTypeUninterpretedTextString)
	get.UniqueIdentifier = kmipkit.TextID("no-such-object")

	foreign := added(other.Add(get, nil))
	refused := func(err error, kind kmipkit.Status, what string) {
		t.Helper()
		var failure *kmipkit.Error
		expect(t, errors.As(err, &failure) && failure.Kind == kind && failure.NothingWasSent, what)
	}
	refused(batch.Ephemeral(foreign), kmipkit.StatusInvalidArgument, "a receipt of another batch")
	refused(batch.Extensions(foreign, nil), kmipkit.StatusInvalidArgument, "a receipt of another batch")
	refused(batch.Ephemeral(0), kmipkit.StatusInvalidArgument, "a plain place")

	// What KMIP 2.1 does not have is refused, and the batch keeps the others.
	_, err := batch.Add(&kmipkit.DeactivateRequest{UniqueIdentifier: kmipkit.TextID(id)}, nil)
	refused(err, kmipkit.StatusInvalidRequest, "of KMIP 3.0")
	expect(t, batch.Len() == 2, "the others")

	// Refused before it was sent: it stays as it was.
	verdict := kmipkit.Refuse("not now")
	anyOrder := false
	expect(t, client.SetRequestHook(func(message *kmipkit.Item) kmipkit.Verdict {
		anyOrder = message.Find(kmipkit.TagBatchOrderOption) != nil
		return verdict
	}) == nil, "a hook")
	batch.AnyOrder = true
	_, err = client.SendBatch(ctx, batch)
	refused(err, kmipkit.StatusRefused, "refused by the hook")
	expect(t, anyOrder, "in any order")
	batch.AnyOrder, verdict = false, kmipkit.Send()
	_, err = s.connect(t, s.options()).SendBatch(ctx, batch)
	refused(err, kmipkit.StatusInvalidArgument, "of another client")

	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	expect(t, !anyOrder, "and no longer")
	expect(t, results.Err(first) == nil && len(located.UniqueIdentifiers) == 1, "the list as it was")
	expect(t, results.Err(second) == nil && got.UniqueIdentifier.Text == id, "the request as it was")
	refused(results.Err(foreign), kmipkit.StatusInvalidArgument, "a receipt of another batch")
	refused(results.Err(0), kmipkit.StatusInvalidArgument, "a plain place")

	_, err = client.SendBatch(ctx, batch)
	refused(err, kmipkit.StatusInvalidRequest, "sent twice")
	_, err = batch.Add(get, nil)
	refused(err, kmipkit.StatusInvalidRequest, "added to after it was sent")

	// Of nobody, and of a client that is closed.
	_, err = (&kmipkit.Batch{}).Add(get, nil)
	refused(err, kmipkit.StatusInvalidArgument, "a batch of nobody")
	left := client.NewBatch()
	added(left.Add(get, nil))
	client.Close()
	_, err = client.SendBatch(ctx, left)
	expect(t, errors.Is(err, kmipkit.ErrClosed), "a closed client")
	_, err = client.NewBatch().Add(get, nil)
	expect(t, errors.Is(err, kmipkit.ErrClosed), "a batch of a closed client")
}

func TestAPoolChecksARequestWithoutAConnection(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.PoolWait = 10 * time.Millisecond
	pool, err := kmipkit.NewPool(options, 1)
	if err != nil {
		t.Fatal(err)
	}
	client, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ask := &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("a-key")}
	// The only connection is taken, and nobody waits for it.
	expect(t, pool.ValidateRequest(ask, nil) == nil, "validate")
	text, err := pool.PreviewRequest(ask, nil)
	expect(t, err == nil, "preview")
	contains(t, text, "a-key")
	over, end := context.WithCancel(context.Background())
	end()
	expect(t, errors.Is(pool.WithContext(over).ValidateRequest(ask, nil), context.Canceled), "a view that ended")
	var failure *kmipkit.Error
	err = pool.ValidateRequest(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.NameID("a-key")}, nil)
	expect(t, errors.As(err, &failure) && failure.NotInVersion, "not in the version the pool agreed on")
	client.Close()
	pool.Close()
	expect(t, errors.Is(pool.ValidateRequest(ask, nil), kmipkit.ErrClosed), "a closed pool")
}

func TestAClosedPoolClosesTheClientsLent(t *testing.T) {
	s := needServer(t)
	pool, err := kmipkit.NewPool(s.options(), 2)
	if err != nil {
		t.Fatal(err)
	}
	client, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, pool.Close() == nil && pool.Closed() && client.Closed(), "close")
	_, err = client.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{})
	expect(t, errors.Is(err, kmipkit.ErrClosed), "a client lent")
	expect(t, pool.Close() == nil, "twice")
}

func TestNoWaitDoesNotWait(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.PoolWait = kmipkit.NoWait
	pool, err := kmipkit.NewPool(options, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	client, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, err = pool.Acquire(ctx)
	expect(t, errors.Is(err, kmipkit.StatusPoolTimeout) && time.Since(started) < time.Second, "taken")
	client.Close()
	client, err = pool.Acquire(ctx)
	expect(t, err == nil && client.Close() == nil, "free")
}

func TestOneVersionInTheListIsAskedFor(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.Versions = []kmipkit.Version{kmipkit.Version21}
	client, err := kmipkit.Connect(options)
	expect(t, err == nil && client.Close() == nil, fmt.Sprint("one in the list: ", err))
	expect(t, client.Version() == kmipkit.Version21, "the version, also after closing")
	// The echo server refuses Discover Versions.
	options = echoOptions(s, kmipkit.EncodingJSON)
	options.Version, options.Versions = 0, []kmipkit.Version{kmipkit.Version21}
	_, err = kmipkit.Connect(options)
	expect(t, err != nil, "it was not asked")
	options.Version, options.Versions = kmipkit.Version21, []kmipkit.Version{kmipkit.Version20}
	client, err = kmipkit.Connect(options)
	expect(t, err == nil && client.Close() == nil, fmt.Sprint("the version: ", err))
}

func TestARetryWithoutAttemptsIsRefused(t *testing.T) {
	options := needServer(t).options()
	options.Retry = &kmipkit.Retry{Delay: time.Second}
	_, err := kmipkit.Connect(options)
	expect(t, kindOf(err) == kmipkit.StatusInvalidArgument, "refused")
	options.Retry = &kmipkit.Retry{}
	client, err := kmipkit.Connect(options)
	expect(t, err == nil && client.Close() == nil, "never")
}

func TestAListenerSaysItsAddressAfterClosing(t *testing.T) {
	listener, err := kmipkit.Listen(listening(needServer(t), 0))
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Port()
	listener.Close()
	expect(t, port != 0 && listener.Port() == port && strings.HasSuffix(listener.Address(), fmt.Sprint(":", port)), "after closing")
}

func TestCommonStructureWithAZero(t *testing.T) {
	block := kmipkit.KeyBlock{KeyFormatType: kmipkit.KeyFormatTypeRaw, KeyMaterial: []byte{1}}
	expect(t, block.Item().Find(kmipkit.TagCryptographicLength) == nil, "absent")
	block.CryptographicLength = new(int32)
	item := block.Item()
	length := item.Find(kmipkit.TagCryptographicLength)
	expect(t, length != nil && length.Number == 0, "zero")
	var read kmipkit.KeyBlock
	expect(t, read.FromItem(item) == nil && read.CryptographicLength != nil && *read.CryptographicLength == 0, "read back")

	domain := kmipkit.CryptographicDomainParameters{QLength: new(int32)}
	item = domain.Item()
	length = item.Find(kmipkit.TagQlength)
	expect(t, length != nil && length.Number == 0, "zero")
	var back kmipkit.CryptographicDomainParameters
	expect(t, back.FromItem(item) == nil && back.QLength != nil && *back.QLength == 0, "read back")
	none := kmipkit.CryptographicDomainParameters{RecommendedCurve: kmipkit.RecommendedCurveP256}
	expect(t, none.Item().Find(kmipkit.TagQlength) == nil, "absent")
}
