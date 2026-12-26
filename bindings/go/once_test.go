package kmipkit_test

import (
	"errors"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// A batch of NewBatchOnce sends its requests as they were added, once, and its
// receipts are of no other batch.
func TestABatchOnce(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, s.options())
	id := createKey(t, client, "go-batch-once")
	defer destroy(t, client, id)

	batch, other := kmipkit.NewBatchOnce(), kmipkit.NewBatchOnce()
	list := kmipkit.NewAttributes().AddName("go-batch-once", kmipkit.NameTypeUninterpretedTextString)
	locate := &kmipkit.LocateRequest{Attributes: list}
	get := &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)}
	var located kmipkit.LocateResponse
	var got kmipkit.GetResponse
	first, second := batch.Add(locate, &located), batch.Add(get, &got)
	list.AddName("another", kmipkit.NameTypeUninterpretedTextString)
	get.UniqueIdentifier = kmipkit.TextID("no-such-object")

	foreign := other.Add(get, nil)
	refused := func(err error, what string) {
		t.Helper()
		var failure *kmipkit.Error
		expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusInvalidArgument && failure.NothingWasSent, what)
	}
	refused(batch.Ephemeral(foreign), "a receipt of another batch")
	refused(batch.Extensions(foreign, nil), "a receipt of another batch")
	refused(batch.Ephemeral(0), "a receipt of a batch of NewBatch")
	refused(kmipkit.NewBatch().Ephemeral(first), "a receipt of a batch of NewBatchOnce")

	// Refused before it reached a connection: it can still be sent.
	closed := s.connect(t, s.options())
	closed.Close()
	_, err := closed.SendBatch(ctx, batch)
	expect(t, errors.Is(err, kmipkit.ErrClosed), "a closed client")

	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	expect(t, results.Err(first) == nil && len(located.UniqueIdentifiers) == 1, "the list as it was")
	expect(t, results.Err(second) == nil && got.UniqueIdentifier.Text == id, "the request as it was")
	refused(results.Err(foreign), "a receipt of another batch")
	refused(results.Err(0), "a plain place")

	_, err = client.SendBatch(ctx, batch)
	refused(err, "sent twice")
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
	expect(t, errors.Is(pool.ValidateRequest(ask, nil), kmipkit.StatusPoolTimeout), "no connection is free")
	expect(t, pool.ValidateRequestOffline(ask, nil) == nil, "validate")
	text, err := pool.PreviewRequestOffline(ask, nil)
	expect(t, err == nil, "preview")
	contains(t, text, "a-key")
	var failure *kmipkit.Error
	err = pool.ValidateRequestOffline(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.NameID("a-key")}, nil)
	expect(t, errors.As(err, &failure) && failure.NotInVersion, "not in the version the pool agreed on")
	client.Close()
	pool.Close()
	expect(t, errors.Is(pool.ValidateRequestOffline(ask, nil), kmipkit.ErrClosed), "a closed pool")
}

func TestCloseAllClosesTheClientsLent(t *testing.T) {
	s := needServer(t)
	pool, err := kmipkit.NewPool(s.options(), 2)
	if err != nil {
		t.Fatal(err)
	}
	client, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, pool.Close() == nil, "close")
	_, err = client.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{})
	expect(t, err == nil, "Close leaves it working")
	expect(t, pool.CloseAll() == nil && pool.Closed() && client.Closed(), "close all")
	_, err = client.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{})
	expect(t, errors.Is(err, kmipkit.ErrClosed), "a client lent")
	expect(t, pool.CloseAll() == nil, "twice")
}

func TestAZeroIsToldFromAbsent(t *testing.T) {
	block := kmipkit.KeyBlock{KeyFormatType: kmipkit.KeyFormatTypeRaw, KeyMaterial: []byte{1}}
	expect(t, block.Item().Find(kmipkit.TagCryptographicLength) == nil, "absent")
	block.CryptographicLengthIsZero = true
	item := block.Item()
	length := item.Find(kmipkit.TagCryptographicLength)
	expect(t, length != nil && length.Number == 0, "zero")
	var read kmipkit.KeyBlock
	expect(t, read.FromItem(item) == nil && read.CryptographicLengthIsZero, "read back")

	domain := kmipkit.CryptographicDomainParameters{QLengthIsZero: true}
	item = domain.Item()
	length = item.Find(kmipkit.TagQlength)
	expect(t, length != nil && length.Number == 0, "zero")
	var back kmipkit.CryptographicDomainParameters
	expect(t, back.FromItem(item) == nil && back == domain, "read back")
}
