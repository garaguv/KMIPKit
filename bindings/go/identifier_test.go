package kmipkit_test

// IdentifierCheck: a response about another object than the one its request
// named fails, unless the call, the batch or the connection says
// IdentifierCheckOff. The server of these tests (kmipkit-test-server
// --other-identifier) answers a request that names `id` with `id-other`;
// Create and Register are answered as they are. And ExchangeTimeout, which
// no server of the tests stretches: a setting that is accepted.

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// otherOptions are those of a client of the server that names another
// object.
func otherOptions(s *testServer) *kmipkit.Options {
	options := s.options()
	options.Port = s.otherPort
	options.Versions = []kmipkit.Version{kmipkit.Version21}
	return options
}

var (
	identifierOff   = &kmipkit.CallOptions{IdentifierCheck: kmipkit.IdentifierCheckOff}
	identifierMatch = &kmipkit.CallOptions{IdentifierCheck: kmipkit.IdentifierCheckMatch}
)

// getOther gets id through client with options, and returns the identifier
// the response named.
func getOther(client *kmipkit.Client, id string, options *kmipkit.CallOptions) (string, error) {
	var got kmipkit.GetResponse
	err := client.SendWith(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)}, &got, options)
	return got.UniqueIdentifier.Text, err
}

// aboutAnother checks the error of a response about id+"-other".
func aboutAnother(t *testing.T, err error, id string) {
	t.Helper()
	var failure *kmipkit.Error
	if !errors.As(err, &failure) || failure.Kind != kmipkit.StatusInvalidResponse {
		t.Fatalf("not a response about another object: %v", err)
	}
	want := fmt.Sprintf("the server's answer is about the object `%s-other`, not the one the request named (`%s`)", id, id)
	expect(t, strings.Contains(failure.Message, want), "message: "+failure.Message)
	expect(t, failure.Values != nil && failure.Values.RequestedIdentifier == id &&
		failure.Values.AnsweredIdentifier == id+"-other", "the identifiers as values")
	contains(t, failure.Hint, "`Options.IdentifierCheck` or `CallOptions.IdentifierCheck` set to `IdentifierCheckOff`")
	expect(t, !strings.Contains(failure.Hint, "kmip_") && !strings.Contains(failure.Hint, "identifier_check") &&
		!strings.Contains(failure.Hint, "KMIP_"), "the hint says C: "+failure.Hint)
}

func TestAResponseAboutAnotherObjectFails(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, otherOptions(s))
	id := createKey(t, client, "identifier check")
	defer func() {
		err := client.SendWith(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.TextID(id)}, nil, identifierOff)
		expect(t, err == nil, fmt.Sprint("destroy: ", err))
	}()

	// By default, and when the call says so.
	_, err := client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)})
	aboutAnother(t, err, id)
	_, err = getOther(client, id, identifierMatch)
	aboutAnother(t, err, id)
	// A call that turns it off reads the response as it is.
	answered, err := getOther(client, id, identifierOff)
	expect(t, err == nil && answered == id+"-other", fmt.Sprint("off for a call: ", answered, err))

	// A connection that turns it off, and a call that turns it on again.
	options := otherOptions(s)
	options.IdentifierCheck = kmipkit.IdentifierCheckOff
	off := s.connect(t, options)
	answered, err = getOther(off, id, nil)
	expect(t, err == nil && answered == id+"-other", fmt.Sprint("off for the connection: ", answered, err))
	_, err = getOther(off, id, identifierMatch)
	aboutAnother(t, err, id)

	// A batch: by default, and told to turn it off.
	batch := client.NewBatch()
	receipt := added(batch.Add(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)}, &kmipkit.GetResponse{}))
	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	aboutAnother(t, results.Err(receipt), id)
	var got kmipkit.GetResponse
	batch = client.NewBatch()
	batch.IdentifierCheck = kmipkit.IdentifierCheckOff
	receipt = added(batch.Add(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)}, &got))
	results, err = client.SendBatch(ctx, batch)
	expect(t, err == nil && results.Err(receipt) == nil && got.UniqueIdentifier.Text == id+"-other",
		fmt.Sprint("off for a batch: ", err, results))

	// Changed on a connected client, and read back.
	expect(t, client.SetSettings(kmipkit.Settings{IdentifierCheck: kmipkit.IdentifierCheckOff}) == nil, "set")
	settings, err := client.Settings()
	expect(t, err == nil && settings.IdentifierCheck == kmipkit.IdentifierCheckOff, fmt.Sprint(settings, err))
	answered, err = getOther(client, id, nil)
	expect(t, err == nil && answered == id+"-other", fmt.Sprint("off from now on: ", answered, err))
	expect(t, client.SetSettings(kmipkit.Settings{IdentifierCheck: kmipkit.IdentifierCheckMatch}) == nil, "set")
	_, err = getOther(client, id, nil)
	aboutAnother(t, err, id)
	settings, err = off.Settings()
	expect(t, err == nil && settings.IdentifierCheck == kmipkit.IdentifierCheckOff, fmt.Sprint("options read back: ", settings, err))
}

// The setting is one of Settings: merged and set as the others, and never
// set by a profile.
func TestIdentifierCheckIsASetting(t *testing.T) {
	call := kmipkit.Settings{IdentifierCheck: kmipkit.IdentifierCheckMatch}
	connection := kmipkit.Settings{IdentifierCheck: kmipkit.IdentifierCheckOff, MaskNames: kmipkit.MaskNamesNumber}
	expect(t, call.Or(connection) == kmipkit.Settings{IdentifierCheck: kmipkit.IdentifierCheckMatch,
		MaskNames: kmipkit.MaskNamesNumber}, "Or")
	options := kmipkit.Options{IdentifierCheck: kmipkit.IdentifierCheckOff}
	options.SetSettings(kmipkit.Settings{MaskNames: kmipkit.MaskNamesNumber})
	expect(t, options.IdentifierCheck == kmipkit.IdentifierCheckOff, "what Settings does not say stays")
	callOptions := kmipkit.CallOptions{}
	callOptions.SetSettings(call)
	batch := &kmipkit.Batch{}
	batch.SetSettings(connection)
	expect(t, callOptions.IdentifierCheck == kmipkit.IdentifierCheckMatch &&
		batch.IdentifierCheck == kmipkit.IdentifierCheckOff, "SetSettings")

	profile, err := kmipkit.FindProfile(cosmianKMS, cosmianKMSVersion)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, profile.Settings().IdentifierCheck == 0, "a profile sets it")
	for _, entry := range profile.Entries() {
		expect(t, entry.Setting != "identifier_check", "a profile sets it")
	}
}

// ExchangeTimeout bounds a whole exchange; no server of the tests answers
// slowly enough to pass a bound, so this is what is accepted: a generous
// bound lets requests through, and a negative one is none, not refused.
func TestExchangeTimeoutIsAccepted(t *testing.T) {
	s := needServer(t)
	for _, bound := range []time.Duration{10 * time.Second, -1} {
		options := s.options()
		options.ExchangeTimeout = bound
		client := s.connect(t, options)
		destroy(t, client, createKey(t, client, fmt.Sprint("exchange timeout ", bound)))
	}
}
