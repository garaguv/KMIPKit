package kmipkit_test

// What a program that makes a mistake sees, the same in every language
// (docs/decisions/0070-the-same-failure-in-every-language.md).

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// A constructor that is given no identifier makes a request that is sent
// without one, as in 1.3.0, and the log says that it is deprecated: a server
// takes the object an earlier request of the batch left.
func TestAConstructorNeedsAnIdentifier(t *testing.T) {
	before := slog.Default()
	lines := &lineHandler{level: slog.LevelWarn}
	slog.SetDefault(slog.New(lines))
	defer slog.SetDefault(before)
	transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
	client, err := kmipkit.ClientOver(transport, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	warned := func(what any, times int) {
		t.Helper()
		levels, text := lines.take()
		expect(t, levels[slog.LevelWarn] == times && len(levels) <= 1 &&
			strings.Count(text, "is deprecated, and the next major version refuses it") == times &&
			strings.Count(text, "PlaceholderID") == times, fmt.Sprint(what, ": ", text))
	}
	preview := func(request kmipkit.Request) string {
		t.Helper()
		text, err := client.PreviewRequest(request, nil)
		expect(t, err == nil, fmt.Sprintf("%T: %v", request, err))
		return text
	}
	var none kmipkit.ID
	reason := kmipkit.Structure(kmipkit.TagRevocationReason,
		kmipkit.Enumeration(kmipkit.TagRevocationReasonCode, kmipkit.RevocationReasonCodeCessationOfOperation))
	for _, request := range []kmipkit.Request{
		kmipkit.NewGetRequest(none), kmipkit.NewGetAttributesRequest(none), kmipkit.NewActivateRequest(none),
		kmipkit.NewRevokeRequest(none, reason), kmipkit.NewDestroyRequest(none),
		kmipkit.NewReKeyRequest(none),
		kmipkit.NewReKeyKeyPairRequest(none), kmipkit.NewCertifyRequest(none),
		kmipkit.NewEncryptRequest(none, []byte("data")), kmipkit.NewDecryptRequest(none, []byte("data")),
		kmipkit.NewSignRequest(none, []byte("data")), kmipkit.NewMACRequest(none, []byte("data")),
	} {
		text := preview(request)
		expect(t, !strings.Contains(text, "UniqueIdentifier"), text)
		warned(fmt.Sprintf("%T", request), 1)
	}

	exchanges := transport.exchanges
	batch := client.NewBatch()
	added(batch.Add(kmipkit.NewAESKeyRequest(256), nil))
	added(batch.Add(kmipkit.NewDestroyRequest(none), nil))
	warned("a batch", 1)
	_, err = client.SendBatch(context.Background(), batch)
	expect(t, err == nil && transport.exchanges == exchanges+1, fmt.Sprint("the batch is sent: ", err))
	warned("said when it was added", 0)

	// Filled in later, asked for, or left out by who writes the fields.
	later := kmipkit.NewDestroyRequest(none)
	expect(t, later.UniqueIdentifier.IsZero(), "there is none yet")
	later.UniqueIdentifier = kmipkit.TextID("a-key")
	expect(t, strings.Contains(preview(later), "a-key"), "filled in later")
	preview(kmipkit.NewDestroyRequest(kmipkit.PlaceholderID(kmipkit.UniqueIdentifierIDPlaceholder)))
	preview(&kmipkit.DestroyRequest{})
	// The public key to certify may be in the request itself.
	certify := kmipkit.NewCertifyRequest(none)
	certify.CertificateRequestType = kmipkit.CertificateRequestTypePKCS10
	certify.CertificateRequestValue = []byte("a certificate request")
	preview(certify)
	warned("what is right", 0)
}

// integerOperations answers a Query with an Operation that is an Integer.
type integerOperations struct{ loopBack }

func (l *integerOperations) Exchange(request []byte) ([]byte, error) {
	reply, err := l.loopBack.Exchange(request)
	get := []byte{0x42, 0, 0x5c, 5, 0, 0, 0, 4, 0, 0, 0, byte(kmipkit.OperationDiscoverVersions)}
	wrong := bytes.Clone(get)
	wrong[3] = 2
	return bytes.Replace(reply, get, wrong, 1), err
}

func TestThePayloadOfAResponseThatCannotBeRead(t *testing.T) {
	client, err := kmipkit.ClientOver(&integerOperations{loopBack{handler: &kmipkit.Handler{}}}, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	batch := client.NewBatch()
	query := added(batch.Add(&kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}, nil))
	read := added(batch.Add(&kmipkit.DiscoverVersionsRequest{}, nil))
	results, err := client.SendBatch(context.Background(), batch)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, kindOf(results.Err(query)) == kmipkit.StatusInvalidResponse, fmt.Sprint("query: ", results.Err(query)))
	payload, err := results.Payload(query)
	expect(t, err == nil && payload.Child(kmipkit.TagOperation) != nil, fmt.Sprint("payload: ", err))
	_, err = results.Payload(read)
	expect(t, results.Err(read) == nil && kindOf(err) == kmipkit.StatusInvalidArgument, fmt.Sprint("read: ", err))
}

// An identifier that is an empty text is sent, for the server to refuse: left out,
// the server would take the object an earlier request of the batch made.
func TestAnEmptyIdentifierIsNotNone(t *testing.T) {
	empty := kmipkit.TextID("")
	expect(t, !empty.IsZero() && empty.Kind == kmipkit.IDText && empty.Text == "" && empty == kmipkit.TextID(""), "it is one")
	transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
	client, err := kmipkit.ClientOver(transport, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	batch := client.NewBatch()
	added(batch.Add(kmipkit.NewDestroyRequest(empty), nil))
	added(batch.Add(&kmipkit.DestroyRequest{UniqueIdentifier: empty}, nil))
	added(batch.Add(&kmipkit.DestroyRequest{}, nil))
	if _, err := client.SendBatch(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
	message, err := kmipkit.Decode(kmipkit.EncodingTTLV, transport.last)
	if err != nil {
		t.Fatal(err)
	}
	var sent []bool
	for _, item := range message.Items {
		if item.Tag == kmipkit.TagBatchItem {
			id := item.Child(kmipkit.TagRequestPayload).Child(kmipkit.TagUniqueIdentifier)
			sent = append(sent, id != nil && id.Text == "")
		}
	}
	expect(t, fmt.Sprint(sent) == "[true true false]", fmt.Sprint(sent))
}

// A view of a client (WithContext) is the client: the same mistakes, said alike,
// and a context that ended is said first.
func TestAViewMakesTheSameMistakes(t *testing.T) {
	before := slog.Default()
	lines := &lineHandler{level: slog.LevelDebug}
	slog.SetDefault(slog.New(lines))
	defer slog.SetDefault(before)
	transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
	client, err := kmipkit.ClientOver(transport, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SetTrace(func(kmipkit.Event) { panic("the file is gone") }); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	view := client.WithContext(ctx)
	exchanges := transport.exchanges
	_, err = view.Create(nil, &kmipkit.CreateRequest{})
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument) && strings.Contains(err.Error(), "ObjectType"), fmt.Sprint(err))
	expect(t, transport.exchanges == exchanges, "it was sent")
	_, _ = view.Get(nil, kmipkit.NewGetRequest(kmipkit.TextID("a-key")))
	_, text := lines.take()
	expect(t, strings.Contains(text, "a trace failed; the call goes on"), text)
	exchanges = transport.exchanges
	cancel()
	_, err = view.Create(nil, &kmipkit.CreateRequest{})
	expect(t, errors.Is(err, context.Canceled) && transport.exchanges == exchanges, fmt.Sprint(err))
	// Closing one closes the other.
	view = client.WithContext(context.Background())
	client.Close()
	_, err = view.Get(nil, kmipkit.NewGetRequest(kmipkit.TextID("a-key")))
	expect(t, errors.Is(err, kmipkit.ErrClosed), fmt.Sprint(err))
}

// ErrClosed tells an object used after its Close from any other mistake.
func TestAClosedObjectSaysSo(t *testing.T) {
	client, err := kmipkit.ClientOver(&loopBack{handler: &kmipkit.Handler{}}, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	_, wrong := client.NewBatch().Add(nil, nil)
	client.Close()
	_, closed := client.Get(ctx, kmipkit.NewGetRequest(kmipkit.TextID("a-key")))
	expect(t, errors.Is(closed, kmipkit.ErrClosed) && errors.Is(closed, kmipkit.StatusInvalidArgument), fmt.Sprint(closed))
	expect(t, errors.Is(wrong, kmipkit.StatusInvalidArgument) && !errors.Is(wrong, kmipkit.ErrClosed), fmt.Sprint(wrong))
}

// A trace that panics is said in the log, and the call goes on.
func TestATraceThatPanicsIsLogged(t *testing.T) {
	before := slog.Default()
	lines := &lineHandler{level: slog.LevelDebug}
	slog.SetDefault(slog.New(lines))
	defer slog.SetDefault(before)
	client, err := kmipkit.ClientOver(&loopBack{handler: &kmipkit.Handler{}}, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetTrace(func(kmipkit.Event) { panic("the file is gone") }); err != nil {
		t.Fatal(err)
	}
	// The other side answers: what it says is not the matter.
	_, err = client.Get(context.Background(), kmipkit.NewGetRequest(kmipkit.TextID("a-key")))
	expect(t, !errors.Is(err, kmipkit.StatusInternal), fmt.Sprint("the call goes on: ", err))
	levels, text := lines.take()
	expect(t, levels[slog.LevelError] > 0 && strings.Contains(text, "a trace failed; the call goes on") &&
		strings.Contains(text, "the file is gone"), text)
}
