package kmipkit_test

// What an independent review of the binding found, each checked: texts with
// a zero byte, nil responses and nil requests, negative sizes and short
// delays, the item Item.String builds, SetTrace on a client a pool lent,
// the memory of a long Serve, and how long a Serve makes Close wait.

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"net"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// An item takes a text with a zero byte, as one that was read can have.
func TestAnItemWithAZeroByteIsWrittenAgain(t *testing.T) {
	for _, make := range []func(kmipkit.Tag, string) *kmipkit.Item{
		kmipkit.Text, kmipkit.Identifier, kmipkit.Reference, kmipkit.NameReference,
	} {
		item := make(kmipkit.TagComment, "ab\x00cd")
		for _, encoding := range []kmipkit.Encoding{kmipkit.EncodingTTLV, kmipkit.EncodingJSON} {
			written, err := kmipkit.Encode(item, encoding)
			if err != nil {
				t.Fatalf("%v in %v: %v", item.Type, encoding, err)
			}
			read, err := kmipkit.Decode(encoding, written)
			expect(t, err == nil && reflect.DeepEqual(read, item), fmt.Sprint(read, err))
			again, err := kmipkit.Encode(read, encoding)
			expect(t, err == nil && bytes.Equal(again, written), fmt.Sprint(encoding, " again: ", err))
		}
	}
}

// A text C would cut at its zero byte is refused, not sent shorter.
func TestTextWithZeroByteIsRefused(t *testing.T) {
	client, err := kmipkit.ClientOver(failingTransport{}, kmipkit.Version21)
	if err != nil {
		t.Fatalf("client over: %v", err)
	}
	defer client.Close()
	err = client.ValidateRequest(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("a-key\x00another")}, nil)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("an identifier: ", err))
	err = client.ValidateRequest(&kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().AddName("a\x00name", 0)}, nil)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("a name: ", err))
	_, err = kmipkit.UniqueIdentifierItem(kmipkit.TagUniqueIdentifier, "x\x00y", kmipkit.Version21)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("UniqueIdentifierItem: ", err))

	// A password with a zero byte is refused, and not quoted.
	_, err = kmipkit.Connect(&kmipkit.Options{Host: "localhost", Port: 1, Username: "someone", Password: "pass\x00word"})
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument) && !strings.Contains(err.Error(), "pass"),
		fmt.Sprint("a password: ", err))
	_, err = kmipkit.Listen(&kmipkit.ListenerOptions{Address: "127.0.0.1:0\x00", InsecureAcceptAnyone: true})
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("a listener's address: ", err))
	_, known := kmipkit.VendorProduct("cosmian\x00")
	expect(t, !known, "a product with a zero byte is not known")
	// The reason is the zero byte, not a product "" the library does not know.
	err = client.AddVendor(kmipkit.Vendor{Product: "Cosmian KMS\x00"})
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument) && strings.Contains(err.Error(), "zero byte"),
		fmt.Sprint("AddVendor: ", err))
	_, err = kmipkit.DecodeNaming(kmipkit.EncodingJSON, []byte(`{"tag":"Username","type":"TextString","value":"x"}`),
		&kmipkit.Naming{Vendors: []string{"Cosmian KMS\x00"}})
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument) && strings.Contains(err.Error(), "zero byte"),
		fmt.Sprint("DecodeNaming: ", err))

	// A refusal's message only shown keeps its zero byte as U+FFFD.
	handler := &kmipkit.Handler{OnPut: func(*kmipkit.PutRequest) *kmipkit.Refusal {
		return &kmipkit.Refusal{Reason: kmipkit.ResultReasonPermissionDenied, Message: "not\x00this"}
	}}
	server, err := kmipkit.ClientOver(&loopBack{handler: handler}, kmipkit.Version21)
	if err != nil {
		t.Fatalf("client over: %v", err)
	}
	defer server.Close()
	_, err = server.Put(ctx, &kmipkit.PutRequest{UniqueIdentifier: kmipkit.TextID("x"), PutFunction: kmipkit.PutFunctionNew, Object: symmetricKey()})
	var failure *kmipkit.Error
	expect(t, errors.As(err, &failure) && failure.ResultMessage == "not�this", fmt.Sprint("a refusal: ", err))
}

// Send with a nil response only says whether the request succeeded; a nil
// request, even a typed one (what the methods named after the operations
// pass on), is an argument error, not a panic.
func TestNilResponseAndNilRequest(t *testing.T) {
	r := &received{}
	client, err := kmipkit.ClientOver(&loopBack{handler: r.handler()}, kmipkit.Version21)
	if err != nil {
		t.Fatalf("client over: %v", err)
	}
	defer client.Close()
	query := &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryServerInformation}}
	expect(t, client.Send(ctx, query, nil) == nil, "a nil response")
	expect(t, client.SendWith(ctx, query, nil, nil) == nil, "a nil response, SendWith")

	var none *kmipkit.QueryRequest
	_, err = client.Query(ctx, none)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("a nil request: ", err))
	err = client.Send(ctx, none, nil)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("a typed nil request: ", err))
	_, err = client.SendRaw(ctx, none, nil)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("SendRaw: ", err))
	expect(t, errors.Is(client.ValidateRequest(none, nil), kmipkit.StatusInvalidArgument), "ValidateRequest")
	_, err = client.PreviewRequest(none, nil)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "PreviewRequest")
	var noResponse *kmipkit.QueryResponse
	err = client.Send(ctx, query, noResponse)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("a typed nil response: ", err))

	batch := kmipkit.NewBatch()
	batch.Add(none, nil)
	_, err = client.SendBatch(ctx, batch)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("a nil request in a batch: ", err))
	batch = kmipkit.NewBatch()
	batch.Add(query, noResponse)
	_, err = client.SendBatch(ctx, batch)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("a nil response in a batch: ", err))
}

// A negative size is refused instead of becoming a huge size_t.
func TestNegativeSizesAreRefused(t *testing.T) {
	for name, options := range map[string]*kmipkit.Options{
		"MaxMessageSize": {Host: "localhost", Port: 1, MaxMessageSize: -1},
		"MaxDepth":       {Host: "localhost", Port: 1, MaxDepth: -1},
		"Retry.Delay":    {Host: "localhost", Port: 1, Retry: &kmipkit.Retry{Attempts: 1, Delay: -time.Second}},
		"Retry.MaxDelay": {Host: "localhost", Port: 1, Retry: &kmipkit.Retry{Attempts: 1, MaxDelay: -time.Second}},
	} {
		_, err := kmipkit.Connect(options)
		expect(t, errors.Is(err, kmipkit.StatusInvalidArgument) && strings.Contains(err.Error(), name),
			fmt.Sprintf("%s: %v", name, err))
	}
	_, err := kmipkit.NewPool(&kmipkit.Options{Host: "localhost", Port: 1}, -1)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument) && strings.Contains(err.Error(), "size"), fmt.Sprint("a pool: ", err))
	for name, options := range map[string]*kmipkit.ListenerOptions{
		"MaxMessageSize": {Address: "127.0.0.1:0", InsecureAcceptAnyone: true, MaxMessageSize: -1},
		"MaxDepth":       {Address: "127.0.0.1:0", InsecureAcceptAnyone: true, MaxDepth: -1},
	} {
		_, err := kmipkit.Listen(options)
		expect(t, errors.Is(err, kmipkit.StatusInvalidArgument) && strings.Contains(err.Error(), name),
			fmt.Sprintf("a listener's %s: %v", name, err))
	}
}

// residentBytes is the memory the process holds, on Linux.
func residentBytes(t *testing.T) int64 {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		t.Skip("no /proc/self/statm: " + err.Error())
	}
	fields := strings.Fields(string(data))
	pages, _ := strconv.ParseInt(fields[1], 10, 64)
	return pages * int64(os.Getpagesize())
}

// Item.String builds a C item to describe it, and frees it.
func TestItemStringFreesItsItem(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("measured with /proc/self/statm")
	}
	item := kmipkit.Structure(kmipkit.TagKeyValue, kmipkit.Bytes(kmipkit.TagKeyMaterial, make([]byte, 1<<20)))
	_ = item.String()
	runtime.GC()
	before := residentBytes(t)
	const times = 64
	for range times {
		_ = item.String()
		_ = fmt.Sprint(item)
	}
	runtime.GC()
	grown := residentBytes(t) - before
	expect(t, grown < times<<20/4, fmt.Sprintf("describing a 1 MiB item %d times kept %d MiB", 2*times, grown>>20))
	// The description of an item that cannot be built says why.
	broken := kmipkit.Structure(kmipkit.TagKeyValue, nil)
	expect(t, strings.Contains(broken.String(), "nil"), "a broken item: "+broken.String())
}

// SetTrace on a client a pool lent lasts until it is given back: the
// connection then traces to the pool's Options.Trace again.
func TestSetTraceOnLentClient(t *testing.T) {
	s := needServer(t)
	var mu sync.Mutex
	poolEvents, lentEvents := 0, 0
	options := s.options()
	options.Trace = func(kmipkit.Event) { mu.Lock(); poolEvents++; mu.Unlock() }
	pool, err := kmipkit.NewPool(options, 1)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()
	count := func() (int, int) { mu.Lock(); defer mu.Unlock(); return poolEvents, lentEvents }

	client, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	_, err = client.DiscoverVersions(ctx, serverCall)
	expect(t, err == nil, fmt.Sprint("query: ", err))
	first, _ := count()
	expect(t, first > 0, "the pool's trace")
	expect(t, client.SetTrace(func(kmipkit.Event) { mu.Lock(); lentEvents++; mu.Unlock() }) == nil, "set trace")
	_, err = client.DiscoverVersions(ctx, serverCall)
	expect(t, err == nil, fmt.Sprint("query: ", err))
	afterSet, lent := count()
	expect(t, afterSet == first && lent > 0, "the client's trace while lent")
	client.Close()

	// The one connection of the pool, given back.
	_, err = pool.DiscoverVersions(ctx, serverCall)
	expect(t, err == nil, fmt.Sprint("query through the pool: ", err))
	afterReturn, lentAfter := count()
	expect(t, afterReturn > afterSet && lentAfter == lent, fmt.Sprintf("the pool's trace again: pool %d -> %d, lent %d -> %d", afterSet, afterReturn, lent, lentAfter))

	// SetTrace(nil) on a lent client, then given back: the same.
	client, err = pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	expect(t, client.SetTrace(nil) == nil, "no trace")
	_, _ = client.DiscoverVersions(ctx, serverCall)
	silent, _ := count()
	expect(t, silent == afterReturn, "no trace while lent")
	client.Close()
	_, err = pool.DiscoverVersions(ctx, serverCall)
	expect(t, err == nil, fmt.Sprint("query through the pool: ", err))
	again, _ := count()
	expect(t, again > silent, "the pool's trace after SetTrace(nil)")
}

// A long Serve with many Queries keeps only the memory of the last answer
// (the library reads it until the next call of the handler).
func TestLongServeDoesNotGrow(t *testing.T) {
	s := needServer(t)
	listener, err := kmipkit.Listen(&kmipkit.ListenerOptions{
		Address: "127.0.0.1:0", CertificateFile: s.file("server.pem"), KeyFile: s.file("server.key"),
		CAFile: s.file("ca.pem"), Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	var mu sync.Mutex
	most := int64(0)
	handler := &kmipkit.Handler{OnQuery: func(_ *kmipkit.QueryRequest, _ kmipkit.Version, response *kmipkit.QueryResponse) *kmipkit.Refusal {
		mu.Lock()
		most = max(most, kmipkit.LiveHandlerArenas())
		mu.Unlock()
		vendor := "a long serve"
		response.VendorIdentification = &vendor
		return nil
	}}
	result := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		defer connection.Close()
		_, err = connection.Serve(handler)
		result <- err
	}()
	options := s.options()
	options.Port = listener.Port()
	options.Versions = []kmipkit.Version{kmipkit.Version21}
	server, err := kmipkit.Connect(options)
	if err != nil {
		t.Fatalf("connect to the listener: %v", err)
	}
	const queries = 300
	for n := range queries {
		answer, err := server.Query(ctx, &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryServerInformation}})
		if err != nil || answer.VendorIdentification == nil || *answer.VendorIdentification != "a long serve" {
			t.Fatalf("query %d: %v", n, err)
		}
	}
	server.Close()
	expect(t, <-result == nil, "served")
	mu.Lock()
	defer mu.Unlock()
	expect(t, most <= 1, fmt.Sprintf("%d answers were kept at once over %d queries", most, queries))
	expect(t, kmipkit.LiveHandlerArenas() == 0, "everything freed when the serving ends")
}

// Connection.Serve ends when the server says nothing for
// ListenerOptions.Timeout: how long it can make Close wait (docs/go.md).
func TestServeEndsAfterTheTimeout(t *testing.T) {
	s := needServer(t)
	listener, err := kmipkit.Listen(&kmipkit.ListenerOptions{
		Address: "127.0.0.1:0", CertificateFile: s.file("server.pem"), KeyFile: s.file("server.key"),
		CAFile: s.file("ca.pem"), Timeout: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	result := make(chan error, 1)
	closed := make(chan time.Duration, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		go func() {
			time.Sleep(50 * time.Millisecond)
			start := time.Now()
			connection.Close()
			closed <- time.Since(start)
		}()
		_, err = connection.Serve(&kmipkit.Handler{})
		result <- err
	}()
	options := s.options()
	options.Port = listener.Port()
	options.Versions = []kmipkit.Version{kmipkit.Version21}
	silent, err := kmipkit.Connect(options)
	if err != nil {
		t.Fatalf("connect to the listener: %v", err)
	}
	defer silent.Close()
	select {
	case err := <-result:
		expect(t, err != nil, "a silent server ends the serving with an error")
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not end after the timeout")
	}
	waited := <-closed
	expect(t, waited < 5*time.Second, fmt.Sprint("Close waited ", waited))
}

// Accept waits until something connects (the C ABI cannot interrupt it):
// connecting to the port and closing at once wakes it, as docs/go.md
// advises before Close.
func TestAcceptWokenByAConnectionToItself(t *testing.T) {
	s := needServer(t)
	listener, err := kmipkit.Listen(&kmipkit.ListenerOptions{
		Address: "127.0.0.1:0", CertificateFile: s.file("server.pem"), KeyFile: s.file("server.key"),
		CAFile: s.file("ca.pem"), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	accepted := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if connection != nil {
			connection.Close()
		}
		accepted <- err
	}()
	time.Sleep(50 * time.Millisecond)
	wake, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", listener.Port()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	wake.Close()
	select {
	case err := <-accepted:
		expect(t, err != nil, "the handshake of a connection closed at once fails")
	case <-time.After(10 * time.Second):
		t.Fatal("Accept was not woken")
	}
	start := time.Now()
	listener.Close()
	expect(t, time.Since(start) < time.Second, "Close does not wait then")
}

// A Status prints as its name, whatever fmt takes of it (Error or String),
// and a ServeEnd as its name too.
func TestStatusAndServeEndPrintTheirNames(t *testing.T) {
	expect(t, fmt.Sprint(kmipkit.StatusServer) == "SERVER", "fmt of a Status: "+fmt.Sprint(kmipkit.StatusServer))
	expect(t, kmipkit.StatusTimeout.Error() == kmipkit.StatusTimeout.String(), "Error is String")
	expect(t, fmt.Sprintf("%v %s %d", kmipkit.StatusTimeout, kmipkit.StatusTimeout, kmipkit.StatusTimeout) == "TIMEOUT TIMEOUT 3",
		fmt.Sprintf("verbs of a Status: %v %s %d", kmipkit.StatusTimeout, kmipkit.StatusTimeout, kmipkit.StatusTimeout))
	wrapped := fmt.Errorf("wrapped: %w", kmipkit.StatusTimeout)
	expect(t, errors.Is(wrapped, kmipkit.StatusTimeout), "a Status is still an error for errors.Is")
	expect(t, kmipkit.ServeEndClosed.String() == "CLOSED" && fmt.Sprint(kmipkit.ServeEndRolesRestored) == "ROLES_RESTORED",
		"ServeEnd names: "+kmipkit.ServeEndClosed.String()+" "+kmipkit.ServeEndRolesRestored.String())
	expect(t, kmipkit.ServeEnd(7).String() == "SERVE_END 7", "another ServeEnd: "+kmipkit.ServeEnd(7).String())
}

// The description of an item has no newline after its last line, and the
// attributes are one per line, without an empty line between two.
func TestItemStringHasNoTrailingNewline(t *testing.T) {
	item := kmipkit.Structure(kmipkit.TagCryptographicParameters,
		kmipkit.Integer(kmipkit.TagTagLength, 16))
	expect(t, item.String() == "CryptographicParameters\n  TagLength: 16", fmt.Sprintf("%q", item.String()))
	expect(t, fmt.Sprint(kmipkit.Integer(kmipkit.TagTagLength, 16)) == "TagLength: 16", "a value alone")
	attributes := new(kmipkit.Attributes).
		AddInteger(kmipkit.TagCryptographicLength, 256).
		AddText(kmipkit.TagObjectGroup, "group")
	expect(t, !strings.HasSuffix(attributes.String(), "\n") && !strings.Contains(attributes.String(), "\n\n"),
		fmt.Sprintf("attributes: %q", attributes.String()))
}

// A line break in a text does not start a line of its own: each item of
// the description is on its line, alone or in a structure.
func TestItemStringKeepsATextOnItsLine(t *testing.T) {
	text := kmipkit.Text(kmipkit.TagNameValue, "line1\nline2")
	expect(t, text.String() == `NameValue: line1\nline2`, fmt.Sprintf("%q", text.String()))
	name := kmipkit.Structure(kmipkit.TagName, text,
		kmipkit.Enumeration(kmipkit.TagNameType, kmipkit.NameTypeUninterpretedTextString))
	want := "Name\n  NameValue: line1\\nline2\n  NameType: UninterpretedTextString"
	expect(t, name.String() == want, fmt.Sprintf("%q", name.String()))
}

// Without cgo the package does not build, and says why in one line.
func TestWithoutCgoTheBuildSaysCgoIsNeeded(t *testing.T) {
	command := goCommand(t, ".", "", "build", ".")
	command.Env = append(command.Env, "CGO_ENABLED=0")
	output, err := command.CombinedOutput()
	expect(t, err != nil && strings.Contains(string(output), "kmipkit needs cgo: set CGO_ENABLED=1 and install a C compiler") &&
		!strings.Contains(string(output), "undefined:"), "go build without cgo:\n"+string(output))
}

// A field the operation requires and the request left out is named by its
// Go name, not by the C ABI's.
func TestMissingFieldHasItsGoName(t *testing.T) {
	client, err := kmipkit.ClientOver(failingTransport{}, kmipkit.Version21)
	if err != nil {
		t.Fatalf("client over: %v", err)
	}
	defer client.Close()
	_, err = client.Create(ctx, &kmipkit.CreateRequest{})
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument) && err.Error() == "KMIPKit: ObjectType: is required",
		fmt.Sprint("a Create without its object type: ", err))
}

// keepingTransport keeps the request it is handed, then answers, fails or
// panics as told.
type keepingTransport struct {
	ends    string
	handed  [][]byte
	handler *kmipkit.Handler
}

func (k *keepingTransport) Exchange(request []byte) ([]byte, error) {
	k.handed = append(k.handed, request)
	switch k.ends {
	case "fails":
		return nil, errors.New("no wire")
	case "panics":
		panic("no wire at all")
	}
	return (&loopBack{handler: k.handler}).Exchange(request)
}

// The request a transport is handed holds the whole message: it is erased
// when Exchange returns, fails or panics.
func TestTheRequestATransportIsHandedIsErased(t *testing.T) {
	for _, ends := range []string{"answers", "fails", "panics"} {
		transport := &keepingTransport{ends: ends, handler: &kmipkit.Handler{}}
		client, err := kmipkit.ClientOver(transport, kmipkit.Version21)
		if err != nil {
			t.Fatalf("client over: %v", err)
		}
		_, err = client.Query(ctx, &kmipkit.QueryRequest{})
		expect(t, (err == nil) == (ends == "answers"), fmt.Sprint(ends, ": ", err))
		client.Close()
		expect(t, len(transport.handed) == 1, fmt.Sprint(ends, ": handed ", len(transport.handed)))
		for _, request := range transport.handed {
			zero := len(request) > 0
			for _, b := range request {
				zero = zero && b == 0
			}
			expect(t, zero, ends+": the request is left in memory")
		}
	}
}

// otherOp is a request that says it is of another operation.
type otherOp struct{ kmipkit.GetRequest }

func (*otherOp) Op() kmipkit.Operation { return kmipkit.OperationCreate }

// A request cannot be given as a response, nor a response as a request: the
// library would read one C structure as the other.
func TestARequestIsNoResponse(t *testing.T) {
	for operation := kmipkit.Operation(1); operation < 0x100; operation++ {
		request, response := kmipkit.NewRequest(operation), kmipkit.NewResponse(operation)
		if request == nil {
			continue
		}
		if _, ok := request.(kmipkit.Response); ok {
			t.Errorf("%T is a Response", request)
		}
		if _, ok := response.(kmipkit.Request); ok {
			t.Errorf("%T is a Request", response)
		}
	}
	client, err := kmipkit.ClientOver(failingTransport{}, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	err = client.Send(ctx, &otherOp{}, &kmipkit.CreateResponse{})
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("of another operation: ", err))
}

// copied is a copy of the struct at value, which go vet would report if the
// type were named.
func copied[T any](value *T) *T {
	other := *value
	return &other
}

// What a copy of a struct holds outside Go is the original's, freed once.
func TestACopyIsTheOriginal(t *testing.T) {
	transport := &loopBack{handler: &kmipkit.Handler{}}
	client, err := kmipkit.ClientOver(transport, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := copied(client)
	_, err = duplicate.Query(ctx, serverQuery)
	expect(t, err == nil, fmt.Sprint("a copy works: ", err))
	client.Close()
	err = duplicate.Send(ctx, serverQuery, nil)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("a copy of a closed client: ", err))
	duplicate.Close()
	expect(t, transport.closed == 1, "closed once")

	s := needServer(t)
	listener, err := kmipkit.Listen(&kmipkit.ListenerOptions{Address: "127.0.0.1:0", InsecureAcceptAnyone: true,
		CertificateFile: s.file("server.pem"), KeyFile: s.file("server.key")})
	if err != nil {
		t.Fatal(err)
	}
	other := copied(listener)
	listener.Close()
	_, err = other.Accept()
	expect(t, errors.Is(err, kmipkit.StatusListenerClosed) && other.Port() == 0, fmt.Sprint("a copy of a closed listener: ", err))
	other.Close()
}

func TestAPoolThatNewPoolDidNotMakeIsClosed(t *testing.T) {
	pool := &kmipkit.Pool{}
	expect(t, pool.Close() == nil && pool.Closed() && pool.Idle() == 0, "closed")
	_, err := pool.Acquire(ctx)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("acquire: ", err))
}

// A copy of a key, and a view of the copy, keep what the original frees when it is collected.
func TestACopyOfAKeyKeepsTheOriginal(t *testing.T) {
	pool := signingPool(t)
	private, public := signingKeyPair(t, pool, kmipkit.CryptographicAlgorithmEC, 256)
	client, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var collected atomic.Int32
	count := func(struct{}) { collected.Add(1) }
	view, jws := func() (*kmipkit.SigningKey, *kmipkit.JWSKey) {
		key, err := kmipkit.ReadSigningKey(pool, kmipkit.TextID(private), kmipkit.TextID(public))
		if err != nil {
			t.Fatal(err)
		}
		runtime.AddCleanup(key, count, struct{}{})
		token, err := kmipkit.ReadJWSKey(client, kmipkit.TextID(public), "")
		if err != nil {
			t.Fatal(err)
		}
		runtime.AddCleanup(token, count, struct{}{})
		return copied(key).WithContext(ctx), copied(token)
	}()
	for range 10 {
		runtime.GC()
		time.Sleep(time.Millisecond)
	}
	if collected.Load() != 0 {
		// Not used: what they hold is freed.
		t.Fatal("the original of a copy in use was collected")
	}
	_, err = view.SignMessage(nil, []byte("message"), crypto.SHA256)
	expect(t, err == nil, fmt.Sprint("sign: ", err))
	_, err = jws.Sign(client, kmipkit.TextID(private), []byte("a.b"))
	expect(t, err == nil, fmt.Sprint("sign a token: ", err))
}

// usesItsClient is a transport whose first exchange fails if told, and
// whose Close uses the client and closes it.
type usesItsClient struct {
	loopBack
	fails  bool
	client *kmipkit.Client
}

func (u *usesItsClient) Exchange(request []byte) ([]byte, error) {
	if u.fails {
		return nil, errors.New("the wire broke")
	}
	return u.loopBack.Exchange(request)
}

func (u *usesItsClient) Close() error {
	u.client.TLSDetails()
	u.client.Close()
	return u.loopBack.Close()
}

func TestTheCloseOfATransportMayUseItsClient(t *testing.T) {
	for _, fails := range []bool{false, true} {
		transport := &usesItsClient{loopBack: loopBack{handler: &kmipkit.Handler{}}, fails: fails}
		client, err := kmipkit.ClientOver(transport, kmipkit.Version21)
		if err != nil {
			t.Fatal(err)
		}
		transport.client = client
		done := make(chan struct{})
		go func() {
			if fails {
				_ = client.Send(ctx, serverQuery, nil)
			}
			client.Close()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatal("it waits for itself")
		}
		expect(t, transport.closed == 1, fmt.Sprint("closed: ", transport.closed))
	}
}

// Only the hint of an event is in the names of Go: an identifier of the
// server that looks like a name of the library stays as it is.
func TestATraceLeavesWhatTheServerSaidAlone(t *testing.T) {
	client, err := kmipkit.ClientOver(&loopBack{handler: &kmipkit.Handler{}}, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	seen := 0
	expect(t, client.SetTrace(func(event kmipkit.Event) {
		if event.Kind == kmipkit.EventRequest {
			seen++
			expect(t, strings.Contains(event.Text, "`kmip_locate`") && strings.Contains(event.Text, event.Message), event.Text)
		}
	}) == nil, "set trace")
	_ = client.Send(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("`kmip_locate`")}, nil)
	expect(t, seen == 1, "traced")
}
