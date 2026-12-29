package kmipkit_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

var overTLS = kmipkit.TLSDetails{Version: "TLSv1.3", Group: "X25519MLKEM768"}

// written is a transport over a handler in memory, in an encoding.
type written struct {
	encoding kmipkit.Encoding
	last     []byte
}

func rewritten(from kmipkit.Encoding, message []byte, to kmipkit.Encoding) ([]byte, error) {
	item, err := kmipkit.Decode(from, message)
	if err != nil {
		return nil, err
	}
	return kmipkit.Encode(item, to)
}

func (w *written) Encoding() kmipkit.Encoding             { return w.encoding }
func (w *written) TLSDetails() (kmipkit.TLSDetails, bool) { return overTLS, true }

func (w *written) Exchange(request []byte) ([]byte, error) {
	w.last = append([]byte(nil), request...)
	ttlv, err := rewritten(w.encoding, request, kmipkit.EncodingTTLV)
	if err != nil {
		return nil, err
	}
	response, _, err := kmipkit.Respond(&kmipkit.Handler{}, ttlv)
	if err != nil {
		return nil, err
	}
	return rewritten(kmipkit.EncodingTTLV, response, w.encoding)
}

// whole can do the rest too.
type whole struct {
	written
	limits  []time.Duration
	toCome  int
	replies int
	broken  error
	largest int
}

// tunnel sends nothing while it is down, and says so.
type tunnel struct {
	loopBack
	down   atomic.Bool
	agreed atomic.Pointer[kmipkit.TLSDetails]
	closed atomic.Bool
	limit  atomic.Int64
}

func (u *tunnel) Exchange(request []byte) ([]byte, error) {
	if u.down.Load() {
		return nil, fmt.Errorf("the transport: %w",
			&kmipkit.Error{Kind: kmipkit.StatusConfiguration, Message: "the tunnel is not up yet"})
	}
	return u.loopBack.Exchange(request)
}

func (u *tunnel) TLSDetails() (kmipkit.TLSDetails, bool) {
	if agreed := u.agreed.Load(); agreed != nil {
		return *agreed, true
	}
	return kmipkit.TLSDetails{}, false
}

func (u *tunnel) LimitNextExchange(timeout time.Duration) bool {
	u.limit.Store(int64(timeout))
	return true
}

func (u *tunnel) Close() error {
	u.closed.Store(true)
	return nil
}

// overTunnel is what a client and an asynchronous pool over a tunnel do.
type overTunnel interface {
	Send(ctx context.Context, request kmipkit.Request, response kmipkit.Response) error
	TLSDetails() (kmipkit.TLSDetails, bool)
}

func keepsATunnel(t *testing.T, down *tunnel, over overTunnel) {
	t.Helper()
	down.down.Store(true)
	err := over.Send(ctx, serverQuery, nil)
	failure := new(kmipkit.Error)
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusConfiguration && failure.NothingWasSent &&
		strings.Contains(err.Error(), "the tunnel is not up yet"), fmt.Sprint("unsent: ", err))
	expect(t, !down.closed.Load(), "it is kept")
	down.down.Store(false)
	err = over.Send(ctx, serverQuery, nil)
	expect(t, err == nil, fmt.Sprint("then it is up: ", err))
	// Asked each time what TLS agreed on.
	_, known := over.TLSDetails()
	expect(t, !known, "no TLS yet")
	down.agreed.Store(&overTLS)
	details, known := over.TLSDetails()
	expect(t, known && details == overTLS, fmt.Sprint(details))
}

func TestATransportThatSentNothingIsKept(t *testing.T) {
	down := &tunnel{loopBack: loopBack{handler: &kmipkit.Handler{}}}
	client, err := kmipkit.ClientOver(down, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	keepsATunnel(t, down, client)
}

func TestATransportSaysTheLargestMessageItReceives(t *testing.T) {
	small := &whole{written: written{encoding: kmipkit.EncodingTTLV}, toCome: 1, largest: 40}
	client, err := kmipkit.ClientOver(small, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Send(ctx, serverQuery, nil); err != nil {
		t.Fatal(err)
	}
	_, err = client.Serve(&kmipkit.Handler{})
	expect(t, err != nil && small.replies == 0, fmt.Sprint(err))
	small.largest = -1
	_, err = kmipkit.ClientOver(small, kmipkit.Version21)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("a negative: ", err))
}

func (w *whole) MaxMessageSize() int { return w.largest }

func (w *whole) LimitNextExchange(timeout time.Duration) bool {
	w.limits = append(w.limits, timeout)
	return true
}

// Receive gives what the client sent last, as if the server sent it; then,
// the end.
func (w *whole) Receive() ([]byte, error) {
	if w.toCome--; w.toCome < 0 {
		return nil, nil
	}
	return w.last, nil
}

func (w *whole) Reply(response []byte) error {
	if w.broken != nil {
		return w.broken
	}
	w.replies++
	_, err := rewritten(w.encoding, response, kmipkit.EncodingTTLV)
	return err
}

func TestTransportInEachEncoding(t *testing.T) {
	query := &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}
	ask := func(client *kmipkit.Client, limit time.Duration) error {
		return client.SendWith(t.Context(), query, nil, &kmipkit.CallOptions{ExchangeTimeout: limit})
	}
	for encoding, first := range map[kmipkit.Encoding]byte{
		kmipkit.EncodingTTLV: 0x42, kmipkit.EncodingJSON: '{', kmipkit.EncodingXML: '<',
	} {
		plain := &written{encoding: encoding}
		client, err := kmipkit.ClientOver(plain, kmipkit.Version21)
		if err != nil {
			t.Fatal(err)
		}
		if err := ask(client, 0); err != nil || plain.last[0] != first {
			t.Fatalf("%v: %v, %q", encoding, err, plain.last)
		}
		if details, ok := client.TLSDetails(); !ok || details != overTLS {
			t.Errorf("TLSDetails: %v, %v", details, ok)
		}
		// One that has no more methods can do neither.
		_, serving := client.Serve(&kmipkit.Handler{})
		for _, err := range []error{ask(client, time.Second), serving} {
			if failure := new(kmipkit.Error); !errors.As(err, &failure) || failure.Kind != kmipkit.StatusConfiguration {
				t.Errorf("%v: %v", encoding, err)
			}
		}
		_ = client.Close()

		full := &whole{written: written{encoding: encoding}, toCome: 2}
		client, err = kmipkit.ClientOver(full, kmipkit.Version21)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(ask(client, 1500*time.Millisecond), ask(client, -1)); err != nil {
			t.Fatal(err)
		}
		if len(full.limits) != 2 || full.limits[0] != 1500*time.Millisecond || full.limits[1] >= 0 {
			t.Errorf("limits: %v", full.limits)
		}
		if how, err := client.Serve(&kmipkit.Handler{}); err != nil || how != kmipkit.ServeEndClosed || full.replies != 2 {
			t.Errorf("Serve: %v, %v, %d replies", how, err, full.replies)
		}
		_ = client.Close()

		down := &whole{written: written{encoding: encoding}, toCome: 1, broken: errors.New("the tunnel is down")}
		client, err = kmipkit.ClientOver(down, kmipkit.Version21)
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Serve(&kmipkit.Handler{})
		if failure := new(kmipkit.Error); !errors.As(err, &failure) || failure.Kind != kmipkit.StatusConnection ||
			!strings.Contains(err.Error(), "the tunnel is down") {
			t.Errorf("%v", err)
		}
		_ = client.Close()
	}
}

func TestMessageLength(t *testing.T) {
	header := []byte{0x42, 0x00, 0x7b, 0x01, 0, 0, 0, 0x10, 0x42}
	for _, limit := range []int{0, 24} {
		length, err := kmipkit.MessageLength(header, limit)
		expect(t, err == nil && length == 24, "the size with its header")
	}
	_, err := kmipkit.MessageLength(header, 23)
	expect(t, err != nil, "larger than the limit")
	_, err = kmipkit.MessageLength(header[:7], 0)
	expect(t, err != nil, "part of a header")
	header[3] = 2
	_, err = kmipkit.MessageLength(header, 0)
	expect(t, err != nil, "no structure")
}

func TestRespondWithATimeAndLimits(t *testing.T) {
	request, err := kmipkit.Encode(kmipkit.Structure(kmipkit.TagRequestMessage,
		kmipkit.Structure(kmipkit.TagRequestHeader,
			kmipkit.Structure(kmipkit.TagProtocolVersion,
				kmipkit.Integer(kmipkit.TagProtocolVersionMajor, 2),
				kmipkit.Integer(kmipkit.TagProtocolVersionMinor, 1)),
			kmipkit.Integer(kmipkit.TagBatchCount, 1)),
		kmipkit.Structure(kmipkit.TagBatchItem,
			kmipkit.Enumeration(kmipkit.TagOperation, kmipkit.OperationDiscoverVersions),
			kmipkit.Structure(kmipkit.TagRequestPayload))), kmipkit.EncodingTTLV)
	if err != nil {
		t.Fatal(err)
	}
	respond := func(options *kmipkit.RespondOptions) *kmipkit.Item {
		t.Helper()
		reply, _, err := kmipkit.RespondWith(&kmipkit.Handler{}, request, options)
		if err != nil {
			t.Fatal(err)
		}
		item, err := kmipkit.Decode(kmipkit.EncodingTTLV, reply)
		if err != nil {
			t.Fatal(err)
		}
		return item
	}
	at := time.Unix(1_700_000_000, 0)
	stamp, _ := respond(&kmipkit.RespondOptions{TimeStamp: at}).Find(kmipkit.TagTimeStamp).AsDateTime()
	expect(t, stamp.Equal(at), fmt.Sprint(stamp))
	for _, small := range []*kmipkit.RespondOptions{{MaxMessageSize: 40}, {MaxDepth: 1}} {
		reason, _ := respond(small).Find(kmipkit.TagResultReason).AsEnumeration()
		expect(t, reason == uint32(kmipkit.ResultReasonInvalidMessage), fmt.Sprint(reason))
	}
	_, _, err = kmipkit.RespondWith(&kmipkit.Handler{}, request, &kmipkit.RespondOptions{MaxDepth: -1})
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("a negative: ", err))
}

func TestAnAcceptThatDoesNotWait(t *testing.T) {
	listener, err := kmipkit.Listen(listening(needServer(t), kmipkit.NoWait))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	started := time.Now()
	_, err = listener.Accept()
	expect(t, errors.Is(err, kmipkit.StatusTimeout) && time.Since(started) < 5*time.Second, fmt.Sprint(err))
}

func TestReceiveAndReplyOneByOne(t *testing.T) {
	s := needServer(t)
	listener, err := kmipkit.Listen(listening(s, 0))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, connection := connected(t, s, listener, listener.Port())
	defer connection.Close()
	answered := make(chan int, 1)
	go func() {
		count := 0
		defer func() { answered <- count }()
		for {
			request, err := connection.Receive()
			if err != nil {
				t.Error(err)
			}
			if request == nil {
				return
			}
			response, _, err := kmipkit.Respond(&kmipkit.Handler{}, request)
			if err := errors.Join(err, connection.Reply(response)); err != nil {
				t.Error(err)
				return
			}
			count++
		}
	}()
	for range 2 {
		if err := client.Send(ctx, serverQuery, nil); err != nil {
			t.Error(err)
		}
	}
	client.Close()
	count := <-answered
	expect(t, count == 2, fmt.Sprint(count, " answered"))
}

// What a listener over HTTPS answers to requests that cannot be read, and what
// the program is told.
func TestCommonListenerThatReadsWhatItCannot(t *testing.T) {
	s := needServer(t)
	for _, each := range []struct {
		what, answers string
		handOver      bool
	}{
		{"unreadable", "200:application/json 200:text/xml 200:application/octet-stream", true},
		{"unreadable", "400:text/plain 400:text/plain 200:application/octet-stream", false},
		{"head", "400:text/plain", false},
		{"large", "413:text/plain", false},
	} {
		options := listening(s, 0)
		options.HTTPS, options.HandOverUnreadable = true, each.handOver
		listener, err := kmipkit.Listen(options)
		if err != nil {
			t.Fatal(err)
		}
		posting := s.asking(t, fmt.Sprint("posts ", listener.Port(), " ", each.what))
		connection, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		encoding := func(is kmipkit.Encoding) {
			t.Helper()
			got, err := connection.Encoding()
			expect(t, err == nil && got == is, fmt.Sprint(each, ": ", got, err))
		}
		encoding(kmipkit.EncodingTTLV)
		asked := 0
		handler := &kmipkit.Handler{OnMessage: func(kmipkit.Version) {
			asked++
			encoding(kmipkit.EncodingTTLV)
		}}
		if each.handOver {
			// What cannot be read is answered as what is not KMIP.
			failure, _, err := kmipkit.Respond(&kmipkit.Handler{}, []byte{0})
			expect(t, err == nil, fmt.Sprint(err))
			_, err = connection.Serve(handler)
			expect(t, errors.Is(err, kmipkit.StatusInvalidResponse) && !strings.Contains(err.Error(), "secret"),
				fmt.Sprint("the JSON: ", err))
			encoding(kmipkit.EncodingJSON)
			expect(t, connection.Reply(failure) == nil, "the answer in JSON")
			_, err = connection.Receive()
			expect(t, errors.Is(err, kmipkit.StatusInvalidResponse), fmt.Sprint("the XML: ", err))
			encoding(kmipkit.EncodingXML)
			expect(t, connection.Reply(failure) == nil, "the answer in XML")
		}
		if each.what == "unreadable" {
			how, err := connection.Serve(handler)
			expect(t, err == nil && how == kmipkit.ServeEndClosed && asked == 1, fmt.Sprint(how, err, asked))
		} else {
			_, err = connection.Receive()
			expect(t, errors.Is(err, kmipkit.StatusHTTP), fmt.Sprint(each, ": ", err))
			request, err := connection.Receive()
			expect(t, request == nil && err == nil, fmt.Sprint("after the last: ", err))
		}
		answers := posting()
		expect(t, answers == "posts "+each.answers, answers)
		connection.Close()
		_, err = connection.Encoding()
		expect(t, errors.Is(err, kmipkit.ErrClosed), fmt.Sprint("once closed: ", err))
		listener.Close()
	}
}

// The header of a balancer, before the TLS handshake.
func TestCommonListenerBehindABalancer(t *testing.T) {
	s := needServer(t)
	for _, each := range []struct {
		what, answers string
		failure       error
	}{
		{"balanced", "200:application/octet-stream", nil},
		{"cut", "closed", kmipkit.StatusConnection},
		{"slow", "closed", kmipkit.StatusTimeout},
	} {
		options := listening(s, 0)
		options.HTTPS = true
		if each.what == "slow" {
			options.HandshakeTimeout = 300 * time.Millisecond
		}
		listener, err := kmipkit.Listen(options)
		if err != nil {
			t.Fatal(err)
		}
		posting := s.asking(t, fmt.Sprint("posts ", listener.Port(), " ", each.what))
		incoming, err := listener.Incoming()
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			local, err := syscall.Getsockname(int(incoming.Fd()))
			address, ok := local.(*syscall.SockaddrInet4)
			expect(t, err == nil && ok && address.Port == int(listener.Port()), fmt.Sprint("its socket: ", local, err))
		}
		none, err := incoming.ReadExactly(0)
		expect(t, len(none) == 0 && err == nil, fmt.Sprint("nothing: ", err))
		_, err = incoming.ReadExactly(-1)
		expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("a negative number: ", err))
		start, err := incoming.ReadExactly(16)
		if each.failure == nil {
			if err != nil {
				t.Fatal(err)
			}
			rest, err := incoming.ReadExactly(int(start[14])<<8 | int(start[15]))
			header := fmt.Sprintf("%x%x", start, rest)
			expect(t, err == nil && header == "0d0a0d0a000d0a515549540a2111000cc0000207c00002019d781640",
				fmt.Sprint(header, err))
			connection, err := incoming.Handshake()
			if err != nil {
				t.Fatal(err)
			}
			how, err := connection.Serve(&kmipkit.Handler{})
			expect(t, err == nil && how == kmipkit.ServeEndClosed, fmt.Sprint(how, err))
			connection.Close()
		} else {
			expect(t, errors.Is(err, each.failure), fmt.Sprint(each, ": ", err))
			incoming.Close()
		}
		_, err = incoming.ReadExactly(1)
		expect(t, errors.Is(err, kmipkit.ErrClosed), fmt.Sprint("once closed: ", err))
		answers := posting()
		expect(t, answers == "posts "+each.answers, answers)
		listener.Close()
	}
}

// A client that comes back, with a TLS session of another server to offer.
func TestCommonListenerWhoseClientComesBack(t *testing.T) {
	s := needServer(t)
	options := listening(s, 0)
	options.HTTPS = true
	for _, session := range []string{"ticket-1.3", "ticket-1.2", "id-1.2"} {
		listener, err := kmipkit.Listen(options)
		if err != nil {
			t.Fatal(err)
		}
		coming := s.asking(t, fmt.Sprint("posts ", listener.Port(), " ", session))
		var certificates [2][]byte
		for i := range certificates {
			connection, err := listener.Accept()
			if err != nil {
				t.Fatal(session, ": ", err)
			}
			certificates[i] = connection.PeerCertificate()
			how, err := connection.Serve(&kmipkit.Handler{})
			expect(t, err == nil && how == kmipkit.ServeEndClosed, fmt.Sprint(how, err))
			connection.Close()
		}
		expect(t, len(certificates[0]) > 0 && bytes.Equal(certificates[0], certificates[1]),
			session+": another certificate")
		answers := coming()
		expect(t, answers == "posts 200:application/octet-stream 200:application/octet-stream", answers)
		listener.Close()
	}
}

func TestAHandlerClosesItsConnection(t *testing.T) {
	s := needServer(t)
	listener, err := kmipkit.Listen(listening(s, 0))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, connection := connected(t, s, listener, listener.Port())
	listener.Close() // the client cannot connect again
	served := make(chan error, 1)
	var used, closed error
	go func() {
		_, err := connection.Serve(&kmipkit.Handler{OnMessage: func(kmipkit.Version) {
			_, used = connection.Receive()
			closed = errors.Join(connection.Close(), connection.Close())
		}})
		served <- err
	}()
	expect(t, client.Send(ctx, serverQuery, nil) != nil, "it is not answered")
	err = <-served
	failure := new(kmipkit.Error)
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusConnection && failure.ClosedHere,
		fmt.Sprint("the end: ", err))
	expect(t, used != nil && closed == nil && connection.Closed(), fmt.Sprint(used, closed))
	_, err = connection.Receive()
	expect(t, errors.Is(err, kmipkit.ErrClosed), fmt.Sprint("once closed: ", err))
	expect(t, connection.Close() == nil, "close again")
}

const goodPost = "posts 200:application/octet-stream"

// posted is what a client that posts to the listener is answered, and the
// error of accepting it.
func posted(t *testing.T, s *testServer, listener *kmipkit.Listener, what string) (string, error) {
	t.Helper()
	posting := make(chan string, 1)
	go func() { posting <- s.ask(t, fmt.Sprint("posts ", listener.Port(), " ", what)) }()
	connection, err := listener.Accept()
	if err == nil {
		how, failed := connection.Serve(&kmipkit.Handler{})
		expect(t, failed == nil && how == kmipkit.ServeEndClosed, fmt.Sprint(how, failed))
		connection.Close()
	} else {
		expect(t, errors.Is(err, kmipkit.StatusTLS), err.Error())
	}
	return <-posting, err
}

// The client of the tests has the Common Name "client", and no host name.
func TestCommonListenerThatKnowsItsServers(t *testing.T) {
	s := needServer(t)
	for _, names := range [][]string{{"client"}, {"kms.example.com", "client"}, {"kms.example.com"}} {
		options := listening(s, 0)
		options.HTTPS = true
		options.ServerNames = names
		listener, err := kmipkit.Listen(options)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := posted(t, s, listener, "once")
		listener.Close()
		if names[len(names)-1] == "client" {
			expect(t, answer == goodPost, fmt.Sprint(names, answer, err))
			continue
		}
		expect(t, answer == "posts closed" && err != nil &&
			strings.Contains(strings.ToLower(err.Error()), "hostname mismatch"), fmt.Sprint(answer, err))
	}
}

// The file of the lists is read again for each connection.
func TestCommonListenerThatLooksForWhatWasRevoked(t *testing.T) {
	s := needServer(t)
	read := func(name string) []byte {
		content, err := os.ReadFile(s.file(name))
		if err != nil {
			t.Fatal(err)
		}
		return content
	}
	none, revoked := read("ca.crl"), read("revoked.crl")
	lists := filepath.Join(t.TempDir(), "lists.crl")
	write := func(content []byte) {
		if err := os.WriteFile(lists, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	listen := func(change func(*kmipkit.ListenerOptions)) *kmipkit.Listener {
		options := listening(s, 0)
		options.HTTPS = true
		change(options)
		listener, err := kmipkit.Listen(options)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		return listener
	}
	write(none)
	listener := listen(func(o *kmipkit.ListenerOptions) { o.CRLFile = lists })
	answer, err := posted(t, s, listener, "once")
	expect(t, answer == goodPost, fmt.Sprint(answer, err))
	write(revoked)
	answer, err = posted(t, s, listener, "once")
	expect(t, answer == "posts closed" && err != nil && strings.Contains(err.Error(), "certificate revoked"),
		fmt.Sprint(answer, err))
	write(none)
	answer, err = posted(t, s, listener, "once")
	expect(t, answer == goodPost, fmt.Sprint(answer, err))

	answer, err = posted(t, s, listen(func(o *kmipkit.ListenerOptions) { o.CRLPEM = none }), "once")
	expect(t, answer == goodPost, fmt.Sprint(answer, err))
	answer, _ = posted(t, s, listen(func(o *kmipkit.ListenerOptions) { o.CRLPEM = revoked }), "once")
	expect(t, answer == "posts closed", answer)
	for file, good := range map[string]string{"ca.crl": goodPost, "revoked.crl": "posts closed"} {
		answer, _ = posted(t, s, listen(func(o *kmipkit.ListenerOptions) { o.CRLFiles = []string{s.file(file)} }), "once")
		expect(t, answer == good, file+": "+answer)
	}

	options := listening(s, 0)
	options.CAFile, options.CAPEM = "", append(read("ca.pem"), none...)
	_, err = kmipkit.Listen(options)
	var wrong *kmipkit.Error
	expect(t, errors.As(err, &wrong) && wrong.Values != nil && wrong.Values.Setting == "ca_pem", fmt.Sprint(err))
}

// A request of more items than the listener takes, and the same with no such limit.
func TestCommonListenerThatTakesSoManyItems(t *testing.T) {
	s := needServer(t)
	options := listening(s, 0)
	options.HTTPS = true
	for _, most := range []int{2, 0} {
		options.MaxMessageItems = most
		listener, err := kmipkit.Listen(options)
		if err != nil {
			t.Fatal(err)
		}
		posting := make(chan string, 1)
		go func() { posting <- s.ask(t, fmt.Sprint("posts ", listener.Port(), " once")) }()
		connection, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		heard := 0
		how, err := connection.Serve(&kmipkit.Handler{OnMessage: func(kmipkit.Version) { heard++ }})
		expect(t, err == nil && how == kmipkit.ServeEndClosed, fmt.Sprint(how, err))
		answer := <-posting
		expect(t, answer == goodPost && (heard == 1) == (most == 0), fmt.Sprint(most, answer, heard))
		connection.Close()
		listener.Close()
	}
	options.MaxMessageItems = -1
	_, err := kmipkit.Listen(options)
	expect(t, err != nil && strings.Contains(err.Error(), "MaxMessageItems"), fmt.Sprint(err))
}

// A connection that says nothing, and one that posts beside it.
func TestCommonListenerThatNobodyHolds(t *testing.T) {
	s := needServer(t)
	options := listening(s, 0)
	options.HTTPS = true
	listener, err := kmipkit.Listen(options)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	answer, err := posted(t, s, listener, "silent")
	expect(t, answer == goodPost, fmt.Sprint(answer, err))

	options.MaxHandshakes, options.MaxHandshakesPerAddress = 1, 1
	options.AcceptTimeout = 300 * time.Millisecond
	limited, err := kmipkit.Listen(options)
	if err != nil {
		t.Fatal(err)
	}
	defer limited.Close()
	posting := make(chan string, 1)
	go func() { posting <- s.ask(t, fmt.Sprint("posts ", limited.Port(), " silent")) }()
	for answer = ""; answer == ""; {
		// Its time ends, or the handshake of the one that says nothing.
		_, err := limited.Accept()
		expect(t, errors.Is(err, kmipkit.StatusTimeout) || errors.Is(err, kmipkit.StatusTLS), fmt.Sprint(err))
		select {
		case answer = <-posting:
		default:
		}
	}
	expect(t, answer == "posts closed", answer)

	options.HTTPSPath = "/kmip?token=hunter2"
	for _, form := range []string{"%v", "%+v", "%#v"} {
		shown := fmt.Sprintf(form, options)
		expect(t, strings.Contains(shown, "/kmip") && !strings.Contains(shown, "hunter2"), shown)
	}
	options.MaxHandshakes = -1
	_, err = kmipkit.Listen(options)
	expect(t, err != nil && strings.Contains(err.Error(), "MaxHandshakes"), fmt.Sprint(err))
}
