package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"bytes"
	"encoding/json"
	"fmt"
	"runtime"
	"runtime/cgo"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// Handler answers what a server sends to the client: Put, Notify, Query,
// Discover Versions and Set Endpoint Role, over a connection the server opened to a Listener, or over the
// client's own connection after exchanging roles (Client.Serve). Each
// function returns nil to accept the request, or the Refusal to answer
// with; a nil function refuses Put and Notify as not supported, and gives
// the library's answer to the others. Serving uses the functions it has when it
// starts: a change of them is for the next time.
type Handler struct {
	_ struct{}

	// OnPut is told of an object the server gives.
	OnPut func(request *PutRequest) *Refusal
	// OnNotify is told of a change.
	OnNotify func(request *NotifyRequest) *Refusal
	// OnQuery is asked what the client supports: response arrives filled
	// with the library's answer, and the function changes what it wants.
	OnQuery func(request *QueryRequest, version Version, response *QueryResponse) *Refusal
	// OnMessage is told the version of KMIP of each message the server
	// sends, before the functions above are called for its requests: what
	// they receive is written in that version. A panic in it is logged and
	// does not stop the serving.
	OnMessage func(version Version)
	// OnMessageExtensions is given the Message Extensions of a request, what
	// vendors add to it: once for each request that has any, with all of
	// them, before any request of the message is performed. operation is
	// that of the request. It returns the Message Extensions to put in the
	// response, if any. If it does not understand one that is critical, or
	// any of them, it returns a Refusal with
	// ResultReasonUnknownMessageExtension: they are ignored if none is
	// critical, and the whole message is refused if one is, as KMIP asks. Any
	// other Refusal refuses the whole message, of which nothing is
	// performed. Nil: none is understood. From 1.5.0 on.
	OnMessageExtensions func(operation Operation, extensions []*MessageExtension, version Version) ([]*MessageExtension, *Refusal)
	// OnDiscoverVersions is asked which versions of KMIP the client speaks, as
	// OnQuery: response arrives with those of the library that the server
	// lists, or all if it lists none, and may have fewer. From 2.0.0 on.
	OnDiscoverVersions func(request *DiscoverVersionsRequest, version Version, response *DiscoverVersionsResponse) *Refusal
	// OnSetEndpointRole is told that the server asks this program to take a
	// role on the connection, as OnQuery. The EndpointRole of the request and
	// of the response are of this end, not of the server: the end that is
	// EndpointRoleClient sends the next request. A server that is done asks for
	// EndpointRoleClient, and response has it: return nil and the next request
	// is yours (ServeEndRolesRestored). Refuse, or answer EndpointRoleServer,
	// and it is still the server's. From 2.0.0 on.
	OnSetEndpointRole func(request *SetEndpointRoleRequest, version Version, response *SetEndpointRoleResponse) *Refusal
}

// Refusal is how a handler refuses a request.
type Refusal struct {
	_ struct{}

	// Reason is the Result Reason. 0: General Failure.
	Reason ResultReason
	// Message is the Result Message, if any.
	Message string
}

// ServeEnd is how serving ended.
type ServeEnd uint32

// How serving ends.
const (
	// ServeEndClosed: the server closed the connection.
	ServeEndClosed ServeEnd = C.KMIP_SERVE_END_CLOSED
	// ServeEndRolesRestored: the server gave the roles back; the
	// connection is the client's again.
	ServeEndRolesRestored ServeEnd = C.KMIP_SERVE_END_ROLES_RESTORED
)

// String is "CLOSED" or "ROLES_RESTORED", the names of the C ABI without
// KMIP_SERVE_END_, as Status has them; another number is "SERVE_END n".
func (e ServeEnd) String() string {
	switch e {
	case ServeEndClosed:
		return "CLOSED"
	case ServeEndRolesRestored:
		return "ROLES_RESTORED"
	}
	return "SERVE_END " + strconv.FormatUint(uint64(e), 10)
}

// handlerState is a Handler while it serves, with the C memory its last
// answer is written in. The library reads that memory after the function
// returns, until the request is answered: until it calls a function of the
// handler again, or the serving ends (kmip_handler in kmipkit.h). So each
// call frees what the previous one kept, and the end of the serving frees
// the last: a long Serve does not grow.
type handlerState struct {
	handler *Handler
	arenas  []*arena
}

// liveHandlerArenas counts the arenas kept for handlers and not yet freed,
// for the tests.
var liveHandlerArenas atomic.Int64

// begin starts a call of a function of the handler: what the previous call
// kept is no longer read.
func (s *handlerState) begin() { s.free() }

func (s *handlerState) keep() *arena {
	a := newArena()
	s.arenas = append(s.arenas, a)
	liveHandlerArenas.Add(1)
	return a
}

func (s *handlerState) free() {
	for _, a := range s.arenas {
		a.free()
		liveHandlerArenas.Add(-1)
	}
	s.arenas = s.arenas[:0]
}

// serving runs f with the C handler of h; what f's answers point to is
// freed when it returns.
func serving(h *Handler, f func(handler *C.kmip_handler) error) error {
	if h == nil {
		return argumentError("no handler")
	}
	// The functions it has now: one changed while it serves is for the next time.
	set := *h
	h = &set
	if (h.OnDiscoverVersions != nil || h.OnSetEndpointRole != nil) && C.kmip_handler_size() < C.sizeof_kmip_handler {
		return argumentError("this kmipkit_c does not know OnDiscoverVersions nor OnSetEndpointRole: it is older than this package")
	}
	state := &handlerState{handler: h}
	handle := cgo.NewHandle(state)
	defer handle.Delete()
	defer state.free()
	// In C memory, filled in C: the handle is never a pointer in Go.
	a := newArena()
	defer a.free()
	c := (*C.kmip_handler)(a.alloc(C.sizeof_kmip_handler))
	flag := func(set bool) C.int {
		if set {
			return 1
		}
		return 0
	}
	C.kmipkit_go_handler(c, C.uintptr_t(handle), flag(h.OnPut != nil), flag(h.OnNotify != nil), flag(h.OnQuery != nil), flag(h.OnDiscoverVersions != nil), flag(h.OnSetEndpointRole != nil), flag(h.OnMessage != nil), flag(h.OnMessageExtensions != nil))
	return f(c)
}

// Serve exchanges roles with the server (Set Endpoint Role) and answers
// what it sends over this same connection until it closes it or gives the
// roles back, or until the server says nothing for Options.Timeout, which
// ends it with an error. The client is busy meanwhile: Close and the other
// methods wait for Serve to return, which the library cannot interrupt.
func (c *Client) Serve(h *Handler) (ServeEnd, error) {
	var how C.uint32_t
	err := c.with(func(client *C.kmip_client) error {
		return serving(h, func(handler *C.kmip_handler) error {
			var failure *C.kmip_error
			if status := C.kmip_client_serve(client, handler, &how, &failure); status != C.KMIP_STATUS_OK {
				return newError(status, failure)
			}
			return nil
		})
	})
	return ServeEnd(how), err
}

// Respond is the answer to one request message of a server (TTLV), for
// whoever carries the messages on their own; role is the role the client
// has after it.
func Respond(h *Handler, request []byte) (reply []byte, role EndpointRole, err error) {
	return RespondWith(h, request, nil)
}

// RespondOptions is what RespondWith is told besides the request.
type RespondOptions struct {
	_ struct{}

	// TimeStamp is the Time Stamp of the response, to the second. Zero: now.
	TimeStamp time.Time
	// MaxMessageSize is the largest request read, in bytes. 0: 16 MiB. One
	// over a limit is answered with Invalid Message. Negative is refused.
	MaxMessageSize int
	// MaxDepth is the deepest nesting read. 0: 64 levels. Negative is
	// refused.
	MaxDepth int
	// MaxMessageItems is the most items read, counting each structure and
	// each field. 0: 262,144, or one for each 64 bytes of MaxMessageSize if
	// that is more. Negative is refused. From 1.6.0 on.
	MaxMessageItems int
}

// RespondWith is Respond with the time and the limits of options; nil: those
// of Respond. From 1.5.0 on.
func RespondWith(h *Handler, request []byte, options *RespondOptions) (reply []byte, role EndpointRole, err error) {
	if options == nil {
		options = new(RespondOptions)
	}
	err = serving(h, func(handler *C.kmip_handler) error {
		a := newArena()
		defer a.free()
		message := a.bytes(nonNil(request))
		largest := a.count("RespondOptions.MaxMessageSize", options.MaxMessageSize)
		deepest := a.count("RespondOptions.MaxDepth", options.MaxDepth)
		items := a.count("RespondOptions.MaxMessageItems", options.MaxMessageItems)
		if a.err != nil {
			return a.err
		}
		out := newBuffer()
		var after C.uint32_t
		var failure *C.kmip_error
		how := (*C.kmip_responding)(a.alloc(C.sizeof_kmip_responding))
		*how = C.kmip_responding{
			size: C.sizeof_kmip_responding, max_message_size: largest, max_depth: deepest, max_message_items: items,
		}
		if !options.TimeStamp.IsZero() {
			now := (*C.int64_t)(a.alloc(C.sizeof_int64_t))
			*now = C.int64_t(options.TimeStamp.Unix())
			how.time_stamp = now
		}
		status := C.kmip_respond(handler, message, how, &out, &after, &failure)
		if status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		reply = takeBuffer(&out)
		role = EndpointRole(after)
		return nil
	})
	return reply, role, err
}

// MessageLength is the size in bytes, header included, of the TTLV message
// that starts with header, its first 8 bytes or more: for a Transport that
// reads its messages from a stream. It fails if they do not start a KMIP
// message, or if it is larger than maxMessageSize (0: 16 MiB).
func MessageLength(header []byte, maxMessageSize int) (int, error) {
	a := newArena()
	defer a.free()
	start := a.bytes(nonNil(header))
	limit := a.count("maxMessageSize", maxMessageSize)
	if a.err != nil {
		return 0, a.err
	}
	var length C.size_t
	var failure *C.kmip_error
	if status := C.kmip_message_length(start.data, start.len, limit, &length, &failure); status != C.KMIP_STATUS_OK {
		return 0, newError(status, failure)
	}
	return int(length), nil
}

// ListenerOptions says where servers connect to.
type ListenerOptions struct {
	_ struct{}

	// Address is the address to listen at: "0.0.0.0:5697", "127.0.0.1:0"...
	Address string
	// CertificateFile is the listener's certificate (and its chain), PEM.
	CertificateFile string
	// KeyFile is its private key, PEM. If it is encrypted, KeyPassphrase is
	// its passphrase.
	KeyFile string
	// CertificatePEM is the certificate, in memory.
	CertificatePEM []byte
	// KeyPEM is the private key, in memory.
	KeyPEM Secret
	// PKCS12 is certificate and key as a PKCS #12 archive.
	PKCS12 Secret
	// PKCS12Password is the password of the archive. It prints as
	// <redacted>.
	PKCS12Password SecretText
	// KeyPassphrase is the passphrase of the private key of KeyFile or
	// KeyPEM, if it is encrypted. "": an encrypted key is an error of kind
	// StatusConfiguration from Listen; nothing asks for it on the terminal.
	// It prints as <redacted>.
	KeyPassphrase SecretText
	// CAFile is a file with the CAs whose servers are accepted, PEM. EVERY
	// certificate of those CAs is accepted, also the one of another client of
	// the KMS, unless ServerNames says which. A revocation list in it is
	// refused: it goes in CRLFile.
	CAFile string
	// CAFiles are more files like it: those of all of them are accepted. From 1.5.0 on.
	CAFiles []string
	// CAPEM is the same as CAFile, in memory.
	CAPEM []byte
	// InsecureAcceptAnyone accepts whoever connects, with or without a
	// certificate. For tests.
	InsecureAcceptAnyone bool
	// Encoding is TTLV, JSON or XML. 0: TTLV.
	Encoding Encoding
	// HTTPS expects the messages in HTTPS POST requests.
	HTTPS bool
	// HTTPSPath is the path of those requests: it turns HTTPS on by itself.
	// "": /kmip.
	HTTPSPath string
	// Timeout is how long to wait for a server to speak. 0: the default;
	// negative: for ever.
	Timeout time.Duration
	// AcceptTimeout is how long Accept waits for a server to connect before
	// it fails with an error of kind StatusTimeout (no other failure of
	// Accept has that kind); the listener is still usable: a loop that
	// serves accepts again. 0, the default: 5 minutes; NoWait: it does not
	// wait, and takes a server that has already connected; another negative:
	// for as long as it takes. Close interrupts the wait either way.
	AcceptTimeout time.Duration
	// HandshakeTimeout is how long the whole TLS handshake with a server
	// that connected may take, however its reads and writes are spread:
	// past it, the handshake fails and the connection is closed. 0, the
	// default: Timeout, and 30 seconds at most; negative: no bound beyond
	// Timeout for each read and write, and then Accept makes one handshake
	// after another: a server that says nothing holds the rest.
	HandshakeTimeout time.Duration
	// MessageTimeout is how long a whole message may take on a connection,
	// from its first byte to its last, however its bytes are spread: what is
	// received, and the answer sent. Past it, Serve fails with an error of
	// kind StatusTimeout and the connection is closed. The wait for the next
	// message is not in it: that is Timeout, which is also the longest
	// between two bytes. 0, the default: 120 seconds, or Timeout if that is
	// longer or for ever; negative: no bound beyond Timeout for each read and write. From 1.2.0 on.
	MessageTimeout time.Duration
	// MinimumTLSVersion is the oldest TLS accepted from whoever connects:
	// one that offers only older versions fails the handshake. 0, the
	// default: TLS 1.2. From 1.2.0 on, as MessageTimeout.
	MinimumTLSVersion TLSVersion
	// CipherList are the TLS 1.2 ciphers accepted, in OpenSSL's syntax
	// ("ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256"). Whoever connects and
	// shares none fails the handshake; a list OpenSSL does not accept is an
	// error of kind StatusConfiguration from Listen. "", the default: those
	// of Mozilla's "intermediate" configuration for servers (ECDHE and DHE
	// with AES-GCM or ChaCha20-Poly1305). The suites of TLS 1.3 are another
	// setting, CipherSuites. From 1.2.0 on, as MessageTimeout.
	CipherList string
	// CipherSuites are the TLS 1.3 cipher suites accepted, in OpenSSL's
	// syntax ("TLS_AES_256_GCM_SHA384"). "", the default:
	// TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256.
	// From 1.2.0 on, as MessageTimeout.
	CipherSuites string
	// MaxMessageSize is the largest message accepted. 0: the default;
	// negative is refused.
	MaxMessageSize int
	// MaxDepth is the deepest nesting accepted. 0: the default (64);
	// negative is refused. At most 128: more is taken as 128.
	MaxDepth int
	// Naming says how the responses are written in JSON and XML, how
	// strictly the requests are read, and which products' names are
	// understood. Nil: the forms of the standard, KMIP's names only.
	Naming *Naming
	// HandOverUnreadable is whether the program is told of a request over
	// HTTPS whose JSON or XML cannot be read. False: it is not, and whoever
	// sent it is answered "400 Bad Request". True: Connection.Receive fails
	// with an error of kind StatusInvalidResponse, as it does without HTTPS,
	// and the connection goes on: the program answers with Connection.Reply,
	// which writes in the encoding of the request (Connection.Encoding), and
	// receives again. From 1.5.0 on.
	HandOverUnreadable bool
	// ServerNames are the names of the servers accepted, host names or IP
	// addresses: only one whose certificate is for any of them is, as a client
	// looks for the name of its server (in the Subject Alternative Name,
	// unless AllowCommonName says otherwise). The rest
	// fail the handshake, although a CA of these options signed their
	// certificate. None, the default: every certificate of those CAs is
	// accepted, which is enough only if they sign nothing but the certificates
	// of the servers. From 1.6.0 on.
	ServerNames []string
	// AllowCommonName looks for the ServerNames in the Common Name too, of a
	// certificate that has no host name in its Subject Alternative Name, as that
	// of Options. From 2.0.0 on.
	AllowCommonName bool
	// CRLFile is a PEM file with the certificate revocation lists (CRL) that
	// the certificate of whoever connects, and every one of its chain, is looked
	// for in, as Options.CRLFile says for a client. It is read again for each
	// connection, and the CAs with it. WHILE IT CANNOT BE USED, OR ITS Next
	// Update HAS PASSED, NOBODY IS ACCEPTED: each handshake fails, and says why.
	// "", the default: nothing is checked. From 1.6.0 on.
	CRLFile string
	// CRLFiles are more files like it, each read again as it is: the lists of all of
	// them count. From 1.6.0 on.
	CRLFiles []string
	// CRLPEM is the same as CRLFile, in memory: its lists are those of the
	// listener while it lives. With both, every list counts. From 1.6.0 on.
	CRLPEM []byte
	// MaxHandshakes is how many servers may be between connecting and the end of
	// their TLS handshake at once: those of Accept, and each Incoming until its
	// handshake ends or it is closed. Who connects past it is closed at once. 0:
	// the default, 64; math.MaxInt: no limit. Negative is refused. From 1.6.0 on.
	MaxHandshakes int
	// MaxHandshakesPerAddress is how many of them may come from one address, or
	// from one network of 64 bits of IPv6. Behind a balancer or a NAT every
	// server may come from the same: raise it there. 0: the default, 16;
	// math.MaxInt: no limit. Negative is refused. From 1.6.0 on.
	MaxHandshakesPerAddress int
	// MaxMessageItems is the most items a request may have, counting each
	// structure and each field. 0: the default, 262,144, or one for each 64
	// bytes of MaxMessageSize if that is more. Negative is refused. From 1.6.0
	// on.
	MaxMessageItems int
}

// Listener is a port servers connect to. It can be used by several
// goroutines at once.
//
// Accept waits for ListenerOptions.AcceptTimeout (5 minutes unless told
// otherwise) and then fails with an error of kind StatusTimeout: nothing is
// wrong, and a loop that serves accepts again. So it does after one of kind
// StatusTLS: who connected is not accepted, or did not finish its handshake in
// time, which anybody who reaches the port can cause, and the listener is still
// usable. Close, from any goroutine,
// interrupts an Accept that waits within a few milliseconds: it fails with
// an error of kind StatusListenerClosed, and so does every Accept after it,
// which is where such a loop ends. An error of Serve is of that connection, not
// of the listener:
//
//	for {
//		connection, err := listener.Accept()
//		if errors.Is(err, kmipkit.StatusTimeout) {
//			continue // nobody connected in the accept timeout: accept again
//		}
//		if errors.Is(err, kmipkit.StatusTLS) {
//			log.Print("not accepted: ", err)
//			continue // of that connection: the listener goes on
//		}
//		if errors.Is(err, kmipkit.StatusListenerClosed) {
//			return nil // another goroutine closed it: the end
//		}
//		if err != nil {
//			return err
//		}
//		if _, err := connection.Serve(handler); err != nil {
//			log.Print("a connection failed: ", err)
//		}
//		connection.Close()
//	}
type Listener struct {
	self     *Listener
	mu       sync.RWMutex
	listener *C.kmip_listener
	cleanup  runtime.Cleanup
	port     uint16
	address  string
}

// VerifiesClients is whether a listener with these options asks whoever
// connects for a certificate that its authorities sign: true unless
// InsecureAcceptAnyone is set. For a program that takes its options from
// elsewhere and must not start open to anyone. From 1.4.0 on.
func (o *ListenerOptions) VerifiesClients() bool {
	return o == nil || !o.InsecureAcceptAnyone
}

// Format writes the options as fmt does, with HTTPSPath up to its query, which
// may have a token. From 1.6.0 on.
func (o ListenerOptions) Format(state fmt.State, verb rune) {
	type plain ListenerOptions
	shown := plain(o)
	shown.HTTPSPath, _, _ = strings.Cut(shown.HTTPSPath, "?")
	fmt.Fprintf(state, fmt.FormatString(state, verb), shown)
}

// MarshalJSON writes the options as encoding/json does, with HTTPSPath up to its
// query, as Format. From 1.6.0 on.
func (o ListenerOptions) MarshalJSON() ([]byte, error) {
	type plain ListenerOptions
	shown := plain(o)
	shown.HTTPSPath, _, _ = strings.Cut(shown.HTTPSPath, "?")
	return json.Marshal(shown)
}

// Listen starts listening.
func Listen(options *ListenerOptions) (*Listener, error) {
	if options == nil {
		return nil, argumentError("no options")
	}
	a := newArena()
	defer a.free()
	c := (*C.kmip_listener_options)(a.alloc(C.sizeof_kmip_listener_options))
	c.size = C.sizeof_kmip_listener_options
	c.address = a.cTextOrNil(options.Address)
	c.certificate_file = a.cTextOrNil(options.CertificateFile)
	c.key_file = a.cTextOrNil(options.KeyFile)
	c.certificate_pem = a.bytes(options.CertificatePEM)
	c.key_pem = a.bytes(options.KeyPEM)
	c.pkcs12 = a.bytes(options.PKCS12)
	c.pkcs12_password = a.cTextOrNil(string(options.PKCS12Password))
	c.key_passphrase = a.cTextOrNil(string(options.KeyPassphrase))
	c.ca_file = a.cTextOrNil(options.CAFile)
	c.ca_files = a.texts(options.CAFiles)
	c.ca_pem = a.bytes(options.CAPEM)
	c.insecure_accept_anyone = C.bool(options.InsecureAcceptAnyone)
	c.encoding = C.uint32_t(options.Encoding)
	c.https = C.bool(options.HTTPS)
	c.https_path = a.cTextOrNil(options.HTTPSPath)
	c.timeout_ms = milliseconds(options.Timeout)
	c.accept_timeout_ms = milliseconds(options.AcceptTimeout)
	c.handshake_timeout_ms = milliseconds(options.HandshakeTimeout)
	c.message_timeout_ms = milliseconds(options.MessageTimeout)
	c.minimum_tls_version = C.uint32_t(options.MinimumTLSVersion)
	c.cipher_list = a.cTextOrNil(options.CipherList)
	c.cipher_suites = a.cTextOrNil(options.CipherSuites)
	c.max_message_size = a.count("ListenerOptions.MaxMessageSize", options.MaxMessageSize)
	c.max_depth = a.count("ListenerOptions.MaxDepth", options.MaxDepth)
	c.naming = a.naming(options.Naming)
	c.hand_over_unreadable = C.bool(options.HandOverUnreadable)
	c.server_names = a.texts(options.ServerNames)
	c.allow_common_name = C.bool(options.AllowCommonName)
	c.crl_file = a.cTextOrNil(options.CRLFile)
	c.crl_files = a.texts(options.CRLFiles)
	c.crl_pem = a.bytes(options.CRLPEM)
	c.max_handshakes = a.count("ListenerOptions.MaxHandshakes", options.MaxHandshakes)
	c.max_handshakes_per_address = a.count("ListenerOptions.MaxHandshakesPerAddress", options.MaxHandshakesPerAddress)
	c.max_message_items = a.count("ListenerOptions.MaxMessageItems", options.MaxMessageItems)
	if a.err != nil {
		return nil, a.err
	}
	var listener *C.kmip_listener
	var failure *C.kmip_error
	if status := C.kmip_listener_bind(c, &listener, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	l := &Listener{listener: listener, port: uint16(C.kmip_listener_port(listener))}
	l.address = takeText(C.kmip_listener_address(listener))
	l.self = l
	l.cleanup = runtime.AddCleanup(l, func(listener *C.kmip_listener) { C.kmip_listener_free(listener) }, listener)
	return l, nil
}

// Port is the port it listens at (useful when the address asked for port 0).
// It answers also once the listener is closed.
func (l *Listener) Port() uint16 { return original(l.self, l).port }

// Address is the whole address it listens at ("127.0.0.1:5697"), with the
// port the system chose if the options asked for port 0. It answers also once the listener is closed.
func (l *Listener) Address() string { return original(l.self, l).address }

// Incoming waits for a server to connect, as Accept does, and gives it
// before the TLS handshake: look at who connected (Incoming.Peer) and make
// the handshake (Incoming.Handshake) in a goroutine of the connection's own.
func (l *Listener) Incoming() (*Incoming, error) {
	l = original(l.self, l)
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.listener == nil {
		return nil, errListenerClosed()
	}
	var incoming *C.kmip_incoming
	var failure *C.kmip_error
	if status := C.kmip_listener_incoming(l.listener, &incoming, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	i := &Incoming{incoming: incoming}
	i.self = i
	i.cleanup = runtime.AddCleanup(i, func(incoming *C.kmip_incoming) { C.kmip_incoming_free(incoming) }, incoming)
	if text := C.kmip_incoming_peer(incoming); text != nil {
		i.peer = takeText(text)
	}
	return i, nil
}

// Incoming is a server that connected to a Listener, before the TLS
// handshake (Listener.Incoming). Any goroutine may make the handshake, not
// only the one that accepted it.
type Incoming struct {
	self *Incoming
	// Held while the library reads: it is not freed, nor its handshake made,
	// meanwhile.
	reading  sync.Mutex
	mu       sync.Mutex
	incoming *C.kmip_incoming
	cleanup  runtime.Cleanup
	peer     string
}

// Peer is the address of the server ("192.0.2.1:40312"), or "" if it cannot
// be known. It answers also once this is closed.
func (i *Incoming) Peer() string { return original(i.self, i).peer }

// Fd is the socket of the connection, for an option of it that the listener has
// no setting for (syscall.SetsockoptInt): a file descriptor or, on Windows, a
// syscall.Handle. It stays the library's: do not close, read nor write it, and
// do not use it once this is closed or has made the handshake. It is
// ^uintptr(0) once it is. From 1.6.0 on.
func (i *Incoming) Fd() uintptr {
	i = original(i.self, i)
	i.mu.Lock()
	defer i.mu.Unlock()
	return uintptr(C.kmip_incoming_socket(i.incoming))
}

// ReadExactly reads the next n bytes of what comes before the TLS handshake:
// the header by which a balancer tells who connected (the PROXY protocol). It
// takes that many from the connection, and none beyond. Call it as many times
// as the header needs, and ask for no byte that is not of it: ONE BYTE TOO MANY
// AND THE HANDSHAKE FAILS. A length that comes in the header is of whoever sent
// it: put a bound on it first.
//
// The first of these reads starts the time of the handshake
// (ListenerOptions.HandshakeTimeout), which is for all of them and the
// handshake together: past it, the error is of kind StatusTimeout. If the other
// end closes the connection before, it is of kind StatusConnection. After
// either the connection is of no use: close it. A Close in another goroutine
// waits for the read. From 1.5.0 on.
func (i *Incoming) ReadExactly(n int) ([]byte, error) {
	i = original(i.self, i)
	if n < 0 {
		return nil, argumentError("the number of bytes is negative: %d", n)
	}
	i.reading.Lock()
	defer i.reading.Unlock()
	i.mu.Lock()
	incoming := i.incoming
	i.mu.Unlock()
	if incoming == nil {
		return nil, errClosed("incoming connection")
	}
	data := make([]byte, n)
	var failure *C.kmip_error
	status := C.kmip_incoming_read_exactly(incoming, (*C.uint8_t)(unsafe.SliceData(data)), C.size_t(n), &failure)
	runtime.KeepAlive(i)
	if status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	return data, nil
}

// Handshake makes the TLS handshake, within ListenerOptions.HandshakeTimeout;
// the listener may be closed meanwhile. This is closed from then on, whether
// it fails or not. A server that is not accepted, or not in time, is an error
// of kind StatusTLS.
func (i *Incoming) Handshake() (*Connection, error) {
	incoming := original(i.self, i).take()
	if incoming == nil {
		return nil, errClosed("incoming connection")
	}
	var connection *C.kmip_connection
	var failure *C.kmip_error
	if status := C.kmip_incoming_handshake(incoming, &connection, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	return newConnection(connection), nil
}

// Close closes the connection if its handshake was not made; it does nothing
// otherwise.
func (i *Incoming) Close() error {
	if incoming := original(i.self, i).take(); incoming != nil {
		C.kmip_incoming_free(incoming)
	}
	return nil
}

// Closed is whether its handshake can no longer be made: it was made, or the
// Incoming was closed.
func (i *Incoming) Closed() bool {
	i = original(i.self, i)
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.incoming == nil
}

// take is the pointer, of whoever takes it from now on; nil if it was taken.
func (i *Incoming) take() *C.kmip_incoming {
	i.reading.Lock()
	defer i.reading.Unlock()
	i.mu.Lock()
	defer i.mu.Unlock()
	taken := i.incoming
	i.incoming = nil
	i.cleanup.Stop()
	return taken
}

// Accept waits for a server to connect and does the TLS handshake with it.
// It waits for ListenerOptions.AcceptTimeout (5 minutes by default) and then
// fails with an error of kind StatusTimeout, after which the listener is
// still usable: accept again. Once the listener is closed, before or while
// this waits, it fails with an error of kind StatusListenerClosed: the end
// of accepting.
func (l *Listener) Accept() (*Connection, error) {
	l = original(l.self, l)
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.listener == nil {
		return nil, errListenerClosed()
	}
	var connection *C.kmip_connection
	var failure *C.kmip_error
	if status := C.kmip_listener_accept(l.listener, &connection, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	return newConnection(connection), nil
}

func newConnection(connection *C.kmip_connection) *Connection {
	c := &Connection{connection: connection}
	c.self = c
	c.cleanup = runtime.AddCleanup(c, func(connection *C.kmip_connection) { C.kmip_connection_free(connection) }, connection)
	if text := C.kmip_connection_peer(connection); text != nil {
		c.peer = takeText(text)
	}
	out := newBuffer()
	C.kmip_connection_peer_certificate(connection, &out)
	c.certificate = takeBuffer(&out)
	return c
}

// Close stops listening: an Accept that waits, in any goroutine, is
// interrupted within a few milliseconds (it fails with an error of kind
// StatusListenerClosed), Close waits for it to return, and the port is
// released. Every Accept after it fails the same way. The connections
// already accepted are not touched. Closing twice does nothing.
func (l *Listener) Close() error {
	l = original(l.self, l)
	// Interrupts the accepts in progress, which hold the read lock...
	l.mu.RLock()
	if l.listener != nil {
		C.kmip_listener_close(l.listener)
	}
	l.mu.RUnlock()
	// ...so that the write lock, which waits for them, is soon had.
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.listener != nil {
		l.cleanup.Stop()
		C.kmip_listener_free(l.listener)
		l.listener = nil
	}
	return nil
}

// Closed is whether it is closed. From 1.3.0 on.
func (l *Listener) Closed() bool {
	l = original(l.self, l)
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.listener == nil
}

// errListenerClosed is what Accept on a closed listener fails with, as the
// library says it.
func errListenerClosed() *Error {
	return &Error{
		Kind:    StatusListenerClosed,
		Message: libraryPrefix + "the listener was closed",
		Hint: "the listener was closed (`Listener.Close`): stop accepting. " +
			"To accept again, bind a new listener.",
		NothingWasSent: true,
	}
}

// Connection is a server that connected. Its methods take turns, but for
// Close, which ends a Serve in another goroutine.
type Connection struct {
	self *Connection
	turn turn
	// Had to free the connection, with the turn, or to end a call that has
	// the turn.
	freeing    sync.Mutex
	connection *C.kmip_connection
	// Closed by a function of the handler: Serve frees it when it ends.
	closing bool
	cleanup runtime.Cleanup
	// Read once, when it is accepted: Serve has the turn for as long as it
	// lasts.
	peer        string
	certificate []byte
}

func (c *Connection) with(f func(connection *C.kmip_connection) error) error {
	c = original(c.self, c)
	if err := c.turn.take("connection"); err != nil {
		return err
	}
	defer c.turn.leave()
	if c.connection == nil {
		return errClosed("connection")
	}
	return f(c.connection)
}

// Peer is the address of the server ("192.0.2.1:40312"); "" if it cannot
// be known. It and PeerCertificate answer in any goroutine, in a function of
// the handler too, and also once the connection is closed.
func (c *Connection) Peer() string { return c.peer }

// PeerCertificate is the certificate the server presented, in DER; nil if
// it gave none.
func (c *Connection) PeerCertificate() []byte { return bytes.Clone(c.certificate) }

// Encoding is the encoding of the last request that was received, or that could
// not be read: the one its response goes in. Over HTTPS each request chooses it,
// and it is EncodingTTLV before the first; without HTTPS it is that of the
// listener's options. It answers in any goroutine, in a function of the handler
// too, and fails if the connection is closed. From 1.5.0 on, as Receive.
func (c *Connection) Encoding() (Encoding, error) {
	c = original(c.self, c)
	c.freeing.Lock()
	defer c.freeing.Unlock()
	if c.connection == nil {
		return 0, errClosed("connection")
	}
	return Encoding(C.kmip_connection_encoding(c.connection)), nil
}

// Serve answers what the server sends until it closes the connection or
// gives the roles back, or until the server says nothing for
// ListenerOptions.Timeout (30 s by default; negative: for ever) or takes
// longer than ListenerOptions.MessageTimeout for a message, which end it
// with an error of kind StatusTimeout. Close, from another goroutine or from
// a function of the handler, ends it with an error of kind StatusConnection
// whose ClosedHere is true. With ListenerOptions.HandOverUnreadable, a request
// over HTTPS that cannot be read ends it with an error of kind
// StatusInvalidResponse, unanswered: the connection goes on, Reply answers it, and
// Serve can be called again.
func (c *Connection) Serve(h *Handler) (ServeEnd, error) {
	c = original(c.self, c)
	var how C.uint32_t
	err := c.with(func(connection *C.kmip_connection) error {
		defer c.freeClosed()
		return serving(h, func(handler *C.kmip_handler) error {
			var failure *C.kmip_error
			if status := C.kmip_connection_serve(connection, handler, &how, &failure); status != C.KMIP_STATUS_OK {
				return newError(status, failure)
			}
			return nil
		})
	})
	return ServeEnd(how), err
}

// freeClosed frees the connection if a function of the handler closed it. It
// is called with the turn.
func (c *Connection) freeClosed() {
	c.freeing.Lock()
	defer c.freeing.Unlock()
	if c.closing {
		c.free()
	}
}

// free is called with the turn and with freeing.
func (c *Connection) free() {
	if c.connection != nil {
		c.cleanup.Stop()
		C.kmip_connection_free(c.connection)
		c.connection = nil
	}
}

// Receive waits for the next request message of the server, for a program
// that answers them one by one instead of with Serve: with Respond and Reply.
// In TTLV whatever the encoding of the connection; nil if the server closed
// the connection. The times and the limits are those of the listener's
// options. After an error the connection is of no more use, but for a request
// that cannot be read with ListenerOptions.HandOverUnreadable: Reply answers that
// one. Over HTTPS, one whose head cannot be read, or that is too large, is answered
// "400 Bad Request" or "413 Content Too Large" before this fails with an error of
// kind StatusHTTP, and the next call gives nil. From 1.5.0 on.
func (c *Connection) Receive() ([]byte, error) {
	var request []byte
	err := c.with(func(connection *C.kmip_connection) error {
		out := newBuffer()
		var failure *C.kmip_error
		if status := C.kmip_connection_receive(connection, &out, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		if out.data != nil {
			request = takeBuffer(&out)
		}
		return nil
	})
	return request, err
}

// Reply sends the response to the request Receive gave, in TTLV: it is
// written in the encoding of the connection. What Respond says of the roles is
// for the program to follow. From 1.5.0 on, as Receive.
func (c *Connection) Reply(response []byte) error {
	return c.with(func(connection *C.kmip_connection) error {
		a := newArena()
		defer a.free()
		message := a.bytes(nonNil(response))
		var failure *C.kmip_error
		if status := C.kmip_connection_reply(connection, message, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
}

// Close closes the connection. Closing twice does nothing. A Serve in
// another goroutine, whatever it waits for, fails with an error of kind
// StatusConnection at once, or as soon as the function of the handler it is
// in returns, and Close waits for that. A function of its handler may call it:
// it returns at once, and Serve fails when that function has returned.
func (c *Connection) Close() error {
	c = original(c.self, c)
	if c.turn.here() {
		c.freeing.Lock()
		defer c.freeing.Unlock()
		C.kmip_connection_close(c.connection)
		c.closing = true
		return nil
	}
	c.freeing.Lock()
	if c.connection != nil {
		C.kmip_connection_close(c.connection)
	}
	c.freeing.Unlock()
	if err := c.turn.take("connection"); err != nil {
		return err
	}
	defer c.turn.leave()
	c.freeing.Lock()
	defer c.freeing.Unlock()
	c.free()
	return nil
}

// Closed is whether it is closed. It does not wait for a call in progress.
// From 1.3.0 on.
func (c *Connection) Closed() bool {
	c = original(c.self, c)
	c.freeing.Lock()
	defer c.freeing.Unlock()
	return c.connection == nil || c.closing
}
