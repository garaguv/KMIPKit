package agility

// #include <stdlib.h>
// #include "shim.h"
import "C"

import (
	"fmt"
	"runtime/cgo"
	"time"
	"unsafe"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// Connection is how a store reaches a KMS or a central server: Options, or
// the fields before it, which are those of TTLV over mutual TLS.
type Connection struct {
	// Host is the server. Port is its port; 0: 5696.
	Host string
	Port uint16
	// CAFile is the authority that signed the server's certificate; "": the
	// system's.
	CAFile string
	// CertificateFile and KeyFile are the program's certificate and key:
	// both required, without Options.
	CertificateFile string
	KeyFile         string
	// Version is the KMIP version; 0: the library's default.
	Version kmipkit.Version
	// ProfileProduct and ProfileVersion name the server profile
	// (docs/profiles.md), built in or loaded with LoadProfileFile; "":
	// none.
	ProfileProduct string
	ProfileVersion string
	// Timeout is how long a request may take; 0: 30 seconds.
	Timeout time.Duration
	// Options are the whole options of a client of the core, in place of
	// every other field: HTTPS, JSON, XML, a certificate from memory or in
	// PKCS #12, a user name and a password, and the rest. They may have a Trace
	// and a RequestHook, from 1.6.0 on: a client is made of them for each
	// connection. Their Profile and their Vendors are those built in, or loaded
	// with LoadProfileFile and LoadVendor.
	Options *kmipkit.Options
	// Client is a client of the core, connected already, in place of every other
	// field, for the function that gives each connection (SourceKMIPFunc,
	// SourceCentralFunc, CheckWithFunc): any, also one over a transport of the
	// program (kmipkit.ClientOver), with its trace, its request hook and its
	// credentials. The client is the store's, which closes it: it has to be a new
	// one each time, and to the program it is closed from then on. For a central
	// server it is one that Client.Serve would take: not over HTTPS, nor with a
	// connection for each request. From 1.6.0 on.
	Client *kmipkit.Client
}

const (
	// ShortestInterval is the shortest interval of a store or a central server:
	// one above zero and under it is it.
	ShortestInterval = 10 * time.Millisecond
	// DefaultReconnectShortest is StoreOptions.ReconnectShortest, unless told
	// otherwise.
	DefaultReconnectShortest = time.Second
	// DefaultReconnectLongest is StoreOptions.ReconnectLongest, unless told
	// otherwise.
	DefaultReconnectLongest = 5 * time.Minute
)

// Format writes the connection for every verb of fmt: its Options, if it has
// them, with their secrets as <redacted>.
func (c Connection) Format(f fmt.State, verb rune) {
	if c.Options != nil {
		_, _ = fmt.Fprintf(f, fmt.FormatString(f, verb), *c.Options)
		return
	}
	type fields Connection
	_, _ = fmt.Fprintf(f, fmt.FormatString(f, verb), fields(c))
}

// needsAClient is whether only a client of the core can do what the options say: it
// calls a trace or a request hook.
func (c *Connection) needsAClient() bool {
	return c.Options != nil && (c.Options.Trace != nil || c.Options.RequestHook != nil)
}

// itself is the function that gives c each time.
func (c Connection) itself() (Connection, error) { return c, nil }

// ofAClient is the client a store uses, a new one if it is made of the options; nil
// if the library opens the connection itself.
func (c *Connection) ofAClient() (*kmipkit.Client, error) {
	if c.Client != nil {
		if *c != (Connection{Client: c.Client}) {
			return nil, argument("a Connection with a Client takes everything from it")
		}
		return c.Client, nil
	}
	if !c.needsAClient() {
		return nil, nil
	}
	if *c != (Connection{Options: c.Options}) {
		return nil, argument("a Connection with Options takes everything from them")
	}
	return kmipkit.Connect(c.Options)
}

// withC calls use with c as the library takes it, which lives until use
// returns.
func (c *Connection) withC(texts *cstrings, use func(*C.kmip_agility_connection) error) error {
	if c.Client != nil {
		return argument("a Client is for one connection, and a store opens several: " +
			"give a function that makes one each time")
	}
	if c.Options == nil {
		connection, err := c.toC(texts)
		if err != nil {
			return err
		}
		return use(&connection)
	}
	if *c != (Connection{Options: c.Options}) {
		return argument("a Connection with Options takes everything from them")
	}
	// The credentials are items of the other library: this one takes them in TTLV.
	given := *c.Options
	given.Credentials = nil
	var credentials C.kmip_bytes
	if len(c.Options.Credentials) > 0 {
		credentials = texts.item(kmipkit.Structure(kmipkit.TagAuthentication, c.Options.Credentials...))
	}
	if texts.err != nil {
		return texts.err
	}
	return given.WithC(func(options unsafe.Pointer) error {
		return use(&C.kmip_agility_connection{
			size:        C.size_t(unsafe.Sizeof(C.kmip_agility_connection{})),
			options:     (*C.kmip_options)(options),
			credentials: credentials,
		})
	})
}

func (c *Connection) toC(texts *cstrings) (C.kmip_agility_connection, error) {
	if c.CertificateFile == "" || c.KeyFile == "" {
		return C.kmip_agility_connection{}, argument(
			"a Connection needs CertificateFile and KeyFile: every connection is mutual TLS")
	}
	connection := C.kmip_agility_connection{
		size:             C.size_t(unsafe.Sizeof(C.kmip_agility_connection{})),
		host:             texts.of(c.Host),
		port:             C.uint16_t(c.Port),
		ca_file:          texts.of(c.CAFile),
		certificate_file: texts.of(c.CertificateFile),
		key_file:         texts.of(c.KeyFile),
		version:          C.uint32_t(c.Version),
		profile_product:  texts.of(c.ProfileProduct),
		profile_version:  texts.of(c.ProfileVersion),
		timeout_ms:       texts.milliseconds("Timeout", c.Timeout),
	}
	return connection, texts.err
}

// LoadProfileFile loads the server profile in the file at path
// (docs/profiles/format.md) into the agility library, so that a Connection
// may name it, as the core's kmipkit.LoadProfileFile loads it into the
// core's: each library has its own profiles, and a program that needs one
// in both loads it in both. An *Error of StatusInvalidArgument says why
// it is refused.
func LoadProfileFile(path string) error {
	var texts cstrings
	defer texts.free()
	c := texts.text(path)
	if texts.err != nil {
		return texts.err
	}
	return call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_profile_load_file(c, e)
	})
}

// LoadProfileText loads a server profile from its text, as LoadProfileFile
// does from a file.
func LoadProfileText(text string) error {
	var texts cstrings
	defer texts.free()
	c := texts.text(text)
	if texts.err != nil {
		return texts.err
	}
	return call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_profile_load_text(c, e)
	})
}

// Source is where a store reads its policies. A store takes it: it is used once.
type Source struct {
	owned[*C.kmip_agility_source]
	// connect has the function that gives its connections; the store that
	// takes the source has it then.
	connect *slot
}

func newSource(pointer *C.kmip_agility_source) *Source {
	return newAsking(pointer, &slot{})
}

func newAsking(pointer *C.kmip_agility_source, connect *slot) *Source {
	s := &Source{connect: connect}
	own(s, &s.owned, pointer, func(q *C.kmip_agility_source) {
		C.kmip_agility_source_free(q)
		connect.forget()
	})
	return s
}

// SourceFolder is every *.yaml / *.yml file of the folder path, one policy each.
func SourceFolder(path string) (*Source, error) {
	var texts cstrings
	defer texts.free()
	c := texts.text(path)
	if texts.err != nil {
		return nil, texts.err
	}
	var out *C.kmip_agility_source
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_source_folder(c, &out, e)
	}); err != nil {
		return nil, err
	}
	return newSource(out), nil
}

// SourceKMIP is the policies names, kept as Opaque Objects of that name in a KMS.
func SourceKMIP(connection Connection, names []string) (*Source, error) {
	if connection.needsAClient() {
		return SourceKMIPFunc(connection.itself, names)
	}
	var texts cstrings
	defer texts.free()
	var out *C.kmip_agility_source
	if err := connection.withC(&texts, func(c *C.kmip_agility_connection) (err error) {
		out, err = sourceKMIP(c, names)
		return err
	}); err != nil {
		return nil, err
	}
	return newSource(out), nil
}

// SourceKMIPFunc is SourceKMIP, connecting each time as connect says then: for a
// password, a certificate in memory or a host that changes while the store
// lives (docs/go/agility.md).
//
// The store calls it for each connection it opens, on the goroutine that opens
// it: the program's (Refresh, the first Guard) or one of the library's, maybe
// two at once. If it fails or panics, the store does not connect, and says why
// with the text of the error, also in the logs: it must have no password. The
// store waits for it, also to close: give a limit to what it waits for. Inside
// it, Refresh, Guard, CheckWith and Close of its store are an *Error of
// StatusInvalidArgument. From 1.5.0 on.
func SourceKMIPFunc(connect func() (Connection, error), names []string) (*Source, error) {
	return sourceAsking(connect, func(c *C.kmip_agility_connection) (*C.kmip_agility_source, error) {
		return sourceKMIP(c, names)
	})
}

// LoadVendor loads what a vendor's product adds to KMIP from the file at path, a
// vendor.yaml (vendors/README.md), into the agility library, so that the Vendors of
// the Options of a Connection may name it, as the core's kmipkit.LoadVendor loads
// it into the core's: each library has its own, and a program that needs one in both
// loads it in both. An *Error of StatusInvalidArgument says all that is wrong with
// it. From 1.6.0 on.
func LoadVendor(path string) error {
	var texts cstrings
	defer texts.free()
	c := texts.text(path)
	if texts.err != nil {
		return texts.err
	}
	return call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_vendor_load_file(c, e)
	})
}

// LoadVendorText loads it from the text of a vendor.yaml, as LoadVendor does
// from a file. From 1.6.0 on.
func LoadVendorText(text string) error {
	var texts cstrings
	defer texts.free()
	c := texts.text(text)
	if texts.err != nil {
		return texts.err
	}
	return call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_vendor_load_text(c, e)
	})
}

// sourceAsking is the source that source makes with a connection that asks connect.
func sourceAsking(
	connect func() (Connection, error),
	source func(*C.kmip_agility_connection) (*C.kmip_agility_source, error),
) (*Source, error) {
	c, handle, err := asking(connect)
	if err != nil {
		return nil, err
	}
	out, err := source(&c)
	if err != nil {
		handle.Delete()
		return nil, err
	}
	return newAsking(out, &slot{handles: []cgo.Handle{handle}}), nil
}

func sourceKMIP(c *C.kmip_agility_connection, names []string) (*C.kmip_agility_source, error) {
	var texts cstrings
	defer texts.free()
	list := make([]*C.char, len(names))
	for index, name := range names {
		list[index] = texts.text(name)
	}
	if texts.err != nil {
		return nil, texts.err
	}
	array, free := pointers(list)
	defer free()
	var out *C.kmip_agility_source
	err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_source_kmip(c, array, C.size_t(len(names)), &out, e)
	})
	return out, err
}

// SourceCentral is the policies a central server gives this program's
// certificate, pushed to it as they change (docs/agility/central-server.md).
func SourceCentral(connection Connection) (*Source, error) {
	if connection.needsAClient() {
		return SourceCentralFunc(connection.itself)
	}
	var texts cstrings
	defer texts.free()
	var out *C.kmip_agility_source
	if err := connection.withC(&texts, func(c *C.kmip_agility_connection) (err error) {
		out, err = sourceCentral(c)
		return err
	}); err != nil {
		return nil, err
	}
	return newSource(out), nil
}

// SourceCentralFunc is SourceCentral, connecting each time as connect says
// then, as in SourceKMIPFunc. From 1.5.0 on.
func SourceCentralFunc(connect func() (Connection, error)) (*Source, error) {
	return sourceAsking(connect, sourceCentral)
}

func sourceCentral(c *C.kmip_agility_connection) (*C.kmip_agility_source, error) {
	var out *C.kmip_agility_source
	err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_source_central(c, &out, e)
	})
	return out, err
}

// Close frees a source that was not given to a store.
func (s *Source) Close() error {
	s.close()
	return nil
}

// Unavailable is what a store does while a policy cannot be had.
type Unavailable uint32

const (
	// KeepLast keeps the last valid version in force (the default).
	KeepLast Unavailable = 0
	// RefuseAll refuses every request of its guards until it can be had.
	RefuseAll Unavailable = 1
)

// StoreOptions is how a store reads; the zero value of each field is its default.
type StoreOptions struct {
	// Every is how often it reads, on a goroutine of its own (at least
	// 10 ms); 0: never, the program calls Refresh. A central source is
	// pushed to.
	Every time.Duration
	// Floor is what no version may be weaker than; nil: none.
	Floor *Policy
	// SignedBy are the keys every policy must be signed by; nil: no signature
	// is asked for. An empty list that is not nil is an *Error of
	// StatusInvalidArgument, but one that nothing was appended to is nil: look
	// at its length if it is read from somewhere.
	SignedBy []*TrustedKey
	// ReconnectShortest and ReconnectLongest are the waits before
	// connecting again to a central server; 0: 1 second and 5 minutes.
	ReconnectShortest time.Duration
	ReconnectLongest  time.Duration
	// RememberSerials is a file where the serial of each policy is kept,
	// so that none goes down across restarts; "": none. From 1.6.0 on the
	// processes of one program may give the same file; two programs, two files.
	RememberSerials string
	// WhenUnavailable is what it does while a policy cannot be had.
	WhenUnavailable Unavailable
}

// ChangeKind is what happened to a policy of a store.
type ChangeKind uint32

const (
	// ChangeApplied: a new version was read, checked whole and put in force.
	ChangeApplied ChangeKind = 1
	// ChangeInvalid: a new version is invalid, or below the floor: the
	// previous one stays.
	ChangeInvalid ChangeKind = 2
	// ChangeUnavailable: the policy cannot be had, or the serial of its new
	// version cannot be written.
	ChangeUnavailable ChangeKind = 3
	// ChangeAvailable: it can be had again, unchanged.
	ChangeAvailable ChangeKind = 4
	// ChangeDeprecated: a new version says deprecated: true; it is no
	// longer applied.
	ChangeDeprecated ChangeKind = 5
	// ChangeWithdrawn: the source no longer gives it, and it is no longer
	// applied.
	ChangeWithdrawn ChangeKind = 6
	// ChangeKept: the source no longer gives it, and it stays in
	// force: with signatures, or because another needs it.
	ChangeKept ChangeKind = 7
)

// Change is what happened to the policy Policy of a store, and why.
type Change struct {
	// Policy is its name; empty for a file of the folder that does not say it.
	Policy  string
	Kind    ChangeKind
	Message string
}

// Stored is a policy of a store, and the fingerprint of the text it was
// read from.
type Stored struct {
	Policy      *Policy
	Fingerprint string
}

// Store is the policies of a source, read by the first Guard and again on
// Refresh, every Every, or as a central server pushes them, each checked
// whole before it is put in force; its guards follow it, and keep it alive.
// Its methods may be called from any goroutine.
type Store struct {
	owned[*C.kmip_agility_store]
	listener *slot
	checks   *slots
}

// NewStore is a store of source, which it takes, even if this fails; options
// nil: the defaults.
// Nothing is read yet: the first Guard is an *Error of StatusUnavailable if
// the source cannot give its policies.
func NewStore(source *Source, options *StoreOptions) (*Store, error) {
	if source == nil {
		return nil, argument("the source is nil")
	}
	// Closing the source does nothing once the library has it.
	defer source.close()
	if options == nil {
		options = &StoreOptions{}
	}
	keys, release, err := signers(options.SignedBy, "SignedBy")
	if err != nil {
		return nil, err
	}
	defer release()
	array, free := pointers(keys)
	defer free()
	var floor *C.kmip_agility_policy
	if options.Floor != nil {
		if floor, err = options.Floor.get(); err != nil {
			return nil, err
		}
		defer options.Floor.done()
	}
	var texts cstrings
	defer texts.free()
	c := C.kmip_agility_store_options{
		size:                  C.size_t(unsafe.Sizeof(C.kmip_agility_store_options{})),
		every_ms:              texts.milliseconds("Every", options.Every),
		floor:                 floor,
		signed_by:             array,
		signed_by_count:       C.size_t(len(keys)),
		reconnect_shortest_ms: texts.milliseconds("ReconnectShortest", options.ReconnectShortest),
		reconnect_longest_ms:  texts.milliseconds("ReconnectLongest", options.ReconnectLongest),
		remember_serials:      texts.of(options.RememberSerials),
		when_unavailable:      C.uint32_t(options.WhenUnavailable),
	}
	if texts.err != nil {
		return nil, texts.err
	}
	given, err := source.take(nil)
	if err != nil {
		return nil, err
	}
	var out *C.kmip_agility_store
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_store_new(given, &c, &out, e)
	}); err != nil {
		source.connect.forget()
		return nil, err
	}
	listener, connect, checks := &slot{}, source.connect, &slots{}
	s := &Store{listener: listener, checks: checks}
	own(s, &s.owned, out, func(q *C.kmip_agility_store) {
		C.kmip_agility_store_free(q)
		listener.forget()
		connect.forget()
		checks.forget()
	})
	return s, nil
}

// Guard is a guard of every policy of the store, in mode, which follows it.
func (s *Store) Guard(mode Mode) (*Guard, error) {
	pointer, err := s.get()
	if err != nil {
		return nil, err
	}
	defer s.done()
	var out *C.kmip_agility_guard
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_store_guard(pointer, C.uint32_t(mode), &out, e)
	}); err != nil {
		return nil, err
	}
	return newGuard(out, s), nil
}

// Policies are every policy it holds, with its fingerprint: copies, for
// the caller to close.
func (s *Store) Policies() ([]Stored, error) {
	pointer, err := s.get()
	if err != nil {
		return nil, err
	}
	defer s.done()
	var out *C.kmip_agility_stored
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_store_policies(pointer, &out, e)
	}); err != nil {
		return nil, err
	}
	defer C.kmip_agility_stored_free(out)
	stored := []Stored{}
	for index := range C.kmip_agility_stored_count(out) {
		stored = append(stored, Stored{
			Policy:      copyOf(C.kmip_agility_stored_policy(out, index)),
			Fingerprint: C.GoString(C.kmip_agility_stored_fingerprint(out, index)),
		})
	}
	return stored, nil
}

// Refresh reads the source now, as it does every Every: what changed.
func (s *Store) Refresh() ([]Change, error) {
	pointer, err := s.get()
	if err != nil {
		return nil, err
	}
	defer s.done()
	var out *C.kmip_agility_changes
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_store_refresh(pointer, &out, e)
	}); err != nil {
		return nil, err
	}
	defer C.kmip_agility_changes_free(out)
	changes := []Change{}
	for index := range C.kmip_agility_changes_count(out) {
		changes = append(changes, changeOf(C.kmip_agility_changes_at(out, index)))
	}
	return changes, nil
}

// OnChange calls listener with every change from now on, on the goroutine
// that read the policy (the store's, the one that calls Refresh or the
// first Guard, or the connection to a central server); nil stops it, and
// once that returns it is called no more. A panic of it is logged. It may
// use its store (a refresh tells its changes on the same goroutine) and close
// it, but not change any listener, its own or another's: that is an *Error of
// StatusInvalidArgument.
func (s *Store) OnChange(listener func(Change)) error {
	pointer, err := s.get()
	if err != nil {
		return err
	}
	defer s.done()
	var handle cgo.Handle
	if listener != nil {
		handle = cgo.NewHandle(listener)
	}
	return s.listener.change(handle, func() error {
		return call(func(e **C.kmip_agility_error) C.kmip_status {
			return C.kmipkit_agility_go_on_change(pointer, C.uintptr_t(handle), e)
		})
	})
}

// Close stops it and frees it, once the calls in progress on it end; its
// listener is called no more. Its guards keep the policies they have. From
// inside a listener, its own too, it waits for nothing, from 1.5.0 on: the last
// call in progress frees it. From inside a function that gives a connection, it
// is an *Error of StatusInvalidArgument, and the store stays open.
func (s *Store) Close() error {
	if C.kmipkit_agility_go_connecting() != 0 {
		return argument("a function that gives a connection cannot close a store")
	}
	if s.OnChange(nil) != nil {
		// Closed already, or this is inside a listener.
		s.leave()
		return nil
	}
	s.close()
	return nil
}
