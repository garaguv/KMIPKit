package main

// The machinery of the suite: connecting, running one check without letting
// it stop the run, recording what happened, and cleaning up. The
// counterpart of verifications/runners/c/harness.c and verifications/runners/rust/src/harness.rs.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// ctx is the context of every request: the run has no deadline of its own
// (--timeout is the library's, per read and write).
var ctx = context.Background()

// ---- KMIP versions ----------------------------------------------------------

// allVersions are the versions KMIPKit speaks, oldest first.
var allVersions = []kmipkit.Version{kmipkit.Version20, kmipkit.Version21, kmipkit.Version30}

// versionLabel is "2.0", "2.1", "3.0".
func versionLabel(v kmipkit.Version) string { return v.String() }

// versionFromLabel is the version with that label.
func versionFromLabel(label string) (kmipkit.Version, bool) {
	for _, v := range allVersions {
		if versionLabel(v) == label {
			return v, true
		}
	}
	return 0, false
}

// ---- Transports and configurations --------------------------------------------

// transport is how messages travel to the server.
type transport int

const (
	transportTTLVTLS   transport = iota // TTLV straight over TLS (--tls-port, 5696)
	transportTTLVHTTPS                  // TTLV in HTTPS requests (--https-port, 5696)
	transportJSONHTTPS                  // JSON in HTTPS requests
	transportXMLHTTPS                   // XML in HTTPS requests
	transportCount
)

// label is "TTLV/TLS"...
func (t transport) label() string {
	return [...]string{"TTLV/TLS", "TTLV/HTTPS", "JSON/HTTPS", "XML/HTTPS"}[t]
}

// key is the name of the transport in --transports: "ttlv-tls"...
func (t transport) key() string {
	return [...]string{"ttlv-tls", "ttlv-https", "json-https", "xml-https"}[t]
}

// numberOption is the number an option holds, or fallback if it is not
// set. A value that is not a number from 0 to maximum ends the program: the
// run cannot say anything true about a server it did not reach as asked.
func numberOption(name string, fallback, maximum int64, what string) int64 {
	value := option(name)
	if value == "" {
		return fallback
	}
	number, err := strconv.ParseInt(value, 10, 64)
	if err != nil || number < 0 || number > maximum {
		fmt.Fprintf(os.Stderr, "kmipkit-verify-go: --%s %s: %s\n", name, value, what)
		os.Exit(1)
	}
	return number
}

// connectionOption is what --connection says: a connection kept open
// unless told otherwise.
func connectionOption() kmipkit.ConnectionMode {
	switch value := option("connection"); value {
	case "", "persistent":
		return kmipkit.ConnectionPersistent
	case "per-request":
		return kmipkit.ConnectionPerRequest
	default:
		fmt.Fprintf(os.Stderr, "kmipkit-verify-go: --connection %s: persistent or per-request\n", value)
		os.Exit(1)
		return 0
	}
}

func portOption(name string, fallback uint16) uint16 {
	return uint16(numberOption(name, int64(fallback), 65535, "a port is a number"))
}

func httpsPath() string {
	if path := option("https-path"); path != "" {
		return path
	}
	return "/kmip"
}

// port is the port of the server for this transport.
func (t transport) port() uint16 {
	if t == transportTTLVTLS {
		return portOption("tls-port", 5696)
	}
	return portOption("https-port", 5696)
}

// address is the port and, over HTTPS, the path the transport uses in this run.
func (t transport) address() string {
	if t == transportTTLVTLS {
		return fmt.Sprintf("port %d", t.port())
	}
	return fmt.Sprintf("port %d, path `%s`", t.port(), httpsPath())
}

// way is how the library behaves in a check. Every check is tried the
// standard way first, and the flexible way only if that does not pass.
type way int

const (
	// wayStandard: the library as it is by default: what KMIP says and
	// nothing else.
	wayStandard way = iota
	// wayFlexible: with the options it has to adapt to a server turned on:
	// enumerations in hexadecimal in JSON and XML, the attributes of a
	// response that cannot be read kept instead of failing, and the items of
	// the product --vendor names, by name. With --profile, the settings of
	// that profile instead.
	wayFlexible
)

// config is one way of talking to the server: every check runs once per
// configuration.
type config struct {
	version   kmipkit.Version
	transport transport
}

// label is "2.1 TTLV/TLS".
func (c config) label() string { return versionLabel(c.version) + " " + c.transport.label() }

// reach is how a check about the connection itself reaches the server: the
// options of the run, changed. The zero value changes nothing.
type reach struct {
	minimumTLS kmipkit.TLSVersion // the oldest TLS accepted; 0: as the run
	maximumTLS kmipkit.TLSVersion // the newest TLS offered; 0: as the run
	// address is another address of the server. Its certificate is still
	// checked against --server-name or --host.
	address string
	// noCredential: no credential in the requests, even if --username gives
	// one.
	noCredential bool
	// groups are the TLS key exchange groups to offer, in OpenSSL's syntax;
	// "": OpenSSL's list.
	groups string
	// port is another port; 0: that of the run.
	port uint16
}

// connect connects as the options say, changed as r says, over t, in
// version (0: the one the library negotiates), with the library behaving the
// way asked.
func connect(t transport, version kmipkit.Version, w way, r reach) (*kmipkit.Client, error) {
	return kmipkit.Connect(connectOptions(t, version, w, r))
}

// connectOptions are the options connect connects with, for a check that
// wants a pool, or says more of the connection.
func connectOptions(t transport, version kmipkit.Version, w way, r reach) *kmipkit.Options {
	options := &kmipkit.Options{
		Host:                     option("host"),
		CAFile:                   option("ca"),
		ServerName:               option("server-name"),
		CipherList:               option("cipher-list"),
		Groups:                   r.groups,
		InsecureSkipVerification: option("insecure") != "",
		AllowCommonName:          option("allow-common-name") != "",
		MinimumTLSVersion:        r.minimumTLS,
		MaximumTLSVersion:        r.maximumTLS,
	}
	if r.address != "" {
		if options.ServerName == "" {
			// The certificate is still checked against the name of --host.
			options.ServerName = options.Host
		}
		options.Host = r.address
	}
	if option("cert") != "" && option("key") != "" {
		options.CertificateFile = option("cert")
		options.KeyFile = option("key")
	}
	if path := option("pkcs12"); path != "" {
		archive, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "kmipkit-verify-go: %s cannot be read\n", path)
			os.Exit(1)
		}
		options.PKCS12 = archive
		options.PKCS12Password = kmipkit.SecretText(option("pkcs12-password"))
	}
	if option("timeout") != "" {
		options.Timeout = time.Duration(numberOption("timeout", 30, 86400, "a number of seconds")) * time.Second
	}
	options.Connection = connectionOption()
	if version != 0 {
		options.Version = version
	}
	options.Port = t.port()
	if r.port != 0 {
		options.Port = r.port
	}
	if t != transportTTLVTLS {
		options.HTTPS = true
		options.HTTPSPath = httpsPath()
	}
	switch t {
	case transportJSONHTTPS:
		options.Encoding = kmipkit.EncodingJSON
	case transportXMLHTTPS:
		options.Encoding = kmipkit.EncodingXML
	}
	if profile, _ := serverProfile(); w == wayFlexible && profile != nil {
		options.Profile = profile
		if vendor := option("vendor"); vendor != "" {
			options.Vendors = []kmipkit.Vendor{{Product: vendor}}
		}
	} else if w == wayFlexible {
		options.EnumerationNames = kmipkit.EnumerationNamesHexadecimal
		options.MaskNames = kmipkit.MaskNamesNumber
		options.UnreadableAttributes = kmipkit.UnreadableAttributesKeep
		if vendor := option("vendor"); vendor != "" {
			options.Vendors = []kmipkit.Vendor{{Product: vendor}}
			options.ExtensionNames = kmipkit.ExtensionNamesByName
		}
	}
	if option("username") != "" && !r.noCredential {
		options.Username = option("username")
		options.Password = kmipkit.SecretText(option("password"))
	}
	return options
}

// ---- Outcomes and records -----------------------------------------------------

// area is the table of the report a check belongs to.
type area int

const (
	areaOperation area = iota
	areaMessage
	areaConnection
	areaObjectType
	areaBaseObject
	areaTransparentKey
	areaKeyFormat
	areaKeyGeneration
	areaKeyPair
	areaEncryption
	areaSignature
	areaMac
	areaHash
	areaDerivation
	areaWrapping
	areaAttribute
	areaVersion
	areaRotation
	areaPolicies
	areaRotate
	areaMigrate
	areaInventory
	areaCertificates
	areaStore
	areaCentral
	areaEnvelope
	areaFields
	areaBlindIndex
	areaSecrets
	areaTokens
	areaPlatformKeys
	areaCloud
	areaServers
	areaPool
	areaAsync
	areaCancel
	areaBatches
	areaRetry
	areaHooks
	areaErrors
	areaCalls
	areaListener
	areaProfile
	areaVendorCosmian
	areaVendorCases
)

// outcomeKind is what a check found.
type outcomeKind int

const (
	// outcomePass: the server did it and the result is right.
	outcomePass outcomeKind = iota
	// outcomeRefused: the server refused or failed: Result Status other
	// than Success.
	outcomeRefused
	// outcomeLibrary: the library could not write the request or read the
	// response.
	outcomeLibrary
	// outcomeWrong: everything was exchanged, and the result is not what it
	// must be.
	outcomeWrong
	// outcomeNotInVersion: the library says the request does not exist in
	// this KMIP version.
	outcomeNotInVersion
	// outcomeTransport: the message could not be exchanged.
	outcomeTransport
	// outcomeFlexible: the check passes only the flexible way; text keeps
	// the outcome of the standard way.
	outcomeFlexible
	// outcomeNotRun: nothing was tried, and why: an option of the run, or
	// something of the server, that the check needs and is not there. It is
	// no failure.
	outcomeNotRun
)

// name is a short name of the kind of outcome: "pass", "server refuses"...
func (k outcomeKind) name() string {
	return [...]string{"pass", "server refuses", "library error", "wrong result",
		"not in this version", "transport error", "pass, flexible only", "not run"}[k]
}

type outcome struct {
	kind outcomeKind
	// step is the step that failed (refused, library, transport).
	step string
	// reason is the name of the Result Reason (refused).
	reason string
	// message is the Result Message (refused).
	message string
	// text is the outcome in one line, as the report shows it.
	text string
}

// isPass: the check passes, the standard way or the flexible one.
func (o outcome) isPass() bool { return o.kind == outcomePass || o.kind == outcomeFlexible }

// isStandardPass: the check passes with the library as it is by default.
func (o outcome) isStandardPass() bool { return o.kind == outcomePass }

// counts: it says something of the server. Neither what was not run nor what
// the version of KMIP does not have is in a total.
func (o outcome) counts() bool { return o.kind != outcomeNotRun && o.kind != outcomeNotInVersion }

func notRunOutcome(why string) outcome { return outcome{kind: outcomeNotRun, text: "not run: " + why} }

func wrongOutcome(what string) outcome {
	return outcome{kind: outcomeWrong, text: "wrong result: " + what}
}

func outcomeAt(kind outcomeKind, step, what, message string) outcome {
	return outcome{kind: kind, step: step, text: fmt.Sprintf("%s at %s: %s", what, step, message)}
}

// outcomeRefused: the server refused step; reason is its Result Reason (0:
// none) and said its Result Message.
func outcomeRefusedBy(step string, reason uint32, said string) outcome {
	o := outcome{kind: outcomeRefused, step: step, message: said}
	if reason == 0 {
		o.reason = "no Result Reason"
	} else if name, ok := kmipkit.ValueName(kmipkit.TagResultReason, reason); ok {
		o.reason = name
	} else {
		o.reason = fmt.Sprintf("0x%08X", reason)
	}
	o.text = fmt.Sprintf("server refuses %s: %s: %s", step, o.reason, said)
	// The one reason that says whose it is (KMIP 2.1, 11.48.2).
	if reason == uint32(kmipkit.ResultReasonConstraintViolation) {
		o.text += " (a constraint set in the server, and not a fault of it)"
	}
	return o
}

// isTransportFailure: the message could not be exchanged.
func isTransportFailure(status kmipkit.Status) bool {
	switch status {
	case kmipkit.StatusConnection, kmipkit.StatusTimeout, kmipkit.StatusTLS, kmipkit.StatusHTTP:
		return true
	}
	return false
}

// failure is the *kmipkit.Error of a failed call; one made of the error's
// text if it is another error (it is not: every error of the binding is one).
func failure(err error) *kmipkit.Error {
	var failed *kmipkit.Error
	if errors.As(err, &failed) {
		return failed
	}
	return &kmipkit.Error{Kind: kmipkit.StatusInternal, Message: err.Error()}
}

// classify is what a failed call means for the check that made it.
func classify(step string, err error) outcome {
	failed := failure(err)
	message := failed.Message
	if message == "" {
		message = failed.Kind.String()
	}
	if failed.Kind == kmipkit.StatusServer {
		return outcomeRefusedBy(step, uint32(failed.ResultReason), failed.ResultMessage)
	}
	if failed.Kind == kmipkit.StatusInvalidRequest && failed.NotInVersion {
		return outcome{kind: outcomeNotInVersion, text: "not in this version: " + message}
	}
	if isTransportFailure(failed.Kind) {
		return outcomeAt(outcomeTransport, step, "transport error", message)
	}
	if failed.Kind == kmipkit.StatusConfiguration {
		// What the library cannot do with what it has: a public key it cannot read.
		return outcomeAt(outcomeLibrary, step, "library error", message)
	}
	var what string
	if failed.Kind == kmipkit.StatusInvalidRequest || failed.Kind == kmipkit.StatusInvalidArgument {
		// Nothing was sent.
		what = "the request cannot be encoded: " + message
	} else {
		// The detail says where in the answer, and what was found.
		what = "the response cannot be read: " + message
		if detail := failed.Detail(); detail != "" {
			what += " (" + detail + ")"
		}
	}
	return outcomeAt(outcomeLibrary, step, "library error", what)
}

// record is one check, in one configuration.
type record struct {
	area    area
	row     string // the row of the table: an operation, an algorithm...
	variant string // what is tried for that row
	sent    string // the requests of the check, for the detail list
	config  config
	outcome outcome
	notes   []string // facts worth showing next to the outcome
}

// ---- The session --------------------------------------------------------------

// session is a connection in one configuration, and what the checks did
// with it.
type session struct {
	config  config
	way     way             // how the library behaves in the running attempt
	client  *kmipkit.Client // nil until a step needs it
	reach   reach           // how the running check reaches the server
	records []record
	created []string // objects to destroy when the check ends
	system  []string // users, groups and credentials (KMIP 3.0), destroyed after the rest
	notes   []string // of the running check
	counter int      // for names
	ran     bool     // whether the last check ran (--suite and --only skip some)
	// operations are those the server lists in Query, by their names, once
	// asked; none if it does not say.
	operations      []string
	askedOperations bool
	// leftBehind are objects that could not be destroyed.
	leftBehind []string
	failed     bool    // whether the running attempt has a failure
	failure    outcome // that failure
	// releases free what is not Go memory (OpenSSL keys) when the attempt ends.
	releases []func()
}

func newSession(c config) *session { return &session{config: c, way: wayStandard} }

func (s *session) dropClient() {
	if s.client != nil {
		s.client.Close()
		s.client = nil
	}
}

// close closes the connection and frees what the session holds but its
// records and leftBehind.
func (s *session) close() {
	s.release()
	s.dropClient()
	s.created = nil
	s.system = nil
	s.notes = nil
	s.failed = false
}

// keep runs release when the attempt ends, however it ends: for memory Go
// does not manage (local.go).
func (s *session) keep(release func()) { s.releases = append(s.releases, release) }

// release frees what the attempt that just ended kept, the last thing first.
func (s *session) release() {
	for len(s.releases) > 0 {
		last := s.releases[len(s.releases)-1]
		s.releases = s.releases[:len(s.releases)-1]
		last()
	}
}

// version is the KMIP version of the session.
func (s *session) version() kmipkit.Version { return s.config.version }

// vendorIs reports whether --vendor names this product, which is a part of
// the suite vendor ("cosmian").
func vendorIs(product string) bool {
	vendor, known := kmipkit.VendorProduct(option("vendor"))
	return known && strings.HasPrefix(strings.ToLower(vendor), product)
}

// setFailure records the failure of the running attempt. Only the first one
// counts: what comes after it is its consequence.
func (s *session) setFailure(failure outcome) {
	if s.failed {
		return
	}
	s.failed = true
	s.failure = failure
}

// connection is the client, connecting first if there is no connection;
// nil, with the failure recorded, if it cannot connect.
func (s *session) connection() *kmipkit.Client {
	if s.client == nil {
		client, err := connect(s.config.transport, s.config.version, s.way, s.reach)
		if err != nil {
			// A check that reaches the server in another way may fail to
			// connect without the server being out of reach.
			step := "connect"
			if s.reach != (reach{}) {
				step = "connect as the check asks"
			}
			s.setFailure(outcomeAt(outcomeTransport, step, "transport error", failure(err).Message))
			return nil
		}
		s.client = client
	}
	return s.client
}

// reconnect forgets the connection, so that the next request opens a clean one.
func (s *session) reconnect() { s.dropClient() }

// reachAs reaches the server as r says until the check ends, on a new
// connection.
func (s *session) reachAs(r reach) {
	s.reach = r
	s.dropClient()
}

// reachAsTheRun goes back to the options of the run, after a check that
// changed them.
func (s *session) reachAsTheRun() {
	if s.reach != (reach{}) {
		s.reach = reach{}
		s.dropClient()
	}
}

// withCredential sends every request from now on with credential (a
// Credential structure) too, on a new connection that the next check does
// not inherit.
func (s *session) withCredential(credential *kmipkit.Item) bool {
	s.dropClient()
	if s.connection() == nil {
		return false
	}
	if err := s.client.AddCredential(credential); err != nil {
		return s.failStep("Credential", err)
	}
	return true
}

// send sends one operation and settles its result: true if the server did
// it, and then response is filled. If it is false the failure is recorded,
// with step naming the request.
func (s *session) send(step string, request kmipkit.Request, response kmipkit.Response) bool {
	return s.sendWith(step, request, response, nil)
}

// sendWith is send with the options of the call.
func (s *session) sendWith(step string, request kmipkit.Request, response kmipkit.Response,
	options *kmipkit.CallOptions) bool {
	client := s.connection()
	if client == nil {
		return false
	}
	return s.settle(step, client.SendWith(ctx, request, response, options))
}

// settle is what err means for the check: true if it is nil.
func (s *session) settle(step string, err error) bool {
	if err == nil {
		return true
	}
	if isTransportFailure(failure(err).Kind) {
		// The connection may be unusable: the next request opens another.
		s.dropClient()
	}
	return s.failStep(step, err)
}

// failStep records what a failed call means, for the checks that talk to
// the client themselves (batches). Always returns false.
func (s *session) failStep(step string, err error) bool {
	s.setFailure(classify(step, err))
	return false
}

// failRefused records that the server refused step with this Result Reason
// (0: none) and Result Message, for the checks that read the response
// message themselves. Always returns false.
func (s *session) failRefused(step string, reason uint32, message string) bool {
	s.setFailure(outcomeRefusedBy(step, reason, message))
	return false
}

// failWrong fails the check: everything was exchanged and the result is not
// what it must be. Always returns false.
func (s *session) failWrong(format string, values ...any) bool {
	s.setFailure(wrongOutcome(fmt.Sprintf(format, values...)))
	return false
}

// failNotRun ends the check as one that is not run, for something it needs
// that only shows while it runs. Always returns false.
func (s *session) failNotRun(why string) bool {
	s.setFailure(notRunOutcome(why))
	return false
}

// ensure fails the check with failWrong unless condition holds; returns
// condition.
func (s *session) ensure(condition bool, format string, values ...any) bool {
	if !condition {
		s.setFailure(wrongOutcome(fmt.Sprintf(format, values...)))
	}
	return condition
}

// wasRefused: the running attempt failed because the server refused a request.
func (s *session) wasRefused() bool { return s.failed && s.failure.kind == outcomeRefused }

// refusalReason is the name of the Result Reason of that refusal.
func (s *session) refusalReason() string {
	if !s.wasRefused() {
		return ""
	}
	return s.failure.reason
}

// refusalStep is the step the server refused.
func (s *session) refusalStep() string { return s.failure.step }

// refusalMessage is the Result Message of that refusal.
func (s *session) refusalMessage() string {
	if !s.wasRefused() {
		return ""
	}
	return s.failure.message
}

// wasLibraryError: the running attempt failed in the library, not at the server.
func (s *session) wasLibraryError() bool { return s.failed && s.failure.kind == outcomeLibrary }

// forgive forgets the failure of the running attempt: a check that expected
// it goes on.
func (s *session) forgive() { s.failed = false; s.failure = outcome{} }

// newName is a name no other object of this run has.
func (s *session) newName() string {
	// The label without what a name is better without: "21TTLVTLS".
	label := strings.NewReplacer(" ", "", "/", "", ".", "").Replace(s.config.label())
	s.counter++
	return fmt.Sprintf("kmipkit-interop-%d-%s-%d", os.Getpid(), label, s.counter)
}

// enumName is the name the specification gives to value of the enumeration
// that tag holds ("Operation Not Supported"), or the number as 0x00000000
// when the value has no name. This is how the Rust library prints an
// enumeration value.
func enumName(tag kmipkit.Tag, value uint32) string {
	if name, ok := kmipkit.ValueName(tag, value); ok {
		return name
	}
	return fmt.Sprintf("0x%08X", value)
}

// tagLabel is the name of a tag, or its number as 0x000000.
func tagLabel(tag kmipkit.Tag) string {
	name := tag.String()
	if strings.HasPrefix(name, "0x") {
		return fmt.Sprintf("0x%06X", uint32(tag))
	}
	return name
}

// track remembers an object to destroy when the check ends.
func (s *session) track(id string) {
	if id != "" {
		s.created = append(s.created, id)
	}
}

// trackSystem remembers a user, a group or a credential to remove when the
// check ends. The standard does not say that Destroy does it, so where it is
// refused Obliterate is tried; one that neither removes is reported as left
// on the server, because it may let somebody in.
func (s *session) trackSystem(id string) {
	if id != "" {
		s.system = append(s.system, id)
	}
}

// leave says that the server may have something, by a name: nothing is done to
// it, since what has that name was not seen.
func (s *session) leave(name string) { s.leftBehind = append(s.leftBehind, name) }

// note adds a fact to the record of the running check.
func (s *session) note(format string, values ...any) {
	s.notes = append(s.notes, fmt.Sprintf(format, values...))
}

// destroyAll destroys objects, the last one made first. left are those that
// could not be: with the connection lost, also the ones before.
func destroyAll(client *kmipkit.Client, created []string) (left []string, lost bool) {
	reason := kmipkit.Structure(kmipkit.TagRevocationReason,
		kmipkit.Enumeration(kmipkit.TagRevocationReasonCode, kmipkit.RevocationReasonCodeCessationOfOperation))
	for i := len(created) - 1; i >= 0; i-- {
		id := kmipkit.TextID(created[i])
		// Only an active object needs revoking; the result does not matter.
		_, _ = client.Revoke(ctx, &kmipkit.RevokeRequest{UniqueIdentifier: id, RevocationReason: reason})
		destroy := &kmipkit.DestroyRequest{UniqueIdentifier: id}
		_, err := client.Destroy(ctx, destroy)
		if err != nil && failure(err).Kind == kmipkit.StatusServer {
			// An archived object is not destroyed until it is recovered.
			if _, refused := client.Recover(ctx, &kmipkit.RecoverRequest{UniqueIdentifier: id}); refused == nil {
				_, err = client.Destroy(ctx, destroy)
			}
		}
		if err != nil && failure(err).Kind == kmipkit.StatusServer {
			// Destroyed already, with its key pair or by the check, or
			// refused and still there. Some servers still answer for the
			// record of what they destroyed.
			if !isNotThere(err) && exists(client, created[i]) {
				left = append(left, created[i])
			}
		} else if err != nil {
			return append(left, created[:i+1]...), true
		}
	}
	return left, false
}

// cleanUp destroys the objects of the check that just ended, whatever state
// they are in.
func (s *session) cleanUp() {
	created, system := s.created, s.system
	s.created, s.system = nil, nil
	if len(created) == 0 && len(system) == 0 {
		return
	}
	// A check may have left credentials on the connection, or broken it.
	if s.client == nil {
		client, err := connect(s.config.transport, s.config.version, s.way, reach{})
		if err != nil {
			s.leftBehind = append(append(s.leftBehind, created...), system...)
			return
		}
		s.client = client
	}
	left, lost := destroyAll(s.client, created)
	s.leftBehind = append(s.leftBehind, left...)
	if lost {
		s.leftBehind = append(s.leftBehind, system...)
		s.dropClient()
		return
	}
	// The last one made first: a user before its credential.
	for i := len(system) - 1; i >= 0; i-- {
		id := kmipkit.TextID(system[i])
		if _, err := s.client.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: id}); err == nil {
			continue
		}
		if _, err := s.client.Obliterate(ctx, &kmipkit.ObliterateRequest{UniqueIdentifier: id}); err != nil {
			s.leftBehind = append(s.leftBehind, system[i])
		}
	}
}

// isNotThere reports whether a server says with this error that it does not
// have the object.
func isNotThere(err error) bool {
	if failure(err).Kind != kmipkit.StatusServer {
		return false
	}
	switch failure(err).ResultReason {
	case kmipkit.ResultReasonItemNotFound, kmipkit.ResultReasonObjectNotFound, kmipkit.ResultReasonObjectDestroyed:
		return true
	}
	return false
}

// exists reports whether the server still has an object it did not destroy:
// it answers for it with a State other than the destroyed ones, or does not
// say that it has it no more.
func exists(client *kmipkit.Client, id string) bool {
	answer, err := client.GetAttributes(ctx, &kmipkit.GetAttributesRequest{
		UniqueIdentifier:    kmipkit.TextID(id),
		AttributeReferences: []*kmipkit.Item{makeReference(kmipkit.TagState)},
	})
	if err != nil {
		return !isNotThere(err)
	}
	value, _ := itemsGet(attributeArray(answer.Attributes), kmipkit.TagState).AsEnumeration()
	state := kmipkit.State(value)
	return state != kmipkit.StateDestroyed && state != kmipkit.StateDestroyedCompromised
}

// checkBody is the body of a check: true if it passes.
type checkBody func(s *session) bool

// attempt runs the body once and says how it went; frees what it kept.
func (s *session) attempt(body checkBody) outcome {
	s.forgive()
	passed := body(s)
	s.reachAsTheRun()
	var result outcome
	switch {
	case passed:
		result = outcome{kind: outcomePass, text: "pass"}
		s.forgive()
	case s.failed:
		result = s.failure
		s.forgive()
	default:
		result = wrongOutcome("the check failed without saying why")
	}
	s.release()
	return result
}

// check runs one check and records its outcome; whatever it created is
// destroyed afterwards.
//
// The check is tried the standard way. If it does not pass, it is tried
// again the flexible way, from the start and on a new connection: passing
// either way is passing (the record says which), and only failing both is
// failing. Then the record is the flexible way's, the furthest the check got
// (the server could read what it was sent), and the standard way's failure is
// a note if it was another.
func (s *session) check(a area, row, variant, sent string, body checkBody) {
	s.checkIf(a, row, variant, sent, nil, body)
}

// checkIf is a check that cannot be done without some needs, each an option
// of the run (--to-host) or an operation of the server (Re-key). If one is not
// there it is not run, and the record says which.
func (s *session) checkIf(a area, row, variant, sent string, needs []string, body checkBody) {
	s.ran = asks(a, row)
	if !s.ran {
		return
	}
	if why := s.lacks(needs); why != "" {
		s.notRun(a, row, variant, sent, why)
		return
	}
	s.notes = nil
	left := len(s.leftBehind)
	result := s.attempt(body)
	// What the standard does not have in this version, no option adds; nor
	// what the server lacks. Nor what was left other than it was: a second time
	// would take it for what there was.
	if !result.isPass() && result.counts() && len(s.leftBehind) == left {
		s.cleanUp()
		s.notes = nil
		s.way = wayFlexible
		s.dropClient()
		flexible := s.attempt(body)
		if flexible.isPass() {
			result = outcome{kind: outcomeFlexible,
				text: "pass only the flexible way; the standard way: " + result.text}
		} else {
			// Both ways fail: the record is the flexible way's, the furthest
			// the check got, and the standard way's failure a note if it was
			// another.
			if flexible.kind != result.kind || flexible.text != result.text {
				s.note("the standard way: %s", result.text)
			}
			result = flexible
		}
		s.cleanUp()
		s.way = wayStandard
		s.dropClient()
	}
	if option("verbose") != "" || !result.isPass() {
		fmt.Printf("[%s] %s / %s: %s\n", s.config.label(), row, variant, result.text)
	}
	s.records = append(s.records, record{
		area: a, row: row, variant: variant, sent: sent, config: s.config,
		outcome: result, notes: s.notes,
	})
	s.notes = nil
	s.cleanUp()
}

// notRun records that a check was not run, and why.
func (s *session) notRun(a area, row, variant, sent, why string) {
	s.ran = asks(a, row)
	if !s.ran {
		return
	}
	result := notRunOutcome(why)
	fmt.Printf("[%s] %s / %s: %s\n", s.config.label(), row, variant, result.text)
	s.records = append(s.records, record{
		area: a, row: row, variant: variant, sent: sent, config: s.config, outcome: result,
	})
}

// lacks is what is not there of what a check needs, as a sentence; "" if
// nothing is. The options first, since whoever runs this can give them.
func (s *session) lacks(needs []string) string {
	var options, operations []string
	for _, need := range needs {
		if name, isOption := strings.CutPrefix(need, "--"); !isOption {
			operations = append(operations, need)
		} else if option(name) == "" {
			options = append(options, need)
		}
	}
	if len(options) > 0 {
		return "needs " + strings.Join(options, " and ")
	}
	if len(operations) == 0 {
		return ""
	}
	listed := s.listedOperations()
	if len(listed) == 0 {
		return "" // The server does not say: everything is tried.
	}
	missing := slices.DeleteFunc(operations, func(name string) bool { return slices.Contains(listed, name) })
	if len(missing) == 0 {
		return ""
	}
	return fmt.Sprintf("the server has no %s, as Query says", strings.Join(missing, ", no "))
}

// listedOperations are the operations of Query, by their names in KMIP; none
// if the server does not say.
func (s *session) listedOperations() []string {
	if s.askedOperations {
		return s.operations
	}
	s.askedOperations = true
	client, err := connect(s.config.transport, s.config.version, wayFlexible, reach{})
	if err != nil {
		return nil
	}
	defer client.Close()
	answer, err := client.Query(ctx, &kmipkit.QueryRequest{
		QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations},
	})
	if err != nil {
		return nil
	}
	for _, operation := range answer.Operations {
		s.operations = append(s.operations, enumName(kmipkit.TagOperation, uint32(operation)))
	}
	return s.operations
}

// also records, for another row, the outcome the last check had: one
// exchange can be the evidence for two tables.
func (s *session) also(a area, row string) {
	if !s.ran || len(s.records) == 0 || !asksRow(tableOf(a), row) {
		return
	}
	last := s.records[len(s.records)-1]
	s.records = append(s.records, record{
		area: a, row: row, variant: last.variant, sent: last.sent, config: last.config,
		outcome: last.outcome, notes: append([]string(nil), last.notes...),
	})
}
