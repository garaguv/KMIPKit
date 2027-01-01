// Package kmipkit is a client of the Key Management Interoperability Protocol
// (KMIP 2.0, 2.1 and 3.0): every operation, over TLS or HTTPS, in TTLV, JSON
// or XML. It is the Go binding of KMIPKit, built with cgo on its C ABI (the
// library kmipkit_c and the header kmipkit.h); docs/go.md in the repository
// is the guide, and docs/go/ has a page per task.
//
// # Building
//
// The package needs cgo and the native library kmipkit_c, of the ABI it is
// built for ([ABI]): the archive of a release of the C library, or a build
// from the repository. It finds it with pkg-config (kmipkit.pc), or, with
// the build tag kmipkit_manual, through CGO_CFLAGS and CGO_LDFLAGS. With cgo off
// the build stops with "kmipkit needs cgo: set CGO_ENABLED=1 and install a
// C compiler". The tag kmipkit_no_async leaves
// out [AsyncPool], for a library built without it. docs/go/install.md has
// the details: run-time paths, Windows, static linking, cross-compiling.
//
// # The shape
//
// A request is a Go structure of the operation, a response is another, and
// a [Client] sends one and fills the other:
//
//	client, err := kmipkit.Connect(&kmipkit.Options{Host: "kms.example.com", CAFile: "ca.pem"})
//	if err != nil { ... }
//	defer client.Close()
//	got, err := client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)})
//
// The requests programs write most also have the shortcuts of the Rust
// client, with its names and defaults: a constructor of the request,
// refined with options ([NewGetRequest], [NewEncryptRequest] with [WithIV];
// Rust's client.get(id) and client.encrypt(id, data).iv(iv)), and the
// methods CreateAESKey and CreateSymmetricKey of a Client, a Pool and an
// AsyncPool, which send at once:
//
//	created, err := client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("backups"))
//	got, err := client.Get(ctx, kmipkit.NewGetRequest(created.UniqueIdentifier))
//
// Retire, a method of the three too, is Rust's client.retire: it revokes an
// object only if it is Active, then destroys it. docs/go/shortcuts.md
// lists them.
//
// Every structure of KMIP that a request does not spell out (Cryptographic
// Parameters, a key, a certificate) is an [Item]: a tag and a value, or a
// tag and the items inside it. Attributes are [Attributes], a list of items.
//
// Tags, enumeration values and mask bits are typed constants generated from
// the tables of the specification: [TagUniqueIdentifier],
// [ObjectTypeSymmetricKey], [CryptographicUsageMaskEncrypt].
//
// # Servers that differ
//
// The library writes what KMIP says. For a server that reads only some of
// the forms KMIP allows in JSON and XML, [Options.Profile] (from
// [FindProfile]) sets what that product needs; the fields of [Options] come
// before the profile, and those of [CallOptions] (or of a [Batch]) before
// the connection's, for one request. [Client.SendRaw] gives the payload of
// a response the library will not read, as the server sent it. docs/profiles.md
// lists every setting.
//
// # What a server sends
//
// A [Handler] answers Put, Notify and Query on the connections a server
// opens to a [Listener] ([Listen]), or on the client's own ([Client.Serve]).
// [Listener.Accept] waits 5 minutes unless [ListenerOptions.AcceptTimeout]
// says otherwise, and then fails with [StatusTimeout]: accept again.
// [Listener.Close], from any goroutine, interrupts it: it then fails with
// [StatusListenerClosed], the end of accepting.
//
// # Errors and logs
//
// Every failure but the end of a context, whose own error is returned, is an
// [*Error]: one of the server ([ErrServer] with
// errors.Is), which answered and refused, or one of the library
// ([ErrLibrary]), with no answer to act on. The library's own logs are off
// until [EnableLogging] gives them to log/slog, or KMIPKIT_LOG=debug writes
// them to the standard error.
//
// # Goroutines and contexts
//
// A [Client] is one connection; goroutines may share it and take turns. A
// [Pool] lends connections to goroutines that send at the same time, and an
// [AsyncPool] keeps many requests in flight on one thread of the library.
//
// A call of a Client or a Pool waits in C, holding its OS thread, and its
// context is looked at only before the request is sent: a request on the
// wire is bounded by [Options.Timeout] for each read and write and by
// [Options.ExchangeTimeout] as a whole, and waiting for a connection of a
// pool by [Options.PoolWait]. An AsyncPool stops waiting when the context
// ends, and abandons the request: one that waits for a connection is not
// sent, and the connection of one already sent is closed.
//
// # Memory
//
// What the library allocates is freed by the call that allocated it: a
// response is copied into Go memory and the C copy freed before the call
// returns. A [Client], a [Pool], an [AsyncPool], a [Listener] and a
// [Connection] hold a connection or a thread and are closed with Close; if
// one is forgotten, the garbage collector closes it (a safety net, not a
// plan), unless a function given to it uses it: its trace, its request hook
// or its transport then keeps it reachable. Values that may be secret are of type [Secret], which does not
// print, and every request and response has a Wipe method, because Go does
// not erase memory it collects.
//
// # Errors
//
// Every failure, but the end of a context, is an [*Error] with its [Status] (the numbered kind of the
// library), the server's Result Reason when the server refused, and a hint
// when the library has one. errors.Is(err, kmipkit.StatusTimeout) asks for
// a kind; errors.As gives the details. An answer that arrived whole and
// cannot be read is kept in the error only when [Options.KeepUnreadAnswer]
// asks, since it can hold secrets, and only [Error.UnreadAnswer] gives it.
package kmipkit

/*
#include <stdlib.h>
#include <string.h>
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unsafe"
)

// Status is the kind of a failure, as the library numbers it. The numbers
// never change. A Status is also an error, so that errors.Is(err,
// StatusTimeout) asks whether err is of that kind.
type Status uint32

// The kinds of failure.
const (
	// StatusOK is not a failure: the call worked.
	StatusOK Status = C.KMIP_STATUS_OK
	// StatusConfiguration: a setting cannot be used (a certificate that
	// cannot be read). Nothing was sent.
	StatusConfiguration Status = C.KMIP_STATUS_CONFIGURATION
	// StatusConnection: the server cannot be reached, or the connection
	// broke. The server may have received the request.
	StatusConnection Status = C.KMIP_STATUS_CONNECTION
	// StatusTimeout: the server did not answer in time. It may have
	// received the request. From Listener.Accept: no server connected in
	// ListenerOptions.AcceptTimeout (5 minutes by default); the listener is
	// still usable, accept again.
	StatusTimeout Status = C.KMIP_STATUS_TIMEOUT
	// StatusTLS: the TLS handshake failed. Nothing was sent.
	StatusTLS Status = C.KMIP_STATUS_TLS
	// StatusInvalidRequest: the request is not valid KMIP in the version in
	// use, cannot be written in the connection's encoding (XML cannot hold
	// a control character), is too large, or uses what the declared
	// product lacks. Nothing was sent.
	StatusInvalidRequest Status = C.KMIP_STATUS_INVALID_REQUEST
	// StatusInvalidResponse: the answer is not a valid KMIP response:
	// invalid TTLV, JSON or XML that is not KMIP in that encoding, or a
	// message the response struct cannot hold (an attribute that is not as
	// KMIP defines it). The server may have done what was asked.
	// Client.SendRaw gives the payload of such a message unread; for one
	// that cannot be read at all, Options.KeepUnreadAnswer keeps its start
	// in the error (Error.UnreadAnswer).
	StatusInvalidResponse Status = C.KMIP_STATUS_INVALID_RESPONSE
	// StatusServer: the server refused or failed; see the Result Reason.
	StatusServer Status = C.KMIP_STATUS_SERVER
	// StatusPending: the server is doing it asynchronously; Poll with the
	// correlation value of the error.
	StatusPending Status = C.KMIP_STATUS_PENDING
	// StatusNotPerformed: in a batch, not done because an earlier operation
	// failed.
	StatusNotPerformed Status = C.KMIP_STATUS_NOT_PERFORMED
	// StatusPoolTimeout: every connection of the pool was in use. Nothing
	// was sent.
	StatusPoolTimeout Status = C.KMIP_STATUS_POOL_TIMEOUT
	// StatusNoCommonVersion: the server speaks none of the versions asked
	// for.
	StatusNoCommonVersion Status = C.KMIP_STATUS_NO_COMMON_VERSION
	// StatusHTTP: the HTTPS server did not answer with a KMIP message.
	StatusHTTP Status = C.KMIP_STATUS_HTTP
	// StatusListenerClosed: Listener.Accept on a listener that was closed
	// (Listener.Close), before or while it waited. Not a failure: the end
	// of accepting. Nothing was sent.
	StatusListenerClosed Status = C.KMIP_STATUS_LISTENER_CLOSED
	// StatusInvalidArgument: the caller gave something the library cannot
	// use. Nothing was sent.
	StatusInvalidArgument Status = C.KMIP_STATUS_INVALID_ARGUMENT
	// StatusInternal: the library panicked, a defect to report.
	StatusInternal Status = C.KMIP_STATUS_INTERNAL
	// StatusCancelled: the program cancelled the request (Pending.Cancel).
	// From 1.4.0 on.
	StatusCancelled Status = C.KMIP_STATUS_CANCELLED
	// StatusRefused: the request hook (Options.RequestHook) refused the
	// request; its reason is in the message. Nothing was sent.
	StatusRefused Status = C.KMIP_STATUS_REFUSED
	// StatusIntegrity: sealed data of an Envelope does not open: it was
	// changed, or the context or the key is not the one it was sealed with,
	// or it is not sealed data. One message for all. From 1.1.0 on.
	StatusIntegrity Status = C.KMIP_STATUS_INTEGRITY
	// StatusPlanChanged: what a plan says is not so any more: the object of a
	// PurgePlan, the server or the connection is another, and the message says
	// how. Nothing was touched: make another plan. From 2.0.0 on.
	StatusPlanChanged Status = C.KMIP_STATUS_PLAN_CHANGED
)

// String is the name of the status ("TIMEOUT", "SERVER"...).
func (s Status) String() string {
	name := C.kmip_status_name(C.kmip_status(s))
	if name == nil {
		return fmt.Sprintf("STATUS %d", uint32(s))
	}
	return C.GoString(name)
}

// Error makes a Status an error, so that it can be the target of errors.Is.
// It is String: fmt takes Error before String for a value that is an error,
// and a Status printed is its name either way.
func (s Status) Error() string { return s.String() }

// Origin is where an error comes from: the answer to "did the server
// answer, or is there nothing to act on?".
type Origin uint32

const (
	// OriginLibrary: there is no KMIP answer to act on. The library's own
	// refusal of a request, a setting, the network, TLS, a timeout, an
	// answer that is not valid KMIP, the pool, a mistake of the caller.
	OriginLibrary Origin = C.KMIP_ORIGIN_LIBRARY
	// OriginServer: the server answered in KMIP, and its answer is not a
	// success (StatusServer, StatusPending, StatusNotPerformed).
	OriginServer Origin = C.KMIP_ORIGIN_SERVER
)

// String is "library" or "server".
func (o Origin) String() string {
	switch o {
	case OriginLibrary:
		return "library"
	case OriginServer:
		return "server"
	default:
		return fmt.Sprintf("origin %d", uint32(o))
	}
}

// Origin is where an error of this kind comes from; 0 for StatusOK, which
// is not an error.
func (s Status) Origin() Origin { return Origin(C.kmip_status_origin(C.kmip_status(s))) }

// The two sorts of [Error], for errors.Is:
//
//	_, err := client.Get(ctx, kmipkit.NewGetRequest(id))
//	switch {
//	case errors.Is(err, kmipkit.ErrServer):
//		// The server answered, and refused: its ResultReason says why.
//	case errors.Is(err, kmipkit.ErrLibrary):
//		// No KMIP answer to act on: the Kind says what failed.
//	}
var (
	// ErrLibrary is the target of errors.Is for an Error whose Origin is
	// OriginLibrary.
	ErrLibrary = errors.New("kmipkit: an error of the library")
	// ErrServer is the target of errors.Is for an Error whose Origin is
	// OriginServer.
	ErrServer = errors.New("kmipkit: an error of the server")
	// ErrClosed is the target of errors.Is for the error of an object used
	// after its Close, whose Kind is StatusInvalidArgument as that of any wrong
	// argument. From 1.4.0 on.
	ErrClosed = errors.New("kmipkit: it is closed")
)

// Error is the failure of a call: its kind and what is known of it. It
// comes from the server or from the library: [Error.Origin].
type Error struct {
	_ struct{}

	// Kind is the kind of failure.
	Kind Status
	// Message says what happened, in English. It starts with where it
	// comes from: "KMIP server: " or "KMIPKit: ".
	Message string
	// Hint says what may fix it; empty if the library has nothing to add.
	Hint string
	// ResultStatus is the server's Result Status; 0 if the failure is not
	// the server's.
	ResultStatus ResultStatus
	// ResultReason is the server's Result Reason; 0 if there is none.
	ResultReason ResultReason
	// ResultMessage is the server's Result Message; empty if there is none.
	ResultMessage string
	// CorrelationValue is what to give to Poll for an operation the server
	// left pending (StatusPending).
	CorrelationValue []byte
	// NothingWasSent is true when it is certain that the server received
	// nothing: the request can be sent again without doing anything twice.
	NothingWasSent bool
	// ConnectionFailure is true when the connection is what failed.
	ConnectionFailure bool
	// NotInVersion is true when the request was refused because something
	// it uses does not exist in the version of KMIP the connection speaks.
	NotInVersion bool
	// ClosedHere is true when the Connection of a listener ended because
	// this program closed it (Connection.Close), and not because it was
	// lost: the end that was asked for. From 1.5.0 on.
	ClosedHere bool
	// Values is what the error knows as values, apart from its text: the
	// identifiers of an answer about another object, the versions the server
	// offered, where a profile is wrong... Nil if it has none of them.
	Values *ErrorValues
	// Problems are all that is wrong in the file of a vendor that was refused
	// (LoadVendor, ValidateVendor), in the order of the file; of a profile that
	// was, the first thing only. None for any other failure. From 1.6.0 on.
	Problems []LoadProblem
	// Sent is how the request that the server refused was written: its
	// operation, the encoding, the settings in use and the profile. Nil if the
	// server did not refuse it, or if this library did not write it. From 1.6.0
	// on.
	Sent *Sent

	// unread is what UnreadAnswer gives: unexported, so that no verb of
	// fmt and no encoding/json shows it.
	unread *UnreadAnswer
	// isUnread and unreadEncoding are what UnreadEncoding gives.
	isUnread       bool
	unreadEncoding Encoding
	// detail is what Detail gives.
	detail string
	// closed is whether the object had been closed: ErrClosed.
	closed bool
	// cause is what Unwrap gives.
	cause error
}

// LoadProblem is one thing that is wrong in the file of a vendor or of a
// profile (Error.Problems). From 1.6.0 on.
type LoadProblem struct {
	_ struct{}

	// Line is the line, from 1; 0 when it is about the whole file.
	Line int
	// Column is the column, from 1; 0 with no line.
	Column int
	// Key is the key it is in: "tags[0].value"; empty if none.
	Key string
	// Message says what is wrong.
	Message string
}

// Sent is how a request was written that the server refused (Error.Sent): what
// tells whether a setting of the connection may be why. From 1.6.0 on.
type Sent struct {
	_ struct{}

	// Operation is the operation refused; 0 if it is not known.
	Operation Operation
	// Encoding is the encoding of the connection; nil if it is not known.
	Encoding *Encoding
	// Settings are those that wrote the request: the call's, then the
	// connection's, then its profile's. What none says is the standard's.
	Settings Settings
	// Profile is the profile of the connection; nil if it has none.
	Profile *Profile
}

func getProblems(failure *C.kmip_error) []LoadProblem {
	var problems []LoadProblem
	for n := range C.kmip_error_problem_count(failure) {
		c := C.kmip_error_problem_at(failure, n)
		problems = append(problems, LoadProblem{
			Line: int(c.line), Column: int(c.column), Key: goText(c.key), Message: goText(c.message),
		})
	}
	return problems
}

// knownEncoding is nil for KMIP_ENCODING_UNKNOWN.
func knownEncoding(number uint32) *Encoding {
	if number == C.KMIP_ENCODING_UNKNOWN {
		return nil
	}
	encoding := Encoding(number)
	return &encoding
}

func getSent(failure *C.kmip_error) *Sent {
	c := C.kmip_error_sent(failure)
	if c == nil {
		return nil
	}
	sent := &Sent{
		Operation: Operation(c.operation), Encoding: knownEncoding(uint32(c.encoding)), Settings: settingsFromC(c.settings),
	}
	if c.profile != nil {
		sent.Profile = profileOf(c.profile)
	}
	return sent
}

// ErrorValues is what an error knows as values, apart from its text
// (Error.Values). What is not of the failure is empty or 0.
type ErrorValues struct {
	_ struct{}

	// RequestedIdentifier: the answer is about another object, and this is
	// the identifier the request named.
	RequestedIdentifier string
	// AnsweredIdentifier is the identifier that answer carries.
	AnsweredIdentifier string
	// UnreadableAttributes are the tags of the attributes of the answer that
	// are not as KMIP defines them.
	UnreadableAttributes []Tag
	// ServerVersions: no version of KMIP in common, and these are those the
	// server offered, as "1.4".
	ServerVersions []string
	// Waited is how long the call waited for a pool whose connections were
	// all in use (StatusPoolTimeout), in whole milliseconds: 0 if it was less
	// than one. -1 for any other failure.
	Waited time.Duration
	// ItemName: the version of KMIP (KMIPVersion), or that of the vendor's
	// product (ProductVersion), lacks something of the request: the name
	// of the field, tag or value.
	ItemName string
	// KMIPVersion is the version of KMIP that lacks it, or the one of a
	// message the library does not support: "2.1".
	KMIPVersion string
	// Product is the vendor's product, or the one a profile was asked for.
	Product string
	// ProductVersion is its version: "5.30.0".
	ProductVersion string
	// ProductVersions: the profile is not prepared for that version: those
	// it knows.
	ProductVersions []string
	// Tag is the tag of the item that is wrong, missing or not expected in
	// a message; 0 for any other failure.
	Tag Tag
	// ParentTag is the tag of the structure that lacks it, or that it does
	// not belong in; 0 if the failure does not say.
	ParentTag Tag
	// ExpectedTag is the tag that was expected instead of Tag; 0 if the
	// failure is not that.
	ExpectedTag Tag
	// ExpectedType is the type KMIP gives the item, which has another; 0
	// if the failure is not that.
	ExpectedType ItemType
	// FoundType is the type the item has, or the number that is none; 0 if
	// the failure does not say.
	FoundType ItemType
	// TTLVProblem is what is wrong with the TTLV; 0 for any other failure.
	TTLVProblem TTLVProblem
	// TTLVValue is the number TTLVProblem is about: the length, the
	// boolean, or the levels a message to send can have; 0 for the others.
	TTLVValue uint64
	// TTLVOffset is the byte of the message where the TTLV is wrong, from
	// 0; -1 for any other failure.
	TTLVOffset int64
	// ItemPath is where the JSON or XML is wrong:
	// "ResponseMessage/BatchItem/Operation".
	ItemPath string
	// Problem is what is wrong, alone: with a value of an item, a JSON or
	// XML document or a profile.
	Problem string
	// Step is what a call of several requests was doing when it stopped, and
	// how to go on (Interrupted). The other values are those of that failure.
	Step string
	// ProfileFile: a profile was refused, and this is its file, if it was
	// read from one.
	ProfileFile string
	// ProfileLine is the line, from 1; 0 when it is about the whole profile.
	ProfileLine int
	// ProfileColumn is the column, from 1; 0 with no line.
	ProfileColumn int
	// ProfileKey is the key the problem is in: "settings[2].value".
	ProfileKey string
	// Missing is whether the item Tag is missing in the structure ParentTag.
	Missing bool
	// Unexpected is whether the item Tag does not belong in the structure
	// ParentTag, or is in it more times than KMIP allows.
	Unexpected bool
	// Setting is, when a setting of TLS cannot be used, which: the name of its
	// field in C ("key_passphrase"), the same word in every language. From
	// 1.5.0 on.
	Setting string
	// Interrupted is whether a call of several requests stopped after one of
	// them did something, or may have: the next four say what. From 2.0.0 on.
	Interrupted bool
	// During is the request that did not go well; 0 for any other failure.
	// From 2.0.0 on.
	During Operation
	// MayRepeat is whether making the same call again can do nothing twice.
	// From 2.0.0 on.
	MayRepeat bool
	// Done is what was done to objects of the program, in order. From 2.0.0 on.
	Done []Done
	// Left is what the call made and is in the server, or may be. From 2.0.0
	// on.
	Left []Left
}

// Done is something a call of several requests did to an object of the program
// (ErrorValues.Done). From 2.0.0 on.
type Done struct {
	_ struct{}

	// Operation is what was asked for.
	Operation Operation
	// Object is the object; nil if it is of none.
	Object *ID
	// Sure is false if its answer did not come.
	Sure bool
}

// Left is something a call of several requests made and could not take away
// (ErrorValues.Left). From 2.0.0 on.
type Left struct {
	_ struct{}

	// Object is its identifier; nil if it is not known: look for its name.
	Object *ID
	// Name is its Name, if the call gave it one.
	Name string
	// ObjectType is what it is.
	ObjectType ObjectType
	// Sure is false if it may exist, now or in a while.
	Sure bool
	// Why is why it was not taken away.
	Why string
}

// TTLVProblem is what is wrong with the TTLV of a message
// (ErrorValues.TTLVProblem). From 1.4.0 on.
type TTLVProblem uint32

// The values of TTLVProblem.
const (
	// TTLVProblemTruncated: the bytes end in the middle of an item.
	TTLVProblemTruncated TTLVProblem = C.KMIP_TTLV_PROBLEM_TRUNCATED
	// TTLVProblemTrailingBytes: bytes remain after the message.
	TTLVProblemTrailingBytes TTLVProblem = C.KMIP_TTLV_PROBLEM_TRAILING_BYTES
	// TTLVProblemTooLarge: the message is larger than MaxMessageSize, or an item to send than 4 GiB.
	TTLVProblemTooLarge TTLVProblem = C.KMIP_TTLV_PROBLEM_TOO_LARGE
	// TTLVProblemTooDeep: structures are nested deeper than MaxDepth.
	TTLVProblemTooDeep TTLVProblem = C.KMIP_TTLV_PROBLEM_TOO_DEEP
	// TTLVProblemInvalidTag: the tag is in a range KMIP leaves unused.
	TTLVProblemInvalidTag TTLVProblem = C.KMIP_TTLV_PROBLEM_INVALID_TAG
	// TTLVProblemUnknownItemType: the type is not one of KMIP.
	TTLVProblemUnknownItemType TTLVProblem = C.KMIP_TTLV_PROBLEM_UNKNOWN_ITEM_TYPE
	// TTLVProblemInvalidLength: the type of the item cannot have that length.
	TTLVProblemInvalidLength TTLVProblem = C.KMIP_TTLV_PROBLEM_INVALID_LENGTH
	// TTLVProblemInvalidBoolean: a boolean is neither 0 nor 1.
	TTLVProblemInvalidBoolean TTLVProblem = C.KMIP_TTLV_PROBLEM_INVALID_BOOLEAN
	// TTLVProblemInvalidUTF8: a text is not UTF-8.
	TTLVProblemInvalidUTF8 TTLVProblem = C.KMIP_TTLV_PROBLEM_INVALID_UTF8
	// TTLVProblemStructureOverrun: what a structure contains does not end where it does.
	TTLVProblemStructureOverrun TTLVProblem = C.KMIP_TTLV_PROBLEM_STRUCTURE_OVERRUN
	// TTLVProblemNotAStructure: the message does not start with a structure.
	TTLVProblemNotAStructure TTLVProblem = C.KMIP_TTLV_PROBLEM_NOT_A_STRUCTURE
	// TTLVProblemTooManyItems: the message has more items than MaxMessageItems. From 1.6.0 on.
	TTLVProblemTooManyItems TTLVProblem = C.KMIP_TTLV_PROBLEM_TOO_MANY_ITEMS
)

// getErrorValues copies the values an error has, or nil if it has none.
func getErrorValues(failure *C.kmip_error) *ErrorValues {
	v := C.kmip_error_get_values(failure)
	if v == nil {
		return nil
	}
	values := &ErrorValues{
		RequestedIdentifier: goText(v.requested_identifier),
		AnsweredIdentifier:  goText(v.answered_identifier),
		ServerVersions:      getTexts(v.server_versions),
		ItemName:            goText(v.item_name),
		KMIPVersion:         goText(v.kmip_version),
		Product:             goText(v.product),
		ProductVersion:      goText(v.product_version),
		ProductVersions:     getTexts(v.product_versions),
		Tag:                 Tag(v.tag),
		ParentTag:           Tag(v.parent_tag),
		ExpectedTag:         Tag(v.expected_tag),
		ExpectedType:        ItemType(v.expected_type),
		FoundType:           ItemType(v.found_type),
		TTLVProblem:         TTLVProblem(v.ttlv_problem),
		TTLVValue:           uint64(v.ttlv_value),
		TTLVOffset:          int64(v.ttlv_offset),
		ItemPath:            goText(v.item_path),
		Problem:             goText(v.problem),
		Step:                goText(v.step),
		ProfileFile:         goText(v.profile_file),
		ProfileLine:         int(v.profile_line),
		ProfileColumn:       int(v.profile_column),
		ProfileKey:          goText(v.profile_key),
		Missing:             bool(v.missing),
		Unexpected:          bool(v.unexpected),
		Setting:             goText(v.setting),
		Interrupted:         bool(v.interrupted),
		During:              Operation(v.during),
		MayRepeat:           bool(v.may_repeat),
		Waited:              -1,
	}
	if v.waited_ms >= 0 {
		values.Waited = time.Duration(v.waited_ms) * time.Millisecond
	}
	for _, tag := range unsafe.Slice(v.unreadable_attributes.items, int(v.unreadable_attributes.count)) {
		values.UnreadableAttributes = append(values.UnreadableAttributes, Tag(tag))
	}
	values.Done = getDone(v.done)
	values.Left = readLeft(v.left)
	return values
}

// Origin is where the error comes from: OriginServer if the server answered
// in KMIP and its answer is not a success, OriginLibrary if there is no KMIP
// answer to act on. errors.Is with [ErrServer] or [ErrLibrary] asks the
// same of an error in a chain.
func (e *Error) Origin() Origin {
	if e.Kind.Origin() == OriginServer {
		return OriginServer
	}
	return OriginLibrary
}

// Detail is the technical detail of the error, apart from its message: what
// OpenSSL or the operating system said, where in the server's answer the
// problem is. It is empty if there is nothing to add, and never a secret.
func (e *Error) Detail() string { return e.detail }

// UnreadAnswer is the start of the answer that could not be read, kept
// only when Options.KeepUnreadAnswer (or that of CallOptions, a Batch or
// Settings) asked for it; nil otherwise, and nil for every other failure.
// The answer is one that arrived whole and is not valid TTLV, or is JSON or
// XML that is not KMIP: the kind is StatusInvalidResponse.
//
// It can hold secrets (keys, passwords, plaintext): for diagnosing a
// server, never for a log others read. Nothing else of the error shows it:
// not Error(), Message, Hint, a trace event nor any verb of fmt.
func (e *Error) UnreadAnswer() *UnreadAnswer { return e.unread }

// UnreadEncoding is the encoding that an answer that could not be read arrived
// in, kept (UnreadAnswer) or not; false for every other failure. From 1.6.0
// on.
func (e *Error) UnreadEncoding() (Encoding, bool) { return e.unreadEncoding, e.isUnread }

// UnreadAnswerMax is the most bytes of an answer that cannot be read an
// error keeps (1 MiB): a larger KeepUnreadAnswer keeps this many.
const UnreadAnswerMax = C.KMIP_UNREAD_ANSWER_MAX

// UnreadAnswer is the start of an answer the library received whole and
// could not read, as Error.UnreadAnswer gives it. Its bytes are exactly
// what the server sent, and can hold secrets: it prints, whatever the verb
// of fmt, and encodes in JSON, as its encoding and sizes only
// (UnreadAnswer{encoding: JSON, length: 93, kept: 9, bytes: <redacted>}).
// Only Bytes and Text give what it holds. It is a Go copy, made when the
// error was: Wipe overwrites it with zeros, which the garbage collector
// does not do.
type UnreadAnswer struct {
	encoding Encoding
	bytes    Secret
	length   int
	text     Secret
}

// Encoding is the encoding the answer arrived in.
func (u *UnreadAnswer) Encoding() Encoding { return u.encoding }

// Bytes is the start of the answer that was kept, exactly as it arrived:
// the slice the UnreadAnswer holds, which Wipe erases.
func (u *UnreadAnswer) Bytes() Secret { return u.bytes }

// Length is the length of the whole answer, of which Bytes is the start.
func (u *UnreadAnswer) Length() int { return u.length }

// Truncated is true when only the start of the answer was kept: Bytes is
// shorter than Length.
func (u *UnreadAnswer) Truncated() bool { return len(u.bytes) < u.length }

// Text is the answer as text for a person: JSON and XML as they are (bytes
// that are not UTF-8 as U+FFFD), TTLV in upper-case hexadecimal, and, when
// Truncated, a last line "[truncated: 9 of 93 bytes kept]". It holds the
// secrets the bytes hold, and is a new string each time, which Go cannot
// erase.
func (u *UnreadAnswer) Text() string { return string(u.text) }

// Wipe overwrites the bytes and the text it holds with zeros.
func (u *UnreadAnswer) Wipe() {
	u.bytes.Wipe()
	u.text.Wipe()
}

// String is its encoding and sizes, never its bytes.
func (u UnreadAnswer) String() string {
	return fmt.Sprintf("UnreadAnswer{encoding: %v, length: %d, kept: %d, bytes: %s}",
		u.encoding, u.length, len(u.bytes), redacted)
}

// GoString is String, for %#v.
func (u UnreadAnswer) GoString() string { return u.String() }

// Format writes String whatever the verb (%x and %d included).
func (u UnreadAnswer) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(u.String())) }

// MarshalJSON is String as a JSON string.
func (u UnreadAnswer) MarshalJSON() ([]byte, error) { return json.Marshal(u.String()) }

// getUnreadAnswer copies the answer an error kept, or nil if it kept none.
func getUnreadAnswer(failure *C.kmip_error) *UnreadAnswer {
	text := C.kmip_error_unread_answer_text(failure)
	if text == nil {
		return nil
	}
	return &UnreadAnswer{
		encoding: Encoding(C.kmip_error_unread_encoding(failure)),
		bytes:    Secret(getBytes(C.kmip_error_unread_answer(failure))),
		length:   int(C.kmip_error_unread_answer_length(failure)),
		text:     Secret(goBytes(unsafe.Pointer(text), C.strlen(text))),
	}
}

// Error is the message, which starts with where the error comes from; of an
// Error without one, the name of its kind.
func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return messageOf(e.Origin(), e.Kind.String())
}

// Unwrap is the error of the context that ended, for a call that it made
// fail with this one: errors.Is(err, context.Canceled) is true then. Nil for
// any other. From 1.5.0 on.
func (e *Error) Unwrap() error { return e.cause }

// Is reports whether target is the Status of the error, or the one of
// [ErrServer] and [ErrLibrary] that says where it comes from, or [ErrClosed]
// for an object used after its Close.
func (e *Error) Is(target error) bool {
	switch target {
	case ErrServer:
		return e.Origin() == OriginServer
	case ErrLibrary:
		return e.Origin() == OriginLibrary
	case ErrClosed:
		return e.closed
	}
	status, ok := target.(Status)
	return ok && status == e.Kind
}

// messageOf is a message made here, as the library writes its own.
func messageOf(origin Origin, text string) string {
	if origin == OriginServer {
		return serverPrefix + text
	}
	return libraryPrefix + text
}

// nameOnly is the error of a status of which nothing else is known.
func nameOnly(status C.kmip_status) *Error {
	kind := Status(status)
	return &Error{Kind: kind, Message: messageOf(kind.Origin(), kind.String())}
}

// unprefixed is what an error says, to be part of another message.
func unprefixed(err error) string { return strings.TrimPrefix(err.Error(), libraryPrefix) }

// newError reads and frees an error of the library. error may be nil: then
// only the status is known.
func newError(status C.kmip_status, failure *C.kmip_error) *Error {
	if failure == nil {
		return nameOnly(status)
	}
	defer C.kmip_error_free(failure)
	return readError(status, failure)
}

// readError copies an error the library only lends (the one a completion
// function receives).
func readError(status C.kmip_status, failure *C.kmip_error) *Error {
	if failure == nil {
		return nameOnly(status)
	}
	correlation := C.kmip_error_correlation_value(failure)
	kind := Status(C.kmip_error_status(failure))
	message := goText(C.kmip_error_message(failure))
	switch {
	case kind == StatusInvalidArgument:
		// It may begin with the field it is about, by its name in C.
		message = argumentInGo(message)
	case kind.Origin() == OriginServer:
		// As it is: the names in it, if any, are the server's words.
	default:
		message = inGo(message)
	}
	isUnread, encoding := bool(C.kmip_error_has_unread_answer(failure)), Encoding(0)
	if isUnread {
		encoding = Encoding(C.kmip_error_unread_encoding(failure))
	}
	return &Error{
		Kind:              kind,
		Message:           message,
		Hint:              inGo(goText(C.kmip_error_hint(failure))),
		ResultStatus:      ResultStatus(C.kmip_error_result_status(failure)),
		ResultReason:      ResultReason(C.kmip_error_result_reason(failure)),
		ResultMessage:     goText(C.kmip_error_result_message(failure)),
		CorrelationValue:  getBytes(correlation),
		NothingWasSent:    bool(C.kmip_error_nothing_was_sent(failure)),
		ConnectionFailure: bool(C.kmip_error_is_connection_failure(failure)),
		NotInVersion:      bool(C.kmip_error_is_not_in_version(failure)),
		ClosedHere:        bool(C.kmip_error_closed_here(failure)),
		Values:            getErrorValues(failure),
		Problems:          getProblems(failure),
		Sent:              getSent(failure),
		unread:            getUnreadAnswer(failure),
		isUnread:          isUnread,
		unreadEncoding:    encoding,
		detail:            goText(C.kmip_error_detail(failure)),
	}
}

// argumentError is a failure found on the Go side, before the library is
// called.
func argumentError(format string, values ...any) *Error {
	return &Error{
		Kind:           StatusInvalidArgument,
		Message:        libraryPrefix + fmt.Sprintf(format, values...),
		NothingWasSent: true,
	}
}

// afterSending is err, that Go just made, of a call that had sent something before.
func afterSending(err *Error) *Error {
	err.NothingWasSent = false
	return err
}

// errClosed is the error of an object used after Close.
func errClosed(what string) *Error {
	err := argumentError("the %s is closed", what)
	err.closed = true
	return err
}

// goText is a C text as a Go string; "" for null.
func goText(text *C.char) string {
	if text == nil {
		return ""
	}
	return C.GoString(text)
}

// takeText is a C text the caller frees, as a Go string; it is freed.
func takeText(text *C.char) string {
	defer C.kmip_string_free(text)
	return goText(text)
}

// newBuffer is an empty kmip_buffer for the library to fill, with its size
// set as KMIP_BUFFER_INIT sets it: the library writes only what fits in it.
func newBuffer() C.kmip_buffer {
	return C.kmip_buffer{size: C.sizeof_kmip_buffer}
}

// takeBuffer is a buffer of the library as Go bytes; it is erased and freed.
func takeBuffer(buffer *C.kmip_buffer) []byte {
	defer C.kmip_buffer_free(buffer)
	if buffer.data == nil {
		return nil
	}
	return goBytes(unsafe.Pointer(buffer.data), buffer.len)
}

// LibraryVersion is the version of the C library ("1.6.1"), for
// information: which release of kmipkit_c the program runs with. Whether this
// package can use it is [ABIVersion].
func LibraryVersion() string { return goText(C.kmip_library_version()) }

// OpenSSLVersion is the OpenSSL the C library runs with, as OpenSSL names
// itself ("OpenSSL 3.5.4 30 Sep 2025"): the system's or the one built into
// the library, read at run time. Whether a vulnerability of OpenSSL reaches
// the program is a question of this version.
func OpenSSLVersion() string { return goText(C.kmip_openssl_version()) }

// FIPSDetails is whether OpenSSL's FIPS module is in use by the library, and
// which ([FIPSState]): facts that OpenSSL gives. It does not say that the
// program complies with FIPS 140, which no program can know of itself: a
// certificate is of one version of a module, on the platforms it was tested
// on (docs/fips.md).
type FIPSDetails struct {
	_ struct{}

	// InUse is whether what the library asks of OpenSSL goes to the FIPS
	// module: both FIPSByDefault and ProviderLoaded.
	InUse bool
	// OpenSSLVersion is the OpenSSL that this is about ([OpenSSLVersion]). Its
	// version is not that of the module.
	OpenSSLVersion string
	// FIPSByDefault is whether the default properties of OpenSSL ask for
	// fips=yes.
	FIPSByDefault bool
	// ProviderLoaded is whether a provider with the name fips is loaded and
	// active.
	ProviderLoaded bool
	// ProviderName is the name that provider gives itself ("OpenSSL FIPS
	// Provider"); empty if it is not loaded, or does not say.
	ProviderName string
	// ProviderVersion is the version that provider gives itself ("3.5.9"), the
	// one to look for in a certificate; empty if it is not loaded, or does not
	// say.
	ProviderVersion string
}

// FIPSState is whether OpenSSL's FIPS module is in use by the C library, and
// which: to write it in a log when a program starts, to refuse to start
// without it, or to show it to an auditor. It is about the OpenSSL of the
// library, not about the cryptography of Go, and it is read each time. From
// 1.5.0 on.
func FIPSState() FIPSDetails {
	var byDefault, loaded C.bool
	var name, version *C.char
	inUse := C.kmip_copy_fips_state(&byDefault, &loaded, &name, &version)
	return FIPSDetails{
		InUse:           bool(inUse),
		OpenSSLVersion:  OpenSSLVersion(),
		FIPSByDefault:   bool(byDefault),
		ProviderLoaded:  bool(loaded),
		ProviderName:    takeText(name),
		ProviderVersion: takeText(version),
	}
}
