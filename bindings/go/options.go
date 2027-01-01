package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"context"
	"fmt"
	"math"
	"runtime/cgo"
	"strconv"
	"strings"
	"time"
	"unsafe"
)

// NoWait is not to wait at all, for a wait where 0 is one not given and any
// other negative duration is for as long as it takes. Only the fields whose
// documentation names it take it so. From 1.5.0 on.
const NoWait time.Duration = math.MinInt64

// Version is a version of KMIP.
type Version uint32

// The versions of KMIP the library speaks.
const (
	// Version20 is KMIP 2.0.
	Version20 Version = C.KMIP_VERSION_2_0
	// Version21 is KMIP 2.1.
	Version21 Version = C.KMIP_VERSION_2_1
	// Version30 is KMIP 3.0.
	Version30 Version = C.KMIP_VERSION_3_0
)

// String is "2.1".
func (v Version) String() string {
	return strconv.Itoa(int(v>>8)) + "." + strconv.Itoa(int(v&0xFF))
}

// TLSVersion is the oldest version of TLS accepted.
type TLSVersion uint32

// The versions of TLS.
const (
	// TLS12 is TLS 1.2 (the default).
	TLS12 TLSVersion = C.KMIP_TLS_1_2
	// TLS13 is TLS 1.3.
	TLS13 TLSVersion = C.KMIP_TLS_1_3
)

// ExtensionNames says how a vendor's tags and values are written in JSON
// and XML.
type ExtensionNames uint32

// How a vendor's items are written. 0 is the default, ExtensionNamesHexadecimal.
const (
	// ExtensionNamesByName writes them by name.
	ExtensionNamesByName ExtensionNames = C.KMIP_EXTENSION_NAMES_BY_NAME
	// ExtensionNamesHexadecimal writes them as numbers, as the profiles say.
	ExtensionNamesHexadecimal ExtensionNames = C.KMIP_EXTENSION_NAMES_HEXADECIMAL
)

// EnumerationNames says how enumeration values are written in JSON and XML.
type EnumerationNames uint32

// How enumeration values are written. 0 is the default, EnumerationNamesByName.
const (
	// EnumerationNamesByName writes them by name.
	EnumerationNamesByName EnumerationNames = C.KMIP_ENUMERATION_NAMES_BY_NAME
	// EnumerationNamesHexadecimal writes them as numbers.
	EnumerationNamesHexadecimal EnumerationNames = C.KMIP_ENUMERATION_NAMES_HEXADECIMAL
)

// UnreadableAttributes says what the client does with an attribute of a
// response it cannot read.
type UnreadableAttributes uint32

// What to do with an attribute that cannot be read. 0 is the default,
// UnreadableAttributesFail.
const (
	// UnreadableAttributesFail makes the response an error.
	UnreadableAttributesFail UnreadableAttributes = C.KMIP_UNREADABLE_ATTRIBUTES_FAIL
	// UnreadableAttributesKeep sets them apart in UnreadAttributes and reads
	// the rest.
	UnreadableAttributesKeep UnreadableAttributes = C.KMIP_UNREADABLE_ATTRIBUTES_KEEP
)

// IdentifierCheck says whether a response must be about the object its
// request named: the responses to Get, Activate, Revoke, Destroy, Encrypt,
// Decrypt, Sign, Get Attributes and the other operations on one object
// carry the Unique Identifier of the request, as KMIP says. In a batch, a
// request that names its object by an ID placeholder must be answered with
// an identifier an earlier item of the batch returned. A request with no
// identifier that goes on with a multi-part operation (it has a Correlation
// Value) is not compared. Nothing changes on the wire.
type IdentifierCheck uint32

// Whether the identifier of a response is compared. 0 says nothing: the
// next level decides, and the default is IdentifierCheckMatch. No profile
// sets it.
const (
	// IdentifierCheckMatch makes a response about another object an error
	// of kind StatusInvalidResponse that names both identifiers.
	IdentifierCheckMatch IdentifierCheck = C.KMIP_IDENTIFIER_CHECK_MATCH
	// IdentifierCheckOff does not compare them, for a server known to write
	// identifiers in a form of its own.
	IdentifierCheckOff IdentifierCheck = C.KMIP_IDENTIFIER_CHECK_OFF
)

// TimeStamp says whether the header of a request has a Time Stamp
// (HeaderFields.TimeStamp). From 1.4.0 on.
type TimeStamp uint32

// Whether the header has a Time Stamp. 0 says nothing: none but in a Put or
// a Notify, where KMIP requires it.
const (
	// TimeStampOmitted writes none.
	TimeStampOmitted TimeStamp = C.KMIP_TIME_STAMP_OMITTED
	// TimeStampNow writes the time of this machine when the message is made.
	TimeStampNow TimeStamp = C.KMIP_TIME_STAMP_NOW
	// TimeStampAt writes that of HeaderFields.TimeStampAt.
	TimeStampAt TimeStamp = C.KMIP_TIME_STAMP_AT
)

// HeaderFields are fields of the Request Header that only the program can
// say, for every request of a connection (Options.HeaderFields), for a call
// (CallOptions.HeaderFields) or for a batch (Batch.HeaderFields). The
// nearest that says a field is heard, field by field.
//
// The library writes none by itself, but the Time Stamp of a Put or a
// Notify. The rest of the header is not the program's: the version, the
// credentials and the number of requests are the library's to write. From
// 1.4.0 on.
type HeaderFields struct {
	_ struct{}

	// MaximumResponseSize is the most bytes of TTLV the program is able to
	// receive in the response. A server that would answer with more refuses
	// instead (ResultReasonResponseTooLarge). It is never said from
	// Options.MaxMessageSize, which is what the library reads and not what
	// the server writes. 0: not said.
	MaximumResponseSize int32
	// AttestationCapable is the Attestation Capable Indicator: whether the
	// client is able to produce an attestation, should the server ask for
	// one. Nil: not said.
	AttestationCapable *bool
	// AttestationTypes are the kinds of attestation the client supports.
	AttestationTypes []AttestationType
	// ServerCorrelationValue is the text a server gave for its logs, in a
	// request that goes with an earlier answer of it. "": not said.
	ServerCorrelationValue string
	// TimeStamp says whether the header has a Time Stamp.
	TimeStamp TimeStamp
	// TimeStampAt is the time of the TimeStamp TimeStampAt, to the second.
	TimeStampAt time.Time
}

// Or is h, and fallback for what h does not say, as the fields of a call over those
// of its connection. From 1.6.0 on.
func (h HeaderFields) Or(fallback HeaderFields) HeaderFields {
	if h.MaximumResponseSize == 0 {
		h.MaximumResponseSize = fallback.MaximumResponseSize
	}
	if h.AttestationCapable == nil {
		h.AttestationCapable = fallback.AttestationCapable
	}
	if len(h.AttestationTypes) == 0 {
		h.AttestationTypes = fallback.AttestationTypes
	}
	if h.ServerCorrelationValue == "" {
		h.ServerCorrelationValue = fallback.ServerCorrelationValue
	}
	if h.TimeStamp == 0 {
		h.TimeStamp, h.TimeStampAt = fallback.TimeStamp, fallback.TimeStampAt
	}
	return h
}

// headerFields are the fields as the library takes them, or nil for nil.
func (a *arena) headerFields(fields *HeaderFields) *C.kmip_header_fields {
	if fields == nil {
		return nil
	}
	c := (*C.kmip_header_fields)(a.alloc(C.sizeof_kmip_header_fields))
	c.size = C.sizeof_kmip_header_fields
	c.maximum_response_size = C.int32_t(fields.MaximumResponseSize)
	c.attestation_capable = a.optionalBool(fields.AttestationCapable)
	c.attestation_types = u32List(a, fields.AttestationTypes)
	c.server_correlation_value = a.cTextOrNil(fields.ServerCorrelationValue)
	c.time_stamp = C.uint32_t(fields.TimeStamp)
	if fields.TimeStamp == TimeStampAt {
		c.time_stamp_at = C.int64_t(fields.TimeStampAt.Unix())
	}
	return c
}

// TagNames says how the tags of KMIP are written in JSON and XML.
type TagNames uint32

// How tags are written. 0 says nothing: the next level decides, and the
// default is TagNamesByName.
const (
	// TagNamesByName writes them by name ("ActivationDate"), as the
	// examples and test cases of KMIP do.
	TagNamesByName TagNames = C.KMIP_TAG_NAMES_BY_NAME
	// TagNamesHexadecimal writes them as numbers, in hexadecimal
	// ("0x420001"; in XML, <TTLV tag="0x420001" ...>).
	TagNamesHexadecimal TagNames = C.KMIP_TAG_NAMES_HEXADECIMAL
)

// MaskNames says how a mask (Cryptographic Usage Mask...) is written in
// JSON and XML.
type MaskNames uint32

// How masks are written. 0 says nothing: the next level decides, and the
// default is MaskNamesByName.
const (
	// MaskNamesByName writes the names of its bits ("Encrypt|Decrypt" in
	// JSON, "Encrypt Decrypt" in XML), as every mask of KMIP's test cases.
	MaskNamesByName MaskNames = C.KMIP_MASK_NAMES_BY_NAME
	// MaskNamesNumber writes the Integer it is (12), for a server that does
	// not read the names.
	MaskNamesNumber MaskNames = C.KMIP_MASK_NAMES_NUMBER
)

// JSONNumbers says how Integer, Long Integer, Interval, Date-Time Extended
// and Boolean values are written in JSON. XML has one form.
type JSONNumbers uint32

// How numbers are written in JSON. 0 says nothing: the next level decides,
// and the default is JSONNumbersNumber.
const (
	// JSONNumbersNumber writes JSON numbers and booleans (10, true).
	JSONNumbersNumber JSONNumbers = C.KMIP_JSON_NUMBERS_NUMBER
	// JSONNumbersHexadecimal writes hexadecimal strings ("0x0000000A").
	JSONNumbersHexadecimal JSONNumbers = C.KMIP_JSON_NUMBERS_HEXADECIMAL
)

// JSONDateTimes says how Date-Time values are written in JSON. XML has one
// form.
type JSONDateTimes uint32

// How Date-Time values are written in JSON. 0 says nothing: the next level
// decides, and the default is JSONDateTimesText.
const (
	// JSONDateTimesText writes ISO 8601 text in UTC.
	JSONDateTimesText JSONDateTimes = C.KMIP_JSON_DATE_TIMES_TEXT
	// JSONDateTimesHexadecimal writes the seconds in hexadecimal
	// ("0x000000003A505520").
	JSONDateTimesHexadecimal JSONDateTimes = C.KMIP_JSON_DATE_TIMES_HEXADECIMAL
)

// StructureTypes says whether a structure is written with its type in JSON
// and XML.
type StructureTypes uint32

// Whether structures say their type. 0 says nothing: the next level
// decides, and the default is StructureTypesOmitted.
const (
	// StructureTypesOmitted leaves it out, as the test cases of KMIP do.
	StructureTypesOmitted StructureTypes = C.KMIP_STRUCTURE_TYPES_OMITTED
	// StructureTypesWritten writes it ("type":"Structure").
	StructureTypesWritten StructureTypes = C.KMIP_STRUCTURE_TYPES_WRITTEN
)

// XMLNamespace says whether an XML message is in KMIP's namespace.
type XMLNamespace uint32

// Whether XML is in KMIP's namespace. 0 says nothing: the next level
// decides, and the default is XMLNamespaceOmitted.
const (
	// XMLNamespaceOmitted writes it in no namespace, as the test cases of
	// KMIP are.
	XMLNamespaceOmitted XMLNamespace = C.KMIP_XML_NAMESPACE_OMITTED
	// XMLNamespaceWritten puts the root element in urn:oasis:tc:kmip:xmlns.
	XMLNamespaceWritten XMLNamespace = C.KMIP_XML_NAMESPACE_WRITTEN
)

// TextReading says how strictly a response in JSON or XML is read. Every
// form the KMIP Profiles define is read whatever it says.
type TextReading uint32

// How strictly JSON and XML are read. 0 says nothing: the next level
// decides, and the default is TextReadingLenient.
const (
	// TextReadingLenient also reads a name that differs from KMIP's only in
	// underscores or in upper and lower case (SHA256 for SHA_256) and a
	// hexadecimal number shorter than its width: neither can mean something
	// else.
	TextReadingLenient TextReading = C.KMIP_TEXT_READING_LENIENT
	// TextReadingStrict reads only the forms the Profiles define.
	TextReadingStrict TextReading = C.KMIP_TEXT_READING_STRICT
)

// Negotiation says what the agreement on the KMIP version makes of an
// answer to Discover Versions it cannot read. It belongs to the
// connection: a call cannot change it.
type Negotiation uint32

// What an unreadable answer is. 0 says nothing: the profile decides, and
// the default is NegotiationUnreadableIsRefusal.
const (
	// NegotiationUnreadableIsRefusal takes it as a refusal of the version
	// it was asked in, and tries the next.
	NegotiationUnreadableIsRefusal Negotiation = C.KMIP_NEGOTIATION_UNREADABLE_IS_REFUSAL
	// NegotiationOnlyRefusals ends the agreement with its error.
	NegotiationOnlyRefusals Negotiation = C.KMIP_NEGOTIATION_ONLY_REFUSALS
)

// ConnectionMode says whether a connection is kept between requests.
type ConnectionMode uint32

// The ways to connect. 0 is the default, ConnectionPersistent.
const (
	// ConnectionPersistent keeps one connection open between requests.
	ConnectionPersistent ConnectionMode = C.KMIP_CONNECTION_PERSISTENT
	// ConnectionPerRequest opens a new connection for each request.
	ConnectionPerRequest ConnectionMode = C.KMIP_CONNECTION_PER_REQUEST
)

// Retry says when a request is sent again after the connection failed
// (Options.Retry), or when connecting is tried again (Options.ConnectRetry).
type Retry struct {
	_ struct{}

	// Attempts is how many times more, at most. 0: never, and then another
	// field given is refused.
	Attempts uint32
	// Delay is how long to wait before the first. Under a millisecond
	// counts as one; negative is refused.
	Delay time.Duration
	// Backoff is by how much the wait is multiplied each time. 0: 2.
	Backoff uint32
	// MaxDelay is the longest wait. 0: 30 s. Under a millisecond counts as
	// one; negative is refused.
	MaxDelay time.Duration
	// Also are operations to repeat besides the ones that only read.
	Also []Operation
}

// Vendor is a product of a vendor the server is, so that its extensions
// have names.
type Vendor struct {
	_ struct{}

	// Product is the product: "Cosmian KMS", or its first word.
	Product string
	// Versioned says whether the version below is given.
	Versioned bool
	// Major, Minor and Patch are the version of the product.
	Major, Minor, Patch uint16
}

// EventKind is what a client did.
type EventKind uint32

// What a client does.
const (
	// EventRequest: the client sent a request.
	EventRequest EventKind = C.KMIP_EVENT_REQUEST
	// EventResponse: the client received a response.
	EventResponse EventKind = C.KMIP_EVENT_RESPONSE
	// EventReconnecting: the client connects again.
	EventReconnecting EventKind = C.KMIP_EVENT_RECONNECTING
	// EventRetrying: the client sends a request again, or tries again to
	// connect (Options.ConnectRetry).
	EventRetrying EventKind = C.KMIP_EVENT_RETRYING
	// EventFailed: an operation failed.
	EventFailed EventKind = C.KMIP_EVENT_FAILED
	// EventCall: a call ended, once per call, after its EventFailed: what
	// metrics are made of. From 1.2.0 on.
	EventCall EventKind = C.KMIP_EVENT_CALL
	// EventPoolWaited: a call waited for a connection of a pool that had
	// all of them in use. From 1.2.0 on.
	EventPoolWaited EventKind = C.KMIP_EVENT_POOL_WAITED
)

// Event is what a client does, told to the trace function.
type Event struct {
	_ struct{}

	// Kind is what happened.
	Kind EventKind
	// Text is the event as text for a log: its first line says what
	// happened; a request or a response follows on the next lines, and a
	// hint on a line of its own.
	Text string
	// Message is the message sent or received, as text for a person, with
	// the secrets masked (EventRequest, EventResponse).
	Message string
	// Elapsed is how long the server took (EventResponse).
	Elapsed time.Duration
	// Host and Port are where it connects again (EventReconnecting).
	Host string
	Port uint16
	// Attempt is which attempt this is and Attempts how many there may be
	// (EventRetrying).
	Attempt, Attempts uint32
	// Error is the error (EventRetrying, EventFailed).
	Error string
	// Hint says what may fix it (EventFailed).
	Hint string
	// Operation is the operation of the call as KMIP names it, "Batch" for
	// a batch, "Message" for one already encoded (EventCall). From 1.2.0 on.
	Operation string
	// Duration is how long the whole call took (EventCall), or how long it
	// waited for a connection (EventPoolWaited). From 1.2.0 on.
	Duration time.Duration
	// ErrorKind is the kind of error the call failed with, 0 if it
	// succeeded (EventCall). From 1.2.0 on.
	ErrorKind Status
	// ResultReason is the server's Result Reason as KMIP names it ("Item
	// Not Found"), or empty (EventCall). From 1.2.0 on.
	ResultReason string
	// NothingWasSent is, of a call that was cancelled (EventCall, with an
	// ErrorKind of StatusCancelled), whether it is certain that nothing of it
	// was sent: false if the server may have done it. In every other event it
	// is false, and says nothing. From 1.6.0 on.
	NothingWasSent bool
	// Context is the context of the call the event is of: the one the call
	// was given, or that of WithContext; nil if it was given none. From 1.4.0 on.
	Context context.Context
}

// Options is everything that can be said of a connection. Only Host is
// required: what is zero is the default of the library
// (docs/configuration.md).
type Options struct {
	_ struct{}

	// Host is the server: a name, an IPv4 address or an IPv6 address
	// without brackets, never with a port (Port).
	Host string
	// Port is its port. 0: 5696.
	Port uint16
	// CAFile is a file with the CA certificates to trust, in PEM.
	CAFile string
	// CAFiles are more files like it: those of all of them are trusted. From 1.5.0 on.
	CAFiles []string
	// CAPEM is the same as CAFile, in memory.
	CAPEM []byte
	// CertificateFile is the client's certificate (and its chain), a PEM file.
	CertificateFile string
	// KeyFile is the client's private key, a PEM file. If it is encrypted,
	// KeyPassphrase is its passphrase.
	KeyFile string
	// CertificatePEM is the client's certificate, in memory.
	CertificatePEM []byte
	// KeyPEM is the client's private key, in memory.
	KeyPEM Secret
	// PKCS12 is the client's certificate and key as a PKCS #12 archive.
	PKCS12 Secret
	// PKCS12Password is the password of the archive. It prints as
	// <redacted>.
	PKCS12Password SecretText
	// KeyPassphrase is the passphrase of the private key of KeyFile or
	// KeyPEM, if it is encrypted. "": an encrypted key is an error of kind
	// StatusConfiguration when connecting; nothing asks for it on the
	// terminal. It prints as <redacted>.
	KeyPassphrase SecretText
	// ServerName is the name the server's certificate must have, if not Host
	// (an IPv6 host without its zone).
	ServerName string
	// InsecureSkipVerification does not verify the server's certificate.
	// For tests only.
	InsecureSkipVerification bool
	// AllowCommonName takes by its Common Name a certificate that has no host
	// name in its Subject Alternative Name, for a server with an old one. false:
	// the name of the server is looked for only in the second, as RFC 9525 says,
	// and such a certificate is an error of kind StatusTLS that says so. From
	// 2.0.0 on.
	AllowCommonName bool
	// CipherList are the TLS 1.2 ciphers, in OpenSSL's syntax.
	CipherList string
	// CipherSuites are the TLS 1.3 cipher suites, in OpenSSL's syntax.
	CipherSuites string
	// Groups are the key exchange groups to offer, in order of preference,
	// in OpenSSL's syntax: "X25519MLKEM768:x25519". "": OpenSSL's list. A
	// hybrid post-quantum group needs OpenSSL 3.5 or later; one this OpenSSL
	// does not have fails with StatusConfiguration when connecting.
	// Client.TLSDetails says which one TLS agreed on.
	Groups string
	// SignatureAlgorithms are the signature algorithms of the TLS handshake,
	// in order of preference, by the names OpenSSL gives them:
	// "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256". They are those the server
	// may sign with, and those this client signs with if it has a
	// certificate; TLS announces them for the signatures of the certificates
	// too. "": OpenSSL's list. mldsa87 and its like need OpenSSL 3.5 or
	// later; a name this OpenSSL does not have fails with
	// StatusConfiguration when connecting, and the message says which. From
	// 1.5.0 on.
	SignatureAlgorithms string
	// CRLFile is a PEM file with the certificate revocation lists (CRL) that
	// say whether the server's certificate, or one of its chain, was revoked:
	// one of each authority of the chain, the root's included, one after
	// another. "": nothing is checked. With a file, a certificate that was
	// revoked does not connect, and neither does one whose authority has no list
	// in it, or one out of date or signed by somebody else. The file is read
	// again for each connection that is opened; the library never downloads a
	// list. With InsecureSkipVerification nothing is checked. From 1.5.0 on.
	CRLFile string
	// CRLFiles are more files like it, each read again as it is: the lists of all of
	// them count. From 1.6.0 on.
	CRLFiles []string
	// CRLPEM is the same as CRLFile, in memory: one list or several, one after
	// another. With both, the lists of both count. nil: none; an empty one is
	// refused. They are those of the client, or of the pool, for as long as it
	// lives: with new ones the program makes another. From 1.5.0 on.
	CRLPEM []byte
	// DisableTLSSessionReuse makes a whole TLS handshake for every connection.
	// false: the connections of a client, or of a pool, after the first offer
	// the server a TLS session of the ones before, for five minutes at most,
	// and the handshake is shorter. A session is only for the same server and
	// these same options, and with a revocation list none is offered. From
	// 1.6.0 on.
	DisableTLSSessionReuse bool
	// MinimumTLSVersion is the oldest TLS accepted. 0: TLS 1.2.
	MinimumTLSVersion TLSVersion
	// MaximumTLSVersion is the newest TLS offered, to see whether a server
	// accepts an older one. 0: the newest OpenSSL has. Older than
	// MinimumTLSVersion is an error of kind StatusConfiguration.
	MaximumTLSVersion TLSVersion
	// HTTPS sends the messages in HTTPS POST requests instead of over TLS.
	HTTPS bool
	// HTTPSPath is the path of those requests: it turns HTTPS on by itself.
	// "": /kmip.
	HTTPSPath string
	// Encoding is TTLV, JSON or XML. 0: TTLV.
	Encoding Encoding
	// Versions are the versions of KMIP to agree on with the server, which is
	// asked which of them it has, also if there is one. None: every one of the
	// library. Version asks nothing.
	Versions []Version
	// Version is the version of KMIP to speak, without asking the server
	// whether it has it: one that does not refuses the first request. Versions
	// does nothing then. 0: one is agreed on. From 1.5.0 on.
	Version Version
	// Timeout is how long to wait for each read and each write on the
	// connection, and for the TLS handshake as a whole: not for a request
	// as a whole, which has ExchangeTimeout.
	// 0: the default, 30 seconds; negative: for ever.
	Timeout time.Duration
	// ConnectTimeout is how long to wait for the TCP connection to open,
	// to each address of the host; after that, Timeout applies. 0: the
	// default, Timeout; negative: for ever.
	ConnectTimeout time.Duration
	// ExchangeTimeout is the longest a whole exchange may take: writing a
	// request and reading its whole response. 0: the default, 120 seconds,
	// so that a server that answers a few bytes at a time, each within
	// Timeout, cannot hold a call for ever. Negative: no bound beyond
	// Timeout for each read and write. When it passes, the call fails with
	// an error of kind StatusTimeout, and is sent again as Retry says.
	// Under a millisecond counts as one.
	ExchangeTimeout time.Duration
	// MaxMessageSize is the largest message accepted, in bytes. 0: the
	// default; negative is refused.
	MaxMessageSize int
	// MaxDepth is the deepest nesting accepted. 0: the default (64);
	// negative is refused. At most 128: more is taken as 128, so that no
	// message can overflow the stack of the thread that reads it.
	MaxDepth int
	// MaxMessageItems is the most items a message may have, counting each
	// structure and each field. 0: the default, 262,144, or one for each 64
	// bytes of MaxMessageSize if that is more; negative is refused. From
	// 1.6.0 on.
	MaxMessageItems int
	// PoolWait is how long a pool makes a caller wait for a connection. 0:
	// until 30 seconds pass without any coming back; negative: for ever.
	// NoWait: it does not wait.
	PoolWait time.Duration
	// Username is the Username of a credential sent with every request.
	Username string
	// Password is its Password. It prints as <redacted>.
	Password SecretText
	// Credentials are more credentials sent with every request, of any type
	// (device, attestation, one-time password, ticket...): Credential
	// structures, sent after that of Username. Every connection made with
	// these options sends them: those of a pool, synchronous or
	// asynchronous, and those opened again.
	Credentials []*Item
	// Vendors are the products the server is.
	Vendors []Vendor
	// Profile is the server's profile (FindProfile): the settings the
	// product at that version needs, where the fields below say nothing
	// (0); the product is also told as Vendors would. Nil: no profile, the
	// standard.
	Profile *Profile
	// ExtensionNames says how a vendor's items are written in JSON and XML.
	ExtensionNames ExtensionNames
	// EnumerationNames says how enumeration values are written.
	EnumerationNames EnumerationNames
	// TagNames says how the tags of KMIP are written in JSON and XML.
	TagNames TagNames
	// MaskNames says how masks are written in JSON and XML.
	MaskNames MaskNames
	// JSONNumbers says how numbers are written in JSON.
	JSONNumbers JSONNumbers
	// JSONDateTimes says how Date-Time values are written in JSON.
	JSONDateTimes JSONDateTimes
	// StructureTypes says whether structures are written with their type.
	StructureTypes StructureTypes
	// XMLNamespace says whether an XML message is in KMIP's namespace.
	XMLNamespace XMLNamespace
	// TextReading says how strictly a response in JSON or XML is read.
	TextReading TextReading
	// UnreadableAttributes says what to do with an attribute that cannot
	// be read.
	UnreadableAttributes UnreadableAttributes
	// Negotiation says what the agreement on the version makes of an
	// answer to Discover Versions it cannot read.
	Negotiation Negotiation
	// KeepUnreadAnswer keeps the start of an answer that arrived whole and
	// cannot be read (TTLV that is not valid, JSON or XML that is not KMIP)
	// in the error, where Error.UnreadAnswer gives it: up to this many
	// bytes, never more than UnreadAnswerMax (1 MiB). 0, the default, or
	// negative: nothing is kept, unless a call says otherwise. No profile
	// sets it. The answer can hold secrets (keys, passwords): for
	// diagnosing a server only.
	KeepUnreadAnswer int
	// IdentifierCheck says whether a response must be about the object its
	// request named. 0: it must (IdentifierCheckMatch), unless a call says
	// otherwise. No profile sets it.
	IdentifierCheck IdentifierCheck
	// Retry says when to send again. Nil: once, the operations that only
	// read. It covers the requests of a client that is connected, which
	// opens its connection again when a request finds it lost.
	Retry *Retry
	// ConnectRetry says how Connect (and a pool, when it opens a connection)
	// tries again when it cannot open the first connection: nothing
	// listens yet, the TLS handshake fails (a server that has just started
	// may accept the TCP connection before its TLS is ready), or the
	// connection is lost while the version of KMIP is agreed. Attempts,
	// Delay, Backoff and MaxDelay mean what they mean for Retry; Also
	// means nothing here. Nil, the default: one attempt, and its failure
	// is the error. A handshake refused for a certificate fails the same
	// way every time: a program that tries again for long waits as long to
	// see that error. Each attempt is in the trace (EventRetrying).
	ConnectRetry *Retry
	// HeaderFields are fields of the header of every request, such as the
	// Maximum Response Size, but of those that agree on the version. A call
	// or a batch may say others. Nil, the default: none. From 1.4.0 on.
	HeaderFields *HeaderFields
	// Connection says whether a connection is kept between requests.
	Connection ConnectionMode
	// Trace is told what the client does, on the goroutine that uses the
	// client (for a pool, the one that uses the connection; for an
	// asynchronous pool, the thread of the pool). It cannot use the client:
	// that is an error of kind StatusInvalidArgument.
	Trace func(Event)
	// RequestHook is asked about every request message before it leaves:
	// to send it, refuse it (the call fails with StatusRefused and nothing
	// is sent) or send it with fields added (docs/request-hook.md). Every
	// client of a pool made with these options asks it. Nil, the default:
	// nothing is asked, and what the program wrote is sent.
	RequestHook RequestHook
}

// Format writes the options without what may be secret, whatever the verb and
// also inside another structure, as in ProbeOptions: the passwords and the
// keys as <redacted>, and HTTPSPath without its query, which may hold a
// credential.
func (o Options) Format(f fmt.State, verb rune) {
	type options Options // which does not have this method
	o.HTTPSPath, _, _ = strings.Cut(o.HTTPSPath, "?")
	_, _ = fmt.Fprintf(f, fmt.FormatString(f, verb), options(o))
}

// optionHandles are the handles of the functions of Options given to the
// library: the trace and the request hook, 0 when there is none.
type optionHandles struct {
	trace cgo.Handle
	hook  cgo.Handle
}

func (h optionHandles) delete() {
	deleteHandle(h.trace)
	deleteHandle(h.hook)
}

// milliseconds is a duration as the library takes it: 0 the default,
// NoWait not to wait, another negative for ever, and anything else rounded up.
func milliseconds(d time.Duration) C.int64_t {
	switch {
	case d == NoWait:
		return C.KMIP_NO_WAIT
	case d < 0:
		return -1
	case d == 0:
		return 0
	case d%time.Millisecond != 0:
		// A part of a millisecond is a whole one.
		return C.int64_t(d.Milliseconds() + 1)
	}
	return C.int64_t(d.Milliseconds())
}

// delay is a wait of a Retry in milliseconds (wholeMilliseconds).
func (a *arena) delay(name string, d time.Duration) C.uint64_t {
	ms, err := wholeMilliseconds(name, d)
	if err != nil {
		a.fail(err)
	}
	return C.uint64_t(ms)
}

// wholeMilliseconds is a wait of a Retry, or a time of an Envelope, in
// milliseconds: 0 is 0 (for MaxDelay: the default, 30 s; for an Envelope:
// off), under a millisecond is rounded up to one,
// as for the timeouts, so that a short wait is not read as none (or as the
// default), and a negative one is refused.
func wholeMilliseconds(name string, d time.Duration) (uint64, error) {
	switch {
	case d < 0:
		return 0, argumentError("%s is negative (%v)", name, d)
	case d > 0 && d < time.Millisecond:
		return 1, nil
	}
	return uint64(d.Milliseconds()), nil
}

// count is a size or a number the library takes as a size_t: a negative
// one is refused instead of becoming a huge one.
func (a *arena) count(name string, n int) C.size_t {
	if n < 0 {
		a.fail(argumentError("%s is negative (%d)", name, n))
		return 0
	}
	return C.size_t(n)
}

func (a *arena) vendor(vendor Vendor) C.kmip_vendor {
	return C.kmip_vendor{
		size:      C.sizeof_kmip_vendor, // as KMIP_VENDOR_INIT sets it, in a list too
		product:   a.cText(vendor.Product),
		versioned: C.bool(vendor.Versioned),
		major:     C.uint16_t(vendor.Major),
		minor:     C.uint16_t(vendor.Minor),
		patch:     C.uint16_t(vendor.Patch),
	}
}

// CheckTLS checks the settings of TLS without connecting: it reads the files
// and gives everything to OpenSSL, as Connect would, and keeps nothing. Nothing
// is sent and no name is looked up: Host is not needed. nil, or an error of
// kind StatusConfiguration whose Values.Setting says which cannot be used.
// Whether the server accepts them only connecting says. A private key that
// OpenSSL reads from a device, with a provider of its own, is asked for: its module
// is loaded, and may log in. From 1.5.0 on.
func (o *Options) CheckTLS() error {
	a := newArena()
	defer a.free()
	c, handles := a.options(o)
	defer handles.delete()
	if a.err != nil {
		return a.err
	}
	var failure *C.kmip_error
	if status := C.kmip_options_check_tls(c, &failure); status != C.KMIP_STATUS_OK {
		return newError(status, failure)
	}
	return nil
}

// WithC calls use with the options as the library takes them, a
// *C.kmip_options that is erased and freed when use returns: the other
// modules of KMIPKit make a connection of their own of them. It is not for
// programs. An error of StatusInvalidArgument if there is a Trace or a
// RequestHook, which are of a client.
func (o *Options) WithC(use func(options unsafe.Pointer) error) error {
	if o != nil && (o.Trace != nil || o.RequestHook != nil) {
		return argumentError("a Trace or a RequestHook is of a client: nobody would call it here")
	}
	a := newArena()
	defer a.free()
	c, _ := a.options(o)
	if a.err != nil {
		return a.err
	}
	return use(unsafe.Pointer(c))
}

// options writes the options into C memory. trace is the handle of the
// trace function, made here if there is one: the caller keeps it as long as
// what is made with the options lives, and deletes it then.
func (a *arena) options(options *Options) (*C.kmip_options, optionHandles) {
	c := (*C.kmip_options)(a.alloc(C.sizeof_kmip_options))
	c.size = C.sizeof_kmip_options
	if options == nil {
		a.fail(argumentError("no options"))
		return c, optionHandles{}
	}
	c.host = a.cTextOrNil(options.Host)
	c.port = C.uint16_t(options.Port)
	c.ca_file = a.cTextOrNil(options.CAFile)
	c.ca_files = a.texts(options.CAFiles)
	c.ca_pem = a.bytes(options.CAPEM)
	c.certificate_file = a.cTextOrNil(options.CertificateFile)
	c.key_file = a.cTextOrNil(options.KeyFile)
	c.certificate_pem = a.bytes(options.CertificatePEM)
	c.key_pem = a.bytes(options.KeyPEM)
	c.pkcs12 = a.bytes(options.PKCS12)
	c.pkcs12_password = a.cTextOrNil(string(options.PKCS12Password))
	c.key_passphrase = a.cTextOrNil(string(options.KeyPassphrase))
	c.server_name = a.cTextOrNil(options.ServerName)
	c.insecure_skip_verification = C.bool(options.InsecureSkipVerification)
	c.allow_common_name = C.bool(options.AllowCommonName)
	c.cipher_list = a.cTextOrNil(options.CipherList)
	c.cipher_suites = a.cTextOrNil(options.CipherSuites)
	c.groups = a.cTextOrNil(options.Groups)
	c.signature_algorithms = a.cTextOrNil(options.SignatureAlgorithms)
	c.crl_file = a.cTextOrNil(options.CRLFile)
	c.crl_files = a.texts(options.CRLFiles)
	c.crl_pem = a.bytes(options.CRLPEM)
	c.disable_tls_session_reuse = C.bool(options.DisableTLSSessionReuse)
	c.minimum_tls_version = C.uint32_t(options.MinimumTLSVersion)
	c.maximum_tls_version = C.uint32_t(options.MaximumTLSVersion)
	c.https = C.bool(options.HTTPS)
	c.https_path = a.cTextOrNil(options.HTTPSPath)
	c.encoding = C.uint32_t(options.Encoding)
	c.version = C.uint32_t(options.Version)
	c.versions = u32List(a, options.Versions)
	c.timeout_ms = milliseconds(options.Timeout)
	c.connect_timeout_ms = milliseconds(options.ConnectTimeout)
	c.exchange_timeout_ms = milliseconds(options.ExchangeTimeout)
	c.max_message_size = a.count("Options.MaxMessageSize", options.MaxMessageSize)
	c.max_depth = a.count("Options.MaxDepth", options.MaxDepth)
	c.max_message_items = a.count("Options.MaxMessageItems", options.MaxMessageItems)
	c.pool_wait_ms = milliseconds(options.PoolWait)
	c.username = a.cTextOrNil(options.Username)
	c.password = a.cTextOrNil(string(options.Password))
	if len(options.Credentials) > 0 {
		// It passes over what it does not know, and says nothing.
		c.credentials = a.items(options.Credentials)
	}
	if options.Vendors != nil {
		first, vendors := cArray[C.kmip_vendor](a, len(options.Vendors))
		for n, vendor := range options.Vendors {
			vendors[n] = a.vendor(vendor)
		}
		c.vendors = C.kmip_vendor_list{items: first, count: C.size_t(len(vendors))}
	}
	c.extension_names = C.uint32_t(options.ExtensionNames)
	c.enumeration_names = C.uint32_t(options.EnumerationNames)
	c.unreadable_attributes = C.uint32_t(options.UnreadableAttributes)
	c.tag_names = C.uint32_t(options.TagNames)
	c.mask_names = C.uint32_t(options.MaskNames)
	c.json_numbers = C.uint32_t(options.JSONNumbers)
	c.json_date_times = C.uint32_t(options.JSONDateTimes)
	c.structure_types = C.uint32_t(options.StructureTypes)
	c.xml_namespace = C.uint32_t(options.XMLNamespace)
	c.text_reading = C.uint32_t(options.TextReading)
	c.negotiation = C.uint32_t(options.Negotiation)
	c.keep_unread_answer = C.int64_t(options.KeepUnreadAnswer)
	c.identifier_check = C.uint32_t(options.IdentifierCheck)
	if profile := options.Profile; profile != nil {
		c.profile_product = a.cText(profile.Product)
		c.profile_version = a.cText(profile.Version)
	}
	c.retry = a.retry("Retry", options.Retry)
	c.connect_retry = a.retry("ConnectRetry", options.ConnectRetry)
	c.header_fields = a.headerFields(options.HeaderFields)
	c.connection = C.uint32_t(options.Connection)
	var handles optionHandles
	if options.Trace != nil {
		handles.trace = cgo.NewHandle(options.Trace)
		C.kmipkit_go_options_trace(c, C.uintptr_t(handles.trace))
	}
	if options.RequestHook != nil {
		handles.hook = cgo.NewHandle(options.RequestHook)
		C.kmipkit_go_options_request_hook(c, C.uintptr_t(handles.hook))
	}
	return c, handles
}

// retry is a Retry as the library takes it, or nil for nil; name is the
// field of Options it is, for an error.
func (a *arena) retry(name string, retry *Retry) *C.kmip_retry {
	if retry == nil {
		return nil
	}
	r := (*C.kmip_retry)(a.alloc(C.sizeof_kmip_retry))
	r.size = C.sizeof_kmip_retry
	r.attempts = C.uint32_t(retry.Attempts)
	r.delay_ms = a.delay(name+".Delay", retry.Delay)
	r.backoff = C.uint32_t(retry.Backoff)
	r.max_delay_ms = a.delay(name+".MaxDelay", retry.MaxDelay)
	r.also = u32List(a, retry.Also)
	return r
}

// getEvent copies an event the library lends.
func getEvent(event *C.kmip_event) Event {
	// Only the hint, which ends the text, is the library's words alone: the
	// rest may be the server's, and is left as it is.
	text, hint := goText(event.text), goText(event.hint)
	hintInGo := inGo(hint)
	if before, ok := strings.CutSuffix(text, hint); ok {
		text = before + hintInGo
	}
	e := Event{
		Kind:     EventKind(event.kind),
		Text:     text,
		Message:  goText(event.message),
		Elapsed:  time.Duration(event.elapsed_us) * time.Microsecond,
		Host:     goText(event.host),
		Port:     uint16(event.port),
		Attempt:  uint32(event.attempt),
		Attempts: uint32(event.attempts),
		Error:    goText(event.error),
		Hint:     hintInGo,
	}
	e.Operation = goText(event.operation)
	e.Duration = time.Duration(event.duration_us) * time.Microsecond
	e.ErrorKind = Status(event.error_kind)
	e.ResultReason = goText(event.result_reason)
	e.NothingWasSent = bool(event.nothing_was_sent)
	return e
}

// deleteHandle deletes a handle that may be zero (none was made).
func deleteHandle(handle cgo.Handle) {
	if handle != 0 {
		handle.Delete()
	}
}
