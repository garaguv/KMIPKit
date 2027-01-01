package agility

// #include <stdlib.h>
// #include "kmipkit_agility.h"
// #include "shim.h"
import "C"

import (
	"encoding/json"
	"time"
	"unsafe"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// CentralOptions is how a central server starts. Folder is required; so is a
// certificate, in one of three ways (CertificateFile and KeyFile,
// CertificatePEM and KeyPEM, or PKCS12), and the authorities of the clients
// (CAFile, CAFiles, CAPEM or several). The zero value of every other field is its default.
type CentralOptions struct {
	_ struct{}

	// Folder is the folder of its policies and clients.yaml.
	Folder string
	// CertificateFile and KeyFile are its certificate and key, PEM files. If
	// the key is encrypted, KeyPassphrase is its passphrase.
	CertificateFile string
	KeyFile         string
	// CAFile is the authority the programs' certificates are signed by.
	CAFile string
	// CAFiles are more files like it: the authorities of all of them count. From
	// 1.6.0 on.
	CAFiles []string
	// Address is where it listens; "": 0.0.0.0:5696. Port 0 is any free port.
	Address string
	// Every is how often it reads the folder; 0: every second.
	Every time.Duration
	// PingEvery is how often it asks each client something; 0: every 10 seconds.
	PingEvery time.Duration
	// SignedBy are the keys every policy must be signed by; nil: no signature
	// is asked for. An empty list that is not nil is an *Error of
	// StatusInvalidArgument, but one that nothing was appended to is nil: look
	// at its length if it is read from somewhere.
	SignedBy []*TrustedKey
	// Clients is the assignments; "": clients.yaml in the folder.
	Clients string
	// State is the folder where it keeps the serials it published; "":
	// .state in the folder.
	State string
	// Handshakes and HandshakesPerAddress are the TLS handshakes at once,
	// in all and from one address; 0: 64 and 8.
	Handshakes           int
	HandshakesPerAddress int
	// HandshakeTimeout is how long a handshake may take; 0: 5 seconds.
	HandshakeTimeout time.Duration
	// MaxConnections is the connections open at once; 0: 2048.
	MaxConnections int
	// MinimumTLSVersion is the oldest TLS accepted from whoever connects:
	// one that offers only older versions fails the handshake. 0, the
	// default: TLS 1.2. From 1.1.0 on, as MessageTimeout.
	MinimumTLSVersion kmipkit.TLSVersion
	// CipherList are the TLS 1.2 ciphers accepted, in OpenSSL's syntax
	// ("ECDHE-RSA-AES256-GCM-SHA384:AES256-SHA256"). Whoever connects and
	// shares none fails the handshake; a list OpenSSL does not accept is an
	// error of kind StatusConfiguration from StartCentral. "", the default:
	// those of Mozilla's "intermediate" configuration for servers (ECDHE and
	// DHE with AES-GCM or ChaCha20-Poly1305). The suites of TLS 1.3 are
	// another setting, CipherSuites. From 1.1.0 on, as MessageTimeout.
	CipherList string
	// CipherSuites are the TLS 1.3 cipher suites accepted, in OpenSSL's
	// syntax ("TLS_AES_256_GCM_SHA384"). "", the default:
	// TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256.
	// From 1.1.0 on, as MessageTimeout.
	CipherSuites string
	// MessageTimeout is how long a whole message may take on a connection,
	// from its first byte to its last, however its bytes are spread; 0: 120
	// seconds. Past it the connection is closed, so that whoever sends a
	// byte now and then cannot hold it. Negative: no bound beyond Timeout
	// (from 1.3.0 on). From 1.1.0 on.
	MessageTimeout time.Duration
	// CertificatePEM and KeyPEM are its certificate and key, in memory. From
	// 1.3.0 on, as the fields after them.
	CertificatePEM []byte
	KeyPEM         kmipkit.Secret
	// PKCS12 is its certificate, the chain and the key as a PKCS#12 archive,
	// and PKCS12Password the password of the archive.
	PKCS12         kmipkit.Secret
	PKCS12Password kmipkit.SecretText
	// KeyPassphrase is the passphrase of an encrypted key. One without it is
	// an error of StartCentral: nothing asks for it on the terminal.
	KeyPassphrase kmipkit.SecretText
	// CAPEM are the authorities of CAFile, in memory.
	CAPEM []byte
	// Timeout is how long to wait for each read and write on a connection, and
	// so for the next request of a program; 0: 30 seconds. Negative: for ever.
	Timeout time.Duration
	// AcceptTimeout is how long each wait for a connection lasts before the
	// server waits again; 0: 5 minutes. Negative: for as long as it takes.
	AcceptTimeout time.Duration
	// MaxMessageSize is the largest answer of a program to a check that is read,
	// in bytes; 0: 2 MiB. Anything else that a program sends has 64 KiB at most
	// (from 1.6.0 on).
	MaxMessageSize int
	// MaxDepth is the deepest nesting accepted, at most 128; 0: 64.
	MaxDepth int
	// MaxConnectionsPerClient is the connections open at once with one Common
	// Name; 0: 256. Past it, a new one is closed. The copies of a program that
	// share a certificate are one client. From 1.6.0 on.
	MaxConnectionsPerClient int
	// CRLFile are the certificate revocation lists (CRL), a PEM file, in which the
	// certificate of each client, and those of its chain, are looked for: a revoked
	// one is not let in. The file is read again for each connection, and while it
	// cannot be used, or its Next Update has passed, nobody is let in. "": nothing is
	// looked for. From 1.6.0 on, as the four fields after it.
	CRLFile string
	// CRLFiles are more files like it, each read again as it is: the lists of all of
	// them count.
	CRLFiles []string
	// CRLPEM are the lists in memory, those of the server while it runs; with
	// CRLFile, all count.
	CRLPEM []byte
	// ServerNames lets in only the clients whose certificate is for one of these
	// names, a host name or an IP address; none: any that the authorities signed.
	ServerNames []string
	// AllowCommonName looks for the ServerNames in the Common Name too, of a
	// certificate that has no host name in its Subject Alternative Name. false: it
	// does not count. From 2.0.0 on.
	AllowCommonName bool
	// MaxMessageItems is the most items of a message of a client, counting each
	// structure and each field; 0: 16,384.
	MaxMessageItems int
}

const (
	// DefaultEvery is CentralOptions.Every, unless told otherwise.
	DefaultEvery = time.Second
	// DefaultPing is CentralOptions.PingEvery, unless told otherwise.
	DefaultPing = 10 * time.Second
	// DefaultHandshakes is CentralOptions.Handshakes, unless told otherwise.
	DefaultHandshakes = 64
	// DefaultHandshakesPerAddress is CentralOptions.HandshakesPerAddress, unless
	// told otherwise.
	DefaultHandshakesPerAddress = 8
	// DefaultHandshakeTimeout is CentralOptions.HandshakeTimeout, unless told
	// otherwise.
	DefaultHandshakeTimeout = 5 * time.Second
	// DefaultMaxConnections is CentralOptions.MaxConnections, unless told
	// otherwise.
	DefaultMaxConnections = 2048
	// DefaultMaxConnectionsPerClient is CentralOptions.MaxConnectionsPerClient,
	// unless told otherwise.
	DefaultMaxConnectionsPerClient = 256
	// DefaultMaxMessageSize is CentralOptions.MaxMessageSize, unless told
	// otherwise.
	DefaultMaxMessageSize = 2 * 1024 * 1024
	// ClientsFile is the file of the assignments, in the folder of the policies.
	ClientsFile = "clients.yaml"
	// StateFolder is the state folder, in the folder of the policies.
	StateFolder = ".state"
	// StatusFile is the file of the status, in the state folder.
	StatusFile = "status.json"
)

// CentralServer is a central server of policies
// (docs/agility/central-server.md): it reads a folder, and gives each
// client, known by the CN of its certificate, the policies clients.yaml
// assigns it, over KMIP with mutual TLS, pushing each new version. It runs
// until Close.
type CentralServer struct {
	owned[*C.kmip_agility_central]
	address string
	port    uint16
}

// StartCentral starts a central server. It fails if the folder or its
// clients.yaml cannot be published.
func StartCentral(options *CentralOptions) (*CentralServer, error) {
	if options == nil {
		return nil, argument("the options are nil")
	}
	messageSize, err := count("MaxMessageSize", options.MaxMessageSize)
	if err != nil {
		return nil, err
	}
	depth, err := count("MaxDepth", options.MaxDepth)
	if err != nil {
		return nil, err
	}
	handshakes, err := count("Handshakes", options.Handshakes)
	if err != nil {
		return nil, err
	}
	perAddress, err := count("HandshakesPerAddress", options.HandshakesPerAddress)
	if err != nil {
		return nil, err
	}
	connections, err := count("MaxConnections", options.MaxConnections)
	if err != nil {
		return nil, err
	}
	perClient, err := count("MaxConnectionsPerClient", options.MaxConnectionsPerClient)
	if err != nil {
		return nil, err
	}
	items, err := count("MaxMessageItems", options.MaxMessageItems)
	if err != nil {
		return nil, err
	}
	keys, release, err := signers(options.SignedBy, "SignedBy")
	if err != nil {
		return nil, err
	}
	defer release()
	array, free := pointers(keys)
	defer free()
	var texts cstrings
	defer texts.free()
	list := func(given []string) (**C.char, C.size_t, func()) {
		each := make([]*C.char, len(given))
		for index, one := range given {
			each[index] = texts.text(one)
		}
		array, free := pointers(each)
		return array, C.size_t(len(each)), free
	}
	serverNames, serverNamesCount, freeNames := list(options.ServerNames)
	defer freeNames()
	authorities, authoritiesCount, freeAuthorities := list(options.CAFiles)
	defer freeAuthorities()
	lists, listsCount, freeLists := list(options.CRLFiles)
	defer freeLists()
	c := C.kmip_agility_central_options{
		size:                   C.size_t(unsafe.Sizeof(C.kmip_agility_central_options{})),
		folder:                 texts.of(options.Folder),
		certificate_file:       texts.of(options.CertificateFile),
		key_file:               texts.of(options.KeyFile),
		ca_file:                texts.of(options.CAFile),
		address:                texts.of(options.Address),
		every_ms:               texts.milliseconds("Every", options.Every),
		ping_ms:                texts.milliseconds("PingEvery", options.PingEvery),
		signed_by:              array,
		signed_by_count:        C.size_t(len(keys)),
		clients_file:           texts.of(options.Clients),
		state_folder:           texts.of(options.State),
		handshakes:             handshakes,
		handshakes_per_address: perAddress,
		handshake_timeout_ms:   texts.milliseconds("HandshakeTimeout", options.HandshakeTimeout),
		max_connections:        connections,
		cipher_list:            texts.of(options.CipherList),
		cipher_suites:          texts.of(options.CipherSuites),
		minimum_tls_version:    C.uint32_t(options.MinimumTLSVersion),
		message_timeout_ms:     C.uint64_t(limit(options.MessageTimeout)),
		certificate_pem:        texts.bytes(options.CertificatePEM),
		key_pem:                texts.bytes(options.KeyPEM),
		pkcs12:                 texts.bytes(options.PKCS12),
		pkcs12_password:        texts.of(string(options.PKCS12Password)),
		key_passphrase:         texts.of(string(options.KeyPassphrase)),
		ca_pem:                 texts.bytes(options.CAPEM),
		timeout_ms:             limit(options.Timeout),
		accept_timeout_ms:      limit(options.AcceptTimeout),
		max_message_size:       messageSize,
		max_depth:              depth,

		max_connections_per_client: perClient,

		crl_file:           texts.of(options.CRLFile),
		crl_pem:            texts.bytes(options.CRLPEM),
		server_names:       serverNames,
		server_names_count: serverNamesCount,
		allow_common_name:  C.bool(options.AllowCommonName),
		max_message_items:  items,
		ca_files:           authorities,
		ca_files_count:     authoritiesCount,
		crl_files:          lists,
		crl_files_count:    listsCount,
	}
	if texts.err != nil {
		return nil, texts.err
	}
	var out *C.kmip_agility_central
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_central_start(&c, &out, e)
	}); err != nil {
		return nil, err
	}
	s := &CentralServer{
		address: C.GoString(C.kmip_agility_central_address(out)),
		port:    uint16(C.kmip_agility_central_port(out)),
	}
	own(s, &s.owned, out, func(q *C.kmip_agility_central) { C.kmip_agility_central_free(q) })
	return s, nil
}

// Address is where it listens, as host:port; once closed, where it did.
func (s *CentralServer) Address() string { return s.address }

// Port is the port it listens on; once closed, the one it had.
func (s *CentralServer) Port() uint16 { return s.port }

// Refresh reads the folder now, as it does every Every, and pushes what
// changed: the names of the policies it pushed.
func (s *CentralServer) Refresh() ([]string, error) {
	pointer, err := s.get()
	if err != nil {
		return nil, err
	}
	defer s.done()
	var out *C.kmip_agility_strings
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_central_refresh(pointer, &out, e)
	}); err != nil {
		return nil, err
	}
	return listOf(out), nil
}

// PublishedPolicy is a policy a central server gives (CentralServer.Policies).
type PublishedPolicy struct {
	_ struct{}

	// Name is the name of the policy.
	Name string
	// UniqueIdentifier is that of the version it gives: the Object of a
	// Delivery.
	UniqueIdentifier string
}

// Policies are those it gives, by name, the deprecated ones too. From 1.3.0
// on.
func (s *CentralServer) Policies() ([]PublishedPolicy, error) {
	pointer, err := s.get()
	if err != nil {
		return nil, err
	}
	defer s.done()
	var named, versions *C.kmip_agility_strings
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_central_policies(pointer, &named, &versions, e)
	}); err != nil {
		return nil, err
	}
	names, identifiers := listOf(named), listOf(versions)
	policies := make([]PublishedPolicy, len(names))
	for index, name := range names {
		policies[index] = PublishedPolicy{Name: name, UniqueIdentifier: identifiers[index]}
	}
	return policies, nil
}

// Status is what it publishes and who is connected, in JSON, as its
// status.json says it.
func (s *CentralServer) Status() (string, error) {
	pointer, err := s.get()
	if err != nil {
		return "", err
	}
	defer s.done()
	var out *C.char
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_central_status(pointer, &out, e)
	}); err != nil {
		return "", err
	}
	return taken(out), nil
}

// CentralStatus is what a central server knows (CentralStatusOf). From 1.3.0
// on.
type CentralStatus struct {
	_ struct{}

	// Policies are those published, by name.
	Policies []PolicyStatus `json:"policies"`
	// Clients are the programs that listen or listened, and those refused.
	Clients []ClientStatus `json:"clients"`
	// Problems are what is wrong now: files left out, assignments not put in
	// force.
	Problems []string `json:"problems"`
	// HasTrouble is whether something needs a person, as the library says it: a
	// problem, a program that no line of clients.yaml names, a policy that a
	// program refused or, from 1.6.0 on, a status written over 60 seconds ago.
	HasTrouble bool `json:"-"`
	// Written is when it was written: the server writes its file every 10 seconds.
	// Zero in the file of a server older than 1.6.0.
	Written time.Time `json:"-"`
}

// UnmarshalJSON reads what the library says, whose date is Unix seconds.
func (s *CentralStatus) UnmarshalJSON(text []byte) error {
	type plain CentralStatus
	read := struct {
		*plain
		Written *int64 `json:"written"`
	}{plain: (*plain)(s)}
	if err := json.Unmarshal(text, &read); err != nil {
		return err
	}
	s.Written = time.Time{}
	if read.Written != nil {
		s.Written = time.Unix(*read.Written, 0).UTC()
	}
	return nil
}

// PolicyStatus is a policy that a central server publishes.
type PolicyStatus struct {
	_ struct{}

	Name string
	// Version is the Unique Identifier of the version published.
	Version string
	Serial  uint64
	// Deprecated is whether that version says deprecated: true.
	Deprecated bool
	// Since is when it was published.
	Since time.Time
}

// UnmarshalJSON reads what the library says, whose date is Unix seconds.
func (p *PolicyStatus) UnmarshalJSON(text []byte) error {
	var read struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Serial  uint64 `json:"serial"`
		State   string `json:"state"`
		Since   int64  `json:"since"`
	}
	if err := json.Unmarshal(text, &read); err != nil {
		return err
	}
	*p = PolicyStatus{Name: read.Name, Version: read.Version, Serial: read.Serial,
		Deprecated: read.State == "deprecated", Since: time.Unix(read.Since, 0).UTC()}
	return nil
}

// ClientStatus is a program, as one of its connections shows it.
type ClientStatus struct {
	_ struct{}

	// Number is that of the connection.
	Number uint64
	// Identity is the subject of its certificate, and CN its Common Name, or "".
	Identity, CN string
	// Line is the line of clients.yaml that decides for it, from 1; 0 if no
	// line matches: it is refused.
	Line uint64
	// Connected is whether the connection is open.
	Connected bool
	// Since is since when it is connected or, once it ended, gone.
	Since time.Time
	// Policies are each policy it is given, or keeps, and where it stands.
	Policies []PolicyStanding
}

// UnmarshalJSON reads what the library says, whose date is Unix seconds.
func (c *ClientStatus) UnmarshalJSON(text []byte) error {
	var read struct {
		Number    uint64           `json:"number"`
		Identity  string           `json:"identity"`
		CN        string           `json:"cn"`
		Line      uint64           `json:"line"`
		Connected bool             `json:"connected"`
		Since     int64            `json:"since"`
		Policies  []PolicyStanding `json:"policies"`
	}
	if err := json.Unmarshal(text, &read); err != nil {
		return err
	}
	*c = ClientStatus{Number: read.Number, Identity: read.Identity, CN: read.CN, Line: read.Line,
		Connected: read.Connected, Since: time.Unix(read.Since, 0).UTC(), Policies: read.Policies}
	return nil
}

// PolicyStanding is where a program stands with a policy.
type PolicyStanding struct {
	_ struct{}

	// Policy is the name of the policy.
	Policy string        `json:"policy"`
	State  StandingState `json:"state"`
	// Why is why, if it is StandingRefused or StandingKept; "" otherwise. The
	// program may have written it: escape it (%q) before a terminal or a log
	// sees it.
	Why string `json:"why"`
}

// StandingState is the state of a PolicyStanding; a newer library may give
// another.
type StandingState string

const (
	// StandingApplied: the version published is in force there.
	StandingApplied StandingState = "applied"
	// StandingDeprecated: the version published says deprecated: true, and the
	// policy is no longer applied there.
	StandingDeprecated StandingState = "deprecated"
	// StandingRefused: it refused the version published.
	StandingRefused StandingState = "refused"
	// StandingKept: it is no longer given it, and keeps it: signatures, or
	// another policy needs it.
	StandingKept StandingState = "kept"
	// StandingPending: it has not answered for the version published yet.
	StandingPending StandingState = "pending"
)

// CentralStatusOf reads the JSON of CentralServer.Status, or the text of a
// status.json. A text that is not one is an *Error of StatusInvalidArgument.
// From 1.3.0 on.
func CentralStatusOf(status string) (*CentralStatus, error) {
	var texts cstrings
	defer texts.free()
	c := texts.text(status)
	if texts.err != nil {
		return nil, texts.err
	}
	var trouble C.bool
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_status_has_trouble(c, &trouble, e)
	}); err != nil {
		return nil, err
	}
	read, err := readCheck[*CentralStatus](status)
	if read != nil {
		read.HasTrouble = bool(trouble)
	}
	return read, err
}

// ClientReport is what a central server knows of a connection
// (CentralServer.Clients).
type ClientReport struct {
	_ struct{}

	// Number is its number, from 1, in the order they were accepted.
	Number uint64 `json:"number"`
	// Identity is the subject of the client's certificate
	// (CN=payments, O=Example).
	Identity string `json:"identity"`
	// Address is from where it connected, host and port; "" if it is not
	// known.
	Address string `json:"address"`
	// Connected is whether the connection is open.
	Connected bool `json:"connected"`
	// Listening is whether new versions are pushed on it.
	Listening bool `json:"listening"`
	// Policies are those clients.yaml gives it; nil if no line matches it: it
	// is refused.
	Policies []string `json:"policies"`
	// Deliveries are the last version of each policy sent, and the answer.
	Deliveries []Delivery `json:"deliveries"`
	// JSON is the library's JSON of it, as it was read: the document that every
	// language gives. "" in one that a program made. From 1.6.0 on.
	JSON string `json:"-"`
}

// UnmarshalJSON reads what the library says.
func (r *ClientReport) UnmarshalJSON(data []byte) error {
	type plain ClientReport // without this method
	r.JSON = string(data)
	return json.Unmarshal(data, (*plain)(r))
}

// Delivery is the last version of a policy that a central server sent to a
// program, and its answer.
type Delivery struct {
	_ struct{}

	// Policy is the name of the policy.
	Policy string `json:"policy"`
	// Object is the Unique Identifier of the version sent, the version of
	// that policy in CentralServer.Status.
	Object string `json:"object"`
	// Answer is what the program answered.
	Answer DeliveryAnswer `json:"answer"`
	// Why is why; "" if it is DeliveryApplied. The program may have written it:
	// escape it (%q) before a terminal or a log sees it.
	Why string `json:"why"`
}

// DeliveryAnswer is what a program answered when it was sent a version of a
// policy; a newer library may give another.
type DeliveryAnswer string

const (
	// DeliveryApplied: it is in force there.
	DeliveryApplied DeliveryAnswer = "applied"
	// DeliveryRefused: it refused it: invalid, not signed, older than the
	// version in force, or below its floor.
	DeliveryRefused DeliveryAnswer = "refused"
	// DeliveryFailed: it could not be sent, or the answer read: the
	// connection ended.
	DeliveryFailed DeliveryAnswer = "failed"
	// DeliveryKept: the policy is no longer given to it, and it keeps it:
	// signatures, or another policy needs it.
	DeliveryKept DeliveryAnswer = "kept"
)

// Clients is what it knows of each connection, those open and the last 256
// that ended, in the order they were accepted: from where each program
// connects, whether it listens, and the version of each policy it was sent.
// From 1.3.0 on.
func (s *CentralServer) Clients() ([]ClientReport, error) {
	pointer, err := s.get()
	if err != nil {
		return nil, err
	}
	defer s.done()
	return checked[[]ClientReport](func(out **C.char, e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_central_clients(pointer, out, e)
	})
}

// Close stops it: it closes its connections and stops reading.
func (s *CentralServer) Close() error {
	s.close()
	return nil
}

// Validate checks a folder as a central server would publish it, without
// starting anything: each file (with keys, its signature; an empty list that
// is not nil is an *Error of StatusInvalidArgument), that no two say
// the same name, the assignments (clients, or clients.yaml in the folder
// if ""), and with the server's state folder, that no serial goes down.
// One line per mistake, as a compiler writes them; none if it can be
// published.
func Validate(folder, clients string, keys []*TrustedKey, state string) ([]string, error) {
	held, release, err := signers(keys, "keys")
	if err != nil {
		return nil, err
	}
	defer release()
	array, free := pointers(held)
	defer free()
	var texts cstrings
	defer texts.free()
	cFolder, cClients, cState := texts.text(folder), texts.of(clients), texts.of(state)
	if texts.err != nil {
		return nil, texts.err
	}
	var out *C.kmip_agility_strings
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_validate(cFolder, cClients, array, C.size_t(len(held)), cState, &out, e)
	}); err != nil {
		return nil, err
	}
	return listOf(out), nil
}

// Deprecate deprecates the policy name of folder: a new version of its
// file, with deprecated: true and its serial raised by one; a signed one is
// signed again with signing (nil otherwise). The file written. A policy is
// never deleted: deprecated, it is no longer applied.
func Deprecate(folder, name string, signing *SigningKey) (string, error) {
	return mark(folder, name, signing, false)
}

// Restore restores the deprecated policy name of folder. The file written.
func Restore(folder, name string, signing *SigningKey) (string, error) {
	return mark(folder, name, signing, true)
}

func mark(folder, name string, signing *SigningKey, restore bool) (string, error) {
	var key *C.kmip_agility_signing_key
	if signing != nil {
		var err error
		if key, err = signing.get(); err != nil {
			return "", err
		}
		defer signing.done()
	}
	var texts cstrings
	defer texts.free()
	cFolder, cName := texts.text(folder), texts.text(name)
	if texts.err != nil {
		return "", texts.err
	}
	var written *C.char
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		if restore {
			return C.kmip_agility_restore(cFolder, cName, key, &written, e)
		}
		return C.kmip_agility_deprecate(cFolder, cName, key, &written, e)
	}); err != nil {
		return "", err
	}
	return taken(written), nil
}
