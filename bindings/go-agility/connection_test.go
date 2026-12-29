package agility_test

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
)

// say is what the server answers to words, after the word answer.
func (s *testServer) say(t *testing.T, words, answer string) string {
	t.Helper()
	_, err := io.WriteString(s.in, words+"\n")
	check(t, err)
	said, found := strings.CutPrefix(strings.TrimRight(must(s.out.ReadString('\n')), "\r\n"), answer+" ")
	if !found {
		t.Fatalf("%q was answered with %q", words, said)
	}
	return said
}

func number(value string) int { return must(strconv.Atoi(value)) }

func milliseconds(value string) time.Duration {
	return time.Duration(number(value)) * time.Millisecond
}

// retryOf is a line's attempts, delay, backoff and longest delay.
func retryOf(value string) *kmipkit.Retry {
	parts := strings.Split(value, ":")
	return &kmipkit.Retry{Attempts: uint32(number(parts[0])), Delay: milliseconds(parts[1]),
		Backoff: uint32(number(parts[2])), MaxDelay: milliseconds(parts[3])}
}

// connectionSetting puts one setting of a line in o.
func connectionSetting(s *testServer, o *kmipkit.Options, name, value string) {
	const passphrase = "kmipkit test passphrase"
	path, read := s.file(value), func() []byte { return must(os.ReadFile(s.file(value))) }
	if value == "-" {
		path = ""
	}
	if o.HeaderFields == nil {
		o.HeaderFields = &kmipkit.HeaderFields{}
	}
	switch yes := true; name {
	case "host":
		o.Host = value
	case "ca_file":
		o.CAFile = path
	case "ca_files":
		o.CAFiles = []string{path}
	case "ca_pem":
		o.CAPEM = read()
	case "certificate_file":
		o.CertificateFile = path
	case "key_file":
		o.KeyFile = path
	case "certificate_pem":
		o.CertificatePEM = read()
	case "key_pem":
		o.KeyPEM = read()
	case "pkcs12":
		o.PKCS12 = read()
	case "pkcs12_password":
		o.PKCS12Password = passphrase
	case "key_passphrase":
		o.KeyPassphrase = passphrase
	case "server_name":
		o.ServerName = value
	case "insecure_skip_verification":
		o.InsecureSkipVerification = yes
	case "require_subject_alt_name":
		o.RequireSubjectAltName = yes
	case "cipher_list":
		o.CipherList = value
	case "cipher_suites":
		o.CipherSuites = value
	case "groups":
		o.Groups = value
	case "signature_algorithms":
		o.SignatureAlgorithms = value
	case "minimum_tls_version":
		o.MinimumTLSVersion = kmipkit.TLS13
	case "maximum_tls_version":
		o.MaximumTLSVersion = kmipkit.TLS12
	case "crl_file":
		o.CRLFile = path
	case "crl_files":
		o.CRLFiles = []string{path}
	case "crl_pem":
		o.CRLPEM = read()
	case "disable_tls_session_reuse":
		o.DisableTLSSessionReuse = yes
	case "connection":
		o.Connection = kmipkit.ConnectionPerRequest
	case "https":
		o.HTTPS = yes
	case "https_path":
		o.HTTPSPath = value
	case "encoding":
		o.Encoding = map[string]kmipkit.Encoding{"json": kmipkit.EncodingJSON, "xml": kmipkit.EncodingXML}[value]
	case "version":
		o.Version = kmipkit.Version20
	case "versions":
		o.Versions = []kmipkit.Version{kmipkit.Version20}
	case "timeout_ms":
		o.Timeout = milliseconds(value)
	case "connect_timeout_ms":
		o.ConnectTimeout = milliseconds(value)
	case "exchange_timeout_ms":
		o.ExchangeTimeout = milliseconds(value)
	case "max_message_size":
		o.MaxMessageSize = number(value)
	case "max_depth":
		o.MaxDepth = number(value)
	case "max_message_items":
		o.MaxMessageItems = number(value)
	case "username":
		o.Username = value
	case "password":
		o.Password = kmipkit.SecretText(value)
	case "credentials":
		o.Credentials = []*kmipkit.Item{kmipkit.Structure(kmipkit.TagCredential,
			kmipkit.Enumeration(kmipkit.TagCredentialType, uint32(kmipkit.CredentialTypeDevice)),
			kmipkit.Structure(kmipkit.TagCredentialValue,
				kmipkit.Text(kmipkit.TagDeviceSerialNumber, value)))}
	case "retry":
		o.Retry = retryOf(value)
	case "connect_retry":
		o.ConnectRetry = retryOf(value)
	case "negotiation":
		o.Negotiation = kmipkit.NegotiationOnlyRefusals
	case "text_reading":
		o.TextReading = kmipkit.TextReadingStrict
	case "vendors":
		o.Vendors = []kmipkit.Vendor{{Product: "Cosmian KMS"}}
	case "unreadable_attributes":
		o.UnreadableAttributes = kmipkit.UnreadableAttributesKeep
	case "identifier_check":
		o.IdentifierCheck = kmipkit.IdentifierCheckOff
	case "profile":
		o.Profile = &kmipkit.Profile{Product: "Cosmian KMS", Version: value}
	case "tag_names":
		o.TagNames = kmipkit.TagNamesHexadecimal
	case "enumeration_names":
		o.EnumerationNames = kmipkit.EnumerationNamesHexadecimal
	case "json_numbers":
		o.JSONNumbers = kmipkit.JSONNumbersHexadecimal
	case "json_date_times":
		o.JSONDateTimes = kmipkit.JSONDateTimesHexadecimal
	case "structure_types":
		o.StructureTypes = kmipkit.StructureTypesWritten
	case "xml_namespace":
		o.XMLNamespace = kmipkit.XMLNamespaceWritten
	case "maximum_response_size":
		o.HeaderFields.MaximumResponseSize = int32(number(value))
	case "attestation_capable":
		o.HeaderFields.AttestationCapable = &yes
	case "attestation_type":
		o.HeaderFields.AttestationTypes = []kmipkit.AttestationType{kmipkit.AttestationType(number(value))}
	case "server_correlation_value":
		o.HeaderFields.ServerCorrelationValue = value
	case "time_stamp":
		if o.HeaderFields.TimeStamp = kmipkit.TimeStampNow; value != "now" {
			o.HeaderFields.TimeStamp = kmipkit.TimeStampAt
			o.HeaderFields.TimeStampAt = time.Unix(int64(number(value)), 0)
		}
	default:
		panic(name)
	}
}

// Every setting of the connection of a store, by what the server sees of it: the library of
// crypto-agility reads the options of a connection with code of its own.
func TestCommonAgilitySettingsOfAConnection(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "agility_settings_of_a_connection") {
		settings, how, result, what, wanted := row[0], row[1], row[2], row[3], row[4]
		port := number(s.say(t, "watch "+how, "watch"))
		options := s.options(nil)
		options.Port, options.Timeout = uint16(port), 0
		for _, each := range strings.Split(settings, ",") {
			name, value, _ := strings.Cut(each, "=")
			connectionSetting(s, options, name, value)
		}
		connection := agility.Connection{Options: options}
		var source *agility.Source
		if how == "given" {
			source = must(agility.SourceCentral(connection))
		} else {
			source = must(agility.SourceKMIP(connection, []string{"orders"}))
		}
		started := time.Now()
		store := must(agility.NewStore(source, &agility.StoreOptions{WhenUnavailable: agility.RefuseAll}))
		guard, err := store.Guard(agility.ModeEnforce)
		if result == "taken" {
			if err != nil || len(must(guard.Policies())) != 1 {
				t.Errorf("%v: %v", row, err)
			}
		} else if kindOf(err) != agility.StatusUnavailable {
			t.Errorf("%v: %v", row, err)
		}
		if took := time.Since(started); took > 20*time.Second {
			t.Errorf("%v: %v", row, took)
		}
		if guard != nil {
			guard.Close()
		}
		store.Close()
		if what != "-" {
			asked := fmt.Sprintf("seen %d %s", port, strings.ReplaceAll(what, ":", " "))
			if seen := s.say(t, asked, "seen"); seen != wanted {
				t.Errorf("%v: %s", row, seen)
			}
		}
	}
}

func TestCommonAgilityCentralServerWithADepth(t *testing.T) {
	s, folder := needServer(t), t.TempDir()
	check(t, os.WriteFile(filepath.Join(folder, "orders.yaml"), []byte("format: 1\nname: orders\n"), 0o600))
	check(t, os.WriteFile(filepath.Join(folder, "clients.yaml"),
		[]byte("format: 1\nclients:\n  - cn: client\n    policies: [orders]\n"), 0o600))
	for _, depth := range []int{1, 0} {
		central := must(agility.StartCentral(&agility.CentralOptions{Folder: folder, CertificateFile: s.file("server.pem"),
			KeyFile: s.file("server.key"), CAFile: s.file("ca.pem"), Address: "127.0.0.1:0", MaxDepth: depth}))
		options := s.options(nil)
		options.Port = central.Port()
		client, err := kmipkit.Connect(options)
		if (err == nil) != (depth == 0) {
			t.Errorf("a depth of %d: %v", depth, err)
		}
		if err == nil {
			client.Close()
		}
		central.Close()
	}
}

func TestCommonAgilityRenewalOfAReference(t *testing.T) {
	s := needServer(t)
	options := s.options(nil)
	options.Port, options.Version = s.another(t, "links-by-name"), kmipkit.Version30
	client := must(kmipkit.Connect(options))
	defer client.Close()
	found := must(agility.Certificates(t.Context(), client, 0, nil)).Certificates
	at := slices.IndexFunc(found, func(one agility.InventoryCertificate) bool {
		return slices.Equal(one.Names, []string{"web"})
	})
	pair := kmipkit.CreateKeyPairResponse{}
	check(t, client.Send(t.Context(), &kmipkit.CreateKeyPairRequest{CommonAttributes: kmipkit.NewAttributes().Add(
		kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, uint32(kmipkit.CryptographicAlgorithmEC)),
		kmipkit.Integer(kmipkit.TagCryptographicLength, 256))}, &pair))
	web, key := found[at].UniqueIdentifier, pair.PublicKeyUniqueIdentifier
	must(client.Activate(t.Context(), &kmipkit.ActivateRequest{UniqueIdentifier: key}))
	if key.Kind != kmipkit.IDReference {
		t.Fatalf("%+v", key)
	}
	_, err := agility.RenewCertificate(t.Context(), client, web, &agility.RenewOptions{PublicKey: kmipkit.TextID(key.Text)})
	if err == nil || !strings.Contains(err.Error(), "reference") {
		t.Errorf("as a text: %v", err)
	}
	renewed := must(agility.RenewCertificate(t.Context(), client, web, &agility.RenewOptions{PublicKey: key}))
	if len(renewed.Problems) != 0 || renewed.Created.PublicKey != key {
		t.Errorf("%+v", renewed)
	}
}

// TestARotatedKeyIsWrittenAsItIsRead looks at the JSON of a key that a reference names.
func TestARotatedKeyIsWrittenAsItIsRead(t *testing.T) {
	const text = `{"unique_identifier":"a","unique_identifier_kind":1,"public_key":"b"}`
	var key, again agility.RotatedKey
	check(t, json.Unmarshal([]byte(text), &key))
	if key.UniqueIdentifier != (kmipkit.ID{Kind: kmipkit.IDReference, Text: "a"}) || key.PublicKey.Text != "b" {
		t.Errorf("%+v", key)
	}
	written := must(json.Marshal(key))
	check(t, json.Unmarshal(written, &again))
	if !reflect.DeepEqual(again, key) {
		t.Errorf("%s", written)
	}
}
