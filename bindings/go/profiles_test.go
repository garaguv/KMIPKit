package kmipkit_test

// Server profiles and the settings of a connection, a call and a batch:
// what reaches the wire for each setting, in both of its forms, and which
// level decides (a call, then the connection, then the profile, then the
// standard). The server of these tests (kmipkit-test-server --echo) answers
// every JSON or XML request with a failure whose message is the request as
// it arrived: the error of each call carries what the client wrote, after
// the whole path a program's request takes (Go, C, the codec, TLS).

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// What the default (by name) and the other form (numbers) of the forms
// most tests look at write in JSON.
const (
	maskNumber        = `"CryptographicUsageMask","type":"Integer","value":12}`
	maskNames         = `"value":"Encrypt|Decrypt"}`
	objectTypeHex     = `"tag":"ObjectType","type":"Enumeration","value":"0x00000002"}`
	objectTypeByName  = `"tag":"ObjectType","type":"Enumeration","value":"SymmetricKey"}`
	cosmianKMS        = "Cosmian KMS"
	cosmianKMSVersion = "5.30.0"
)

// echoOptions are the options of a client of the echo server in encoding:
// one version, since it answers Discover Versions with a failure too.
func echoOptions(s *testServer, encoding kmipkit.Encoding) *kmipkit.Options {
	options := s.options()
	options.Port = s.echoPort
	options.Encoding = encoding
	options.Version = kmipkit.Version21
	return options
}

// createRequest is a Create with a mask, an enumeration, a number and a
// date: something of every form.
func createRequest() *kmipkit.CreateRequest {
	return &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().Add(
			kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES),
			kmipkit.Integer(kmipkit.TagCryptographicLength, 256),
			kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
				kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt),
			// 2001-01-01T00:00:00Z.
			kmipkit.DateTime(kmipkit.TagActivationDate, time.Unix(978307200, 0))),
	}
}

// echoed is the document the echo server received: the Result Message of
// the failure it answers with.
func echoed(t *testing.T, err error) string {
	t.Helper()
	var failure *kmipkit.Error
	if !errors.As(err, &failure) || failure.Kind != kmipkit.StatusServer || failure.ResultMessage == "" {
		t.Fatalf("not an echo: %v", err)
	}
	return failure.ResultMessage
}

// sent is what a Create with the call options writes on client.
func sent(t *testing.T, client interface {
	SendWith(ctx context.Context, request kmipkit.Request, response kmipkit.Response, options *kmipkit.CallOptions) error
}, options *kmipkit.CallOptions) string {
	t.Helper()
	return echoed(t, client.SendWith(ctx, createRequest(), nil, options))
}

func contains(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if !strings.Contains(text, part) {
			t.Errorf("%s is not in %s", part, text)
		}
	}
}

// settingCase is one setting: how the connection and a call say its other
// form, and what that form and the standard one write in JSON and in XML.
type settingCase struct {
	name       string
	connection func(*kmipkit.Options)
	call       kmipkit.CallOptions
	json, xml  [2]string // the other form, the standard one
}

func settingCases() []settingCase {
	return []settingCase{
		{
			name:       "MaskNames",
			connection: func(o *kmipkit.Options) { o.MaskNames = kmipkit.MaskNamesNumber },
			call:       kmipkit.CallOptions{MaskNames: kmipkit.MaskNamesNumber},
			json:       [2]string{maskNumber, `"CryptographicUsageMask","type":"Integer","value":"Encrypt|Decrypt"}`},
			xml: [2]string{`<CryptographicUsageMask type="Integer" value="12"/>`,
				`<CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>`},
		},
		{
			name:       "EnumerationNames",
			connection: func(o *kmipkit.Options) { o.EnumerationNames = kmipkit.EnumerationNamesHexadecimal },
			call:       kmipkit.CallOptions{EnumerationNames: kmipkit.EnumerationNamesHexadecimal},
			json:       [2]string{objectTypeHex, objectTypeByName},
			xml: [2]string{`<ObjectType type="Enumeration" value="0x00000002"/>`,
				`<ObjectType type="Enumeration" value="SymmetricKey"/>`},
		},
		{
			name:       "TagNames",
			connection: func(o *kmipkit.Options) { o.TagNames = kmipkit.TagNamesHexadecimal },
			call:       kmipkit.CallOptions{TagNames: kmipkit.TagNamesHexadecimal},
			json:       [2]string{`{"tag":"0x420078",`, `{"tag":"RequestMessage",`},
			xml:        [2]string{`<TTLV tag="0x420078">`, `<RequestMessage>`},
		},
		{
			name:       "JSONNumbers",
			connection: func(o *kmipkit.Options) { o.JSONNumbers = kmipkit.JSONNumbersHexadecimal },
			call:       kmipkit.CallOptions{JSONNumbers: kmipkit.JSONNumbersHexadecimal},
			json: [2]string{`"tag":"ProtocolVersionMajor","type":"Integer","value":"0x00000002"}`,
				`"tag":"ProtocolVersionMajor","type":"Integer","value":2}`},
			// XML has one form.
			xml: [2]string{`<ProtocolVersionMajor type="Integer" value="2"/>`,
				`<ProtocolVersionMajor type="Integer" value="2"/>`},
		},
		{
			name:       "JSONDateTimes",
			connection: func(o *kmipkit.Options) { o.JSONDateTimes = kmipkit.JSONDateTimesHexadecimal },
			call:       kmipkit.CallOptions{JSONDateTimes: kmipkit.JSONDateTimesHexadecimal},
			json: [2]string{`"tag":"ActivationDate","type":"DateTime","value":"0x000000003A4FC880"}`,
				`"tag":"ActivationDate","type":"DateTime","value":"2001-01-01T00:00:00+00:00"}`},
			xml: [2]string{`<ActivationDate type="DateTime" value="2001-01-01T00:00:00+00:00"/>`,
				`<ActivationDate type="DateTime" value="2001-01-01T00:00:00+00:00"/>`},
		},
		{
			name:       "StructureTypes",
			connection: func(o *kmipkit.Options) { o.StructureTypes = kmipkit.StructureTypesWritten },
			call:       kmipkit.CallOptions{StructureTypes: kmipkit.StructureTypesWritten},
			json:       [2]string{`{"tag":"RequestMessage","type":"Structure","value":[`, `{"tag":"RequestMessage","value":[`},
			xml:        [2]string{`<RequestMessage type="Structure">`, `<RequestMessage>`},
		},
		{
			name:       "XMLNamespace",
			connection: func(o *kmipkit.Options) { o.XMLNamespace = kmipkit.XMLNamespaceWritten },
			call:       kmipkit.CallOptions{XMLNamespace: kmipkit.XMLNamespaceWritten},
			// JSON has no namespace.
			json: [2]string{`{"tag":"RequestMessage",`, `{"tag":"RequestMessage",`},
			xml:  [2]string{`<RequestMessage xmlns="urn:oasis:tc:kmip:xmlns">`, `<RequestMessage>`},
		},
	}
}

func TestEveryFormReachesTheWireForTheConnectionAndForACall(t *testing.T) {
	s := needServer(t)
	for _, encoding := range []kmipkit.Encoding{kmipkit.EncodingJSON, kmipkit.EncodingXML} {
		standard := s.connect(t, echoOptions(s, encoding))
		for _, c := range settingCases() {
			other, standardForm := c.json[0], c.json[1]
			if encoding == kmipkit.EncodingXML {
				other, standardForm = c.xml[0], c.xml[1]
			}
			where := fmt.Sprintf("%v, %s: ", encoding, c.name)
			// The standard, unless told.
			contains(t, sent(t, standard, nil), standardForm)
			// Told by the connection.
			options := echoOptions(s, encoding)
			c.connection(options)
			told := s.connect(t, options)
			if got := sent(t, told, nil); !strings.Contains(got, other) {
				t.Errorf("%sthe connection: %s not in %s", where, other, got)
			}
			// Told by one call: that call only.
			call := c.call
			if got := sent(t, standard, &call); !strings.Contains(got, other) {
				t.Errorf("%sthe call: %s not in %s", where, other, got)
			}
			if got := sent(t, standard, &kmipkit.CallOptions{}); !strings.Contains(got, standardForm) {
				t.Errorf("%safter the call: %s not in %s", where, standardForm, got)
			}
		}
	}
}

// A vendor's items: in hexadecimal unless told to write them by the
// product's names, by a call, by the connection, or by the profile of the
// product.
func TestExtensionNamesReachTheWire(t *testing.T) {
	s := needServer(t)
	tag, ok := kmipkit.VendorTag(cosmianKMS, "CertificateAttributes")
	expect(t, ok, "the tag of Cosmian KMS")
	const hexadecimal, byName = `{"tag":"0x540001"`, `{"tag":"CertificateAttributes"`
	extended := func(names kmipkit.ExtensionNames) *kmipkit.CallOptions {
		return &kmipkit.CallOptions{Extensions: []*kmipkit.Item{kmipkit.Structure(tag)}, ExtensionNames: names}
	}
	options := echoOptions(s, kmipkit.EncodingJSON)
	options.Vendors = []kmipkit.Vendor{{Product: cosmianKMS}}
	client := s.connect(t, options)
	contains(t, sent(t, client, extended(0)), hexadecimal)
	contains(t, sent(t, client, extended(kmipkit.ExtensionNamesByName)), byName)

	options.ExtensionNames = kmipkit.ExtensionNamesByName
	named := s.connect(t, options)
	contains(t, sent(t, named, extended(0)), byName)
	contains(t, sent(t, named, extended(kmipkit.ExtensionNamesHexadecimal)), hexadecimal)

	profile, err := kmipkit.FindProfile(cosmianKMS, cosmianKMSVersion)
	if err != nil {
		t.Fatal(err)
	}
	profiled := echoOptions(s, kmipkit.EncodingJSON)
	profiled.Profile = profile
	contains(t, sent(t, s.connect(t, profiled), extended(0)), byName)
}

func TestACallComesBeforeTheConnectionWhichComesBeforeTheProfile(t *testing.T) {
	s := needServer(t)
	profile, err := kmipkit.FindProfile(cosmianKMS, cosmianKMSVersion)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, profile.String() == "Cosmian KMS 5.30.0", profile.String())

	// The standard: nothing said.
	standard := s.connect(t, echoOptions(s, kmipkit.EncodingJSON))
	contains(t, sent(t, standard, nil), maskNames, objectTypeByName)

	// The profile alone: its masks as numbers, its enumerations in
	// hexadecimal.
	options := echoOptions(s, kmipkit.EncodingJSON)
	options.Profile = profile
	profiled := s.connect(t, options)
	contains(t, sent(t, profiled, nil), maskNumber, objectTypeHex)

	// The connection over the profile, for what it says.
	options.MaskNames = kmipkit.MaskNamesByName
	client := s.connect(t, options)
	contains(t, sent(t, client, nil), maskNames, objectTypeHex)

	// A call over both, for what it says; the rest stays.
	contains(t, sent(t, client, &kmipkit.CallOptions{MaskNames: kmipkit.MaskNamesNumber}), maskNumber, objectTypeHex)
	contains(t, sent(t, client, &kmipkit.CallOptions{EnumerationNames: kmipkit.EnumerationNamesByName}),
		objectTypeByName, maskNames)
	contains(t, sent(t, profiled, &kmipkit.CallOptions{MaskNames: kmipkit.MaskNamesByName}), maskNames, objectTypeHex)
}

func TestAProfileKnowsOnlyTheVersionsItWasPreparedFor(t *testing.T) {
	for _, product := range []string{"Cosmian KMS", "cosmian kms", "cosmian_kms"} {
		if _, err := kmipkit.FindProfile(product, cosmianKMSVersion); err != nil {
			t.Errorf("%s: %v", product, err)
		}
	}
	_, err := kmipkit.FindProfile(cosmianKMS, "5.31.0")
	var failure *kmipkit.Error
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusInvalidArgument, fmt.Sprint(err))
	contains(t, failure.Message, "5.30.0", "ask for the profile of 5.30.0")
	_, err = kmipkit.FindProfile("Other KMS", "1.0.0")
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusInvalidArgument, fmt.Sprint(err))
	contains(t, failure.Message, cosmianKMS)
	_, err = kmipkit.FindProfile(cosmianKMS, "5.30.0\x00")
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusInvalidArgument, fmt.Sprint(err))

	// A profile not found first fails on connecting, the same way, before
	// anything is sent.
	s := needServer(t)
	options := echoOptions(s, kmipkit.EncodingJSON)
	options.Profile = &kmipkit.Profile{Product: cosmianKMS, Version: "5.31.0"}
	_, err = kmipkit.Connect(options)
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusInvalidArgument, fmt.Sprint(err))
	contains(t, failure.Message, "5.30.0")
	expect(t, !strings.Contains(failure.Message, "kmip_") && !strings.Contains(failure.Message, "profile_product"),
		failure.Message)
}

func TestCommonProfileWithoutSettings(t *testing.T) {
	s := needServer(t)
	for _, known := range []kmipkit.Profile{
		{Product: "keytend-kmip-server", Version: "0.10.0"},
		{Product: "PyKMIP", Version: "0.11.0"},
	} {
		profile, err := kmipkit.FindProfile(known.Product, known.Version)
		if err != nil {
			t.Fatal(err)
		}
		name := strings.ReplaceAll(strings.ToLower(known.Product), "-", "_")
		byName, err := kmipkit.FindProfile(name, known.Version)
		expect(t, err == nil && *byName == *profile && profile.Name() == name, name)
		expect(t, profile.BuiltIn() && profile.Vendor() == nil && profile.Identifies() == nil, name)
		expect(t, len(profile.Entries()) == 0 && profile.Settings() == kmipkit.Settings{} && profile.Negotiation() == 0, name)
		for _, encoding := range []kmipkit.Encoding{kmipkit.EncodingJSON, kmipkit.EncodingXML} {
			without := sent(t, s.connect(t, echoOptions(s, encoding)), nil)
			options := echoOptions(s, encoding)
			options.Profile = profile
			with := sent(t, s.connect(t, options), nil)
			expect(t, with == without, with)
		}
		text := func(source string) string {
			return fmt.Sprintf("format: 1\nproduct: %s\nversions: [%s]\nsource: %s\nsettings: []\n",
				name, known.Version, source)
		}
		expect(t, kmipkit.LoadProfileText(text("mine")) == nil, name)
		loaded, err := kmipkit.FindProfile(known.Product, known.Version)
		expect(t, err == nil && !loaded.BuiltIn(), name)
		listed := 0
		for _, one := range kmipkit.Profiles() {
			if one.Name() == name {
				listed++
			}
		}
		expect(t, listed == 1, name)
		expect(t, errors.Is(kmipkit.LoadProfileText(text("another")), kmipkit.StatusInvalidArgument), name)
	}
}

func TestHandMadeRequestsBatchesAndPreviewsTakeTheSettings(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, echoOptions(s, kmipkit.EncodingJSON))
	numbers := &kmipkit.CallOptions{MaskNames: kmipkit.MaskNamesNumber}
	expect(t, client.ValidateRequest(createRequest(), numbers) == nil, "validate")
	preview, err := client.PreviewRequest(createRequest(), numbers)
	expect(t, err == nil && strings.Contains(preview, "Create"), fmt.Sprint("preview: ", err))
	_, err = client.SendRaw(ctx, createRequest(), numbers)
	contains(t, echoed(t, err), maskNumber)

	batch := client.NewBatch()
	batch.MaskNames = kmipkit.MaskNamesNumber
	batch.StructureTypes = kmipkit.StructureTypesWritten
	receipt := added(batch.Add(createRequest(), nil))
	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		t.Fatal(err)
	}
	contains(t, echoed(t, results.Err(receipt)), maskNumber, `{"tag":"RequestMessage","type":"Structure"`)
	// A batch that says nothing writes as the connection does.
	plain := client.NewBatch()
	receipt = added(plain.Add(createRequest(), nil))
	results, err = client.SendBatch(ctx, plain)
	if err != nil {
		t.Fatal(err)
	}
	contains(t, echoed(t, results.Err(receipt)), maskNames)

	// A pool, and a call through it.
	profile, err := kmipkit.FindProfile(cosmianKMS, cosmianKMSVersion)
	if err != nil {
		t.Fatal(err)
	}
	options := echoOptions(s, kmipkit.EncodingJSON)
	options.Profile = profile
	pool, err := kmipkit.NewPool(options, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	contains(t, sent(t, pool, nil), maskNumber)
	contains(t, sent(t, pool, &kmipkit.CallOptions{MaskNames: kmipkit.MaskNamesByName}), maskNames, objectTypeHex)
}

func TestTheReadingSettingsAreTakenAndAWrongValueRefused(t *testing.T) {
	s := needServer(t)
	options := echoOptions(s, kmipkit.EncodingJSON)
	options.TextReading = kmipkit.TextReadingStrict
	options.UnreadableAttributes = kmipkit.UnreadableAttributesKeep
	options.Negotiation = kmipkit.NegotiationOnlyRefusals
	client := s.connect(t, options)
	contains(t, sent(t, client, &kmipkit.CallOptions{
		TextReading:          kmipkit.TextReadingLenient,
		UnreadableAttributes: kmipkit.UnreadableAttributesFail,
	}), maskNames)

	invalid := func(err error, what string) {
		t.Helper()
		var failure *kmipkit.Error
		if !errors.As(err, &failure) || failure.Kind != kmipkit.StatusInvalidArgument || !failure.NothingWasSent {
			t.Errorf("%s: %v", what, err)
		}
	}
	for name, change := range map[string]func(*kmipkit.Options){
		"MaskNames":     func(o *kmipkit.Options) { o.MaskNames = 7 },
		"TagNames":      func(o *kmipkit.Options) { o.TagNames = 7 },
		"JSONNumbers":   func(o *kmipkit.Options) { o.JSONNumbers = 7 },
		"JSONDateTimes": func(o *kmipkit.Options) { o.JSONDateTimes = 7 },
		"Structures":    func(o *kmipkit.Options) { o.StructureTypes = 7 },
		"XMLNamespace":  func(o *kmipkit.Options) { o.XMLNamespace = 7 },
		"TextReading":   func(o *kmipkit.Options) { o.TextReading = 7 },
		"Negotiation":   func(o *kmipkit.Options) { o.Negotiation = 7 },
	} {
		wrong := echoOptions(s, kmipkit.EncodingJSON)
		change(wrong)
		_, err := kmipkit.Connect(wrong)
		invalid(err, name)
	}
	invalid(client.SendWith(ctx, createRequest(), nil, &kmipkit.CallOptions{TagNames: 9}), "a call")
	batch := client.NewBatch()
	added(batch.Add(createRequest(), nil))
	batch.UnreadableAttributes = 9
	_, err := client.SendBatch(ctx, batch)
	invalid(err, "a batch")
}

// A listener writes its answers in the forms its Naming says.
func TestAListenerWritesAsItsNamingSays(t *testing.T) {
	s := needServer(t)
	listener, err := kmipkit.Listen(&kmipkit.ListenerOptions{
		Address:         "127.0.0.1:0",
		CertificateFile: s.file("server.pem"),
		KeyFile:         s.file("server.key"),
		CAFile:          s.file("ca.pem"),
		Encoding:        kmipkit.EncodingJSON,
		Timeout:         10 * time.Second,
		Naming:          &kmipkit.Naming{HexadecimalTags: true, HexadecimalNumbers: true},
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	r := &received{}
	done := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer connection.Close()
		_, err = connection.Serve(r.handler())
		done <- err
	}()
	options := s.options()
	options.Port = listener.Port()
	options.Encoding = kmipkit.EncodingJSON
	options.Version = kmipkit.Version21
	server := s.connect(t, options)
	answer, err := server.Notify(ctx, &kmipkit.NotifyRequest{UniqueIdentifier: kmipkit.TextID("changed-key"),
		Attributes: kmipkit.NewAttributes().Add(kmipkit.Enumeration(kmipkit.TagState, kmipkit.StateActive))})
	if err != nil {
		t.Fatalf("notify: %v", err)
	}
	contains(t, string(answer.RawJSON), `{"tag":"0x42007B",`,
		`"tag":"0x42006A","type":"Integer","value":"0x00000002"}`)
	server.Close()
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
}

// Every profile the library has, with what it sets and why.
func TestTheProfilesAreListedWithWhatTheySetAndWhy(t *testing.T) {
	var cosmian *kmipkit.Profile
	for _, profile := range kmipkit.Profiles() {
		expect(t, profile.Product != "" && profile.Version != "" && profile.Name() != "", profile.String())
		if profile.String() == "Cosmian KMS 5.30.0" {
			cosmian = profile
		}
	}
	if cosmian == nil {
		t.Fatal("no profile of Cosmian KMS 5.30.0")
	}
	// Found by the name of its function, it has the product's own name.
	found, err := kmipkit.FindProfile("cosmian_kms", cosmianKMSVersion)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, *found == *cosmian, found.String())
	expect(t, found.Name() == "cosmian_kms", found.Name())
	vendor := found.Vendor()
	expect(t, vendor != nil && *vendor == kmipkit.Vendor{Product: cosmianKMS, Versioned: true, Major: 5, Minor: 30},
		fmt.Sprint(vendor))

	masks := 0
	for _, entry := range found.Entries() {
		expect(t, entry.Setting != "" && entry.Value != nil && entry.Since == cosmianKMSVersion, fmt.Sprint(entry))
		note := entry.Note
		expect(t, note.Date != "" && note.Change != "" && note.Reason != "" && note.Standard != "" && note.Tested != "",
			fmt.Sprint(note))
		if entry.Setting == "mask_names" {
			masks++
			expect(t, entry.Value == kmipkit.MaskNamesNumber && entry.Until == "", fmt.Sprint(entry))
		}
		if entry.Setting == "negotiation" {
			expect(t, entry.Value == kmipkit.NegotiationUnreadableIsRefusal, fmt.Sprint(entry))
		}
	}
	expect(t, masks == 1, "one entry for the masks")
	settings := found.Settings()
	expect(t, settings.MaskNames == kmipkit.MaskNamesNumber &&
		settings.EnumerationNames == kmipkit.EnumerationNamesHexadecimal &&
		settings.UnreadableAttributes == kmipkit.UnreadableAttributesKeep && settings.TagNames == 0,
		fmt.Sprint(settings))
	expect(t, found.Negotiation() == kmipkit.NegotiationUnreadableIsRefusal, "negotiation")

	// One the library does not have says nothing.
	unknown := kmipkit.Profile{Product: cosmianKMS, Version: "5.31.0"}
	expect(t, unknown.Name() == "" && unknown.Vendor() == nil && unknown.Entries() == nil &&
		unknown.Settings() == kmipkit.Settings{} && unknown.Negotiation() == 0, "an unknown profile")
}

func TestSettingsAreMergedAndSetAsOneValue(t *testing.T) {
	call := kmipkit.Settings{MaskNames: kmipkit.MaskNamesNumber}
	connection := kmipkit.Settings{MaskNames: kmipkit.MaskNamesByName, TagNames: kmipkit.TagNamesHexadecimal}
	used := call.Or(connection)
	expect(t, used == kmipkit.Settings{MaskNames: kmipkit.MaskNamesNumber, TagNames: kmipkit.TagNamesHexadecimal},
		fmt.Sprint(used))

	options := kmipkit.Options{TagNames: kmipkit.TagNamesHexadecimal, MaskNames: kmipkit.MaskNamesByName}
	options.SetSettings(call)
	expect(t, options.MaskNames == kmipkit.MaskNamesNumber && options.TagNames == kmipkit.TagNamesHexadecimal,
		"Options.SetSettings")
	callOptions := kmipkit.CallOptions{JSONNumbers: kmipkit.JSONNumbersHexadecimal}
	callOptions.SetSettings(call)
	expect(t, callOptions.MaskNames == kmipkit.MaskNamesNumber &&
		callOptions.JSONNumbers == kmipkit.JSONNumbersHexadecimal, "CallOptions.SetSettings")
	batch := &kmipkit.Batch{}
	batch.SetSettings(connection)
	expect(t, batch.MaskNames == kmipkit.MaskNamesByName && batch.TagNames == kmipkit.TagNamesHexadecimal,
		"Batch.SetSettings")
}

// Settings given to a client already connected: the calls after use them.
func TestAConnectedClientTakesNewSettings(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, echoOptions(s, kmipkit.EncodingJSON))
	settings, err := client.Settings()
	expect(t, err == nil && settings == kmipkit.Settings{}, fmt.Sprint(settings, err))

	expect(t, client.SetSettings(kmipkit.Settings{MaskNames: kmipkit.MaskNamesNumber}) == nil, "set")
	contains(t, sent(t, client, nil), maskNumber, objectTypeByName)
	// What is 0 stays as it was.
	expect(t, client.SetSettings(kmipkit.Settings{EnumerationNames: kmipkit.EnumerationNamesHexadecimal}) == nil, "set")
	contains(t, sent(t, client, nil), maskNumber, objectTypeHex)
	settings, err = client.Settings()
	expect(t, err == nil && settings == kmipkit.Settings{MaskNames: kmipkit.MaskNamesNumber,
		EnumerationNames: kmipkit.EnumerationNamesHexadecimal}, fmt.Sprint(settings, err))
	// A call still comes first.
	contains(t, sent(t, client, &kmipkit.CallOptions{MaskNames: kmipkit.MaskNamesByName}), maskNames)
	// A value that is not one of the constants changes nothing.
	var failure *kmipkit.Error
	err = client.SetSettings(kmipkit.Settings{TextReading: 7})
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusInvalidArgument, fmt.Sprint(err))
	contains(t, sent(t, client, nil), maskNumber)

	// A profile's settings are the connection's where it says nothing.
	profile, err := kmipkit.FindProfile(cosmianKMS, cosmianKMSVersion)
	if err != nil {
		t.Fatal(err)
	}
	options := echoOptions(s, kmipkit.EncodingJSON)
	options.Profile = profile
	options.MaskNames = kmipkit.MaskNamesByName
	settings, err = s.connect(t, options).Settings()
	expect(t, err == nil && settings.MaskNames == kmipkit.MaskNamesByName &&
		settings.EnumerationNames == kmipkit.EnumerationNamesHexadecimal, fmt.Sprint(settings, err))
}

// On a client of a pool, the settings last until it goes back.
func TestALentClientsSettingsLastUntilItGoesBack(t *testing.T) {
	s := needServer(t)
	pool, err := kmipkit.NewPool(echoOptions(s, kmipkit.EncodingJSON), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	lent, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, lent.SetSettings(kmipkit.Settings{MaskNames: kmipkit.MaskNamesNumber}) == nil, "set")
	contains(t, sent(t, lent, nil), maskNumber)
	expect(t, lent.Close() == nil, "close")
	lent, err = pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lent.Close()
	settings, err := lent.Settings()
	expect(t, err == nil && settings == kmipkit.Settings{}, fmt.Sprint(settings, err))
	contains(t, sent(t, lent, nil), maskNames)
}
