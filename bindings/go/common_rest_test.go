package kmipkit_test

// More of the common tests (common_cases_test.go): the settings in each place that takes
// them, and what a server that says what it saw is needed for.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// opened is what a client and an asynchronous pool have in common.
type opened interface {
	SendWith(context.Context, kmipkit.Request, kmipkit.Response, *kmipkit.CallOptions) error
	NewBatch() *kmipkit.Batch
	SendBatch(context.Context, *kmipkit.Batch) (*kmipkit.BatchResults, error)
	AddCredential(*kmipkit.Item) error
	RemoveCredential(*kmipkit.Item) (bool, error)
	AddVendor(kmipkit.Vendor) error
	SetSettings(kmipkit.Settings) error
	Settings() (kmipkit.Settings, error)
}

// commonOpen are the ways to open something that sends: a client and, but in a build
// without it, an asynchronous pool.
var commonOpen = map[string]func(*testing.T, *kmipkit.Options) opened{
	"client": func(t *testing.T, options *kmipkit.Options) opened { return commonConnect(t, options) },
}

func commonCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func commonWatch(t *testing.T, how string) uint16 {
	t.Helper()
	return uint16(commonNumber(strings.TrimPrefix(needServer(t).ask(t, "watch "+how), "watch ")))
}

func commonTo(t *testing.T, port uint16) *kmipkit.Options {
	options := needServer(t).options()
	options.Port, options.Timeout, options.Version = port, 0, kmipkit.Version21
	return options
}

func commonCreate() *kmipkit.CreateRequest {
	return &kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey, Attributes: kmipkit.NewAttributes().
		AddEnumeration(kmipkit.TagCryptographicAlgorithm, uint32(kmipkit.CryptographicAlgorithmAES)).
		AddInteger(kmipkit.TagCryptographicLength, 256).
		AddUsage(kmipkit.CryptographicUsageMaskEncrypt | kmipkit.CryptographicUsageMaskDecrypt)}
}

func commonField(t *testing.T) []*kmipkit.Item {
	tag, found := kmipkit.VendorTag(cosmianKMS, "CertificateAttributes")
	expect(t, found, "the tag of Cosmian KMS")
	return []*kmipkit.Item{kmipkit.Structure(tag)}
}

// commonCame is what came of a request, in the words of the lines, or what the server says.
func commonCame(t *testing.T, err error) string {
	t.Helper()
	var failure *kmipkit.Error
	switch {
	case err == nil:
		return "taken"
	case !errors.As(err, &failure):
		t.Fatal(err)
	case failure.ResultMessage != "":
		return failure.ResultMessage
	case failure.NothingWasSent:
		t.Fatalf("nothing was sent: %v", err)
	}
	if kept := failure.UnreadAnswer(); kept != nil && bytes.Contains(kept.Bytes(), []byte("hunter2")) {
		return "kept"
	}
	return "refused"
}

// commonSettings are the values of the lines, by the name of the setting: the field, and
// what it is.
var commonSettings = map[string]struct {
	field string
	value any
}{
	"tag_names":             {"TagNames", kmipkit.TagNamesHexadecimal},
	"enumeration_names":     {"EnumerationNames", kmipkit.EnumerationNamesHexadecimal},
	"mask_names":            {"MaskNames", kmipkit.MaskNamesNumber},
	"extension_names":       {"ExtensionNames", kmipkit.ExtensionNamesByName},
	"json_numbers":          {"JSONNumbers", kmipkit.JSONNumbersHexadecimal},
	"json_date_times":       {"JSONDateTimes", kmipkit.JSONDateTimesHexadecimal},
	"structure_types":       {"StructureTypes", kmipkit.StructureTypesWritten},
	"xml_namespace":         {"XMLNamespace", kmipkit.XMLNamespaceWritten},
	"text_reading":          {"TextReading", kmipkit.TextReadingStrict},
	"unreadable_attributes": {"UnreadableAttributes", kmipkit.UnreadableAttributesKeep},
	"identifier_check":      {"IdentifierCheck", kmipkit.IdentifierCheckOff},
	"keep_unread_answer":    {"KeepUnreadAnswer", 4096},
}

// commonSay sets the field of a setting in to, a pointer to a structure; none if name is "".
func commonSay[T any](to *T, name string) *T {
	if name != "" {
		said := commonSettings[name]
		reflect.ValueOf(to).Elem().FieldByName(said.field).Set(reflect.ValueOf(said.value))
	}
	return to
}

// commonPlaces is what came of a request with the setting said in each place that takes it.
func commonPlaces(t *testing.T, options func() *kmipkit.Options, request kmipkit.Request,
	response func() kmipkit.Response, fields []*kmipkit.Item, name string) map[string]string {
	t.Helper()
	ctx, found := context.Background(), map[string]string{}
	given := *commonSay(&kmipkit.Settings{}, name)
	plain := &kmipkit.CallOptions{Extensions: fields}
	for kind, open := range commonOpen {
		told := open(t, commonSay(options(), name))
		found[kind+", options"] = commonCame(t, told.SendWith(ctx, request, response(), plain))
		one := open(t, options())
		call := commonSay(&kmipkit.CallOptions{Extensions: fields}, name)
		found[kind+", call"] = commonCame(t, one.SendWith(ctx, request, response(), call))
		batch, answer := commonSay(one.NewBatch(), name), response()
		receipt := must(batch.Add(request, answer))
		commonCheck(t, batch.Extensions(receipt, fields))
		results, err := one.SendBatch(ctx, batch)
		if err == nil {
			err = results.Err(receipt)
		}
		found[kind+", batch"] = commonCame(t, err)
		commonCheck(t, one.SetSettings(given))
		found[kind+", open"] = commonCame(t, one.SendWith(ctx, request, response(), plain))
	}
	return found
}

func TestCommonSettingsInEachPlace(t *testing.T) {
	dated := commonCreate()
	dated.Attributes.Add(kmipkit.DateTime(kmipkit.TagActivationDate, time.Unix(7, 0)))
	for _, row := range commonRows(t, "settings_in_each_place") {
		echo := row[2] == "json" || row[2] == "xml"
		port, wanted := uint16(0), row[3]
		var request kmipkit.Request = &kmipkit.GetAttributesRequest{UniqueIdentifier: kmipkit.TextID("fake-1")}
		response := func() kmipkit.Response { return &kmipkit.GetAttributesResponse{} }
		var fields []*kmipkit.Item
		if echo {
			port, wanted = needServer(t).echoPort, string(commonHex(wanted))
			request, fields = dated, commonField(t)
			response = func() kmipkit.Response { return &kmipkit.CreateResponse{} }
		} else {
			port = commonWatch(t, row[2])
		}
		options := func() *kmipkit.Options {
			o := commonTo(t, port)
			o.Vendors, o.Encoding = []kmipkit.Vendor{{Product: cosmianKMS}}, kmipkit.EncodingJSON
			if row[2] == "xml" {
				o.Encoding = kmipkit.EncodingXML
			}
			return o
		}
		for _, name := range []string{row[0], ""} {
			for place, answer := range commonPlaces(t, options, request, response, fields, name) {
				there := answer == wanted
				if echo {
					there = strings.Contains(answer, wanted)
				}
				if there != (name != "") {
					t.Errorf("%s %s, %s, %q: %s", row[0], row[2], place, name, answer)
				}
			}
		}
	}
}

func TestCommonNamingOfAnItem(t *testing.T) {
	fields := map[string]string{"mask_numbers": "MaskNumbers", "hexadecimal_date_times": "HexadecimalDateTimes",
		"hexadecimal_tags": "HexadecimalTags", "hexadecimal_enumerations": "HexadecimalEnumerations",
		"hexadecimal_numbers": "HexadecimalNumbers", "structure_types": "StructureTypes",
		"xml_namespace": "XMLNamespace", "vendor_names": "VendorNames", "strict_reading": "StrictReading"}
	for _, row := range commonRows(t, "naming_of_an_item") {
		encoding := kmipkit.EncodingJSON
		if row[1] == "xml" {
			encoding = kmipkit.EncodingXML
		}
		item, text := must(kmipkit.Decode(kmipkit.EncodingTTLV, commonHex(row[2]))), commonHex(row[3])
		naming := &kmipkit.Naming{}
		reflect.ValueOf(naming).Elem().FieldByName(fields[row[0]]).SetBool(true)
		if row[0] == "vendor_names" {
			naming.Vendors = []string{cosmianKMS}
		}
		if row[0] == "strict_reading" {
			_, err := kmipkit.DecodeNaming(encoding, text, naming)
			expect(t, err != nil, "it was read")
			expect(t, must(kmipkit.Decode(encoding, text)).Equal(item), "it is another item")
			continue
		}
		written := must(kmipkit.EncodeNaming(item, encoding, naming))
		expect(t, bytes.Contains(written, text), row[0]+": "+string(written))
		expect(t, must(kmipkit.DecodeNaming(encoding, written, naming)).Equal(item), row[0]+": it is another item")
		expect(t, !bytes.Contains(must(kmipkit.Encode(item, encoding)), text), row[0]+" without it")
	}
}

func TestCommonNamesOfAnotherVersion(t *testing.T) {
	for _, row := range commonRows(t, "names_of_another_version") {
		encoding := kmipkit.EncodingJSON
		if row[0] == "xml" {
			encoding = kmipkit.EncodingXML
		}
		item := must(kmipkit.Decode(kmipkit.EncodingTTLV, commonHex(row[1])))
		written := must(kmipkit.Encode(item, encoding))
		expect(t, bytes.Contains(written, commonHex(row[2])) && !bytes.Contains(written, commonHex(row[3])), string(written))
		expect(t, must(kmipkit.Decode(encoding, written)).Equal(item), "it is another item")
	}
}

func TestCommonBatchThatMayBeAnsweredLater(t *testing.T) {
	indicator := commonHex(commonRows(t, "batch_that_may_be_answered_later")[0][0])
	for _, later := range []bool{true, false} {
		client, transport := commonInMemory(t)
		batch := client.NewBatch()
		if later {
			batch.Asynchronous = kmipkit.AsynchronousIndicatorMandatory
		}
		must(batch.Add(&kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.TextID("key")}, &kmipkit.DestroyResponse{}))
		must(client.SendBatch(context.Background(), batch))
		expect(t, bytes.Contains(transport.last, indicator) == later, fmt.Sprintf("%v: %x", later, transport.last))
	}
}

func TestCommonBatchThatNamesByIndex(t *testing.T) {
	client, transport := commonInMemory(t)
	batch := client.NewBatch()
	must(batch.Add(&kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.IndexID(2)}, &kmipkit.DestroyResponse{}))
	must(batch.Add(&kmipkit.EncryptRequest{Data: kmipkit.DataIndex(1)}, &kmipkit.EncryptResponse{}))
	must(client.SendBatch(context.Background(), batch))
	for _, row := range commonRows(t, "batch_that_names_by_index") {
		expect(t, bytes.Contains(transport.last, commonHex(row[0])), row[0])
	}
}

func TestCommonRetryAsItWasSaid(t *testing.T) {
	ctx := context.Background()
	for _, row := range commonRows(t, "retry_as_it_was_said") {
		var n [4]int64
		for i, part := range strings.Split(row[0], ":") {
			n[i] = commonNumber(part)
		}
		retry := &kmipkit.Retry{Attempts: uint32(n[0]), Delay: time.Duration(n[1]) * time.Millisecond,
			Backoff: uint32(n[2]), MaxDelay: time.Duration(n[3]) * time.Millisecond}
		took := func(started time.Time) {
			waited := time.Since(started)
			least := time.Duration(commonNumber(row[1])) * time.Millisecond
			// The clock of Windows goes in steps of up to 16 ms.
			expect(t, waited >= least-20*time.Millisecond && waited < 20*time.Second, fmt.Sprint(row, waited))
		}
		options := commonTo(t, commonWatch(t, "loses-2"))
		options.Retry = retry
		client := commonConnect(t, options)
		started := time.Now()
		must(client.Locate(ctx, &kmipkit.LocateRequest{}))
		took(started)
		options = commonTo(t, commonWatch(t, "closes-2"))
		options.ConnectRetry = retry
		started = time.Now()
		commonConnect(t, options)
		took(started)
	}
	for _, also := range [][]kmipkit.Operation{nil, {kmipkit.OperationCreate}} {
		options := commonTo(t, commonWatch(t, "loses-1"))
		options.Retry = &kmipkit.Retry{Attempts: 1, Also: also}
		_, err := commonConnect(t, options).Create(ctx, commonCreate())
		var lost *kmipkit.Error
		if also != nil {
			commonCheck(t, err)
		} else {
			expect(t, errors.As(err, &lost) && lost.ConnectionFailure && !lost.NothingWasSent, fmt.Sprint(err))
		}
	}
	for _, options := range [][]kmipkit.EncryptOption{nil, {kmipkit.WithFirstPart()}} {
		loses := commonTo(t, commonWatch(t, "loses-1"))
		loses.Retry = &kmipkit.Retry{Attempts: 1, Also: []kmipkit.Operation{kmipkit.OperationEncrypt}}
		encrypt := kmipkit.NewEncryptRequest(kmipkit.TextID("a-key"), []byte("one"), options...)
		_, err := commonConnect(t, loses).Encrypt(ctx, encrypt)
		var lost *kmipkit.Error
		expect(t, errors.As(err, &lost) && lost.ConnectionFailure == (options != nil), fmt.Sprint(err))
	}
}

func TestCommonTransferThatCannotBegin(t *testing.T) {
	s := needServer(t)
	ports := strings.Fields(s.ask(t, "transfer import"))
	source := commonConnect(t, commonTo(t, uint16(commonNumber(ports[1]))))
	target := commonConnect(t, commonTo(t, uint16(commonNumber(ports[2]))))
	_, err := kmipkit.Transfer(source, target, "old", filepath.Join(t.TempDir(), "old.journal"),
		&kmipkit.TransferOptions{Everything: true, WrappingKeyInSource: kmipkit.TextID("nothing"),
			WrappingKeyInTarget: kmipkit.TextID("kek-target")})
	var failure *kmipkit.Error
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusConfiguration &&
		strings.Contains(err.Error(), "`nothing`") && !failure.NothingWasSent, fmt.Sprintf("%+v", err))
	expect(t, s.ask(t, "holds "+ports[2]) == "holds 1", "the target has something new")
}

func TestCommonTransferThatSaysNothing(t *testing.T) {
	s := needServer(t)
	ports := strings.Fields(s.ask(t, "transfer import"))
	source := commonConnect(t, commonTo(t, uint16(commonNumber(ports[1]))))
	target := commonConnect(t, commonTo(t, uint16(commonNumber(ports[2]))))
	journal := filepath.Join(t.TempDir(), "old.journal")
	for _, options := range []*kmipkit.TransferOptions{nil, {}, {Everything: true, Only: []string{"aes"}}} {
		_, err := kmipkit.Transfer(source, target, "old", journal, options)
		var failure *kmipkit.Error
		expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusInvalidArgument && failure.NothingWasSent,
			fmt.Sprintf("%+v", err))
	}
	none := must(kmipkit.Transfer(source, target, "old", journal, &kmipkit.TransferOptions{Only: []string{}}))
	expect(t, none.Complete && len(none.Objects) == 0, fmt.Sprintf("%+v", none))
	expect(t, s.ask(t, "holds "+ports[2]) == "holds 1", "the target has something new")
}

func TestCommonTransferJournalOfAnOlderVersion(t *testing.T) {
	s := needServer(t)
	ports := strings.Fields(s.ask(t, "transfer import"))
	source := commonConnect(t, commonTo(t, uint16(commonNumber(ports[1]))))
	target := commonConnect(t, commonTo(t, uint16(commonNumber(ports[2]))))
	journal := filepath.Join(t.TempDir(), "old.journal")
	older := commonHex(commonRows(t, "transfer_journal_of_an_older_version")[0][0])
	for _, outcome := range []kmipkit.TransferOutcome{kmipkit.TransferMoved, kmipkit.TransferAlreadyThere} {
		report := must(kmipkit.Transfer(source, target, "old", journal,
			&kmipkit.TransferOptions{Only: []string{"aes", "aes-old"}, AllowClearMaterial: true}))
		expect(t, len(report.Objects) == 2 && report.Objects[0].Outcome == outcome &&
			report.Objects[1].Outcome == outcome, fmt.Sprintf("%+v", report))
		if outcome == kmipkit.TransferMoved {
			commonCheck(t, os.WriteFile(journal, older, 0o600))
		}
	}
	expect(t, bytes.Equal(must(os.ReadFile(journal)), older), "the journal")
}

func TestCommonEnvelopeRewrappedAlone(t *testing.T) {
	folder, envelopes := t.TempDir(), []*kmipkit.Envelope{}
	at := func(name string) string { return filepath.Join(folder, name) }
	commonCheck(t, os.WriteFile(at("plain"), []byte("what is sealed"), 0o600))
	port := commonNumber(strings.TrimPrefix(needServer(t).ask(t, "envelope"), "envelope "))
	client := commonConnect(t, commonTo(t, uint16(port)))
	keys := []kmipkit.ID{}
	for range 2 {
		made := must(client.Create(context.Background(), commonCreate()))
		must(client.Activate(context.Background(), &kmipkit.ActivateRequest{UniqueIdentifier: made.UniqueIdentifier}))
		keys = append(keys, made.UniqueIdentifier)
		envelope := must(kmipkit.NewEnvelope(made.UniqueIdentifier))
		defer envelope.Close()
		envelopes = append(envelopes, envelope)
	}
	commonCheck(t, envelopes[0].SealFile(client, at("plain"), at("sealed"), []byte("a file")))
	for _, file := range []string{"second", "sealed"} {
		commonCheck(t, envelopes[0].RewrapFile(client, at("sealed"), at(file), keys[1]))
		info := must(kmipkit.EnvelopeInfoFile(at(file)))
		expect(t, info.Key == keys[1].Text, info.Key)
		commonCheck(t, envelopes[1].OpenFile(client, at(file), at("opened"), []byte("a file")))
		expect(t, string(must(os.ReadFile(at("opened")))) == "what is sealed", file)
	}
}

func TestCommonClientChangedWhileOpen(t *testing.T) {
	ctx := context.Background()
	device := kmipkit.Structure(kmipkit.TagCredential,
		kmipkit.Enumeration(kmipkit.TagCredentialType, uint32(kmipkit.CredentialTypeDevice)),
		kmipkit.Structure(kmipkit.TagCredentialValue, kmipkit.Text(kmipkit.TagDeviceSerialNumber, "SN-0042")))
	for kind, open := range commonOpen {
		options := commonTo(t, needServer(t).echoPort)
		options.Encoding, options.ExtensionNames = kmipkit.EncodingJSON, kmipkit.ExtensionNamesByName
		changed := open(t, options)
		says := func(serial bool, field string) {
			t.Helper()
			answer := commonCame(t, changed.SendWith(ctx, commonCreate(), &kmipkit.CreateResponse{},
				&kmipkit.CallOptions{Extensions: commonField(t)}))
			expect(t, strings.Contains(answer, "SN-0042") == serial && strings.Contains(answer, field), kind+": "+answer)
		}
		says(false, "0x540001")
		commonCheck(t, changed.AddCredential(device))
		says(true, "0x540001")
		for _, was := range []bool{true, false} {
			expect(t, must(changed.RemoveCredential(device)) == was, kind+": it was there, or not")
		}
		says(false, "0x540001")
		commonCheck(t, changed.AddVendor(kmipkit.Vendor{Product: cosmianKMS}))
		says(false, "CertificateAttributes")

		reader := open(t, commonTo(t, commonWatch(t, "given")))
		reads := func(wanted string) {
			t.Helper()
			err := reader.SendWith(ctx, &kmipkit.GetAttributesRequest{UniqueIdentifier: kmipkit.TextID("fake-1")},
				&kmipkit.GetAttributesResponse{}, nil)
			expect(t, commonCame(t, err) == wanted, fmt.Sprint(kind, ": ", err))
		}
		reads("refused")
		commonCheck(t, reader.SetSettings(kmipkit.Settings{UnreadableAttributes: kmipkit.UnreadableAttributesKeep}))
		reads("taken")
		commonCheck(t, reader.SetSettings(kmipkit.Settings{UnreadableAttributes: kmipkit.UnreadableAttributesFail}))
		reads("refused")
		commonCheck(t, reader.SetSettings(kmipkit.Settings{MaskNames: kmipkit.MaskNamesNumber}))
		expect(t, must(reader.Settings()).MaskNames == kmipkit.MaskNamesNumber, kind+": the settings")
	}
}

// Retire with a pool of threads is that of the client it lends, which comes back to it.
func TestAPoolRetiresAKey(t *testing.T) {
	ctx, s := context.Background(), needServer(t)
	pool := must(kmipkit.NewPool(s.options(), 1))
	defer pool.Close()
	made := must(pool.Create(ctx, commonCreate()))
	must(pool.Activate(ctx, &kmipkit.ActivateRequest{UniqueIdentifier: made.UniqueIdentifier}))
	reason := must(kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeSuperseded}.ToItem())
	retired := must(pool.Retire(ctx, made.UniqueIdentifier, reason))
	expect(t, retired.UniqueIdentifier == made.UniqueIdentifier, fmt.Sprint(retired.UniqueIdentifier))
	expect(t, pool.Idle() == 1 && pool.InUse() == 0, "the connection is back")
	_, err := pool.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: made.UniqueIdentifier})
	expect(t, errors.Is(err, kmipkit.StatusServer), fmt.Sprint(err))
}
