package kmipkit_test

// The common tests: one for each case of tests/common/cases.txt, under the
// same name in every language (docs/testing.md#the-common-tests).

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// must is the value of a call that has to work.
func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

// commonRows are the fields of each data line of the case name.
func commonRows(t *testing.T, name string) [][]string {
	t.Helper()
	list, err := os.ReadFile("../../tests/common/cases.txt")
	if err != nil {
		t.Fatal(err)
	}
	var rows [][]string
	inside := false
	for line := range strings.Lines(string(list)) {
		line = strings.TrimRight(line, "\r\n")
		if of, is := strings.CutPrefix(line, "case "); is {
			inside = of == name
		} else if data, is := strings.CutPrefix(line, "data "); is && inside {
			rows = append(rows, strings.Split(data, " "))
		}
	}
	if len(rows) == 0 {
		t.Fatal("no data of " + name)
	}
	return rows
}

// commonHex is the bytes a line has in hexadecimal; - is none.
func commonHex(text string) []byte {
	return must(hex.DecodeString(strings.TrimPrefix(text, "-")))
}

func commonNumber(text string) int64 { return must(strconv.ParseInt(text, 10, 64)) }

// commonOptions name the server of KMIP_HOST, as the examples do, or the test
// server.
func commonOptions(t *testing.T) *kmipkit.Options {
	t.Helper()
	if os.Getenv("KMIP_HOST") == "" {
		return acmeOptions(needServer(t))
	}
	options := &kmipkit.Options{Host: os.Getenv("KMIP_HOST"), CAFile: os.Getenv("KMIP_CA"),
		CertificateFile: os.Getenv("KMIP_CERT"), KeyFile: os.Getenv("KMIP_KEY")}
	if port := os.Getenv("KMIP_PORT"); port != "" {
		options.Port = uint16(commonNumber(port))
	}
	if named := os.Getenv("KMIP_PROFILE"); named != "" {
		space := strings.LastIndex(named, " ")
		options.Profile = must(kmipkit.FindProfile(named[:space], named[space+1:]))
	}
	return options
}

func commonClient(t *testing.T) *kmipkit.Client {
	t.Helper()
	return commonConnect(t, commonOptions(t))
}

func commonConnect(t *testing.T, options *kmipkit.Options) *kmipkit.Client {
	t.Helper()
	client, err := kmipkit.Connect(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

// commonKey is a key that encrypts, retired at the end of the test.
func commonKey(t *testing.T, client *kmipkit.Client) string {
	t.Helper()
	key := kmsKey(t, client)
	commonRetire(t, client, key)
	return key
}

func commonRetire(t *testing.T, client *kmipkit.Client, key string) {
	t.Cleanup(func() {
		reason := must(kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}.ToItem())
		if _, err := client.Retire(context.Background(), kmipkit.TextID(key), reason); err != nil {
			t.Error(err)
		}
	})
}

// commonInMemory is a client of KMIP 2.1 over a transport that keeps what it is
// given.
func commonInMemory(t *testing.T) (*kmipkit.Client, *slowTransport) {
	t.Helper()
	transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
	client := must(kmipkit.ClientOver(transport, kmipkit.Version21))
	t.Cleanup(func() { client.Close() })
	return client, transport
}

// commonIdentifiers are those of the requests of a message; nil is none.
func commonIdentifiers(message []byte) (found []*kmipkit.Item) {
	for _, item := range must(kmipkit.Decode(kmipkit.EncodingTTLV, message)).Children(kmipkit.TagBatchItem) {
		found = append(found, item.Child(kmipkit.TagRequestPayload).Child(kmipkit.TagUniqueIdentifier))
	}
	return found
}

// Items, structures and requests.

// commonItem is the item of a type and a value, as the lines say them.
func commonItem(kind, value string) *kmipkit.Item {
	const tag = kmipkit.TagComment
	text := ""
	if strings.HasPrefix(kind, "text") || strings.HasSuffix(kind, "identifier") || strings.HasSuffix(kind, "reference") {
		text = string(commonHex(value))
	}
	switch kind {
	case "integer":
		return kmipkit.Integer(tag, int32(commonNumber(value)))
	case "long":
		return kmipkit.LongInteger(tag, commonNumber(value))
	case "big":
		return kmipkit.BigInteger(tag, commonHex(value))
	case "number":
		number := commonNumber(value)
		digits := []byte{byte(number)}
		for rest := number >> 7; rest != 0 && rest != -1; rest >>= 8 {
			digits = append([]byte{byte(rest >> 1)}, digits...)
		}
		return kmipkit.BigInteger(tag, digits)
	case "enumeration":
		return kmipkit.Enumeration(tag, uint32(commonNumber(value)))
	case "boolean":
		return kmipkit.Boolean(tag, value == "true")
	case "text":
		return kmipkit.Text(tag, text)
	case "bytes":
		return kmipkit.Bytes(tag, commonHex(value))
	case "date":
		return kmipkit.DateTime(tag, time.Unix(commonNumber(value), 0))
	case "interval":
		return kmipkit.Interval(tag, uint32(commonNumber(value)))
	case "date-micros":
		return kmipkit.DateTimeExtended(tag, time.UnixMicro(commonNumber(value)))
	case "identifier":
		return kmipkit.Identifier(tag, text)
	case "reference":
		return kmipkit.Reference(tag, text)
	case "name-reference":
		return kmipkit.NameReference(tag, text)
	}
	panic(kind)
}

func TestCommonItemWrittenAndRead(t *testing.T) {
	for _, row := range commonRows(t, "item_written_and_read") {
		made := commonItem(row[0], row[1])
		written, err := kmipkit.Encode(made, kmipkit.EncodingTTLV)
		expect(t, err == nil && bytes.Equal(written, commonHex(row[2])), fmt.Sprint("written: ", row, err))
		read, err := kmipkit.Decode(kmipkit.EncodingTTLV, commonHex(row[2]))
		if err != nil {
			t.Fatal(row, err)
		}
		expect(t, read.Type == made.Type && read.Text == made.Text && bytes.Equal(read.Bytes, made.Bytes) &&
			read.Number == made.Number && read.Bool == made.Bool && read.String() == made.String(), fmt.Sprint("read: ", row, read))
		again, err := kmipkit.Encode(read, kmipkit.EncodingTTLV)
		expect(t, err == nil && bytes.Equal(again, written), fmt.Sprint("written again: ", row, err))
	}
}

func TestCommonItemEqualToAnother(t *testing.T) {
	for _, row := range commonRows(t, "item_equal_to_another") {
		one, other := commonItem(row[0], row[1]), commonItem(row[2], row[3])
		equal := row[4] == "equal"
		expect(t, one.Equal(other) == equal, fmt.Sprint(row))
		within := kmipkit.Structure(kmipkit.TagAttributes, one)
		expect(t, within.Equal(kmipkit.Structure(kmipkit.TagAttributes, other)) == equal, fmt.Sprint("inside: ", row))
	}
	var none *kmipkit.Item
	expect(t, none.Equal(nil) && !none.Equal(commonItem("integer", "1")), "nil")
}

func TestCommonItemReadWithinLimits(t *testing.T) {
	for _, row := range commonRows(t, "item_read_within_limits") {
		limits := kmipkit.DecodeLimits{MaxMessageSize: int(commonNumber(row[1])), MaxDepth: int(commonNumber(row[2])), MaxMessageItems: int(commonNumber(row[3]))}
		_, err := kmipkit.DecodeWithin(kmipkit.EncodingTTLV, commonHex(row[0]), nil, limits)
		said := "read"
		if err != nil {
			said = err.Error()
		}
		expect(t, strings.Contains(said, strings.ReplaceAll(row[4], "_", " ")), fmt.Sprint(row, ": ", said))
	}
}

func TestCommonItemShownToAPerson(t *testing.T) {
	shown := func(item *kmipkit.Item) string {
		text := fmt.Sprint(item)
		expect(t, strings.Contains(text, "hidden") && !strings.Contains(text, "s3cr3t"), "an item shown")
		return text
	}
	rows := commonRows(t, "item_shown_to_a_person")
	for _, row := range rows {
		shown(must(kmipkit.Decode(kmipkit.EncodingTTLV, commonHex(row[0]))))
	}
	items := make([]*kmipkit.Item, 50_001)
	for i := range items {
		items[i] = kmipkit.Bytes(kmipkit.TagData, nil)
	}
	items[50_000] = must(kmipkit.Decode(kmipkit.EncodingTTLV, commonHex(rows[0][0])))
	lines := strings.Split(shown(kmipkit.Structure(kmipkit.TagAttributes, items...)), "\n")
	last := fmt.Sprintf("... (cut at 1 MiB, %d items not shown whole)", 50_002-(len(lines)-1))
	expect(t, lines[len(lines)-1] == last, lines[len(lines)-1])
}

// asking is a server that asks once, and what it is answered.
type asking struct {
	most            int
	request, answer []byte
}

func (a *asking) Exchange(request []byte) ([]byte, error) {
	reply, _, err := kmipkit.Respond(&kmipkit.Handler{}, request)
	return reply, err
}

func (a *asking) Receive() ([]byte, error) {
	next := a.request
	a.request = nil
	return next, nil
}

func (a *asking) Reply(response []byte) error {
	a.answer = slices.Clone(response)
	return nil
}

func (a *asking) MaxMessageItems() int { return a.most }

func TestCommonMessageOfTooManyItems(t *testing.T) {
	options := needServer(t).options()
	options.MaxMessageItems = 2
	_, err := kmipkit.Connect(options)
	var refused *kmipkit.Error
	expect(t, errors.As(err, &refused) && refused.Kind == kmipkit.StatusInvalidResponse, fmt.Sprint(err))
	expect(t, refused.Values.TTLVProblem == kmipkit.TTLVProblemTooManyItems, refused.Error())
	options.MaxMessageItems = -1
	_, err = kmipkit.Connect(options)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "a negative one")
	for _, most := range []int{0, 2} {
		server := &asking{most: most, request: commonHex(commonRows(t, "message_of_too_many_items")[0][0])}
		client := must(kmipkit.ClientOver(server, kmipkit.Version21))
		end, err := client.Serve(&kmipkit.Handler{})
		_ = client.Close()
		expect(t, err == nil && end == kmipkit.ServeEndClosed, fmt.Sprint(end, err))
		expect(t, strings.Contains(string(server.answer), "item limit") == (most == 2), "what is answered")
	}
}

func TestCommonItemOfPkcs11ByItsName(t *testing.T) {
	for _, row := range commonRows(t, "item_of_pkcs11_by_its_name") {
		encoding := kmipkit.EncodingJSON
		if row[0] == "xml" {
			encoding = kmipkit.EncodingXML
		}
		text := commonHex(row[1])
		item, err := kmipkit.Decode(encoding, text)
		if row[3] == "refused" {
			expect(t, err != nil, string(text))
			continue
		}
		if err != nil {
			t.Fatal(string(text), err)
		}
		expect(t, bytes.Equal(must(kmipkit.Encode(item, kmipkit.EncodingTTLV)), commonHex(row[2])), string(text))
		expect(t, strings.Contains(string(must(kmipkit.Encode(item, encoding))), row[3]), string(text))
	}
}

func TestCommonItemTextThatIsNoText(t *testing.T) {
	_, err := kmipkit.Encode(kmipkit.Text(kmipkit.TagComment, "a\xff"), kmipkit.EncodingTTLV)
	expect(t, err != nil, "an item")
	client, transport := commonInMemory(t)
	_, err = client.Destroy(t.Context(), kmipkit.NewDestroyRequest(kmipkit.TextID("a\xff")))
	expect(t, err != nil && transport.exchanges == 0, "an identifier")
}

func TestCommonPayloadAsAnItem(t *testing.T) {
	type payload interface {
		ToItem(version kmipkit.Version) (*kmipkit.Item, error)
		FromItem(payload *kmipkit.Item, version kmipkit.Version) error
	}
	version := kmipkit.Version21
	for _, row := range commonRows(t, "payload_as_an_item") {
		item := must(kmipkit.Decode(kmipkit.EncodingTTLV, commonHex(row[1])))
		var read payload
		var id func() string
		switch row[0] {
		case "get-request":
			get := &kmipkit.GetRequest{}
			read, id = get, func() string { return get.UniqueIdentifier.Text }
			for _, other := range []payload{&kmipkit.CreateRequest{}, &kmipkit.GetResponse{}} {
				err := other.FromItem(item, version)
				expect(t, kindOf(err) == kmipkit.StatusInvalidArgument, fmt.Sprint(err))
			}
		case "encrypt-request":
			encrypt := &kmipkit.EncryptRequest{}
			read, id = encrypt, func() string { return encrypt.UniqueIdentifier.Text }
		case "get-response":
			get := &kmipkit.GetResponse{}
			read, id = get, func() string { return get.UniqueIdentifier.Text }
		default:
			encrypt := &kmipkit.EncryptResponse{}
			read, id = encrypt, func() string { return encrypt.UniqueIdentifier.Text }
		}
		if err := read.FromItem(item, version); err != nil {
			t.Fatal(err)
		}
		expect(t, id() == "a-key", id())
		made := must(kmipkit.Encode(must(read.ToItem(version)), kmipkit.EncodingTTLV))
		expect(t, bytes.Equal(made, commonHex(row[1])), hex.EncodeToString(made))
	}
	_, err := (&kmipkit.GetRequest{UniqueIdentifier: kmipkit.NameID("a name")}).ToItem(version)
	var refused *kmipkit.Error
	expect(t, errors.As(err, &refused) && refused.Kind == kmipkit.StatusInvalidRequest && refused.NotInVersion, fmt.Sprint(err))
}

func TestCommonNamesOfTheStandard(t *testing.T) {
	versions := map[string]kmipkit.Version{"2.0": kmipkit.Version20, "2.1": kmipkit.Version21, "3.0": kmipkit.Version30}
	for _, row := range commonRows(t, "names_of_the_standard") {
		name := string(commonHex(row[1]))
		expected, err := strconv.ParseUint(row[2], 16, 32)
		known := err == nil
		if row[0] == "tag" {
			tag, found := kmipkit.TagFromName(name)
			expect(t, found == known && tag == kmipkit.Tag(expected), name)
			continue
		}
		tag := kmipkit.Tag(must(strconv.ParseUint(row[0], 16, 32)))
		value, found := kmipkit.ValueFromName(tag, name)
		expect(t, found == known && value == uint32(expected), name)
		for written, version := range versions {
			if known {
				has := slices.Contains(strings.Split(row[3], ","), written)
				expect(t, kmipkit.ValueInVersion(tag, value, version) == has, name+" in "+written)
			}
			expect(t, !kmipkit.ValueInVersion(tag, 0x7777, version), "a value of nobody")
		}
	}
}

func TestCommonNamesInJsonAndXml(t *testing.T) {
	number := func(text string) uint32 { return uint32(must(strconv.ParseUint(text, 16, 32))) }
	for _, row := range commonRows(t, "names_in_json_and_xml") {
		if row[0] == "list" {
			var values []string
			for _, value := range kmipkit.ValuesOf(kmipkit.Tag(number(row[1]))) {
				values = append(values, strconv.FormatUint(uint64(value), 16))
			}
			expect(t, strings.Join(values, ",") == strings.TrimPrefix(row[2], "-"), fmt.Sprint(row, values))
			continue
		}
		var name, wireName string
		var found, wireFound bool
		if row[0] == "tag" {
			tag := kmipkit.Tag(number(row[1]))
			wireName, wireFound = tag.WireName()
			// String is the number of a tag with no name.
			name, found = tag.String(), wireFound
			if !found {
				name = ""
			}
		} else {
			tag, value := kmipkit.Tag(number(row[0])), number(row[1])
			name, found = kmipkit.ValueName(tag, value)
			wireName, wireFound = kmipkit.ValueWireName(tag, value)
		}
		expect(t, found == (row[2] != "-") && name == string(commonHex(row[2])), name)
		expect(t, wireFound == (row[3] != "-") && wireName == string(commonHex(row[3])), wireName)
	}
	last := kmipkit.Tag(0)
	for _, tag := range kmipkit.AllTags() {
		name, _ := tag.WireName()
		again, _ := kmipkit.TagFromName(name)
		expect(t, tag > last && again == tag, name)
		last = tag
		for _, value := range kmipkit.ValuesOf(tag) {
			name, _ := kmipkit.ValueWireName(tag, value)
			again, found := kmipkit.ValueFromName(tag, name)
			expect(t, found && again == value, name)
		}
	}
	expect(t, last != 0, "no tags")
}

func TestCommonMessageWithItsHeader(t *testing.T) {
	lines := commonRows(t, "message_with_its_header")
	password := kmipkit.SecretText("a-word")
	credential := must(kmipkit.CredentialUsernameAndPassword{Username: "ana", Password: &password}.ToItem())
	payload := must(kmipkit.NewDestroyRequest(kmipkit.TextID("a-key")).ToItem(kmipkit.Version21))
	request := kmipkit.RequestMessage{
		Header: kmipkit.RequestHeader{
			Version:                      kmipkit.Version21,
			MaximumResponseSize:          ptr(int32(4096)),
			ClientCorrelationValue:       ptr("a-call"),
			ServerCorrelationValue:       ptr("a-log"),
			AsynchronousIndicator:        kmipkit.AsynchronousIndicatorOptional,
			AttestationCapableIndicator:  ptr(true),
			AttestationTypes:             []kmipkit.AttestationType{kmipkit.AttestationTypeTPMQuote},
			Credentials:                  []*kmipkit.Item{credential},
			BatchErrorContinuationOption: kmipkit.BatchErrorContinuationOptionContinue,
			BatchOrderOption:             ptr(true),
			TimeStamp:                    ptr(int64(1_700_000_000)),
		},
		BatchItems: []kmipkit.RequestBatchItem{{
			Operation: kmipkit.OperationDestroy, UniqueBatchItemID: []byte{1}, Payload: payload.Items,
		}},
	}
	written := must(kmipkit.Encode(must(request.ToItem()), kmipkit.EncodingTTLV))
	expect(t, bytes.Equal(written, commonHex(lines[0][0])), hex.EncodeToString(written))

	var answer kmipkit.ResponseMessage
	if err := answer.FromItem(must(kmipkit.Decode(kmipkit.EncodingTTLV, commonHex(lines[1][0])))); err != nil {
		t.Fatal(err)
	}
	header := answer.Header
	expect(t, header.Version == kmipkit.Version21 && header.TimeStamp == 1_700_000_000, "version and time")
	nonce := header.Nonce
	expect(t, nonce != nil && bytes.Equal(nonce.Id, []byte{10}) && bytes.Equal(nonce.Value, []byte{11}), "the nonce")
	expect(t, bytes.Equal(header.ServerHashedPassword, []byte{12}), "the hashed password")
	expect(t, len(header.AttestationTypes) == 1 && header.AttestationTypes[0] == kmipkit.AttestationTypeTPMQuote, "attestation")
	expect(t, header.GetClientCorrelationValue() == "a-call" && header.GetServerCorrelationValue() == "a-log", "correlation")
	expect(t, len(answer.BatchItems) == 1, "one result")
	item := answer.BatchItems[0]
	expect(t, item.Operation == kmipkit.OperationDestroy, "the operation")
	expect(t, bytes.Equal(item.UniqueBatchItemID, []byte{1}), "the item")
	expect(t, item.ResultStatus == kmipkit.ResultStatusSuccess, "the status")
	destroyed := &kmipkit.DestroyResponse{}
	if err := destroyed.FromItem(item.Payload, header.Version); err != nil {
		t.Fatal(err)
	}
	expect(t, destroyed.UniqueIdentifier.Text == "a-key", destroyed.UniqueIdentifier.Text)
	hash := header.ServerHashedPassword
	answer.Wipe()
	expect(t, bytes.Equal(hash, []byte{0}), "the hashed password is erased")
}

func TestCommonMessageAsItsType(t *testing.T) {
	type message interface {
		FromItem(*kmipkit.Item) error
		ToItem() (*kmipkit.Item, error)
	}
	types := map[string]func() message{
		"request":         func() message { return &kmipkit.RequestMessage{} },
		"response":        func() message { return &kmipkit.ResponseMessage{} },
		"request_header":  func() message { return &kmipkit.RequestHeader{} },
		"response_header": func() message { return &kmipkit.ResponseHeader{} },
	}
	for _, row := range commonRows(t, "message_as_its_type") {
		again := func(item *kmipkit.Item) (*kmipkit.Item, error) {
			made := types[row[0]]()
			if err := made.FromItem(item); err != nil {
				return nil, err
			}
			return made.ToItem()
		}
		item := must(kmipkit.Decode(kmipkit.EncodingTTLV, commonHex(row[1])))
		if row[2] == "read_only" {
			var read kmipkit.ResponseMessage
			if err := read.FromItem(item); err != nil {
				t.Fatal(row, err)
			}
			result := read.BatchItems[0]
			expect(t, result.ResultStatus == kmipkit.ResultStatusOperationFailed && result.ResultReason == 0, fmt.Sprintf("%+v", result))
			_, err := read.ToItem()
			expect(t, err != nil && strings.Contains(err.Error(), "Result Reason"), fmt.Sprint(err))
			continue
		}
		made, err := again(item)
		if row[2] == "refused" {
			expect(t, err != nil, fmt.Sprint(row, " is read"))
			continue
		}
		if err != nil {
			t.Fatal(row, err)
		}
		expected := row[2]
		if expected == "same" {
			expected = row[1]
		}
		written := func(item *kmipkit.Item) string {
			return fmt.Sprintf("%x", must(kmipkit.Encode(item, kmipkit.EncodingTTLV)))
		}
		expect(t, written(made) == expected, written(made))
		for _, encoding := range []kmipkit.Encoding{kmipkit.EncodingJSON, kmipkit.EncodingXML} {
			back := must(again(must(kmipkit.Decode(encoding, must(kmipkit.Encode(made, encoding))))))
			expect(t, written(back) == expected, fmt.Sprint(encoding, written(back)))
		}
	}
	wrapper := must(kmipkit.NewDestroyRequest(kmipkit.TextID("a-key")).ToItem(kmipkit.Version21))
	_, err := (&kmipkit.RequestBatchItem{Operation: kmipkit.OperationDestroy, Payload: []*kmipkit.Item{wrapper}}).ToItem()
	expect(t, err != nil, "the payload with what has it is taken")
}

func TestCommonStructureMissingOrUnexpected(t *testing.T) {
	for _, row := range commonRows(t, "structure_missing_or_unexpected") {
		tag := kmipkit.Tag(must(strconv.ParseUint(row[1], 16, 32)))
		var name kmipkit.ObjectName
		var failed *kmipkit.Error
		if err := name.FromItem(must(kmipkit.Decode(kmipkit.EncodingTTLV, commonHex(row[0])))); !errors.As(err, &failed) || failed.Values == nil {
			t.Fatal(row, err)
		}
		values := failed.Values
		expect(t, values.Tag == tag && values.Missing == (row[2] == "missing") && values.Unexpected == (row[2] == "unexpected"),
			fmt.Sprintf("%v: %+v", row, values))
	}
}

func TestCommonVendorAttributeByItsName(t *testing.T) {
	name := kmipkit.VendorAttributeName{VendorIdentification: "example", AttributeName: "tier"}
	written := map[string][]byte{}
	encoded := func(item *kmipkit.Item) []byte { return must(kmipkit.Encode(item, kmipkit.EncodingTTLV)) }
	for _, row := range commonRows(t, "vendor_attribute_by_its_name") {
		expected := commonHex(row[2])
		written[row[0]] = expected
		var value any
		switch row[0] {
		case "text":
			value = string(commonHex(row[1]))
		case "integer":
			value = int(commonNumber(row[1]))
		case "boolean":
			value = row[1] == "true"
		case "date":
			value = time.Unix(commonNumber(row[1]), 0)
		case "bytes":
			value = commonHex(row[1])
		case "long":
			value = kmipkit.LongInteger(kmipkit.TagAttributeValue, commonNumber(row[1]))
		default:
			continue
		}
		list := kmipkit.NewAttributes().
			AddVendorAttribute(kmipkit.VendorAttributeName{VendorIdentification: "other", AttributeName: "tier"}, "x").
			Add(kmipkit.Structure(kmipkit.TagAttribute,
				kmipkit.Text(kmipkit.TagVendorIdentification, "example"), kmipkit.Text(kmipkit.TagAttributeName, "tier"))).
			AddVendorAttribute(name, value)
		expect(t, bytes.Equal(encoded(list.At(2)), expected), fmt.Sprint("in the list: ", row))
		expect(t, bytes.Equal(encoded(must(kmipkit.VendorAttributeItem(name, value))), expected), fmt.Sprint("item: ", row))
		read := list.VendorAttribute(name)
		expect(t, read != nil && bytes.HasSuffix(expected, encoded(read)), fmt.Sprint("read: ", row))
		expect(t, list.VendorAttribute(kmipkit.VendorAttributeName{VendorIdentification: "example", AttributeName: "other"}) == nil, "another name")
	}
	client, transport := commonInMemory(t)
	_, err := client.CreateAESKey(t.Context(), 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithVendorAttribute(name, 365))
	expect(t, err != nil && bytes.Contains(transport.last, written["integer"]), fmt.Sprint("create: ", err))
	_, err = client.GetAttributes(t.Context(), kmipkit.NewGetAttributesRequest(kmipkit.TextID("key"), kmipkit.WithAttributeReference(name)))
	expect(t, err != nil && bytes.Contains(transport.last, written["reference"]), fmt.Sprint("get attributes: ", err))
	_, err = client.DeleteAttribute(t.Context(), kmipkit.NewDeleteAttributeRequest(kmipkit.TextID("key"), name))
	expect(t, err != nil && bytes.Contains(transport.last, written["reference"]) && transport.exchanges == 3, fmt.Sprint("delete attribute: ", err))
	_, err = kmipkit.VendorAttributeItem(name, kmipkit.Integer(kmipkit.TagComment, 1))
	expect(t, kindOf(err) == kmipkit.StatusInvalidArgument, fmt.Sprint("another tag: ", err))
}

// cannedTransport answers always the same.
type cannedTransport struct {
	answer []byte
	sent   [][]byte
}

func (c *cannedTransport) Exchange(request []byte) ([]byte, error) {
	c.sent = append(c.sent, bytes.Clone(request))
	return c.answer, nil
}

func TestCommonStructureWhereAnItemIsAsked(t *testing.T) {
	transport := &cannedTransport{}
	client := must(kmipkit.ClientOver(transport, kmipkit.Version21))
	defer client.Close()
	id := kmipkit.TextID("a-key")
	get := new(kmipkit.GetRequest).WithUniqueIdentifier(id).WithKeyFormatType(kmipkit.KeyFormatTypeRaw).
		WithKeyWrappingSpecification(new(kmipkit.KeyWrappingSpecification).
			WithWrappingMethod(kmipkit.WrappingMethodEncrypt).
			WithEncryptionKeyInformation(new(kmipkit.KeyInformation).WithUniqueIdentifier(kmipkit.TextID("kek"))))
	_, _ = client.Get(t.Context(), get)
	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeSuperseded, Message: "old"}
	_, _ = client.Revoke(t.Context(), kmipkit.NewRevokeRequest(id, reason))
	_, _ = client.Retire(t.Context(), id, reason, kmipkit.WithState(kmipkit.StateActive))
	name := new(kmipkit.ObjectName).WithValue("b-key").WithNameType(kmipkit.NameTypeUninterpretedTextString)
	_, _ = client.AddAttribute(t.Context(), kmipkit.NewAddAttributeRequest(id, name))
	certificate := kmipkit.Certificate{CertificateType: kmipkit.CertificateTypeX509, CertificateValue: []byte{1, 2}}
	_, _ = client.CreateAESKey(t.Context(), 128, kmipkit.KeyPurposeEncrypt, kmipkit.WithAttribute(name))
	_, _ = client.Validate(t.Context(), new(kmipkit.ValidateRequest).WithCertificates(certificate))
	password := kmipkit.SecretText("pass")
	user := kmipkit.CredentialUsernameAndPassword{Username: "user", Password: &password}
	expect(t, client.AddCredential(user) == nil, "a credential")
	_, _ = client.Get(t.Context(), get)
	expect(t, must(client.RemoveCredential(user)), "a credential")
	rows := commonRows(t, "structure_where_an_item_is_asked")
	expect(t, len(transport.sent) == len(rows), fmt.Sprint(len(transport.sent)))
	last := len(rows) - 1
	expect(t, bytes.Contains(transport.sent[last], commonHex(rows[last][1])), fmt.Sprintf("%x", transport.sent[last]))
	for i, row := range rows[:last] {
		expect(t, bytes.HasSuffix(transport.sent[i], commonHex(row[1])), fmt.Sprintf("%x", transport.sent[i]))
	}
	// Two of them are options of the shortcuts too.
	specification := kmipkit.KeyWrappingSpecification{WrappingMethod: kmipkit.WrappingMethodEncrypt,
		EncryptionKeyInformation: &kmipkit.KeyInformation{UniqueIdentifier: kmipkit.TextID("kek")}}
	_, _ = client.Get(t.Context(), kmipkit.NewGetRequest(id, kmipkit.WithKeyFormat(kmipkit.KeyFormatTypeRaw), specification))
	expect(t, bytes.HasSuffix(transport.sent[last+1], commonHex(rows[0][1])), fmt.Sprintf("%x", transport.sent[last+1]))
	gcm := kmipkit.AESGCMParameters(true)
	expected := kmipkit.NewEncryptRequest(id, nil, kmipkit.WithParameters(gcm)).CryptographicParameters
	for name, given := range map[string]*kmipkit.Item{
		"Encrypt":          kmipkit.NewEncryptRequest(id, nil, gcm).CryptographicParameters,
		"Decrypt":          kmipkit.NewDecryptRequest(id, nil, gcm).CryptographicParameters,
		"Sign":             kmipkit.NewSignRequest(id, nil, gcm).CryptographicParameters,
		"Signature Verify": kmipkit.NewSignatureVerifyRequest(id, nil, nil, gcm).CryptographicParameters,
		"MAC":              kmipkit.NewMACRequest(id, nil, gcm).CryptographicParameters,
		"MAC Verify":       kmipkit.NewMACVerifyRequest(id, nil, nil, gcm).CryptographicParameters,
	} {
		expect(t, given.Equal(expected), name)
	}
	// A structure that is not there is no item, and one that cannot be written says why.
	var none *kmipkit.KeyWrappingSpecification
	expect(t, new(kmipkit.GetRequest).WithKeyWrappingSpecification(none).KeyWrappingSpecification == nil, "nil")
	_, err := client.Get(t.Context(), new(kmipkit.GetRequest).WithKeyWrappingSpecification(kmipkit.KeyWrappingSpecification{}))
	expect(t, err != nil && strings.Contains(err.Error(), "WrappingMethod: is required"), fmt.Sprint(err))
}

func TestCommonAdjustmentOfEachType(t *testing.T) {
	transport := &cannedTransport{}
	client := must(kmipkit.ClientOver(transport, kmipkit.Version21))
	defer client.Close()
	for i, row := range commonRows(t, "adjustment_of_each_type") {
		amount := commonHex(row[1])
		_, _ = client.AdjustAttribute(t.Context(), &kmipkit.AdjustAttributeRequest{
			UniqueIdentifier:   kmipkit.TextID("a-key"),
			AttributeReference: kmipkit.NewAttributeReference(kmipkit.TagActivationDate),
			AdjustmentType:     kmipkit.AdjustmentTypeIncrement,
			AdjustmentValue:    must(kmipkit.Decode(kmipkit.EncodingTTLV, amount)),
		})
		expect(t, len(transport.sent) == i+1, row[0])
		expect(t, bytes.HasSuffix(transport.sent[i], amount), fmt.Sprintf("%x", transport.sent[i]))
	}
}

func TestCommonStructureThatIsRegistered(t *testing.T) {
	transport := &cannedTransport{}
	client := must(kmipkit.ClientOver(transport, kmipkit.Version21))
	defer client.Close()
	key := make([]byte, 16)
	for i := range key {
		key[i] = byte(i)
	}
	length := int32(128)
	object := kmipkit.SymmetricKey{KeyBlock: kmipkit.KeyBlock{
		KeyFormatType: kmipkit.KeyFormatTypeRaw, KeyMaterial: key,
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES, CryptographicLength: &length,
	}}
	register := kmipkit.NewRegisterRequest(object)
	_, _ = client.Register(t.Context(), register)
	expect(t, len(transport.sent) == 1, fmt.Sprint(len(transport.sent)))
	expected := commonHex(commonRows(t, "structure_that_is_registered")[0][0])
	expect(t, bytes.HasSuffix(transport.sent[0], expected), fmt.Sprintf("%x", transport.sent[0]))
	// What is wrong is the object, and not the type that is read from it.
	_, err := client.Register(t.Context(), new(kmipkit.RegisterRequest).WithObject(kmipkit.SymmetricKey{}))
	expect(t, err != nil && !strings.Contains(err.Error(), "ObjectType"), fmt.Sprint(err))
}

func TestCommonMessageExtensions(t *testing.T) {
	written := map[string][]byte{}
	for _, row := range commonRows(t, "message_extensions") {
		written[row[0]] = commonHex(row[1])
	}
	extensions := []kmipkit.MessageExtension{
		{VendorIdentification: "example", VendorExtension: []*kmipkit.Item{kmipkit.Text(0x540001, "gold")}},
		{VendorIdentification: "acme", CriticalityIndicator: true, VendorExtension: []*kmipkit.Item{kmipkit.Integer(0x540002, 7)}},
	}
	destroy := kmipkit.NewDestroyRequest(kmipkit.TextID("key"))
	for _, kind := range []string{"read", "critical"} {
		transport := &cannedTransport{answer: written[kind]}
		client := must(kmipkit.ClientOver(transport, kmipkit.Version21))
		defer client.Close()
		var answer kmipkit.DestroyResponse
		err := client.SendWith(t.Context(), destroy, &answer, &kmipkit.CallOptions{MessageExtensions: extensions})
		if kind == "read" {
			expect(t, err == nil && len(answer.MessageExtensions) == 1, fmt.Sprint(err))
			read := must(kmipkit.Encode(must(answer.MessageExtensions[0].ToItem()), kmipkit.EncodingTTLV))
			expect(t, bytes.Equal(read, must(kmipkit.Encode(must(extensions[0].ToItem()), kmipkit.EncodingTTLV))), fmt.Sprintf("%x", read))
		} else {
			expect(t, err != nil, "a critical one was let through")
		}
		batch := client.NewBatch()
		must(batch.Add(destroy, nil))
		if err := batch.MessageExtensions(must(batch.Add(destroy, nil)), extensions); err != nil {
			t.Fatal(err)
		}
		// The answer has one item: only what was sent matters.
		_, _ = batch.Send(t.Context())
		expect(t, len(transport.sent) == 2, fmt.Sprint(len(transport.sent)))
		for _, message := range transport.sent {
			expect(t, bytes.HasSuffix(message, written["request"]) && bytes.Count(message, written["request"]) == 1,
				fmt.Sprintf("%x", message))
		}
	}
}

func TestCommonRefusalInAnotherVersion(t *testing.T) {
	destroy := kmipkit.NewDestroyRequest(kmipkit.TextID("key"))
	for _, row := range commonRows(t, "refusal_in_another_version") {
		client := must(kmipkit.ClientOver(&cannedTransport{answer: commonHex(row[1])}, kmipkit.Version21))
		defer client.Close()
		batch := client.NewBatch()
		must(batch.Add(destroy, nil))
		var answer kmipkit.DestroyResponse
		alone := client.SendWith(t.Context(), destroy, &answer, nil)
		_, together := batch.Send(t.Context())
		for _, err := range []error{alone, together} {
			var refused *kmipkit.Error
			expect(t, errors.As(err, &refused), fmt.Sprint(err))
			if row[0] == "done" {
				expect(t, refused.Kind == kmipkit.StatusInvalidResponse, err.Error())
				continue
			}
			expect(t, refused.Kind == kmipkit.StatusServer && refused.ResultReason == kmipkit.ResultReasonInvalidMessage &&
				refused.ResultMessage == "it cannot be read", err.Error())
			expect(t, strings.Contains(err.Error(), "it cannot be read") && strings.Contains(err.Error(), "KMIP 1.4"), err.Error())
		}
	}
}

func TestCommonVendorOfTheProgram(t *testing.T) {
	const path = "../../vendors/example.yaml"
	acme := must(kmipkit.LoadVendor(path))
	expect(t, acme == "Acme KMS" && slices.Contains(kmipkit.VendorProducts(), acme), acme)
	names := &kmipkit.Naming{Vendors: []string{acme}, VendorNames: true}
	for _, row := range commonRows(t, "vendor_of_the_program") {
		item := must(kmipkit.Decode(kmipkit.EncodingTTLV, commonHex(row[0])))
		text := must(kmipkit.EncodeNaming(item, kmipkit.EncodingJSON, names))
		expect(t, strings.Contains(string(text), row[1]), string(text))
		back := must(kmipkit.DecodeNaming(kmipkit.EncodingJSON, text, names))
		expect(t, bytes.Equal(must(kmipkit.Encode(back, kmipkit.EncodingTTLV)), commonHex(row[0])), string(text))
	}
	text := string(must(os.ReadFile(path)))
	expect(t, must(kmipkit.ParseVendor(text)) == acme, "the same text again")
	_, err := kmipkit.ParseVendor(strings.ReplaceAll(text, "name: Rack Position", "name: Rack Place"))
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument) && strings.Contains(err.Error(), "something else"), fmt.Sprint(err))
	_, err = kmipkit.ParseVendor(strings.NewReplacer(`"54A001"`, `"420001"`, "8000A002", "00000002").Replace(text))
	expect(t, strings.Contains(fmt.Sprint(err), "420001") && strings.Contains(fmt.Sprint(err), "00000002"), fmt.Sprint(err))
}

func TestCommonVendorFileThatIsChecked(t *testing.T) {
	text := string(must(os.ReadFile("../../vendors/example.yaml")))
	text = strings.ReplaceAll(text, "product: Acme KMS", "product: Acme KMS that is checked")
	known := kmipkit.VendorProducts()
	if err := kmipkit.ValidateVendor(text); err != nil {
		t.Fatal(err)
	}
	expect(t, slices.Equal(kmipkit.VendorProducts(), known), "nothing is loaded")
	wrong := strings.NewReplacer(`"54A001"`, `"420001"`, "8000A002", "00000002").Replace(text)
	rows := commonRows(t, "vendor_file_that_is_checked")
	_, loaded := kmipkit.ParseVendor(wrong)
	for _, err := range []error{kmipkit.ValidateVendor(wrong), loaded} {
		var refused *kmipkit.Error
		if !errors.As(err, &refused) || refused.Kind != kmipkit.StatusInvalidArgument || len(refused.Problems) != len(rows) {
			t.Fatalf("not refused for %d things: %v", len(rows), err)
		}
		expect(t, 0 < refused.Problems[0].Line && refused.Problems[0].Line < refused.Problems[1].Line, fmt.Sprint(err))
		for n, problem := range refused.Problems {
			expect(t, problem.Column > 0 && problem.Key == rows[n][0] && strings.Contains(problem.Message, rows[n][1]), fmt.Sprint(problem))
		}
	}
	_, err := kmipkit.Decode(kmipkit.EncodingJSON, nil)
	var other *kmipkit.Error
	expect(t, errors.As(err, &other) && other.Problems == nil, fmt.Sprint(err))
}

func TestCommonSettingsAsANaming(t *testing.T) {
	names := kmipkit.Settings{
		TagNames:         kmipkit.TagNamesHexadecimal,
		EnumerationNames: kmipkit.EnumerationNamesHexadecimal,
		MaskNames:        kmipkit.MaskNamesNumber,
		ExtensionNames:   kmipkit.ExtensionNamesByName,
		JSONNumbers:      kmipkit.JSONNumbersHexadecimal,
		JSONDateTimes:    kmipkit.JSONDateTimesHexadecimal,
		StructureTypes:   kmipkit.StructureTypesWritten,
		XMLNamespace:     kmipkit.XMLNamespaceWritten,
		TextReading:      kmipkit.TextReadingStrict,
	}.Naming("Cosmian KMS")
	plain := kmipkit.Settings{}.Naming()
	for _, row := range commonRows(t, "settings_as_a_naming") {
		item := must(kmipkit.Decode(kmipkit.EncodingTTLV, commonHex(row[0])))
		json := must(kmipkit.EncodeNaming(item, kmipkit.EncodingJSON, names))
		expect(t, bytes.Equal(json, commonHex(row[1])), string(json))
		xml := must(kmipkit.EncodeNaming(item, kmipkit.EncodingXML, names))
		expect(t, bytes.Equal(xml, commonHex(row[2])), string(xml))
		same := must(kmipkit.EncodeNaming(item, kmipkit.EncodingJSON, plain))
		expect(t, bytes.Equal(same, must(kmipkit.Encode(item, kmipkit.EncodingJSON))), string(same))
	}
	username := []byte(`{"tag":"username","type":"TextString","value":"x"}`)
	_, err := kmipkit.DecodeNaming(kmipkit.EncodingJSON, username, names)
	expect(t, kindOf(err) == kmipkit.StatusInvalidArgument, fmt.Sprint(err))
	expect(t, must(kmipkit.DecodeNaming(kmipkit.EncodingJSON, username, plain)).Text == "x", "read")
}

func TestCommonProfileThatIsRefused(t *testing.T) {
	for _, row := range commonRows(t, "profile_that_is_refused") {
		err := kmipkit.LoadProfileText(string(commonHex(row[0])))
		expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint(err))
		message := err.Error()
		expect(t, strings.Contains(message, row[1]) && !strings.ContainsAny(message, "\n\x1b\u2028"), fmt.Sprintf("%q", message))
	}
}

func TestCommonRequestWithAnEmptyIdentifier(t *testing.T) {
	client, transport := commonInMemory(t)
	batch := client.NewBatch()
	must(batch.Add(kmipkit.NewDestroyRequest(kmipkit.TextID("")), nil))
	must(batch.Add(&kmipkit.DestroyRequest{}, nil))
	must(batch.Send(t.Context()))
	sent := commonIdentifiers(transport.last)
	expect(t, len(sent) == 2 && sent[0] != nil && sent[0].Text == "" && sent[1] == nil, fmt.Sprint(sent))
}

func TestCommonRequestWithAnEmptyText(t *testing.T) {
	client, transport := commonInMemory(t)
	for _, value := range []string{kmipkit.EmptyText, ""} {
		call := &kmipkit.CallOptions{ClientCorrelationValue: value}
		err := client.SendWith(t.Context(), kmipkit.NewDestroyRequest(kmipkit.TextID("a-key")), nil, call)
		expect(t, kindOf(err) == kmipkit.StatusServer, fmt.Sprint(err))
		header := must(kmipkit.Decode(kmipkit.EncodingTTLV, transport.last)).Child(kmipkit.TagRequestHeader)
		found := header.Child(kmipkit.TagClientCorrelationValue)
		expect(t, (found != nil) == (value != "") && (found == nil || found.Text == ""), fmt.Sprint(found))
	}
}

// A zero is one not given here.
func TestCommonRequestWithLimitsOfZero(t *testing.T) {
	client, transport := commonInMemory(t)
	call := &kmipkit.CallOptions{HeaderFields: &kmipkit.HeaderFields{MaximumResponseSize: 0}, ExchangeTimeout: 0}
	err := client.SendWith(t.Context(), kmipkit.NewDestroyRequest(kmipkit.TextID("a-key")), nil, call)
	expect(t, kindOf(err) == kmipkit.StatusServer, fmt.Sprint(err))
	header := must(kmipkit.Decode(kmipkit.EncodingTTLV, transport.last)).Child(kmipkit.TagRequestHeader)
	expect(t, header.Child(kmipkit.TagMaximumResponseSize) == nil, "a zero is not sent")
}

func TestCommonRequestOfReProvision(t *testing.T) {
	client, transport := commonInMemory(t)
	certificate := kmipkit.Certificate{CertificateType: kmipkit.CertificateTypeX509, CertificateValue: []byte("der")}
	_, err := client.ReProvision(t.Context(), (&kmipkit.ReProvisionRequest{}).WithCertificate(certificate))
	expect(t, kindOf(err) == kmipkit.StatusServer, fmt.Sprint(err))
	sent := must(kmipkit.Decode(kmipkit.EncodingTTLV, transport.last))
	expect(t, sent.Find(kmipkit.TagOperation).Number == int64(kmipkit.OperationReProvision), "the operation")
	expect(t, bytes.Equal(sent.Find(kmipkit.TagCertificate).Find(kmipkit.TagCertificateValue).Bytes, []byte("der")), "the certificate")
}

func TestCommonHelpersTakeAReference(t *testing.T) {
	wrappingKey := must(hex.DecodeString(commonRows(t, "helpers_take_a_reference")[0][0]))
	key := kmipkit.ReferenceID("k1")
	envelope := must(kmipkit.NewEnvelope(key))
	defer envelope.Close()
	expect(t, envelope.Key() == key, "the key of the envelope")
	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeSuperseded}
	for _, helper := range []func(*kmipkit.Client) error{
		func(client *kmipkit.Client) error { _, err := client.Retire(t.Context(), key, reason); return err },
		func(client *kmipkit.Client) error {
			_, err := kmipkit.BYOKWrap(client, key, kmipkit.CloudAWS, wrappingKey, "")
			return err
		},
		func(client *kmipkit.Client) error { _, err := kmipkit.ReadJWSKey(client, key, ""); return err },
		func(client *kmipkit.Client) error { _, err := envelope.Seal(client, []byte{1}, []byte{2}); return err },
	} {
		transport := &firstTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
		client := must(kmipkit.ClientOver(transport, kmipkit.Version30))
		err := helper(client)
		client.Close()
		expect(t, kindOf(err) == kmipkit.StatusServer, fmt.Sprint(err))
		named := must(kmipkit.Decode(kmipkit.EncodingTTLV, transport.first)).Find(kmipkit.TagUniqueIdentifier)
		expect(t, named.Type == kmipkit.ItemTypeReference && named.Text == "k1", fmt.Sprint(named))
	}
}

// firstTransport keeps the first message it is given.
type firstTransport struct {
	loopBack
	first []byte
}

func (f *firstTransport) Exchange(request []byte) ([]byte, error) {
	if f.first == nil {
		f.first = append([]byte(nil), request...)
	}
	return f.loopBack.Exchange(request)
}

func TestCommonAttributeReferenceOfATag(t *testing.T) {
	encoded := must(hex.DecodeString(commonRows(t, "attribute_reference_of_a_tag")[0][0]))
	written := must(kmipkit.Encode(kmipkit.NewAttributeReference(kmipkit.TagState), kmipkit.EncodingTTLV))
	expect(t, bytes.Equal(written, encoded), hex.EncodeToString(written))
	tier := kmipkit.NewAttributeReference(kmipkit.VendorAttributeName{VendorIdentification: "example", AttributeName: "tier"})
	encoded = must(hex.DecodeString(commonRows(t, "attribute_reference_of_a_tag")[1][0]))
	expect(t, bytes.Equal(must(kmipkit.Encode(tier, kmipkit.EncodingTTLV)), encoded), "that of a vendor attribute")
}

func TestCommonLinkToAName(t *testing.T) {
	const link = kmipkit.LinkTypeReplacementObjectLink
	named := must(kmipkit.LinkAttributeTo(link, kmipkit.NameID("new-key"), kmipkit.Version30))
	encoded := must(hex.DecodeString(commonRows(t, "link_to_a_name")[0][0]))
	expect(t, bytes.Equal(must(kmipkit.Encode(named, kmipkit.EncodingTTLV)), encoded), "its bytes")
	to, ok := named.LinkedID()
	expect(t, ok && to == kmipkit.NameID("new-key"), fmt.Sprint(to))
	to, ok = must(kmipkit.LinkAttribute(link, "new-key", kmipkit.Version21)).LinkedID()
	expect(t, ok && to == kmipkit.TextID("new-key"), fmt.Sprint(to))
	_, ok = kmipkit.Name("new-key").LinkedID()
	expect(t, !ok, "a name is no link")
	_, err := kmipkit.LinkAttributeTo(link, kmipkit.NameID("new-key"), kmipkit.Version21)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint(err))
}

func TestCommonObjectTypeOfAnItem(t *testing.T) {
	expect(t, kmipkit.Structure(kmipkit.TagSymmetricKey).ObjectType() == kmipkit.ObjectTypeSymmetricKey, "a key")
	expect(t, kmipkit.Text(kmipkit.TagName, "a-key").ObjectType() == 0, "a name")
}

func TestCommonHeaderFieldsOverOthers(t *testing.T) {
	first := kmipkit.HeaderFields{MaximumResponseSize: 4096, TimeStamp: kmipkit.TimeStampNow}
	capable := true
	others := kmipkit.HeaderFields{MaximumResponseSize: 512, AttestationCapable: &capable,
		AttestationTypes:       []kmipkit.AttestationType{kmipkit.AttestationTypeTPMQuote},
		ServerCorrelationValue: "srv-1", TimeStamp: kmipkit.TimeStampAt, TimeStampAt: time.Unix(7, 0)}
	both := others
	both.MaximumResponseSize, both.TimeStamp, both.TimeStampAt = 4096, kmipkit.TimeStampNow, time.Time{}
	expect(t, reflect.DeepEqual(first.Or(others), both), fmt.Sprintf("%+v", first.Or(others)))
	expect(t, reflect.DeepEqual(kmipkit.HeaderFields{}.Or(first), first), "over nothing")
}

func TestCommonRequestWithAZeroInAText(t *testing.T) {
	const text = "a\x00b"
	client, transport := commonInMemory(t)
	_, identifier := client.Destroy(t.Context(), kmipkit.NewDestroyRequest(kmipkit.TextID(text)))
	option := client.SendWith(t.Context(), kmipkit.NewDestroyRequest(kmipkit.TextID("a-key")), nil,
		&kmipkit.CallOptions{ClientCorrelationValue: text})
	_, link := kmipkit.LinkAttribute(kmipkit.LinkTypeReplacementObjectLink, text, kmipkit.Version21)
	for _, err := range []error{identifier, option, link} {
		expect(t, kindOf(err) == kmipkit.StatusInvalidArgument, fmt.Sprint(err))
	}
	expect(t, transport.exchanges == 0, "it was sent")
}

func TestCommonSecretsAreNotShown(t *testing.T) {
	secret, password := []byte("hunter2"), kmipkit.SecretText("hunter2")
	options := &kmipkit.Options{Host: "localhost", Username: "ana", Password: "hunter2", Version: kmipkit.Version21}
	credential := kmipkit.CredentialUsernameAndPassword{Username: "ana", Password: &password}
	request := kmipkit.NewRegisterRequest(kmipkit.SecretData{SecretDataType: kmipkit.SecretDataTypePassword,
		KeyBlock: kmipkit.KeyBlock{KeyFormatType: kmipkit.KeyFormatTypeOpaque, KeyMaterial: secret}})
	client, _ := commonInMemory(t)
	if err := client.AddCredential(must(credential.ToItem())); err != nil {
		t.Fatal(err)
	}
	texts := []string{must(client.PreviewRequest(request, nil))}
	for _, value := range []any{options, credential, request, must(credential.ToItem())} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			texts = append(texts, fmt.Sprintf(format, value))
		}
	}
	for _, text := range texts {
		for _, shown := range []string{"hunter2", hex.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret)[:9], fmt.Sprint(secret)} {
			expect(t, !strings.Contains(strings.ToLower(text), strings.ToLower(shown)), shown+" in "+text)
		}
	}
}

// commonReadyToUse is what a line asks for: its parameters, or the value of its
// algorithm.
func commonReadyToUse(row []string) (string, error) {
	yes := func(at int) bool { return row[at] == "true" }
	number := func(at int) int32 { return int32(commonNumber(row[at])) }
	hash := func(at int) kmipkit.HashingAlgorithm { return kmipkit.HashingAlgorithm(commonNumber(row[at])) }
	algorithm := func(at int) kmipkit.CryptographicAlgorithm {
		return kmipkit.CryptographicAlgorithm(commonNumber(row[at]))
	}
	var made kmipkit.CryptographicParameters
	var found kmipkit.CryptographicAlgorithm
	var err error
	switch row[0] {
	case "aes_gcm":
		made = kmipkit.AESGCMParameters(yes(1))
	case "aes_ccm":
		made, err = kmipkit.AESCCMParameters(uint64(commonNumber(row[1])), number(2), number(3), yes(4))
	case "aes_cbc_pkcs5":
		made = kmipkit.AESCBCPKCS5Parameters(yes(1))
	case "aes_ctr":
		var start *int32
		if row[2] != "-" {
			start = ptr(number(2))
		}
		made, err = kmipkit.AESCTRParameters(number(1), start, yes(3))
	case "aes_key_wrap":
		made = kmipkit.AESKeyWrapParameters(yes(1))
	case "chacha20_poly1305":
		made = kmipkit.ChaCha20Poly1305Parameters(yes(1))
	case "rsa_oaep":
		made, err = kmipkit.RSAOAEPParameters(hash(1), hash(2), commonHex(row[3]))
	case "rsa_pss":
		made, err = kmipkit.RSAPSSParameters(hash(1), number(2))
	case "rsa_pkcs1_v15":
		made, err = kmipkit.RSAPKCS1v15Parameters(hash(1))
	case "ecdsa":
		made, err = kmipkit.ECDSAParameters(hash(1))
	case "hmac":
		made, err = kmipkit.HMACParameters(hash(1))
	case "cmac":
		made, err = kmipkit.CMACParameters(algorithm(1))
	case "ml_dsa":
		made, err = kmipkit.MLDSAParameters(algorithm(1), commonHex(row[2]), yes(3))
	case "hash_ml_dsa":
		made, err = kmipkit.HashMLDSAParameters(algorithm(1), commonHex(row[2]), yes(3))
	case "slh_dsa":
		made, err = kmipkit.SLHDSAParameters(algorithm(1), commonHex(row[2]), yes(3))
	case "ml_kem_algorithm":
		found, err = kmipkit.MLKEMAlgorithm(number(1))
	case "ml_dsa_algorithm":
		found, err = kmipkit.MLDSAAlgorithm(number(1), yes(2))
	case "slh_dsa_algorithm":
		found, err = kmipkit.SLHDSAAlgorithm(number(1), yes(2), yes(3), yes(4))
	default:
		panic(row[0])
	}
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(row[0], "_algorithm") {
		return strconv.FormatUint(uint64(found), 10), nil
	}
	return fmt.Sprintf("%x", must(kmipkit.Encode(must(made.ToItem()), kmipkit.EncodingTTLV))), nil
}

func TestCommonParametersReadyToUse(t *testing.T) {
	for _, row := range commonRows(t, "parameters_ready_to_use") {
		expected := row[len(row)-1]
		said, err := commonReadyToUse(row[:len(row)-1])
		if expected == "refused" {
			expect(t, errors.Is(err, kmipkit.StatusInvalidRequest), fmt.Sprint(row, ": ", err))
			continue
		}
		expect(t, err == nil && said == expected, fmt.Sprint(row, ": ", said, err))
	}
	_, err := kmipkit.HMACParameters(0)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint(err))
}

func TestCommonParametersInARequest(t *testing.T) {
	versions := map[string]kmipkit.Version{"2.0": kmipkit.Version20, "2.1": kmipkit.Version21, "3.0": kmipkit.Version30}
	for _, row := range commonRows(t, "parameters_in_a_request") {
		transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
		client := must(kmipkit.ClientOver(transport, versions[row[0]]))
		key := kmipkit.TextID("key-1")
		var err error
		if row[1] == "aes_gcm" {
			_, err = client.Encrypt(context.Background(), kmipkit.NewEncryptRequest(key, []byte("hello"),
				kmipkit.WithParameters(kmipkit.AESGCMParameters(true))))
		} else {
			var said []byte
			if row[1] == "ml_dsa" {
				said = []byte("payments")
			}
			mlDSA := must(kmipkit.MLDSAParameters(kmipkit.CryptographicAlgorithmMLDSA65, said, false))
			_, err = client.Sign(context.Background(), kmipkit.NewSignRequest(key, []byte("hello"), kmipkit.WithParameters(mlDSA)))
		}
		client.Close()
		if row[2] == "refused" {
			expect(t, errors.Is(err, kmipkit.StatusInvalidRequest) && transport.exchanges == 0, fmt.Sprint(row, ": ", err))
			continue
		}
		expect(t, transport.exchanges == 1 && bytes.Contains(transport.last, commonHex(row[2])), fmt.Sprint(row, ": ", err))
	}
}

// commonMakeTheKey asks for the key of a line of keys_made_for_one_thing, to be
// active.
func commonMakeTheKey(client *kmipkit.Client, kind string, args []string) (err error) {
	ctx, active := context.Background(), kmipkit.WithActive()
	number := func(at int) int32 { return int32(commonNumber(args[at])) }
	switch kind {
	case "aes_key":
		_, err = client.CreateAESKey(ctx, number(0), kmipkit.KeyPurpose(number(1)), active)
	case "symmetric_key":
		_, err = client.CreateSymmetricKey(ctx, kmipkit.CryptographicAlgorithm(number(0)), number(1), kmipkit.KeyPurpose(number(2)), active)
	case "algorithm":
		var request *kmipkit.CreateKeyPairRequest
		request, err = kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithm(number(0)), number(1), kmipkit.KeyPurpose(number(2)), active)
		if err == nil {
			_, err = client.CreateKeyPair(ctx, request)
		}
	case "hmac_key":
		_, err = client.CreateHMACKey(ctx, kmipkit.HashingAlgorithm(number(0)), number(1), active)
	case "rsa":
		_, err = client.CreateRSAKeyPair(ctx, number(0), kmipkit.KeyPurpose(number(1)), active)
	case "ec":
		_, err = client.CreateECKeyPair(ctx, kmipkit.RecommendedCurve(number(0)), kmipkit.KeyPurpose(number(1)), active)
	case "algorithm_of":
		_, err = client.CreateKeyPairOf(ctx, kmipkit.CryptographicAlgorithm(number(0)), active)
	default:
		block := kmipkit.KeyBlock{KeyFormatType: kmipkit.KeyFormatTypeRaw, KeyMaterial: make([]byte, 16),
			CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES, CryptographicLength: ptr(int32(128))}
		_, err = client.Register(ctx, kmipkit.NewRegisterRequest(kmipkit.SymmetricKey{KeyBlock: block}, active))
	}
	return err
}

func TestCommonKeysMadeForOneThing(t *testing.T) {
	versions := map[string]kmipkit.Version{"2.0": kmipkit.Version20, "2.1": kmipkit.Version21, "3.0": kmipkit.Version30}
	for _, row := range commonRows(t, "keys_made_for_one_thing") {
		transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
		client := must(kmipkit.ClientOver(transport, versions[row[0]]))
		expected := row[len(row)-1]
		err := commonMakeTheKey(client, row[1], row[2:len(row)-1])
		client.Close()
		if expected == "refused" {
			expect(t, errors.Is(err, kmipkit.StatusInvalidRequest) && transport.exchanges == 0, fmt.Sprint(row, ": ", err))
			continue
		}
		if transport.exchanges != 1 {
			t.Fatal(row, err)
		}
		message := must(kmipkit.Decode(kmipkit.EncodingTTLV, transport.last))
		payload := message.Child(kmipkit.TagBatchItem).Child(kmipkit.TagRequestPayload)
		// Its date, which has to be of one hour ago, is a 0 in the line.
		// The clock of Go may be a tick behind that of the library: a second less.
		before, after, _ := strings.Cut(fmt.Sprintf("%x", must(kmipkit.Encode(payload, kmipkit.EncodingTTLV))), "4200010900000008")
		ago := time.Now().Unix() - must(strconv.ParseInt(after[:16], 16, 64))
		expect(t, ago >= 3599 && ago < 3660, fmt.Sprint(row, ": ", ago, " seconds ago"))
		expect(t, before+"4200010900000008"+strings.Repeat("0", 16)+after[16:] == expected, fmt.Sprint(row))
	}
}

func commonRegisterTheLine(client *kmipkit.Client, row []string) (err error) {
	ctx, usage, data := context.Background(), kmipkit.CryptographicUsageMask(commonNumber(row[2])), commonHex(row[4])
	switch row[0] {
	case "symmetric_key":
		_, err = client.RegisterSymmetricKey(ctx, kmipkit.CryptographicAlgorithm(commonNumber(row[1])), data, usage)
	case "private_key":
		_, err = client.RegisterPrivateKey(ctx, data, usage, string(commonHex(row[3])))
	case "public_key":
		_, err = client.RegisterPublicKey(ctx, data, usage)
	default:
		_, err = client.RegisterCertificate(ctx, data, usage)
	}
	return err
}

func TestCommonKeysAndCertificatesRegistered(t *testing.T) {
	refusals := map[string]kmipkit.Status{"unreadable": kmipkit.StatusConfiguration, "refused": kmipkit.StatusInvalidRequest}
	for _, row := range commonRows(t, "keys_and_certificates_registered") {
		client, transport := commonInMemory(t)
		err := commonRegisterTheLine(client, row)
		expect(t, err != nil && !strings.Contains(err.Error(), "another"), fmt.Sprint(row, ": ", err))
		if status, refused := refusals[row[5]]; refused {
			expect(t, errors.Is(err, status) && transport.exchanges == 0, fmt.Sprint(row, ": ", err))
			continue
		}
		if transport.exchanges != 1 {
			t.Fatal(row, err)
		}
		message := must(kmipkit.Decode(kmipkit.EncodingTTLV, transport.last))
		payload := message.Child(kmipkit.TagBatchItem).Child(kmipkit.TagRequestPayload)
		expect(t, fmt.Sprintf("%x", must(kmipkit.Encode(payload, kmipkit.EncodingTTLV))) == row[5], fmt.Sprint(row))
	}
}

func TestCommonObjectsAsFiles(t *testing.T) {
	for _, row := range commonRows(t, "objects_as_files") {
		object := must(kmipkit.Decode(kmipkit.EncodingTTLV, commonHex(row[0])))
		der, noDER := kmipkit.ObjectDER(object)
		pem, noPEM := kmipkit.ObjectPEM(object)
		if row[1] == "unreadable" {
			expect(t, errors.Is(noDER, kmipkit.StatusConfiguration) && errors.Is(noPEM, kmipkit.StatusConfiguration), fmt.Sprint(row))
			expect(t, strings.Contains(fmt.Sprint(noDER), row[2]) && strings.Contains(fmt.Sprint(noPEM), row[2]), fmt.Sprint(row, ": ", noDER))
			continue
		}
		commonCheck(t, noDER)
		commonCheck(t, noPEM)
		expect(t, bytes.Equal(der, commonHex(row[1])) && bytes.Equal(pem, commonHex(row[2])), fmt.Sprint(row))
	}
}

func TestCommonUsageAndDateSaidAgain(t *testing.T) {
	client, transport := commonInMemory(t)
	ctx := context.Background()
	date := func(seconds int64) kmipkit.AttributeOption {
		return kmipkit.WithAttribute(kmipkit.DateTime(kmipkit.TagActivationDate, time.Unix(seconds, 0)))
	}
	// said is what a list of the message that left has of a tag.
	said := func(list, tag kmipkit.Tag) string {
		message := must(kmipkit.Decode(kmipkit.EncodingTTLV, transport.last))
		found := message.Child(kmipkit.TagBatchItem).Child(kmipkit.TagRequestPayload).Child(list).Children(tag)
		values := []string{}
		for _, item := range found {
			written := must(kmipkit.Encode(item, kmipkit.EncodingTTLV))
			values = append(values, fmt.Sprintf("%x", written[8:]))
		}
		return strings.Join(values, " ")
	}
	const mask, activation = kmipkit.TagCryptographicUsageMask, kmipkit.TagActivationDate
	client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithActive(),
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt), date(1000))
	expect(t, said(kmipkit.TagAttributes, mask) == "0000000400000000", said(kmipkit.TagAttributes, mask))
	expect(t, said(kmipkit.TagAttributes, activation) == "00000000000003e8", said(kmipkit.TagAttributes, activation))
	client.CreateRSAKeyPair(ctx, 3072, kmipkit.KeyPurposeSign, kmipkit.WithKeyPairUsage(
		kmipkit.CryptographicUsageMaskSign|kmipkit.CryptographicUsageMaskCertificateSign, kmipkit.CryptographicUsageMaskVerify))
	expect(t, said(kmipkit.TagPrivateKeyAttributes, mask) == "0000100100000000", said(kmipkit.TagPrivateKeyAttributes, mask))
	expect(t, said(kmipkit.TagPublicKeyAttributes, mask) == "0000000200000000", said(kmipkit.TagPublicKeyAttributes, mask))
	client.Locate(ctx, kmipkit.NewLocateRequest(date(1000), date(2000)))
	expect(t, said(kmipkit.TagAttributes, activation) == "00000000000003e8 00000000000007d0", said(kmipkit.TagAttributes, activation))
	batch := client.NewBatch()
	both := kmipkit.Mask(mask, kmipkit.CryptographicUsageMaskSign|kmipkit.CryptographicUsageMaskVerify)
	must(batch.Add(must(kmipkit.NewRSAKeyPairRequest(3072, kmipkit.KeyPurposeSign, kmipkit.WithAttribute(both))), nil))
	batch.Send(ctx)
	expect(t, said(kmipkit.TagCommonAttributes, mask) == "0000000300000000", said(kmipkit.TagCommonAttributes, mask))
	payload := must(kmipkit.Decode(kmipkit.EncodingTTLV, transport.last)).Child(kmipkit.TagBatchItem).Child(kmipkit.TagRequestPayload)
	expect(t, payload.Child(kmipkit.TagPrivateKeyAttributes) == nil && payload.Child(kmipkit.TagPublicKeyAttributes) == nil,
		"a key of the pair has a list of its own")
}

// Functions of the program.

func TestCommonHookThatThrows(t *testing.T) {
	client, transport := commonInMemory(t)
	if err := client.SetRequestHook(func(*kmipkit.Item) kmipkit.Verdict { panic("the hook panics") }); err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() { recover() }()
		_, err := client.Destroy(t.Context(), kmipkit.NewDestroyRequest(kmipkit.TextID("a-key")))
		expect(t, err != nil, "it was sent")
	}()
	expect(t, transport.exchanges == 0, "nothing was sent")
}

func TestCommonTraceThatThrows(t *testing.T) {
	client, transport := commonInMemory(t)
	if err := client.SetTrace(func(kmipkit.Event) { panic("the trace panics") }); err != nil {
		t.Fatal(err)
	}
	must(client.DiscoverVersions(t.Context(), &kmipkit.DiscoverVersionsRequest{}))
	expect(t, transport.exchanges == 1, "sent once")
}

type goneTransport struct{}

func (goneTransport) Exchange([]byte) ([]byte, error) { return nil, errors.New("the tunnel is gone") }

func TestCommonTransportThatThrows(t *testing.T) {
	client := must(kmipkit.ClientOver(goneTransport{}, kmipkit.Version21))
	defer client.Close()
	_, err := client.Destroy(t.Context(), kmipkit.NewDestroyRequest(kmipkit.TextID("a-key")))
	expect(t, kindOf(err) == kmipkit.StatusConnection && strings.Contains(err.Error(), "the tunnel is gone"), fmt.Sprint(err))
}

func TestCommonAnswersOfAHandler(t *testing.T) {
	for _, row := range commonRows(t, "answers_of_a_handler") {
		word, name := row[0], "Example"
		calls := 0
		// asked refuses, or gives the answer an extension with a tag of KMIP.
		asked := func(info *kmipkit.ResponseInfo) *kmipkit.Refusal {
			calls++
			if word == "refuses" || word == "once" && calls > 1 {
				return &kmipkit.Refusal{Reason: kmipkit.ResultReasonPermissionDenied, Message: "not now"}
			}
			if word == "kmip-tag" {
				info.Extensions = []*kmipkit.Item{kmipkit.Text(kmipkit.TagApplicationNamespace, "ns")}
			}
			return nil
		}
		handler := &kmipkit.Handler{
			OnPut: func(*kmipkit.PutRequest) *kmipkit.Refusal { calls++; return nil },
			OnQuery: func(_ *kmipkit.QueryRequest, _ kmipkit.Version, answer *kmipkit.QueryResponse) *kmipkit.Refusal {
				switch word {
				case "other":
					answer.VendorIdentification = &name
				case "namespaces":
					answer.ApplicationNamespaces = []string{"ns"}
				case "defaults":
					answer.DefaultsInformation = kmipkit.Structure(kmipkit.TagDefaultsInformation)
				case "masks":
					answer.ProtectionStorageMasks = []kmipkit.ProtectionStorageMask{1}
				case "credentials":
					answer.CredentialInformation = kmipkit.Structure(kmipkit.TagCredentialInformation,
						kmipkit.Enumeration(kmipkit.TagCredentialType, uint32(1)))
				}
				return asked(&answer.ResponseInfo)
			},
			OnDiscoverVersions: func(_ *kmipkit.DiscoverVersionsRequest, _ kmipkit.Version, answer *kmipkit.DiscoverVersionsResponse) *kmipkit.Refusal {
				switch word {
				case "other":
					answer.ProtocolVersions = answer.ProtocolVersions[1:2]
				case "stranger":
					answer.ProtocolVersions = []*kmipkit.Item{kmipkit.Structure(kmipkit.TagProtocolVersion,
						kmipkit.Integer(kmipkit.TagProtocolVersionMajor, 3), kmipkit.Integer(kmipkit.TagProtocolVersionMinor, 0))}
				}
				return asked(&answer.ResponseInfo)
			},
			OnSetEndpointRole: func(_ *kmipkit.SetEndpointRoleRequest, _ kmipkit.Version, answer *kmipkit.SetEndpointRoleResponse) *kmipkit.Refusal {
				switch word {
				case "other":
					answer.EndpointRole = kmipkit.EndpointRoleServer
				case "unknown":
					answer.EndpointRole = 0x80000001
				}
				return asked(&answer.ResponseInfo)
			},
		}
		options := &kmipkit.RespondOptions{TimeStamp: time.Unix(1_700_000_000, 0)}
		answer, role, err := kmipkit.RespondWith(handler, commonHex(row[1]), options)
		expect(t, err == nil && bytes.Equal(answer, commonHex(row[2])), fmt.Sprintf("%s: %x", word, answer))
		expected := map[string]kmipkit.EndpointRole{"client": kmipkit.EndpointRoleClient, "server": kmipkit.EndpointRoleServer}
		expect(t, role == expected[row[3]], fmt.Sprint(word, role))
		expect(t, fmt.Sprint(calls) == row[4], fmt.Sprint(word, calls))
	}
}

func TestCommonRespondToSoManyItems(t *testing.T) {
	for _, row := range commonRows(t, "respond_to_so_many_items") {
		request := must(hex.DecodeString(row[0]))
		for _, most := range []int{2, 0} {
			answer, _, err := kmipkit.RespondWith(&kmipkit.Handler{}, request, &kmipkit.RespondOptions{MaxMessageItems: most})
			text := must(kmipkit.Decode(kmipkit.EncodingTTLV, answer)).String()
			expect(t, err == nil && strings.Contains(text, "item limit") == (most == 2), text)
			expect(t, strings.Contains(text, "OperationFailed") == (most == 2), text)
		}
	}
}

// Without a delay: a longest wait of zero is one not given here.
func TestCommonRetryWithoutAWait(t *testing.T) {
	retries, started := 0, time.Now()
	for _, retry := range []kmipkit.Retry{{Attempts: 3}, {Backoff: 2, MaxDelay: 30 * time.Second}} {
		client, err := kmipkit.Connect(&kmipkit.Options{Host: "127.0.0.1", Port: 1,
			ConnectRetry: &retry, Trace: func(event kmipkit.Event) {
				if event.Kind == kmipkit.EventRetrying {
					retries++
				}
			}})
		if err == nil {
			client.Close()
		}
		expect(t, kindOf(err) == kmipkit.StatusConnection && retries == 3, fmt.Sprint(retries, err))
	}
	expect(t, time.Since(started) < 30*time.Second, "no wait")
}

func TestCommonTlsSuiteThatOpensslDoesNotHave(t *testing.T) {
	const good = "TLS_AES_256_GCM_SHA384"
	err := (&kmipkit.Options{CipherSuites: good + ":TLS_AES_256_GCM_SHA348"}).CheckTLS()
	var refused *kmipkit.Error
	expect(t, errors.As(err, &refused) && refused.Kind == kmipkit.StatusConfiguration &&
		refused.Values != nil && refused.Values.Setting == "cipher_suites" &&
		strings.Contains(err.Error(), "TLS_AES_256_GCM_SHA348"), fmt.Sprint(err))
	expect(t, (&kmipkit.Options{CipherSuites: good}).CheckTLS() == nil, "the good one")
}

func TestCommonNobodyListens(t *testing.T) {
	client, err := kmipkit.Connect(&kmipkit.Options{Host: "127.0.0.1", Port: 1})
	if err == nil {
		client.Close()
	}
	var failed *kmipkit.Error
	expect(t, errors.As(err, &failed) && failed.Kind == kmipkit.StatusConnection && failed.NothingWasSent, fmt.Sprint(err))
}

// jsonTransport carries JSON.
type jsonTransport struct{ cannedTransport }

func (*jsonTransport) Encoding() kmipkit.Encoding { return kmipkit.EncodingJSON }

func TestCommonUnreadAnswerSaysItsEncoding(t *testing.T) {
	client := must(kmipkit.ClientOver(&jsonTransport{cannedTransport{answer: []byte("{}")}}, kmipkit.Version21))
	defer client.Close()
	for _, kept := range []int{0, 1} {
		var failed *kmipkit.Error
		err := client.SendWith(t.Context(), &kmipkit.DiscoverVersionsRequest{}, nil, &kmipkit.CallOptions{KeepUnreadAnswer: kept})
		if !errors.As(err, &failed) || failed.Kind != kmipkit.StatusInvalidResponse {
			t.Fatal(err)
		}
		encoding, unread := failed.UnreadEncoding()
		expect(t, unread && encoding == kmipkit.EncodingJSON && (failed.UnreadAnswer() != nil) == (kept > 0), fmt.Sprint(encoding))
	}
	// -1 keeps nothing: a 0 says nothing.
	for _, kept := range []int{1, -1} {
		expect(t, client.SetSettings(kmipkit.Settings{KeepUnreadAnswer: kept}) == nil, "they are taken")
		settings := must(client.Settings())
		expect(t, settings.KeepUnreadAnswer == kept && client.SetSettings(settings) == nil, fmt.Sprint(settings))
	}
	_, err := kmipkit.Connect(&kmipkit.Options{Host: "127.0.0.1", Port: 1})
	var failed *kmipkit.Error
	expect(t, errors.As(err, &failed), fmt.Sprint(err))
	_, unread := failed.UnreadEncoding()
	expect(t, !unread, "nobody answered")
}

// renewedTransport says that it is another connection each time it is asked.
type renewedTransport struct {
	loopBack
	of []kmipkit.TLSDetails
}

func (r *renewedTransport) TLSDetails() (kmipkit.TLSDetails, bool) {
	now := r.of[0]
	r.of = r.of[1:]
	return now, true
}

func TestCommonTlsDetailsOfOneConnection(t *testing.T) {
	of := []kmipkit.TLSDetails{{Version: "TLSv1.2", CipherSuite: "one", Group: "one"}, {Version: "TLSv1.3", CipherSuite: "two", Group: "two"}}
	client := must(kmipkit.ClientOver(&renewedTransport{of: of}, kmipkit.Version21))
	defer client.Close()
	for _, expected := range of {
		details, known := client.TLSDetails()
		expect(t, known && details == expected, fmt.Sprint(details))
	}
}

func TestCommonRefusalSaysHowItWasSent(t *testing.T) {
	answer := commonHex(commonRows(t, "refusal_says_how_it_was_sent")[0][0])
	client := must(kmipkit.ClientOver(&jsonTransport{cannedTransport{answer: answer}}, kmipkit.Version21))
	defer client.Close()
	err := client.SendWith(t.Context(), kmipkit.NewGetRequest(kmipkit.TextID("nothing")), nil,
		&kmipkit.CallOptions{MaskNames: kmipkit.MaskNamesNumber})
	var refused *kmipkit.Error
	if !errors.As(err, &refused) || refused.Kind != kmipkit.StatusServer || refused.Sent == nil {
		t.Fatalf("not refused by the server: %v", err)
	}
	expect(t, refused.Sent.Encoding != nil && *refused.Sent.Encoding == kmipkit.EncodingJSON, "the encoding")
	refused.Sent.Encoding = nil
	expect(t, *refused.Sent == kmipkit.Sent{Operation: kmipkit.OperationGet,
		Settings: kmipkit.Settings{MaskNames: kmipkit.MaskNamesNumber}}, fmt.Sprintf("%+v", refused.Sent))
	_, err = kmipkit.Connect(&kmipkit.Options{Host: "127.0.0.1", Port: 1})
	expect(t, errors.As(err, &refused) && refused.Sent == nil, fmt.Sprint(err))
}

func TestCommonErrorWithALongIdentifier(t *testing.T) {
	for _, row := range commonRows(t, "error_with_a_long_identifier") {
		whole := strings.Repeat("k", int(commonNumber(row[0])))
		client := must(kmipkit.ClientOver(&cannedTransport{answer: commonHex(row[1])}, kmipkit.Version21))
		defer client.Close()
		err := client.Send(t.Context(), kmipkit.NewDestroyRequest(kmipkit.TextID("key")), nil)
		var failed *kmipkit.Error
		if !errors.As(err, &failed) || failed.Kind != kmipkit.StatusInvalidResponse {
			t.Fatalf("not an invalid response: %v", err)
		}
		expect(t, failed.Values.AnsweredIdentifier == whole, "the identifier as a value: "+failed.Values.AnsweredIdentifier)
		expect(t, strings.Contains(failed.Message, strings.Repeat("k", 128)) &&
			!strings.Contains(failed.Message, strings.Repeat("k", 129)) &&
			strings.Contains(failed.Message, "of 300 characters") == (len(whole) > 128), "message: "+failed.Message)
	}
}

// Batches.

func TestCommonBatchSettingTakenBack(t *testing.T) {
	client, transport := commonInMemory(t)
	batch := client.NewBatch()
	must(batch.Add(kmipkit.NewDestroyRequest(kmipkit.TextID("a-key")), nil))
	batch.ClientCorrelationValue = "first"
	batch.ErrorContinuation = kmipkit.BatchErrorContinuationOptionContinue
	batch.AnyOrder = true
	if err := client.SetRequestHook(func(*kmipkit.Item) kmipkit.Verdict { return kmipkit.Refuse("not now") }); err != nil {
		t.Fatal(err)
	}
	_, err := batch.Send(t.Context())
	expect(t, kindOf(err) == kmipkit.StatusRefused && transport.exchanges == 0, fmt.Sprint(err))
	if err := client.SetRequestHook(nil); err != nil {
		t.Fatal(err)
	}
	batch.ClientCorrelationValue, batch.ErrorContinuation, batch.AnyOrder = "", 0, false
	must(batch.Send(t.Context()))
	header := must(kmipkit.Decode(kmipkit.EncodingTTLV, transport.last)).Child(kmipkit.TagRequestHeader)
	for _, tag := range []kmipkit.Tag{kmipkit.TagClientCorrelationValue, kmipkit.TagBatchErrorContinuationOption, kmipkit.TagBatchOrderOption} {
		expect(t, header.Child(tag) == nil, tag.String())
	}
}

func TestCommonBatchAnswerThatCannotBeRead(t *testing.T) {
	client := must(kmipkit.ClientOver(&integerOperations{loopBack{handler: &kmipkit.Handler{}}}, kmipkit.Version21))
	defer client.Close()
	batch := client.NewBatch()
	query := must(batch.Add(&kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}, nil))
	versions := must(batch.Add(&kmipkit.DiscoverVersionsRequest{}, nil))
	results := must(batch.Send(t.Context()))
	expect(t, kindOf(results.Err(query)) == kmipkit.StatusInvalidResponse, fmt.Sprint(results.Err(query)))
	expect(t, must(results.Payload(query)).Child(kmipkit.TagOperation) != nil, "the payload")
	expect(t, results.Err(versions) == nil, fmt.Sprint(results.Err(versions)))
}

func TestCommonBatchWithTheRequestAsItWasAdded(t *testing.T) {
	client, transport := commonInMemory(t)
	batch := client.NewBatch()
	request := &kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.TextID("first")}
	must(batch.Add(request, nil))
	request.UniqueIdentifier = kmipkit.TextID("second")
	must(batch.Add(request, nil))
	must(batch.Send(t.Context()))
	ids := commonIdentifiers(transport.last)
	expect(t, len(ids) == 2 && ids[0].Text == "first" && ids[1].Text == "second", fmt.Sprint(ids))
}

func TestCommonBatchWithTheReceiptOfAnother(t *testing.T) {
	client, _ := commonInMemory(t)
	one, other := client.NewBatch(), client.NewBatch()
	receipt := must(one.Add(&kmipkit.DiscoverVersionsRequest{}, nil))
	must(other.Add(&kmipkit.DiscoverVersionsRequest{}, nil))
	must(one.Send(t.Context()))
	err := must(other.Send(t.Context())).Err(receipt)
	expect(t, kindOf(err) == kmipkit.StatusInvalidArgument, fmt.Sprint(err))
}

func TestCommonBatchIsSentOnce(t *testing.T) {
	client, transport := commonInMemory(t)
	batch := client.NewBatch()
	receipt := must(batch.Add(&kmipkit.DiscoverVersionsRequest{}, nil))
	must(batch.Send(t.Context()))
	_, err := batch.Send(t.Context())
	expect(t, batch.Extensions(receipt, nil) != nil, "its extensions")
	expect(t, err != nil && transport.exchanges == 1, fmt.Sprint(err))
}

func TestCommonCredentialsInTheirOrder(t *testing.T) {
	serial := "serial-1"
	device := must(kmipkit.CredentialDevice{DeviceSerialNumber: &serial}.ToItem())
	pool := must(kmipkit.NewPool(&kmipkit.Options{Host: "127.0.0.1", Port: 1, Version: kmipkit.Version21,
		Username: "ana", Credentials: []*kmipkit.Item{device}}, 1))
	defer pool.Close()
	text := must(pool.PreviewRequest(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("a-key")}, nil))
	user := strings.Index(text, "UsernameAndPassword")
	expect(t, user >= 0 && user < strings.Index(text, "Device"), text)
}

func TestCommonPoolChecksWithoutAConnection(t *testing.T) {
	pool := must(kmipkit.NewPool(&kmipkit.Options{Host: "127.0.0.1", Port: 1, Version: kmipkit.Version21}, 1))
	defer pool.Close()
	request := &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("a-key")}
	if err := pool.ValidateRequest(request, nil); err != nil {
		t.Fatal(err)
	}
	text := must(pool.PreviewRequest(request, nil))
	expect(t, strings.Contains(text, "a-key") && pool.InUse() == 0 && pool.Idle() == 0, text)
}

func TestCommonBatchThatIsEmpty(t *testing.T) {
	client, transport := commonInMemory(t)
	_, err := client.NewBatch().Send(t.Context())
	expect(t, err != nil && transport.exchanges == 0, fmt.Sprint(err))
}

// Envelope encryption, and what is made with it.

func TestCommonEnvelopeTimeUnderAMillisecond(t *testing.T) {
	client := commonClient(t)
	envelope := newEnvelope(t, commonKey(t, client))
	if err := envelope.ReuseDataKey(200, 900*time.Microsecond); err != nil {
		t.Fatal(err)
	}
	asked := 0
	if err := client.SetRequestHook(func(*kmipkit.Item) kmipkit.Verdict { asked++; return kmipkit.Send() }); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for sealed := 1; ; sealed++ {
		must(envelope.Seal(client, nil, nil))
		if asked < sealed {
			break
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("no data key was used twice")
		}
	}
	if err := client.SetRequestHook(nil); err != nil {
		t.Fatal(err)
	}
}

func TestCommonEnvelopeTimeThatIsNegative(t *testing.T) {
	envelope := newEnvelope(t, "a-key")
	for _, err := range []error{envelope.ReuseDataKey(1, -time.Second), envelope.CacheDataKeys(1, -time.Second)} {
		expect(t, kindOf(err) == kmipkit.StatusInvalidArgument, fmt.Sprint(err))
	}
}

func TestCommonEnvelopeLimits(t *testing.T) {
	limits := map[string]uint64{
		"segment_size":       kmipkit.EnvelopeSegmentSize,
		"min_segment_size":   kmipkit.EnvelopeMinSegmentSize,
		"max_segment_size":   kmipkit.EnvelopeMaxSegmentSize,
		"reuse_bytes":        kmipkit.EnvelopeReuseBytes,
		"max_reuse_messages": kmipkit.EnvelopeMaxReuseMessages,
		"max_reuse_bytes":    kmipkit.EnvelopeMaxReuseBytes,
	}
	rows := commonRows(t, "envelope_limits")
	expect(t, len(rows) == len(limits), "as many")
	for _, row := range rows {
		expect(t, limits[row[0]] == uint64(commonNumber(row[1])), row[0])
	}
	expect(t, newEnvelope(t, "a-key").Key() == kmipkit.TextID("a-key"), "the key")
}

// The attributes of the keys of tapes.

var tapeFormats = map[string]kmipkit.TapeFormat{
	"lto":  kmipkit.TapeFormatLTO,
	"lto4": kmipkit.TapeFormatLTO4,
	"lto5": kmipkit.TapeFormatLTO5,
	"lto6": kmipkit.TapeFormatLTO6,
	"lto7": kmipkit.TapeFormatLTO7,
}

func TestCommonTapeKeyAttributes(t *testing.T) {
	for _, row := range commonRows(t, "tape_key_attributes") {
		format, u, a := tapeFormats[row[0]], commonHex(row[1]), commonHex(row[2])
		barcode := string(commonHex(row[3]))
		name := kmipkit.Structure(kmipkit.TagAlternativeName,
			kmipkit.Text(kmipkit.TagAlternativeNameValue, barcode),
			kmipkit.Enumeration(kmipkit.TagAlternativeNameType, kmipkit.AlternativeNameTypeUninterpretedTextString))
		key := kmipkit.Structure(kmipkit.TagApplicationSpecificInformation,
			kmipkit.Text(kmipkit.TagApplicationNamespace, row[4]), kmipkit.Text(kmipkit.TagApplicationData, row[5]))
		written := func(items ...*kmipkit.Item) (all [][]byte) {
			for _, item := range items {
				all = append(all, must(kmipkit.Encode(item, kmipkit.EncodingTTLV)))
			}
			return all
		}
		same := func(got *kmipkit.Attributes, want ...*kmipkit.Item) bool {
			return slices.EqualFunc(written(got.All(0)...), written(want...), bytes.Equal)
		}
		expect(t, must(kmipkit.TapeKeyIdentifier(format, u, a)) == row[5], row[5])
		expect(t, same(must(kmipkit.TapeAttributesToLocate(format, u, a)), key), "to locate "+row[5])
		expect(t, same(must(kmipkit.TapeAttributesToCreate(format, u, a, barcode)), name, key), "to create "+row[5])
	}
}

func TestCommonTapeKeyRefused(t *testing.T) {
	refused := func(err error, words string) {
		t.Helper()
		var failed *kmipkit.Error
		expect(t, errors.As(err, &failed) && failed.Kind == kmipkit.StatusInvalidArgument &&
			strings.Contains(failed.Message, words), fmt.Sprintf("%v is not %q", err, words))
	}
	for _, row := range commonRows(t, "tape_key_refused") {
		format := tapeFormats[row[0]]
		u := bytes.Repeat([]byte{171}, int(commonNumber(row[1])))
		a := bytes.Repeat([]byte{171}, int(commonNumber(row[2])))
		identifier, first := kmipkit.TapeKeyIdentifier(format, u, a)
		created, second := kmipkit.TapeAttributesToCreate(format, u, a, "XXA012A1")
		located, third := kmipkit.TapeAttributesToLocate(format, u, a)
		if length, err := strconv.Atoi(row[3]); err == nil {
			expect(t, first == nil && second == nil && third == nil, "refused "+row[0])
			expect(t, len(identifier) == length && created.Len() == 2 && located.Len() == 1, "what it gives")
			continue
		}
		for _, err := range []error{first, second, third} {
			refused(err, strings.ReplaceAll(row[3], "_", " "))
		}
	}
	_, err := kmipkit.TapeAttributesToCreate(kmipkit.TapeFormatLTO4, []byte{1}, []byte{1}, "")
	refused(err, "the barcode of the tape is empty")
}

func TestCommonShortcutOfEachOperation(t *testing.T) {
	id := kmipkit.TextID("k")
	for _, row := range commonRows(t, "shortcut_of_each_operation") {
		payload := must(kmipkit.Decode(kmipkit.EncodingTTLV, must(hex.DecodeString(row[1]))))
		request := map[string]func() kmipkit.Request{
			"hash": func() kmipkit.Request {
				return kmipkit.NewHashRequest(payload.Child(kmipkit.TagCryptographicParameters), []byte("abc"))
			},
			"check":       func() kmipkit.Request { return kmipkit.NewCheckRequest(id) },
			"encapsulate": func() kmipkit.Request { return kmipkit.NewEncapsulateRequest(id) },
			"derive_key": func() kmipkit.Request {
				return kmipkit.NewDeriveKeyRequest(kmipkit.ObjectTypeSecretData, id, kmipkit.DerivationMethodHMAC,
					payload.Child(kmipkit.TagDerivationParameters))
			},
			"import": func() kmipkit.Request {
				return kmipkit.NewImportRequest(id, payload.Child(kmipkit.TagCertificate))
			},
			"put": func() kmipkit.Request {
				return kmipkit.NewPutRequest(id, payload.Child(kmipkit.TagCertificate))
			},
			"create_split_key": func() kmipkit.Request {
				return kmipkit.NewCreateSplitKeyRequest(3, 2, kmipkit.SplitKeyMethodXOR)
			},
			"query": func() kmipkit.Request {
				return kmipkit.NewQueryRequest([]kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations})
			},
			"adjust_attribute": func() kmipkit.Request {
				return kmipkit.NewAdjustAttributeRequest(id, kmipkit.TagUsageLimitsCount, kmipkit.AdjustmentTypeIncrement)
			},
			"interop": func() kmipkit.Request {
				return kmipkit.NewInteropRequest(kmipkit.InteropFunctionBegin, "m1")
			},
			"get_usage_allocation": func() kmipkit.Request { return kmipkit.NewGetUsageAllocationRequest(id, 5) },
			"ping":                 func() kmipkit.Request { return kmipkit.NewPingRequest() },
		}[row[0]]()
		transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
		client := must(kmipkit.ClientOver(transport, kmipkit.Version30))
		if err := client.Send(t.Context(), request, kmipkit.NewResponse(request.Op())); err != nil {
			// What is sent is what matters: some have no answer here.
			expect(t, errors.Is(err, kmipkit.ErrServer), fmt.Sprint(row[0], ": ", err))
		}
		client.Close()
		sent := must(kmipkit.Decode(kmipkit.EncodingTTLV, transport.last))
		written := must(kmipkit.Encode(sent.Child(kmipkit.TagBatchItem).Child(kmipkit.TagRequestPayload), kmipkit.EncodingTTLV))
		expect(t, hex.EncodeToString(written) == row[1], fmt.Sprintf("%s: %x", row[0], written))
	}
}
