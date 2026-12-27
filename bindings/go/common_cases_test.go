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
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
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

func TestCommonItemWrittenAndRead(t *testing.T) {
	const tag = kmipkit.TagComment
	for _, row := range commonRows(t, "item_written_and_read") {
		value, text := row[1], ""
		if strings.HasPrefix(row[0], "text") || strings.HasSuffix(row[0], "identifier") || strings.HasSuffix(row[0], "reference") {
			text = string(commonHex(value))
		}
		var made *kmipkit.Item
		switch row[0] {
		case "integer":
			made = kmipkit.Integer(tag, int32(commonNumber(value)))
		case "long":
			made = kmipkit.LongInteger(tag, commonNumber(value))
		case "big":
			made = kmipkit.BigInteger(tag, commonHex(value))
		case "enumeration":
			made = kmipkit.Enumeration(tag, uint32(commonNumber(value)))
		case "boolean":
			made = kmipkit.Boolean(tag, value == "true")
		case "text":
			made = kmipkit.Text(tag, text)
		case "bytes":
			made = kmipkit.Bytes(tag, commonHex(value))
		case "date":
			made = kmipkit.DateTime(tag, time.Unix(commonNumber(value), 0))
		case "interval":
			made = kmipkit.Interval(tag, uint32(commonNumber(value)))
		case "date-micros":
			made = kmipkit.DateTimeExtended(tag, time.UnixMicro(commonNumber(value)))
		case "identifier":
			made = kmipkit.Identifier(tag, text)
		case "reference":
			made = kmipkit.Reference(tag, text)
		case "name-reference":
			made = kmipkit.NameReference(tag, text)
		}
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

func TestCommonItemReadWithinLimits(t *testing.T) {
	for _, row := range commonRows(t, "item_read_within_limits") {
		_, err := kmipkit.DecodeWith(kmipkit.EncodingTTLV, commonHex(row[0]), nil, int(commonNumber(row[1])), int(commonNumber(row[2])))
		said := "read"
		if err != nil {
			said = err.Error()
		}
		expect(t, strings.Contains(said, strings.ReplaceAll(row[3], "_", " ")), fmt.Sprint(row, ": ", said))
	}
}

func TestCommonItemTextThatIsNoText(t *testing.T) {
	_, err := kmipkit.Encode(kmipkit.Text(kmipkit.TagComment, "a\xff"), kmipkit.EncodingTTLV)
	expect(t, err != nil, "an item")
	client, transport := commonInMemory(t)
	_, err = client.Destroy(t.Context(), kmipkit.NewDestroyRequest(kmipkit.TextID("a\xff")))
	expect(t, err != nil && transport.exchanges == 0, "an identifier")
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
			AddVendorAttribute(name, value)
		expect(t, bytes.Equal(encoded(list.At(1)), expected), fmt.Sprint("in the list: ", row))
		expect(t, bytes.Equal(encoded(must(kmipkit.VendorAttributeItem(name, value))), expected), fmt.Sprint("item: ", row))
		read := list.VendorAttribute(name)
		expect(t, read != nil && bytes.HasSuffix(expected, encoded(read)), fmt.Sprint("read: ", row))
		expect(t, list.VendorAttribute(kmipkit.VendorAttributeName{VendorIdentification: "example", AttributeName: "other"}) == nil, "another name")
	}
	client, transport := commonInMemory(t)
	_, err := client.Create(t.Context(), kmipkit.NewSymmetricKeyRequest(kmipkit.CryptographicAlgorithmAES, 256, kmipkit.WithVendorAttribute(name, 365)))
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
		batch := kmipkit.NewBatch()
		batch.Add(destroy, nil)
		if err := batch.MessageExtensions(batch.Add(destroy, nil), extensions); err != nil {
			t.Fatal(err)
		}
		// The answer has one item: only what was sent matters.
		_, _ = client.SendBatch(t.Context(), batch)
		expect(t, len(transport.sent) == 2, fmt.Sprint(len(transport.sent)))
		for _, message := range transport.sent {
			expect(t, bytes.HasSuffix(message, written["request"]) && bytes.Count(message, written["request"]) == 1,
				fmt.Sprintf("%x", message))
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
	_, err := kmipkit.ParseVendor(strings.ReplaceAll(text, "Rack Position", "Rack Place"))
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument) && strings.Contains(err.Error(), "something else"), fmt.Sprint(err))
}

func TestCommonRequestWithAnEmptyIdentifier(t *testing.T) {
	client, transport := commonInMemory(t)
	batch := kmipkit.NewBatch()
	batch.Add(kmipkit.NewDestroyRequest(kmipkit.TextID("")), nil)
	batch.Add(&kmipkit.DestroyRequest{}, nil)
	must(client.SendBatch(t.Context(), batch))
	sent := commonIdentifiers(transport.last)
	expect(t, len(sent) == 2 && sent[0] != nil && sent[0].Text == "" && sent[1] == nil, fmt.Sprint(sent))
}

func TestCommonRequestWithAZeroInAText(t *testing.T) {
	client, transport := commonInMemory(t)
	_, err := client.Destroy(t.Context(), kmipkit.NewDestroyRequest(kmipkit.TextID("a\x00b")))
	expect(t, kindOf(err) == kmipkit.StatusInvalidArgument && transport.exchanges == 0, fmt.Sprint(err))
}

func TestCommonSecretsAreNotShown(t *testing.T) {
	secret, password := []byte("hunter2"), kmipkit.SecretText("hunter2")
	options := &kmipkit.Options{Host: "localhost", Username: "ana", Password: "hunter2", Versions: []kmipkit.Version{kmipkit.Version21}}
	credential := kmipkit.CredentialUsernameAndPassword{Username: "ana", Password: &password}
	request := kmipkit.NewRegisterRequest(kmipkit.SecretData{SecretDataType: kmipkit.SecretDataTypePassword,
		KeyBlock: kmipkit.KeyBlock{KeyFormatType: kmipkit.KeyFormatTypeOpaque, KeyMaterial: secret}}.Item())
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

// Functions of the program.

func TestCommonHookRefuses(t *testing.T) {
	client := commonClient(t)
	key := must(client.CreateAESKey(t.Context(), 256)).UniqueIdentifier
	if err := client.SetRequestHook(func(message *kmipkit.Item) kmipkit.Verdict {
		operation, _ := message.Child(kmipkit.TagBatchItem).Child(kmipkit.TagOperation).AsEnumeration()
		if operation == uint32(kmipkit.OperationDestroy) {
			return kmipkit.Refuse("not on a friday")
		}
		return kmipkit.Send()
	}); err != nil {
		t.Fatal(err)
	}
	_, err := client.Destroy(t.Context(), kmipkit.NewDestroyRequest(key))
	var refused *kmipkit.Error
	expect(t, errors.As(err, &refused) && refused.Kind == kmipkit.StatusRefused && refused.NothingWasSent &&
		strings.Contains(refused.Error(), "not on a friday"), fmt.Sprint(err))
	if err := client.SetRequestHook(nil); err != nil {
		t.Fatal(err)
	}
	must(client.Destroy(t.Context(), kmipkit.NewDestroyRequest(key)))
}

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

func TestCommonNobodyListens(t *testing.T) {
	client, err := kmipkit.Connect(&kmipkit.Options{Host: "127.0.0.1", Port: 1})
	if err == nil {
		client.Close()
	}
	var failed *kmipkit.Error
	expect(t, errors.As(err, &failed) && failed.Kind == kmipkit.StatusConnection && failed.NothingWasSent, fmt.Sprint(err))
}

func TestCommonErrorOfTheServer(t *testing.T) {
	_, err := commonClient(t).Get(t.Context(), kmipkit.NewGetRequest(kmipkit.TextID("kmipkit-no-such-object")))
	var failed *kmipkit.Error
	expect(t, errors.As(err, &failed) && failed.Kind == kmipkit.StatusServer && !failed.NothingWasSent &&
		failed.ResultStatus == kmipkit.ResultStatusOperationFailed && failed.ResultReason != 0 && failed.ResultMessage != "", fmt.Sprint(err))
}

// Batches.

func TestCommonBatchEachRequestHasItsAnswer(t *testing.T) {
	client := commonClient(t)
	batch := kmipkit.NewBatch()
	batch.ErrorContinuation = kmipkit.BatchErrorContinuationOptionContinue
	var long, short kmipkit.CreateResponse
	batch.Add(kmipkit.NewAESKeyRequest(256), &long)
	none := batch.Add(kmipkit.NewGetRequest(kmipkit.TextID("kmipkit-no-such-object")), nil)
	batch.Add(kmipkit.NewAESKeyRequest(128), &short)
	results := must(client.SendBatch(t.Context(), batch))
	expect(t, kindOf(results.Err(none)) == kmipkit.StatusServer, fmt.Sprint(results.Err(none)))
	expect(t, long.UniqueIdentifier != short.UniqueIdentifier, "two keys")
	for id, length := range map[kmipkit.ID]int32{long.UniqueIdentifier: 256, short.UniqueIdentifier: 128} {
		object := must(client.Get(t.Context(), kmipkit.NewGetRequest(id))).Object
		must(client.Destroy(t.Context(), kmipkit.NewDestroyRequest(id)))
		said, _ := object.Find(kmipkit.TagCryptographicLength).AsInteger()
		expect(t, said == length, fmt.Sprint(id, said))
	}
}

func TestCommonBatchAnswerThatCannotBeRead(t *testing.T) {
	client := must(kmipkit.ClientOver(&integerOperations{loopBack{handler: &kmipkit.Handler{}}}, kmipkit.Version21))
	defer client.Close()
	batch := kmipkit.NewBatch()
	query := batch.Add(&kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}, nil)
	versions := batch.Add(&kmipkit.DiscoverVersionsRequest{}, nil)
	results := must(client.SendBatch(t.Context(), batch))
	expect(t, kindOf(results.Err(query)) == kmipkit.StatusInvalidResponse, fmt.Sprint(results.Err(query)))
	expect(t, must(results.Payload(query)).Child(kmipkit.TagOperation) != nil, "the payload")
	expect(t, results.Err(versions) == nil, fmt.Sprint(results.Err(versions)))
}

func TestCommonBatchWithTheRequestAsItWasAdded(t *testing.T) {
	client, transport := commonInMemory(t)
	batch := kmipkit.NewBatchOnce()
	request := &kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.TextID("first")}
	batch.Add(request, nil)
	request.UniqueIdentifier = kmipkit.TextID("second")
	batch.Add(request, nil)
	must(client.SendBatch(t.Context(), batch))
	ids := commonIdentifiers(transport.last)
	expect(t, len(ids) == 2 && ids[0].Text == "first" && ids[1].Text == "second", fmt.Sprint(ids))
}

func TestCommonBatchWithTheReceiptOfAnother(t *testing.T) {
	client, _ := commonInMemory(t)
	one, other := kmipkit.NewBatchOnce(), kmipkit.NewBatchOnce()
	receipt := one.Add(&kmipkit.DiscoverVersionsRequest{}, nil)
	other.Add(&kmipkit.DiscoverVersionsRequest{}, nil)
	must(client.SendBatch(t.Context(), one))
	err := must(client.SendBatch(t.Context(), other)).Err(receipt)
	expect(t, kindOf(err) == kmipkit.StatusInvalidArgument, fmt.Sprint(err))
}

func TestCommonBatchIsSentOnce(t *testing.T) {
	client, transport := commonInMemory(t)
	batch := kmipkit.NewBatchOnce()
	batch.Add(&kmipkit.DiscoverVersionsRequest{}, nil)
	must(client.SendBatch(t.Context(), batch))
	_, err := client.SendBatch(t.Context(), batch)
	expect(t, err != nil && transport.exchanges == 1, fmt.Sprint(err))
}

func TestCommonPoolChecksWithoutAConnection(t *testing.T) {
	pool := must(kmipkit.NewPool(&kmipkit.Options{Host: "127.0.0.1", Port: 1, Versions: []kmipkit.Version{kmipkit.Version21}}, 1))
	defer pool.Close()
	request := &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("a-key")}
	if err := pool.ValidateRequestOffline(request, nil); err != nil {
		t.Fatal(err)
	}
	text := must(pool.PreviewRequestOffline(request, nil))
	expect(t, strings.Contains(text, "a-key") && pool.InUse() == 0 && pool.Idle() == 0, text)
}

func TestCommonBatchThatIsEmpty(t *testing.T) {
	client, transport := commonInMemory(t)
	_, err := client.SendBatch(t.Context(), kmipkit.NewBatch())
	expect(t, err != nil && transport.exchanges == 0, fmt.Sprint(err))
}

// Pools.

func TestCommonPoolSharedByThreads(t *testing.T) {
	pool := must(kmipkit.NewPool(commonOptions(t), 2))
	defer pool.Close()
	var threads sync.WaitGroup
	var made sync.Map
	for range 8 {
		threads.Add(1)
		go func() {
			defer threads.Done()
			for range 3 {
				client, err := pool.Acquire(t.Context())
				if err != nil {
					t.Error(err)
					return
				}
				key, err := client.CreateAESKey(t.Context(), 256)
				if err != nil {
					t.Error(err)
				} else {
					got, err := client.Get(t.Context(), kmipkit.NewGetRequest(key.UniqueIdentifier))
					expect(t, err == nil && got.UniqueIdentifier == key.UniqueIdentifier, fmt.Sprint(err))
					_, err = client.Destroy(t.Context(), kmipkit.NewDestroyRequest(key.UniqueIdentifier))
					expect(t, err == nil, fmt.Sprint(err))
					made.Store(key.UniqueIdentifier.Text, true)
				}
				client.Close()
			}
		}()
	}
	threads.Wait()
	count := 0
	made.Range(func(any, any) bool { count++; return true })
	expect(t, count == 24, fmt.Sprint(count, " keys"))
	expect(t, pool.InUse() == 0 && pool.Idle() <= 2, fmt.Sprint(pool.InUse(), pool.Idle()))
}

// Envelope encryption, and what is made with it.

// piecesReader gives at most `most` bytes in each read.
type piecesReader struct {
	left *bytes.Reader
	most int
}

func (r *piecesReader) Read(p []byte) (int, error) { return r.left.Read(p[:min(len(p), r.most)]) }

func TestCommonEnvelopeStreamsInPieces(t *testing.T) {
	client := commonClient(t)
	key := commonKey(t, client)
	for _, row := range commonRows(t, "envelope_streams_in_pieces") {
		segment, size, most := commonNumber(row[0]), int(commonNumber(row[1])), int(commonNumber(row[2]))
		sealing := commonHex(row[3])
		envelope := newEnvelope(t, key)
		if err := envelope.SetSegmentSize(uint32(segment)); err != nil {
			t.Fatal(err)
		}
		var sealed, opened bytes.Buffer
		if err := envelope.SealStream(client, &piecesReader{bytes.NewReader(envelopeData(size)), most}, &sealed, sealing); err != nil {
			t.Fatal(row, err)
		}
		if err := envelope.OpenStream(client, &piecesReader{bytes.NewReader(sealed.Bytes()), most}, &opened, sealing); err != nil {
			t.Fatal(row, err)
		}
		expect(t, bytes.Equal(opened.Bytes(), envelopeData(size)), fmt.Sprint("other data: ", row))
		info := must(kmipkit.EnvelopeInfo(sealed.Bytes()))
		expect(t, int64(info.SegmentSize) == segment && info.PlaintextSize == uint64(size), fmt.Sprint(row, info))
		_, err := envelope.Open(client, sealed.Bytes(), append(slices.Clone(sealing), 0))
		expect(t, kindOf(err) == kmipkit.StatusIntegrity, fmt.Sprint("another context: ", row, err))
	}
}

// partsWriter takes at most 1000 bytes, and says so.
type partsWriter struct{ bytes.Buffer }

func (w *partsWriter) Write(p []byte) (int, error) { return w.Buffer.Write(p[:min(len(p), 1000)]) }

func TestCommonEnvelopeWrittenInParts(t *testing.T) {
	client := commonClient(t)
	envelope := newEnvelope(t, commonKey(t, client))
	sealed := must(envelope.Seal(client, envelopeData(100000), nil))
	// io.Writer says that a write of less is an error.
	err := envelope.SealStream(client, bytes.NewReader(envelopeData(100000)), &partsWriter{}, nil)
	expect(t, errors.Is(err, io.ErrShortWrite), fmt.Sprint("sealed: ", err))
	err = envelope.OpenStream(client, bytes.NewReader(sealed), &partsWriter{}, nil)
	expect(t, errors.Is(err, io.ErrShortWrite), fmt.Sprint("opened: ", err))
}

// failsAfter takes, or gives, 1000 bytes and then fails.
type failsAfter struct {
	done int
	err  error
}

func (f *failsAfter) next(p []byte) (int, error) {
	n := min(len(p), 1000-f.done)
	f.done += n
	if n < len(p) && f.done == 1000 && n == 0 {
		return 0, f.err
	}
	return n, nil
}

func (f *failsAfter) Read(p []byte) (int, error) { return f.next(p) }

func (f *failsAfter) Write(p []byte) (int, error) {
	n, err := f.next(p)
	if n < len(p) {
		err = f.err
	}
	return n, err
}

func TestCommonEnvelopeWriterThatFails(t *testing.T) {
	client := commonClient(t)
	envelope := newEnvelope(t, commonKey(t, client))
	full := errors.New("the disk is full")
	err := envelope.SealStream(client, bytes.NewReader(envelopeData(100000)), &failsAfter{err: full}, nil)
	expect(t, errors.Is(err, full), fmt.Sprint(err))
}

func TestCommonEnvelopeReaderThatFails(t *testing.T) {
	client := commonClient(t)
	envelope := newEnvelope(t, commonKey(t, client))
	cut := errors.New("the line was cut")
	err := envelope.SealStream(client, &failsAfter{err: cut}, io.Discard, nil)
	expect(t, errors.Is(err, cut), fmt.Sprint(err))
}

func TestCommonEnvelopeOfALargeFile(t *testing.T) {
	client := commonClient(t)
	envelope := newEnvelope(t, commonKey(t, client))
	folder := t.TempDir()
	file := func(name string) string { return filepath.Join(folder, name) }
	if err := os.WriteFile(file("plain"), envelopeData(5<<20+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := envelope.SealFile(client, file("plain"), file("sealed"), []byte("a file")); err != nil {
		t.Fatal(err)
	}
	if err := envelope.OpenFile(client, file("sealed"), file("opened"), []byte("a file")); err != nil {
		t.Fatal(err)
	}
	expect(t, bytes.Equal(must(os.ReadFile(file("opened"))), envelopeData(5<<20+1)), "other data")
	err := envelope.OpenFile(client, file("sealed"), file("none"), []byte("another"))
	_, left := os.Stat(file("none"))
	expect(t, kindOf(err) == kmipkit.StatusIntegrity && os.IsNotExist(left), fmt.Sprint(err, left))
}

func TestCommonEnvelopeSameFileTwice(t *testing.T) {
	client := commonClient(t)
	old, rotated := commonKey(t, client), commonKey(t, client)
	folder := t.TempDir()
	plain, sealed, broken := filepath.Join(folder, "plain"), filepath.Join(folder, "sealed"), filepath.Join(folder, "broken")
	if err := errors.Join(os.WriteFile(plain, []byte("some data"), 0o600), os.WriteFile(broken, []byte("no sealed data"), 0o600),
		newEnvelope(t, old).SealFile(client, plain, sealed, nil)); err != nil {
		t.Fatal(err)
	}
	envelope := newEnvelope(t, rotated)
	if err := envelope.Accept(old); err != nil {
		t.Fatal(err)
	}
	report := must(envelope.RewrapFiles(client, []string{sealed, broken, sealed, broken}))
	expect(t, report.Rewrapped == 1 && report.Already == 0 && len(report.Failed) == 1, fmt.Sprintf("%+v", report))
}

type clearsWriter struct {
	bytes.Buffer
	envelope *kmipkit.Envelope
}

func (w *clearsWriter) Write(p []byte) (int, error) {
	if err := w.envelope.ClearDataKeys(); err != nil {
		return 0, err
	}
	return w.Buffer.Write(p)
}

func TestCommonEnvelopeClearedFromAStream(t *testing.T) {
	client := commonClient(t)
	envelope := newEnvelope(t, commonKey(t, client))
	if err := envelope.ReuseDataKey(10, time.Minute); err != nil {
		t.Fatal(err)
	}
	target := &clearsWriter{envelope: envelope}
	if err := envelope.SealStream(client, bytes.NewReader(envelopeData(1000)), target, nil); err != nil {
		t.Fatal(err)
	}
	expect(t, bytes.Equal(must(envelope.Open(client, target.Bytes(), nil)), envelopeData(1000)), "other data")
}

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
	for range 200 {
		must(envelope.Seal(client, nil, nil))
	}
	expect(t, asked < 200, "no data key was used twice")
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
	expect(t, newEnvelope(t, "a-key").Key() == "a-key", "the key")
}

func TestCommonBlindIndexWithANewKey(t *testing.T) {
	client := commonClient(t)
	envelope := newEnvelope(t, commonKey(t, client))
	sealed := must(kmipkit.NewBlindIndexKey(envelope, client))
	open := func() *kmipkit.BlindIndex {
		index := must(kmipkit.OpenBlindIndex(envelope, client, sealed, []byte("table.column")))
		t.Cleanup(func() { index.Close() })
		return index
	}
	one, again := open(), open()
	fingerprint := must(one.Fingerprint([]byte{0x61, 0, 0xff}))
	expect(t, len(fingerprint) == 64 && must(again.Fingerprint([]byte{0x61, 0, 0xff})) == fingerprint, "the same")
	expect(t, must(one.Fingerprint([]byte{0x61})) != fingerprint, "another")
}

func TestCommonTransferOfAKey(t *testing.T) {
	from, to := commonOptions(t), commonOptions(t)
	if os.Getenv("KMIP_HOST") == "" {
		var ports [2]uint16
		answer := server.ask(t, "transfer register")
		if _, err := fmt.Sscanf(answer, "transfer %d %d", &ports[0], &ports[1]); err != nil {
			t.Fatal(answer)
		}
		from.Port, to.Port = ports[0], ports[1]
	}
	source, target := commonConnect(t, from), commonConnect(t, to)
	key := commonKey(t, source)
	report := must(kmipkit.Transfer(source, target, "here", filepath.Join(t.TempDir(), "journal"),
		&kmipkit.TransferOptions{Only: []string{key}, AllowClearMaterial: true, RegisterOnly: true}))
	if !report.Complete || len(report.Objects) != 1 || report.Objects[0].TargetID == "" {
		t.Fatal(report.Text)
	}
	moved := report.Objects[0].TargetID
	commonRetire(t, target, moved)
	bytesOf := func(client *kmipkit.Client, id string) []byte {
		object := must(client.Get(t.Context(), kmipkit.NewGetRequest(kmipkit.TextID(id)))).Object
		return must(kmipkit.ObjectKeyBytes(object, client.Version()))
	}
	expect(t, bytes.Equal(bytesOf(source, key), bytesOf(target, moved)), "other bytes")
}
