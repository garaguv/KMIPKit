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
	"path/filepath"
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

// Batches.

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
