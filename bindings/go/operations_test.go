package kmipkit_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// operationSample is a request or a response of operations.txt in a version:
// the fields that it has, those that it refuses, and why it refuses the
// operation, if it does.
type operationSample struct {
	name    string
	fields  [][3]string // name, kind, value
	without []refusedField
	refused string
	payload string
}

type refusedField struct {
	field [3]string
	why   string
}

// operationSamples are the requests and the responses of a version, in order.
func operationSamples(t *testing.T, version kmipkit.Version) (requests, responses []*operationSample) {
	t.Helper()
	text, err := os.ReadFile("../../crates/kmipkit-ffi/tests/operations.txt")
	if err != nil {
		t.Skipf("outside the repository: %v", err)
	}
	number := strconv.Itoa(int(version>>8)) + "." + strconv.Itoa(int(version&0xff))
	last := &operationSample{}
	var without *[3]string
	for line := range strings.Lines(string(text)) {
		line = strings.TrimRight(line, "\r\n")
		why, refused := strings.CutPrefix(line, "refused: ")
		switch {
		case line == "" || line[0] == '#':
		case line[0] == '=':
			last.payload = line[2:]
		case line[0] == '[':
			words := strings.Fields(strings.Trim(line, "[]"))
			last = &operationSample{name: words[0]}
			if !slices.Contains(words[2:], number) {
				continue
			}
			if words[1] == "request" {
				requests = append(requests, last)
			} else {
				responses = append(responses, last)
			}
		case refused && without != nil:
			last.without = append(last.without, refusedField{*without, why})
			without = nil
		case refused:
			last.refused = why
		default:
			field, isWithout := strings.CutPrefix(line, "without ")
			parts := [3]string(strings.SplitN(field, " ", 3))
			if isWithout {
				without = &parts
			} else {
				last.fields = append(last.fields, parts)
			}
		}
	}
	if len(requests) != 66 || len(responses) < 50 {
		t.Fatalf("%d requests and %d responses", len(requests), len(responses))
	}
	return requests, responses
}

// operationNamed is the number of an operation, by the name Rust gives it.
func operationNamed(t *testing.T, name string) kmipkit.Operation {
	t.Helper()
	for operation := kmipkit.Operation(1); operation < 0x60; operation++ {
		if request := kmipkit.NewRequest(operation); request != nil &&
			strings.EqualFold(reflect.TypeOf(request).Elem().Name(), name+"Request") {
			return operation
		}
	}
	t.Fatalf("no operation %s", name)
	return 0
}

// setFields gives a request, or a response, the values of the list.
func setFields(t *testing.T, made any, fields ...[3]string) {
	t.Helper()
	for _, field := range fields {
		wanted := strings.ReplaceAll(field[0], "_", "")
		into := reflect.ValueOf(made).Elem().FieldByNameFunc(
			func(name string) bool { return strings.EqualFold(name, wanted) })
		if !into.IsValid() {
			t.Fatalf("%T has no field %s", made, field[0])
		}
		if field[1] != "data" {
			setSample(t, nil, into, field[1], field[2])
			continue
		}
		data, err := hex.DecodeString(field[2])
		if err != nil {
			t.Fatal(err)
		}
		into.Set(reflect.ValueOf(kmipkit.DataBytes(data)))
	}
}

func operationRequest(t *testing.T, sample *operationSample) kmipkit.Request {
	t.Helper()
	request := kmipkit.NewRequest(operationNamed(t, sample.name))
	setFields(t, request, sample.fields...)
	return request
}

// callOperation calls the method of on that is of the operation.
func callOperation(t *testing.T, on any, request kmipkit.Request) (kmipkit.Response, error) {
	t.Helper()
	value := reflect.ValueOf(on)
	for at := range value.NumMethod() {
		method := value.Method(at)
		kind := method.Type()
		if kind.NumIn() != 2 || kind.In(1) != reflect.TypeOf(request) || kind.NumOut() != 2 {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		out := method.Call([]reflect.Value{reflect.ValueOf(ctx), reflect.ValueOf(request)})
		err, _ := out[1].Interface().(error)
		return out[0].Interface().(kmipkit.Response), err
	}
	t.Fatalf("%T has no method for a %T", on, request)
	return nil, nil
}

// checkResponse looks at every field of an answer.
func checkResponse(t *testing.T, sample *operationSample, response kmipkit.Response, err error) {
	t.Helper()
	if err != nil {
		t.Errorf("%s: %v", sample.name, err)
		return
	}
	value := reflect.ValueOf(response).Elem()
	// Its fields, the ResponseInfo, and the one that asks for their names.
	if value.NumField() != len(sample.fields)+len(sample.without)+2 {
		t.Errorf("%T has %d fields", response, value.NumField()-2)
	}
	info := value.FieldByName("ResponseInfo")
	extensions := info.Interface().(kmipkit.ResponseInfo).Extensions
	if len(extensions) != 1 || !reflect.DeepEqual(extensions[0], kmipkit.Integer(0x540001, 7)) {
		t.Errorf("%s: extensions %v", sample.name, extensions)
	}
	expected := kmipkit.NewResponse(response.Op())
	setFields(t, expected, sample.fields...)
	reflect.ValueOf(expected).Elem().FieldByName("ResponseInfo").Set(info)
	emptyIsNil(reflect.ValueOf(response))
	emptyIsNil(reflect.ValueOf(expected))
	if !reflect.DeepEqual(response, expected) {
		t.Errorf("%s: read as %+v, not %+v", sample.name, response, expected)
	}
}

// checkGetters looks at the method of each field that may not be there.
func checkGetters(t *testing.T, made any) {
	t.Helper()
	value := reflect.ValueOf(made)
	for at := range value.Elem().NumField() {
		getter := value.MethodByName("Get" + value.Elem().Type().Field(at).Name)
		if !getter.IsValid() {
			continue
		}
		field := value.Elem().Field(at)
		if got := getter.Call(nil)[0]; field.IsNil() && !got.IsZero() || !field.IsNil() && !got.Equal(field.Elem()) {
			t.Errorf("%T: the getter of field %d gives %v", made, at, got)
		}
	}
}

// checkWiped wipes a request or a response, and looks at what may be secret.
func checkWiped(t *testing.T, made interface{ Wipe() }) {
	t.Helper()
	made.Wipe()
	var wiped func(item *kmipkit.Item) bool
	wiped = func(item *kmipkit.Item) bool {
		return item == nil || item.Text == "" && len(bytes.Trim(item.Bytes, "\x00")) == 0 &&
			!slices.ContainsFunc(item.Items, func(each *kmipkit.Item) bool { return !wiped(each) })
	}
	var look func(name string, field reflect.Value)
	look = func(name string, field reflect.Value) {
		if !field.CanInterface() {
			return
		}
		is := true
		switch value := field.Interface().(type) {
		case kmipkit.Secret:
			is = len(bytes.Trim(value, "\x00")) == 0
		case kmipkit.OperationData:
			is = len(bytes.Trim(value.Bytes, "\x00")) == 0
		case *kmipkit.Item:
			is = wiped(value)
		case []*kmipkit.Item:
			is = wiped(&kmipkit.Item{Items: value})
		case *kmipkit.Attributes:
			for at := range value.Len() {
				is = is && wiped(value.At(at))
			}
		case kmipkit.ResponseInfo:
			for at := range field.NumField() {
				look(name+"."+field.Type().Field(at).Name, field.Field(at))
			}
		}
		if !is {
			t.Errorf("%T: %s is not wiped", made, name)
		}
	}
	value := reflect.ValueOf(made).Elem()
	for at := range value.NumField() {
		look(value.Type().Field(at).Name, value.Field(at))
	}
}

func operationsOptions(t *testing.T, version kmipkit.Version) *kmipkit.Options {
	t.Helper()
	server := needServer(t)
	port, err := strconv.ParseUint(strings.TrimPrefix(server.ask(t, "operations"), "operations "), 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	options := server.options()
	options.Port, options.Version = uint16(port), version
	return options
}

// asyncPoolFor is an asynchronous pool, if this build has them.
var asyncPoolFor = func(*testing.T, *kmipkit.Options) any { return nil }

func forEachVersion(t *testing.T, each func(t *testing.T, version kmipkit.Version)) {
	for _, version := range []kmipkit.Version{kmipkit.Version20, kmipkit.Version21, kmipkit.Version30} {
		t.Run(version.String(), func(t *testing.T) { each(t, version) })
	}
}

// referenceIn is the attribute of a vendor that an Attribute Reference names.
func referenceIn(item *kmipkit.Item) kmipkit.AttributeReference {
	return kmipkit.VendorAttributeName{
		VendorIdentification: item.Child(kmipkit.TagVendorIdentification).Text,
		AttributeName:        item.Child(kmipkit.TagAttributeName).Text,
	}
}

// started is the request that the shortcut of the operation makes, with the
// fields that the shortcut leaves empty; nil if it is written by hand.
func started(request kmipkit.Request) kmipkit.Request {
	start := startOf(request)
	if start == nil {
		return nil
	}
	from, into := reflect.ValueOf(request).Elem(), reflect.ValueOf(start).Elem()
	for at := range into.NumField() {
		if into.Field(at).CanSet() && into.Field(at).IsZero() {
			into.Field(at).Set(from.Field(at))
		}
	}
	return start
}

// requestOf is the sample of the request a response answers.
func requestOf(requests []*operationSample, name string) *operationSample {
	return requests[slices.IndexFunc(requests, func(each *operationSample) bool { return each.name == name })]
}

func TestCommonOperationsInEveryForm(t *testing.T) {
	forEachVersion(t, func(t *testing.T, version kmipkit.Version) {
		requests, responses := operationSamples(t, version)
		options := operationsOptions(t, version)
		client := needServer(t).connect(t, options)
		pool, err := kmipkit.NewPool(options, 1)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		async := asyncPoolFor(t, options)
		shortcuts := 0
		for _, sample := range responses {
			request := operationRequest(t, requestOf(requests, sample.name))
			response, err := callOperation(t, client, request)
			checkResponse(t, sample, response, err)
			response, err = callOperation(t, pool, request)
			checkResponse(t, sample, response, err)
			if async != nil {
				response, err = callOperation(t, async, request)
				checkResponse(t, sample, response, err)
			}
			requests := []kmipkit.Request{request, request}
			if start := started(request); start != nil {
				shortcuts++
				requests[1] = start
				response, err = callOperation(t, client, start)
				checkResponse(t, sample, response, err)
				response, err = callOperation(t, pool, start)
				checkResponse(t, sample, response, err)
				if async != nil {
					response, err = callOperation(t, async, start)
					checkResponse(t, sample, response, err)
				}
			}
			batch := client.NewBatch()
			answers := []kmipkit.Response{kmipkit.NewResponse(request.Op()), kmipkit.NewResponse(request.Op())}
			receipts := make([]kmipkit.Receipt, len(answers))
			for at, answer := range answers {
				if receipts[at], err = batch.Add(requests[at], answer); err != nil {
					t.Fatal(err)
				}
			}
			results, err := batch.Send(t.Context())
			checkGetters(t, request)
			checkWiped(t, request.(interface{ Wipe() }))
			if err != nil {
				t.Errorf("%s in a batch: %v", sample.name, err)
				continue
			}
			for at, answer := range answers {
				checkResponse(t, sample, answer, results.Err(receipts[at]))
				checkGetters(t, answer)
				checkWiped(t, answer.(interface{ Wipe() }))
			}
		}
		if shortcuts <= 30 {
			t.Errorf("%d shortcuts", shortcuts)
		}
	})
}

func TestCommonOperationsRefusedByAVersion(t *testing.T) {
	refused := 0
	forEachVersion(t, func(t *testing.T, version kmipkit.Version) {
		requests, _ := operationSamples(t, version)
		client := needServer(t).connect(t, operationsOptions(t, version))
		check := func(request kmipkit.Request, why string) {
			_, err := callOperation(t, client, request)
			if !errors.Is(err, kmipkit.StatusInvalidRequest) || !strings.Contains(err.Error(), why) {
				t.Errorf("%T: %v, and not %s", request, err, why)
			}
			refused++
		}
		for _, sample := range requests {
			if sample.refused != "" {
				check(operationRequest(t, sample), sample.refused)
				continue
			}
			for _, without := range sample.without {
				request := operationRequest(t, sample)
				setFields(t, request, without.field)
				check(request, without.why)
			}
		}
	})
	if refused < 20 {
		t.Errorf("%d refused", refused)
	}
}

func TestCommonOperationsWithoutAnIdentifier(t *testing.T) {
	forEachVersion(t, func(t *testing.T, version kmipkit.Version) {
		requests, _ := operationSamples(t, version)
		for _, row := range commonRows(t, "operations_without_an_identifier") {
			sample := *requestOf(requests, row[0])
			sample.fields = slices.DeleteFunc(slices.Clone(sample.fields), func(field [3]string) bool {
				return field[0] == "unique_identifier"
			})
			transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
			client, err := kmipkit.ClientOver(transport, version)
			if err != nil {
				t.Fatal(err)
			}
			_, err = callOperation(t, client, operationRequest(t, &sample))
			client.Close()
			if version == kmipkit.Version30 {
				if !errors.Is(err, kmipkit.StatusInvalidRequest) || !strings.Contains(err.Error(), "Unique Identifier") || transport.exchanges != 0 {
					t.Errorf("%s: %v, and %d were sent", row[0], err, transport.exchanges)
				}
			} else if sent := commonIdentifiers(transport.last); transport.exchanges != 1 || len(sent) != 1 || sent[0] != nil {
				t.Errorf("%s: %v, and it was sent with %v", row[0], err, sent)
			}
		}
	})
}

func TestCommonOperationsInJsonAndXml(t *testing.T) {
	forEachVersion(t, func(t *testing.T, version kmipkit.Version) {
		requests, responses := operationSamples(t, version)
		for _, encoding := range []kmipkit.Encoding{kmipkit.EncodingJSON, kmipkit.EncodingXML} {
			options := operationsOptions(t, version)
			options.Encoding = encoding
			client := needServer(t).connect(t, options)
			for _, sample := range responses {
				response, err := callOperation(t, client, operationRequest(t, requestOf(requests, sample.name)))
				checkResponse(t, sample, response, err)
			}
		}
	})
}

func TestCommonOperationsPolled(t *testing.T) {
	forEachVersion(t, func(t *testing.T, version kmipkit.Version) {
		_, responses := operationSamples(t, version)
		client := needServer(t).connect(t, operationsOptions(t, version))
		for _, sample := range responses {
			if sample.name == "Poll" {
				continue
			}
			polled, err := client.Poll(t.Context(), &kmipkit.PollRequest{AsynchronousCorrelationValue: []byte(sample.name)})
			if err != nil {
				t.Fatal(err)
			}
			response := kmipkit.NewResponse(operationNamed(t, sample.name))
			checkResponse(t, sample, response, polled.Into(response, version))
		}
	})
}

func TestCommonOperationsAsItems(t *testing.T) {
	type payload interface {
		ToItem(version kmipkit.Version) (*kmipkit.Item, error)
		FromItem(payload *kmipkit.Item, version kmipkit.Version) error
	}
	forEachVersion(t, func(t *testing.T, version kmipkit.Version) {
		is := func(sample *operationSample, made any) {
			t.Helper()
			item, err := made.(payload).ToItem(version)
			if err != nil {
				t.Errorf("%T: %v", made, err)
				return
			}
			if encoded := must(kmipkit.Encode(item, kmipkit.EncodingTTLV)); !strings.EqualFold(hex.EncodeToString(encoded), sample.payload) {
				t.Errorf("%T: %x, not %s", made, encoded, sample.payload)
			}
		}
		read := func(sample *operationSample, into any) {
			t.Helper()
			item := must(kmipkit.Decode(kmipkit.EncodingTTLV, must(hex.DecodeString(sample.payload))))
			if err := into.(payload).FromItem(item, version); err != nil {
				t.Errorf("%T: %v", into, err)
			}
			is(sample, into)
		}
		requests, responses := operationSamples(t, version)
		for _, sample := range requests {
			if sample.refused == "" {
				read(sample, kmipkit.NewRequest(operationNamed(t, sample.name)))
				is(sample, operationRequest(t, sample))
			}
		}
		for _, sample := range responses {
			read(sample, kmipkit.NewResponse(operationNamed(t, sample.name)))
		}
	})
}
