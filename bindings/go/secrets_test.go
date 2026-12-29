package kmipkit_test

// Nothing that may hold a key, a password or data to protect prints it or
// encodes it: every verb of fmt, fmt.Sprint and encoding/json, over every
// request and response of every operation (filled by reflection) and the
// other types that can hold one.

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// marker is the secret: it must appear in no output.
const marker = "MARKER-of-a-secret-0123456789"

// leaks says in which form the marker appears in out, or "".
func leaks(out string) string {
	forms := map[string]string{
		"as text":        marker,
		"in hex":         hex.EncodeToString([]byte(marker)),
		"in HEX":         strings.ToUpper(hex.EncodeToString([]byte(marker))),
		"in base64":      base64.StdEncoding.EncodeToString([]byte(marker)),
		"as numbers":     strings.Trim(fmt.Sprint([]byte(marker)[:8]), "[]"),
		"as hex numbers": strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", []byte(marker)[:4]), "[]byte{"), "}"),
	}
	for form, text := range forms {
		if strings.Contains(out, text) {
			return form
		}
	}
	return ""
}

// mustNotLeak prints and encodes value every way, and fails if the marker
// shows.
func mustNotLeak(t *testing.T, name string, value any) {
	t.Helper()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		out := fmt.Sprintf(verb, value)
		if form := leaks(out); form != "" {
			t.Errorf("%s printed with %s shows the secret %s: %.300s", name, verb, form, out)
		}
	}
	for what, out := range map[string]string{"fmt.Sprint": fmt.Sprint(value), "fmt.Sprintln": fmt.Sprintln(value)} {
		if form := leaks(out); form != "" {
			t.Errorf("%s through %s shows the secret %s: %.300s", name, what, form, out)
		}
	}
	if out, err := json.Marshal(value); err == nil {
		if form := leaks(string(out)); form != "" {
			t.Errorf("%s in JSON shows the secret %s: %.300s", name, form, out)
		}
	}
}

// secretItem is an item with the marker wherever an item can hold a
// secret: a byte string, a big integer, a password.
func secretItem() *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagSymmetricKey,
		kmipkit.Structure(kmipkit.TagKeyBlock,
			kmipkit.Structure(kmipkit.TagKeyValue,
				kmipkit.Bytes(kmipkit.TagKeyMaterial, []byte(marker))),
			kmipkit.BigInteger(kmipkit.TagModulus, []byte(marker))),
		kmipkit.Structure(kmipkit.TagCredentialValue,
			kmipkit.Text(kmipkit.TagUsername, "someone"),
			kmipkit.Text(kmipkit.TagPassword, marker)))
}

var (
	secretType     = reflect.TypeFor[kmipkit.Secret]()
	secretTextType = reflect.TypeFor[kmipkit.SecretText]()
	itemType       = reflect.TypeFor[*kmipkit.Item]()
	attributesType = reflect.TypeFor[*kmipkit.Attributes]()
)

// fill puts the marker in every field of v that holds a secret, and fills
// the structures on the way so that every such field is reached. Plain
// []byte fields are not secrets (IVs, correlation values, signatures, MAC
// data: the classification of the Rust library) and are left empty.
func fill(v reflect.Value, depth int) {
	if depth > 6 {
		return
	}
	switch v.Type() {
	case secretType:
		v.Set(reflect.ValueOf(kmipkit.Secret(marker)))
		return
	case secretTextType:
		v.Set(reflect.ValueOf(kmipkit.SecretText(marker)))
		return
	case itemType:
		v.Set(reflect.ValueOf(secretItem()))
		return
	case attributesType:
		v.Set(reflect.ValueOf(kmipkit.NewAttributes().Add(secretItem()).AddBytes(kmipkit.TagNonceValue, []byte(marker))))
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.Type().Elem().Kind() == reflect.Struct {
			v.Set(reflect.New(v.Type().Elem()))
			fill(v.Elem(), depth+1)
		}
	case reflect.Struct:
		for n := range v.NumField() {
			if v.Type().Field(n).IsExported() {
				fill(v.Field(n), depth+1)
			}
		}
	case reflect.Slice:
		element := v.Type().Elem()
		if element == secretType || element == itemType || element.Kind() == reflect.Struct ||
			(element.Kind() == reflect.Pointer && element.Elem().Kind() == reflect.Struct) {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
			fill(v.Index(0), depth+1)
		}
	}
}

// holdsMarker says whether fill reached a secret in v: a test that prints
// nothing proves nothing.
func holdsMarker(v reflect.Value, depth int) bool {
	if depth > 8 || !v.IsValid() {
		return false
	}
	switch v.Type() {
	case secretType:
		return bytes.Equal(v.Bytes(), []byte(marker))
	case secretTextType:
		return v.String() == marker
	case itemType, attributesType:
		return !v.IsNil()
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		return !v.IsNil() && holdsMarker(v.Elem(), depth+1)
	case reflect.Struct:
		for n := range v.NumField() {
			if v.Type().Field(n).IsExported() && holdsMarker(v.Field(n), depth+1) {
				return true
			}
		}
	case reflect.Slice:
		for n := range v.Len() {
			if holdsMarker(v.Index(n), depth+1) {
				return true
			}
		}
	}
	return false
}

func TestNothingPrintsSecrets(t *testing.T) {
	values := map[string]any{}
	operations, withSecrets := 0, 0
	for op := kmipkit.Operation(0); op < 0x100; op++ {
		request, response := kmipkit.NewRequest(op), kmipkit.NewResponse(op)
		if request == nil || response == nil {
			expect(t, request == nil && response == nil, fmt.Sprintf("%v has a request and a response", op))
			continue
		}
		operations++
		for kind, value := range map[string]any{"request": request, "response": response} {
			fill(reflect.ValueOf(value).Elem(), 0)
			if holdsMarker(reflect.ValueOf(value), 0) {
				withSecrets++
			}
			name := fmt.Sprintf("the %s of %v", kind, op)
			values[name] = value
			values[name+" (not a pointer)"] = reflect.ValueOf(value).Elem().Interface()
		}
	}
	expect(t, operations >= 60, fmt.Sprintf("only %d operations", operations))
	expect(t, withSecrets >= 40, fmt.Sprintf("only %d requests and responses hold a secret", withSecrets))

	item := secretItem()
	values["an *Item"] = item
	values["an Item"] = *item
	values["a []*Item"] = []*kmipkit.Item{item}
	material := kmipkit.Bytes(kmipkit.TagKeyMaterial, []byte(marker))
	values["a byte string *Item"] = material
	values["a byte string Item"] = *material
	values["a big integer Item"] = *kmipkit.BigInteger(kmipkit.TagPrivateExponent, []byte(marker))
	values["a Secret"] = kmipkit.Secret(marker)
	values["a SecretText"] = kmipkit.SecretText(marker)
	values["OperationData"] = kmipkit.DataBytes([]byte(marker))
	values["Attributes"] = kmipkit.NewAttributes().Add(item)
	options := &kmipkit.Options{Host: "localhost"}
	fill(reflect.ValueOf(options).Elem(), 0)
	options.HTTPSPath = "/kmip?token=" + marker
	values["*Options"] = options
	values["Options"] = *options
	shown := fmt.Sprintf("%+v", options)
	expect(t, strings.Contains(shown, "Host:localhost") && strings.Contains(shown, "HTTPSPath:/kmip "), shown)
	// Inside another structure too, and by a verb that is not for a pointer.
	values["a struct with *Options"] = struct{ Connection *kmipkit.Options }{options}
	listener := &kmipkit.ListenerOptions{Address: "127.0.0.1:0"}
	fill(reflect.ValueOf(listener).Elem(), 0)
	listener.HTTPSPath = "/kmip?token=" + marker
	values["*ListenerOptions"] = listener
	values["ListenerOptions"] = *listener
	encoded, err := json.Marshal(listener)
	expect(t, err == nil && strings.Contains(string(encoded), `"HTTPSPath":"/kmip"`), string(encoded))
	expect(t, options.Password == marker && options.PKCS12Password == marker && string(options.KeyPEM) == marker &&
		listener.PKCS12Password == marker && string(listener.PKCS12) == marker, "the options hold the secrets")
	get := &kmipkit.GetResponse{}
	fill(reflect.ValueOf(get).Elem(), 0)
	for name, value := range asyncValues(get) {
		values[name] = value
	}
	values["ResponseInfo"] = kmipkit.ResponseInfo{RawTTLV: kmipkit.Secret(marker), RawJSON: kmipkit.Secret(marker)}
	parameters := kmipkit.CryptographicParameters{}
	fill(reflect.ValueOf(&parameters).Elem(), 0)
	// Both are secrets in the Rust library (docs/secrets.md).
	expect(t, string(parameters.InputKeyMaterial) == marker && string(parameters.Random) == marker, "the parameters hold the secrets")
	values["CryptographicParameters"] = parameters
	client, err := kmipkit.ClientOver(&loopBack{handler: &kmipkit.Handler{}}, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	batch := client.NewBatch()
	added(batch.Add(kmipkit.NewGetRequest(kmipkit.TextID("a-key")), get))
	values["a batch"] = batch

	for name, value := range values {
		mustNotLeak(t, name, value)
	}
	// The text of a password is still the text.
	expect(t, string(options.Password) == marker, "string(SecretText)")
}

// The raw messages of a batch's results hold what the server sent: a key
// that was asked for. They are not printed (they were through the field of
// BatchResults).
func TestBatchResultsDoNotPrintTheMessages(t *testing.T) {
	handler := &kmipkit.Handler{OnQuery: func(_ *kmipkit.QueryRequest, _ kmipkit.Version, response *kmipkit.QueryResponse) *kmipkit.Refusal {
		text := marker
		response.VendorIdentification = &text
		return nil
	}}
	client, err := kmipkit.ClientOver(&loopBack{handler: handler}, kmipkit.Version21)
	if err != nil {
		t.Fatalf("client over: %v", err)
	}
	defer client.Close()
	batch := client.NewBatch()
	added(batch.Add(&kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryServerInformation}}, nil))
	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	expect(t, bytes.Contains(results.Raw(kmipkit.EncodingTTLV), []byte(marker)), "the message holds the marker")
	mustNotLeak(t, "*BatchResults", results)
	mustNotLeak(t, "BatchResults", *results)
	for name, value := range asyncResults(results) {
		mustNotLeak(t, name, value)
	}
	expect(t, fmt.Sprint(results) == "BatchResults{1 requests, 0 failed}", fmt.Sprint("says what it is: ", results))
}
