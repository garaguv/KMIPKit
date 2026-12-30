package kmipkit_test

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// The values of crates/kmipkit-ffi/tests/types.txt: for every structure of
// KMIP, its fields and the bytes Rust writes.
type structureSample struct {
	fields [][3]string // name, kind, value
	ttlv   string
}

func structureSamples(t *testing.T) map[string]structureSample {
	t.Helper()
	text, err := os.ReadFile("../../crates/kmipkit-ffi/tests/types.txt")
	if err != nil {
		t.Skipf("outside the repository: %v", err)
	}
	samples := map[string]structureSample{}
	name := ""
	for line := range strings.Lines(string(text)) {
		line = strings.TrimRight(line, "\r\n")
		sample := samples[name]
		switch {
		case line == "" || line[0] == '#':
			continue
		case line[0] == '[':
			name = strings.Trim(line, "[]")
			continue
		case strings.HasPrefix(line, "= "):
			sample.ttlv = line[2:]
		default:
			parts := append(strings.SplitN(line, " ", 3), "")
			sample.fields = append(sample.fields, [3]string(parts[:3]))
		}
		samples[name] = sample
	}
	return samples
}

func sampleItem(t *testing.T, text string) *kmipkit.Item {
	t.Helper()
	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	item, err := kmipkit.Decode(kmipkit.EncodingTTLV, data)
	if err != nil {
		t.Fatal(err)
	}
	return item
}

// buildStructure is the structure a sample says, as a pointer.
func buildStructure(t *testing.T, samples map[string]structureSample, name string) structure {
	t.Helper()
	made := structureOf(strings.Fields(name)[0])
	value := reflect.ValueOf(made).Elem()
	for _, field := range samples[name].fields {
		wanted := strings.ReplaceAll(field[0], "_", "")
		into := value.FieldByNameFunc(func(name string) bool { return strings.EqualFold(name, wanted) })
		if !into.IsValid() {
			t.Fatalf("%T has no field %s", made, field[0])
		}
		setSample(t, samples, into, field[1], field[2])
	}
	return made
}

func setSample(t *testing.T, samples map[string]structureSample, into reflect.Value, kind, value string) {
	t.Helper()
	switch into.Interface().(type) {
	case *kmipkit.Item:
		into.Set(reflect.ValueOf(sampleItem(t, value)))
		return
	case *kmipkit.Attributes:
		attributes := kmipkit.NewAttributes()
		for part := range strings.SplitSeq(value, "|") {
			if part != "" {
				attributes.Add(sampleItem(t, part))
			}
		}
		into.Set(reflect.ValueOf(attributes))
		return
	case kmipkit.ID:
		into.Set(reflect.ValueOf(kmipkit.TextID(value)))
		return
	}
	switch into.Kind() {
	case reflect.Pointer:
		into.Set(reflect.New(into.Type().Elem()))
		setSample(t, samples, into.Elem(), kind, value)
	case reflect.Struct:
		into.Set(reflect.ValueOf(buildStructure(t, samples, value)).Elem())
	case reflect.String:
		into.SetString(value)
	case reflect.Bool:
		into.SetBool(value == "true")
	case reflect.Int32, reflect.Int64:
		number, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		into.SetInt(number)
	case reflect.Uint32:
		number, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		into.SetUint(number)
	case reflect.Slice:
		if into.Type().Elem().Kind() == reflect.Uint8 {
			data, err := hex.DecodeString(value)
			if err != nil {
				t.Fatal(err)
			}
			into.SetBytes(data)
			return
		}
		parts := strings.Split(value, "|")
		into.Set(reflect.MakeSlice(into.Type(), len(parts), len(parts)))
		for i, part := range parts {
			setSample(t, samples, into.Index(i), kind, part)
		}
	default:
		t.Fatalf("no value of type %s", into.Type())
	}
}

func emptyIsNil(value reflect.Value) {
	switch value.Kind() {
	case reflect.Pointer:
		if !value.IsNil() {
			emptyIsNil(value.Elem())
		}
	case reflect.Struct:
		for i := range value.NumField() {
			emptyIsNil(value.Field(i))
		}
	case reflect.Slice:
		if value.Len() == 0 && value.CanSet() {
			value.SetZero()
		}
		for i := range value.Len() {
			emptyIsNil(value.Index(i))
		}
	}
}

func TestEveryStructureIsWrittenAsRustDoesAndReadBack(t *testing.T) {
	samples := structureSamples(t)
	if len(samples) < 150 {
		t.Fatalf("%d samples", len(samples))
	}
	for name, sample := range samples {
		kind := strings.Fields(name)[0]
		if kind == "ProtocolVersion" {
			continue // Version, which is not one of them.
		}
		t.Run(name, func(t *testing.T) {
			made := buildStructure(t, samples, name)
			checkGetters(t, made)
			item, err := made.ToItem()
			if err != nil {
				t.Fatal(err)
			}
			ttlv, err := kmipkit.Encode(item, kmipkit.EncodingTTLV)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(ttlv); !strings.EqualFold(got, sample.ttlv) {
				t.Errorf("written as %s, not %s", got, sample.ttlv)
			}
			read := structureOf(kind)
			if err := read.FromItem(item); err != nil {
				t.Fatal(err)
			}
			again, err := read.ToItem()
			if err != nil || !reflect.DeepEqual(again, item) {
				t.Errorf("read and written as %v (%v), not %v", again, err, item)
			}
			// An empty list is read as one that was not given is.
			emptyIsNil(reflect.ValueOf(read))
			emptyIsNil(reflect.ValueOf(made))
			if !reflect.DeepEqual(read, made) {
				t.Errorf("read as %+v, not %+v", read, made)
			}
			read.Wipe()
		})
	}
}

// The ones there were before 1.4.0 give the same item by both ways.
func TestItemIsWhatToItemGives(t *testing.T) {
	length := int32(12)
	bits := int32(128)
	key := kmipkit.KeyBlock{
		KeyFormatType:          kmipkit.KeyFormatTypeRaw,
		KeyMaterial:            make([]byte, 16),
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		CryptographicLength:    &bits,
	}
	for _, each := range []interface {
		Item() *kmipkit.Item
		ToItem() (*kmipkit.Item, error)
	}{
		kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeKeyCompromise},
		kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeKeyCompromise, Message: "lost"},
		kmipkit.CryptographicDomainParameters{RecommendedCurve: kmipkit.RecommendedCurveP256},
		kmipkit.CryptographicParameters{BlockCipherMode: kmipkit.BlockCipherModeGCM, TagLength: &length},
		key,
		kmipkit.SymmetricKey{KeyBlock: key},
		kmipkit.PrivateKey{KeyBlock: key},
		kmipkit.PublicKey{KeyBlock: key},
		kmipkit.SecretData{SecretDataType: kmipkit.SecretDataTypePassword, KeyBlock: key},
		kmipkit.Certificate{CertificateType: kmipkit.CertificateTypeX509, CertificateValue: []byte{1}},
	} {
		item, err := each.ToItem()
		if err != nil || !reflect.DeepEqual(item, each.Item()) {
			t.Errorf("%T: %v and %v (%v)", each, each.Item(), item, err)
		}
	}
	wrapped := kmipkit.KeyBlock{
		KeyFormatType:   kmipkit.KeyFormatTypeRaw,
		WrappedKeyValue: make([]byte, 24),
		KeyWrappingData: &kmipkit.KeyWrappingData{WrappingMethod: kmipkit.WrappingMethodEncrypt},
	}
	if item := (kmipkit.SymmetricKey{KeyBlock: wrapped}).Item(); item.Find(kmipkit.TagKeyWrappingData) == nil {
		t.Errorf("a wrapped key without its wrapping data: %v", item)
	}
	if item := (kmipkit.KeyBlock{KeyFormatType: kmipkit.KeyFormatTypeRaw}).Item(); item != nil {
		t.Errorf("a Key Block without a key: %v", item)
	}
}

func TestWhatHasNoPlaceIsAnErrorThatNamesIt(t *testing.T) {
	unknown := kmipkit.UsageLimitsUnit(0x80000001)
	item, err := kmipkit.UsageLimits{Total: 100, Unit: unknown}.ToItem()
	if err != nil {
		t.Fatal(err)
	}
	var limits kmipkit.UsageLimits
	if err := limits.FromItem(item); err != nil || limits.Unit != unknown {
		t.Errorf("%+v, %v", limits, err)
	}
	refused := func(err error, name string) {
		t.Helper()
		if !errors.Is(err, kmipkit.StatusInvalidArgument) || !strings.Contains(err.Error(), name) {
			t.Errorf("%v, and not one of %s", err, name)
		}
	}
	refused(limits.FromItem(item.Clone().Add(kmipkit.Integer(0x540001, 7))), "540001")
	refused(limits.FromItem(kmipkit.Structure(kmipkit.TagUsageLimits)), "Usage Limits Total")
	values := func(err error) kmipkit.ErrorValues {
		t.Helper()
		var said *kmipkit.Error
		if !errors.As(err, &said) || said.Values == nil {
			t.Fatalf("no values: %v", err)
		}
		return *said.Values
	}
	if extra := values(limits.FromItem(item.Clone().Add(kmipkit.Integer(0x540001, 7)))); !extra.Unexpected || extra.Missing {
		t.Errorf("not expected: %+v", extra)
	}
	if less := values(limits.FromItem(kmipkit.Structure(kmipkit.TagUsageLimits))); !less.Missing || less.Unexpected ||
		less.Tag != kmipkit.TagUsageLimitsTotal {
		t.Errorf("missing: %+v", less)
	}
	refused(limits.FromItem(kmipkit.Structure(kmipkit.TagName)), "Name")
	refused(limits.FromItem(nil), "no item")
	if limits.Total != 100 {
		t.Errorf("changed by an item that could not be read: %+v", limits)
	}
	_, err = kmipkit.KeyInformation{}.ToItem()
	refused(err, "UniqueIdentifier")
}

func TestTheSecretsOfAStructureAreNotPrinted(t *testing.T) {
	password := kmipkit.SecretText("hunter2")
	credential := kmipkit.CredentialUsernameAndPassword{Username: "ana", Password: &password}
	key := kmipkit.SymmetricKey{KeyBlock: kmipkit.KeyBlock{KeyMaterial: []byte("hunter2")}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if text := fmt.Sprintf(verb, credential) + fmt.Sprintf(verb, key); strings.Contains(text, "hunter2") {
			t.Errorf("%s: %s", verb, text)
		}
	}
	material := key.KeyBlock.KeyMaterial
	key.Wipe()
	credential.Wipe()
	if material[0] != 0 || credential.Password != nil {
		t.Error("not wiped")
	}
}
