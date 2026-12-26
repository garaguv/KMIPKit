package kmipkit_test

import (
	"encoding/hex"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// Each line of crates/kmipkit-ffi/tests/attributes.txt, which Rust wrote: added
// by its name, compared with those bytes and read back.
func TestEveryAttributeIsAddedByItsNameAndReadBack(t *testing.T) {
	text, err := os.ReadFile("../../crates/kmipkit-ffi/tests/attributes.txt")
	if err != nil {
		t.Skipf("outside the repository: %v", err)
	}
	// Go writes initialisms in capitals: OTPCounter.
	methods := map[string]string{}
	of := reflect.TypeFor[*kmipkit.Attributes]()
	for n := range of.NumMethod() {
		methods[strings.ToLower(of.Method(n).Name)] = of.Method(n).Name
	}
	seen := 0
	for line := range strings.Lines(string(text)) {
		if line[0] == '#' {
			continue
		}
		seen++
		parts := strings.Split(strings.TrimRight(line, "\r\n"), "\t")
		if parts[0] == "Name" {
			continue // its text is what it reads, and it has tests of its own
		}
		name := strings.ToLower(parts[0])
		attributes := kmipkit.NewAttributes()
		list := reflect.ValueOf(attributes)
		adder, reader := list.MethodByName(methods["add"+name]), list.MethodByName(methods[name])
		if !adder.IsValid() || !reader.IsValid() {
			t.Errorf("%s: no methods", parts[0])
			continue
		}
		if read := reader.Call(nil); !read[0].IsZero() || !read[1].IsZero() {
			t.Errorf("%s: an empty list has %v", parts[0], read[0])
		}
		value := reflect.New(adder.Type().In(0)).Elem()
		setAttribute(t, value, parts)
		adder.Call([]reflect.Value{value})
		if got := encoded(t, attributes.At(0)); attributes.Len() != 1 || got != parts[4] {
			t.Errorf("%s: %s, and not %s", parts[0], got, parts[4])
		}
		read := reader.Call(nil)
		if parts[2] == "structure" {
			if !read[1].IsNil() {
				t.Fatalf("%s: %v", parts[0], read[1])
			}
			read[0] = read[0].Elem()
		} else if !read[1].Bool() {
			t.Errorf("%s: not found", parts[0])
		}
		if !reflect.DeepEqual(read[0].Interface(), value.Interface()) {
			t.Errorf("%s: read %v, and not %v", parts[0], read[0], value)
		}
	}
	if seen != 122 {
		t.Errorf("%d attributes", seen)
	}
}

func setAttribute(t *testing.T, value reflect.Value, parts []string) {
	t.Helper()
	number, _ := strconv.ParseInt(parts[3], 10, 64)
	switch parts[2] {
	case "structure":
		from := value.Addr().Interface().(interface{ FromItem(*kmipkit.Item) error })
		if err := from.FromItem(sampleItem(t, parts[4])); err != nil {
			t.Fatalf("%s: %v", parts[0], err)
		}
	case "text":
		value.SetString(parts[3])
	case "boolean":
		value.SetBool(parts[3] == "true")
	case "bytes":
		data, _ := hex.DecodeString(parts[3])
		value.SetBytes(data)
	case "date":
		value.Set(reflect.ValueOf(time.Unix(number, 0).UTC()))
	case "long", "integer":
		value.SetInt(number)
	default:
		value.SetUint(uint64(number))
	}
}

func encoded(t *testing.T, item *kmipkit.Item) string {
	t.Helper()
	data, err := kmipkit.Encode(item, kmipkit.EncodingTTLV)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ToUpper(hex.EncodeToString(data))
}

func TestTheFirstAttributeIsReadAndOneOfAnotherTypeIsNot(t *testing.T) {
	attributes := kmipkit.NewAttributes().AddComment("one").AddComment("two").
		AddText(kmipkit.TagActivationDate, "soon")
	if comment, ok := attributes.Comment(); !ok || comment != "one" {
		t.Errorf("%q", comment)
	}
	if date, ok := attributes.ActivationDate(); ok {
		t.Errorf("a text is the date %v", date)
	}
	var none *kmipkit.Attributes
	if state, ok := none.State(); ok {
		t.Errorf("no list has the state %v", state)
	}
}

func TestAnAttributeThatCannotBeReadOrWrittenIsAnErrorThatNamesIt(t *testing.T) {
	attributes := kmipkit.NewAttributes().Add(kmipkit.Structure(kmipkit.TagDigest))
	if _, err := attributes.Digest(); err == nil || !strings.Contains(err.Error(), "Hashing Algorithm") {
		t.Errorf("%v", err)
	}
	// The error of a structure is that of what takes the list.
	attributes = kmipkit.NewAttributes().AddUsageLimits(kmipkit.UsageLimits{Total: 1})
	_, err := kmipkit.KeyBlock{
		KeyFormatType: kmipkit.KeyFormatTypeRaw, KeyMaterial: []byte("k"), Attributes: attributes,
	}.ToItem()
	if err == nil || !strings.Contains(err.Error(), "Unit") {
		t.Errorf("%v", err)
	}
	if attributes.Len() != 1 || attributes.String() == "" {
		t.Errorf("%d attributes: %q", attributes.Len(), attributes)
	}
}
