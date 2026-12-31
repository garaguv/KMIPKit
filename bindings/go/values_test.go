package kmipkit_test

import (
	"bytes"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// payloads are the requests and the answers of every operation, by the methods of a client
// that send the first and give the second, and every type that is inside one.
func payloads(t *testing.T) map[string]reflect.Type {
	t.Helper()
	client := reflect.TypeOf(&kmipkit.Client{})
	request := reflect.TypeOf((*kmipkit.Request)(nil)).Elem()
	response := reflect.TypeOf((*kmipkit.Response)(nil)).Elem()
	found, operations := map[string]reflect.Type{}, 0
	var inside func(reflect.Type)
	inside = func(of reflect.Type) {
		for of.Kind() == reflect.Pointer || of.Kind() == reflect.Slice {
			of = of.Elem()
		}
		if of.PkgPath() != client.Elem().PkgPath() || found[of.Name()] != nil {
			return
		}
		found[of.Name()] = of
		if of.Kind() == reflect.Struct {
			for i := range of.NumField() {
				if of.Field(i).IsExported() {
					inside(of.Field(i).Type)
				}
			}
		}
	}
	for i := range client.NumMethod() {
		of := client.Method(i).Type
		if of.NumIn() == 3 && of.In(2).Kind() == reflect.Pointer && of.In(2).Implements(request) &&
			of.NumOut() == 2 && of.Out(0).Implements(response) {
			inside(of.In(2))
			inside(of.Out(0))
			operations++
		}
	}
	expect(t, operations > 60, fmt.Sprint(operations, " operations"))
	return found
}

const hidden = "s3cr3t s3cr3t"

// secretIn is what a field that holds a secret is given, and how to see whether it is there;
// nil for a field that holds none.
func secretIn(field reflect.Value) (there func() bool) {
	switch field.Interface().(type) {
	case kmipkit.Secret:
		secret := kmipkit.Secret(hidden)
		field.Set(reflect.ValueOf(secret))
		// In the memory, whatever becomes of the field.
		return func() bool { return bytes.ContainsAny(secret, "s3cr3t") }
	case []kmipkit.Secret:
		secret := kmipkit.Secret(hidden)
		field.Set(reflect.ValueOf([]kmipkit.Secret{secret}))
		return func() bool { return bytes.ContainsAny(secret, "s3cr3t") }
	case *kmipkit.Item, []*kmipkit.Item:
		data := []byte(hidden)
		item := kmipkit.Structure(kmipkit.TagAttributes, kmipkit.Bytes(kmipkit.TagData, data))
		held, _ := item.Items[0].AsBytes()
		if field.Kind() == reflect.Slice {
			field.Set(reflect.ValueOf([]*kmipkit.Item{item}))
		} else {
			field.Set(reflect.ValueOf(item))
		}
		return func() bool { return bytes.ContainsAny(held, "s3cr3t") }
	case *kmipkit.Attributes:
		item := kmipkit.Bytes(kmipkit.TagData, []byte(hidden))
		held, _ := item.AsBytes()
		field.Set(reflect.ValueOf(kmipkit.NewAttributes().Add(item)))
		return func() bool { return bytes.ContainsAny(held, "s3cr3t") }
	}
	return nil
}

// TestWipeErasesEverySecret puts a secret in each field of each request, of each answer and
// of each structure that can hold one, wipes it, and looks at the memory.
func TestWipeErasesEverySecret(t *testing.T) {
	type wiped interface{ Wipe() }
	all := payloads(t)
	for name := range structureSamples(t) {
		if one := structureOf(strings.Fields(name)[0]); one != nil {
			of := reflect.TypeOf(one).Elem()
			all[of.Name()] = of
		}
	}
	secrets := 0
	var fill func(value reflect.Value, name string, left map[string]func() bool)
	fill = func(value reflect.Value, name string, left map[string]func() bool) {
		for i := range value.NumField() {
			field, path := value.Field(i), name+"."+value.Type().Field(i).Name
			if !value.Type().Field(i).IsExported() {
				continue
			}
			if there := secretIn(field); there != nil {
				left[path] = there
			} else if field.Kind() == reflect.Struct {
				fill(field, path, left)
			}
		}
	}
	for name, of := range all {
		made := reflect.New(of)
		one, can := made.Interface().(wiped)
		if of.Kind() != reflect.Struct || !can || name == "Item" || name == "Attributes" {
			continue
		}
		left := map[string]func() bool{}
		fill(made.Elem(), name, left)
		for path, there := range left {
			expect(t, there(), path+": the test put nothing in it")
		}
		one.Wipe()
		for path, there := range left {
			if there() {
				t.Error(path + " is not wiped")
			}
			secrets++
		}
	}
	expect(t, secrets > 150, fmt.Sprint(secrets, " secrets"))
}

// TestASecretIsNotWritten looks at the ways a secret is written by itself.
func TestASecretIsNotWritten(t *testing.T) {
	type said interface {
		String() string
		GoString() string
		MarshalText() ([]byte, error)
	}
	for _, secret := range []said{kmipkit.Secret(hidden), kmipkit.SecretText(hidden)} {
		for _, text := range []string{secret.String(), secret.GoString(), string(must(secret.MarshalText()))} {
			expect(t, text == "<redacted>", text)
		}
	}
}

// namesOf compares what String says of the values of an enumeration with the names that the
// library writes, which have no spaces nor signs, and
// other capitals: 3DES is DES3 there.
func namesOf[T interface {
	~uint32
	fmt.Stringer
}](t *testing.T, tag kmipkit.Tag) {
	t.Helper()
	signs, known := regexp.MustCompile(`[^A-Za-z0-9]`), 0
	for value := range uint32(512) {
		_, name, _ := strings.Cut(kmipkit.Enumeration(tag, value).String(), ": ")
		if name == "" || strings.Contains(name, "0x") {
			continue
		}
		text := T(value).String()
		if text == "3DES" {
			text = name
		}
		if !strings.EqualFold(signs.ReplaceAllString(text, ""), signs.ReplaceAllString(name, "")) {
			t.Errorf("%s %d: %q, not %q", tag, value, text, name)
		}
		known++
	}
	expect(t, known > 0, tag.String()+": no value has a name")
	expect(t, T(0x7FFFFFF0).String() == "0x7FFFFFF0", tag.String()+": "+T(0x7FFFFFF0).String())
}

func TestTheNamesOfTheConstants(t *testing.T) {
	// The library writes these two as numbers.
	expect(t, kmipkit.PKCS11FunctionCInitialize.String() == "C_Initialize", "a function of PKCS#11")
	expect(t, kmipkit.PKCS11ReturnCode(0).String() == "OK", "a return code of PKCS#11")
	namesOf[kmipkit.AdjustmentType](t, kmipkit.TagAdjustmentType)
	namesOf[kmipkit.AlternativeNameType](t, kmipkit.TagAlternativeNameType)
	namesOf[kmipkit.AsynchronousIndicator](t, kmipkit.TagAsynchronousIndicator)
	namesOf[kmipkit.AttestationType](t, kmipkit.TagAttestationType)
	namesOf[kmipkit.BatchErrorContinuationOption](t, kmipkit.TagBatchErrorContinuationOption)
	namesOf[kmipkit.BlockCipherMode](t, kmipkit.TagBlockCipherMode)
	namesOf[kmipkit.CancellationResult](t, kmipkit.TagCancellationResult)
	namesOf[kmipkit.CertificateRequestType](t, kmipkit.TagCertificateRequestType)
	namesOf[kmipkit.CertificateType](t, kmipkit.TagCertificateType)
	namesOf[kmipkit.ClientRegistrationMethod](t, kmipkit.TagClientRegistrationMethod)
	namesOf[kmipkit.CredentialType](t, kmipkit.TagCredentialType)
	namesOf[kmipkit.CryptographicAlgorithm](t, kmipkit.TagCryptographicAlgorithm)
	namesOf[kmipkit.DRBGAlgorithm](t, kmipkit.TagDRBGAlgorithm)
	namesOf[kmipkit.Data](t, kmipkit.TagData)
	namesOf[kmipkit.DeactivationReasonCode](t, kmipkit.TagDeactivationReasonCode)
	namesOf[kmipkit.DerivationMethod](t, kmipkit.TagDerivationMethod)
	namesOf[kmipkit.DestroyAction](t, kmipkit.TagDestroyAction)
	namesOf[kmipkit.DigitalSignatureAlgorithm](t, kmipkit.TagDigitalSignatureAlgorithm)
	namesOf[kmipkit.EncodingOption](t, kmipkit.TagEncodingOption)
	namesOf[kmipkit.EndpointRole](t, kmipkit.TagEndpointRole)
	namesOf[kmipkit.Ephemeral](t, kmipkit.TagEphemeral)
	namesOf[kmipkit.FIPS186Variation](t, kmipkit.TagFIPS186Variation)
	namesOf[kmipkit.HashingAlgorithm](t, kmipkit.TagHashingAlgorithm)
	namesOf[kmipkit.InteropFunction](t, kmipkit.TagInteropFunction)
	namesOf[kmipkit.KEMAlgorithm](t, kmipkit.TagKEMAlgorithm)
	namesOf[kmipkit.KeyCompressionType](t, kmipkit.TagKeyCompressionType)
	namesOf[kmipkit.KeyFormatType](t, kmipkit.TagKeyFormatType)
	namesOf[kmipkit.KeyRoleType](t, kmipkit.TagKeyRoleType)
	namesOf[kmipkit.KeyValueLocationType](t, kmipkit.TagKeyValueLocationType)
	namesOf[kmipkit.KeyWrapType](t, kmipkit.TagKeyWrapType)
	namesOf[kmipkit.LinkType](t, kmipkit.TagLinkType)
	namesOf[kmipkit.NISTKeyType](t, kmipkit.TagNISTKeyType)
	namesOf[kmipkit.NameType](t, kmipkit.TagNameType)
	namesOf[kmipkit.OTPAlgorithm](t, kmipkit.TagOTPAlgorithm)
	namesOf[kmipkit.ObjectClass](t, kmipkit.TagObjectClass)
	namesOf[kmipkit.ObjectGroupMember](t, kmipkit.TagObjectGroupMember)
	namesOf[kmipkit.ObjectType](t, kmipkit.TagObjectType)
	namesOf[kmipkit.Operation](t, kmipkit.TagOperation)
	namesOf[kmipkit.PaddingMethod](t, kmipkit.TagPaddingMethod)
	namesOf[kmipkit.ProcessingStage](t, kmipkit.TagProcessingStage)
	namesOf[kmipkit.ProfileName](t, kmipkit.TagProfileName)
	namesOf[kmipkit.ProtectionLevel](t, kmipkit.TagProtectionLevel)
	namesOf[kmipkit.PutFunction](t, kmipkit.TagPutFunction)
	namesOf[kmipkit.QueryFunction](t, kmipkit.TagQueryFunction)
	namesOf[kmipkit.RNGAlgorithm](t, kmipkit.TagRNGAlgorithm)
	namesOf[kmipkit.RNGMode](t, kmipkit.TagRNGMode)
	namesOf[kmipkit.RecommendedCurve](t, kmipkit.TagRecommendedCurve)
	namesOf[kmipkit.ResultReason](t, kmipkit.TagResultReason)
	namesOf[kmipkit.ResultStatus](t, kmipkit.TagResultStatus)
	namesOf[kmipkit.RevocationReasonCode](t, kmipkit.TagRevocationReasonCode)
	namesOf[kmipkit.RotateNameType](t, kmipkit.TagRotateNameType)
	namesOf[kmipkit.SecretDataType](t, kmipkit.TagSecretDataType)
	namesOf[kmipkit.ShreddingAlgorithm](t, kmipkit.TagShreddingAlgorithm)
	namesOf[kmipkit.SplitKeyMethod](t, kmipkit.TagSplitKeyMethod)
	namesOf[kmipkit.SplitKeyPolynomial](t, kmipkit.TagSplitKeyPolynomial)
	namesOf[kmipkit.State](t, kmipkit.TagState)
	namesOf[kmipkit.TicketType](t, kmipkit.TagTicketType)
	namesOf[kmipkit.UniqueIdentifier](t, kmipkit.TagUniqueIdentifier)
	namesOf[kmipkit.UnwrapMode](t, kmipkit.TagUnwrapMode)
	namesOf[kmipkit.UsageLimitsUnit](t, kmipkit.TagUsageLimitsUnit)
	namesOf[kmipkit.ValidationAuthorityType](t, kmipkit.TagValidationAuthorityType)
	namesOf[kmipkit.ValidationType](t, kmipkit.TagValidationType)
	namesOf[kmipkit.ValidityIndicator](t, kmipkit.TagValidityIndicator)
	namesOf[kmipkit.WrappingMethod](t, kmipkit.TagWrappingMethod)
}

// Each With method of a request and of a structure gives the field of its name, and
// no other.
func TestTheMethodsOfAStructureGiveItsFields(t *testing.T) {
	item := kmipkit.Text(kmipkit.TagComment, "x")
	source := reflect.TypeFor[kmipkit.ItemSource]()
	tried := 0
	for name, of := range withMethods(t) {
		for i := range of.NumField() {
			field := of.Field(i)
			if !field.IsExported() {
				continue
			}
			method, there := reflect.PointerTo(of).MethodByName("With" + field.Name)
			expect(t, there, name+" has no method for "+field.Name)
			made, expected := reflect.New(of), reflect.New(of)
			takes := method.Type.In(1)
			var given []reflect.Value
			switch {
			case method.Type.IsVariadic() && takes.Elem() == source:
				given = []reflect.Value{reflect.ValueOf(item), reflect.ValueOf(item)}
				expected.Elem().Field(i).Set(reflect.ValueOf([]*kmipkit.Item{item, item}))
			case takes == source:
				given = []reflect.Value{reflect.ValueOf(item)}
				expected.Elem().Field(i).Set(given[0])
			default:
				value := someValue(takes)
				given = []reflect.Value{value}
				expected.Elem().Field(i).Set(value)
			}
			back := made.MethodByName("With" + field.Name).Call(given)[0]
			expect(t, back.Pointer() == made.Pointer(), name+" is not returned")
			expect(t, !expected.Elem().IsZero(), name+"."+field.Name+" was given nothing")
			expect(t, reflect.DeepEqual(made.Interface(), expected.Interface()), name+"."+field.Name)
			tried++
		}
	}
	expect(t, tried > 400, fmt.Sprint(tried))
}

// someValue is a value of the type that is not its zero.
func someValue(of reflect.Type) reflect.Value {
	value := reflect.New(of).Elem()
	switch of.Kind() {
	case reflect.Pointer:
		value.Set(reflect.New(of.Elem()))
	case reflect.Slice:
		value.Set(reflect.MakeSlice(of, 2, 2))
	case reflect.String:
		value.SetString("x")
	case reflect.Bool:
		value.SetBool(true)
	case reflect.Struct:
		// The first has no name: it is what asks for those of the others.
		first := 0
		for first < of.NumField()-1 && !of.Field(first).IsExported() {
			first++
		}
		value.Field(first).Set(someValue(of.Field(first).Type))
	case reflect.Int32, reflect.Int64:
		value.SetInt(3)
	default:
		value.SetUint(3)
	}
	return value
}

// withMethods are the requests and the structures.
func withMethods(t *testing.T) map[string]reflect.Type {
	t.Helper()
	all := payloads(t)
	for name := range all {
		if !strings.HasSuffix(name, "Request") {
			delete(all, name)
		}
	}
	for name := range structureSamples(t) {
		if one := structureOf(strings.Fields(name)[0]); one != nil {
			of := reflect.TypeOf(one).Elem()
			all[of.Name()] = of
		}
	}
	return all
}
