package kmipkit_test

// What tests/c/abi.c checks of the C ABI, checked of the binding: names,
// items, attributes, a key's life, KMIP 3.0, batches, a pool from several
// goroutines, errors, a transport and a handler, a listener, and the
// asynchronous pool.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/cosmian"
)

var ctx = context.Background()

func TestNamesAndStatuses(t *testing.T) {
	expect(t, kmipkit.StatusOK.String() == "OK", "status OK")
	expect(t, kmipkit.StatusTimeout.String() == "TIMEOUT", "status TIMEOUT")
	expect(t, kmipkit.StatusInvalidArgument.String() == "INVALID_ARGUMENT", "status INVALID_ARGUMENT")
	expect(t, kmipkit.TagUniqueIdentifier.String() == "Unique Identifier", "tag name")
	expect(t, kmipkit.Tag(0x123456).String() == "0x123456", "unknown tag")
	expect(t, kmipkit.ObjectTypeSymmetricKey.String() == "Symmetric Key", "value name")
	expect(t, kmipkit.OperationReKey.String() == "Re-key", "operation name")
	name, ok := kmipkit.ValueName(kmipkit.TagObjectType, uint32(kmipkit.ObjectTypeSymmetricKey))
	expect(t, ok && name == "Symmetric Key", "ValueName")
	_, ok = kmipkit.ValueName(kmipkit.TagObjectType, 0x7777)
	expect(t, !ok, "ValueName of nothing")
	name, ok = kmipkit.ValueName(kmipkit.TagCryptographicUsageMask, uint32(kmipkit.CryptographicUsageMaskEncrypt))
	expect(t, ok && name == "Encrypt", "ValueName of a bit")
	expect(t, kmipkit.TagUniqueIdentifier.InVersion(kmipkit.Version20), "in 2.0")
	expect(t, kmipkit.TagRotateName.InVersion(kmipkit.Version21), "Rotate Name in 2.1")
	expect(t, !kmipkit.TagRotateName.InVersion(kmipkit.Version20), "Rotate Name not in 2.0")
	expect(t, len(kmipkit.LibraryVersion()) >= 5, "library version")
	expect(t, strings.Contains(filepath.Base(kmipkit.LibraryPath()), "kmipkit_c"), "library path "+kmipkit.LibraryPath())
	openssl := kmipkit.OpenSSLVersion()
	expect(t, strings.HasPrefix(openssl, "OpenSSL "), "OpenSSL version "+openssl)
	expect(t, kmipkit.ABIVersion() == kmipkit.ABI && kmipkit.ABI >= 1, "the ABI of the library is the package's")
	expect(t, regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(kmipkit.ModuleVersion), "module version "+kmipkit.ModuleVersion)
	expect(t, kmipkit.Version21.String() == "2.1", "version")
	product, ok := kmipkit.VendorProduct("cosmian")
	expect(t, ok && product == "Cosmian KMS", "vendor product")
	_, ok = kmipkit.VendorProduct("no such product")
	expect(t, !ok, "no vendor product")
	expect(t, slices.Contains(kmipkit.VendorProducts(), "Cosmian KMS"), "products")
	var listed int
	for _, entry := range kmipkit.VendorTags("cosmian") {
		if entry.WireName == "CertificateAttributes" {
			listed++
			tag, _ := kmipkit.VendorTag("Cosmian KMS", "CertificateAttributes")
			expect(t, entry.Value == uint32(tag) && entry.ItemType == kmipkit.ItemTypeStructure &&
				entry.Since == "5.30.0" && !entry.Introduced && entry.Enumeration == "", "a tag of a vendor")
		}
	}
	for _, entry := range kmipkit.VendorValues("cosmian") {
		if entry.WireName == "GCMSIV" {
			listed++
			expect(t, entry.Enumeration == "Block Cipher Mode" && len(entry.Tags) == 1 &&
				entry.Tags[0] == kmipkit.TagBlockCipherMode, "a value of a vendor")
		}
	}
	expect(t, listed == 2 && len(kmipkit.VendorTags("no such product")) == 0, "what a vendor adds")
	tag, ok := kmipkit.VendorTag("Cosmian KMS", "CertificateAttributes")
	expect(t, ok && tag == cosmian.TagCertificateAttributes, "vendor tag")
	expect(t, tag >= kmipkit.TagExtensionFirst && tag <= kmipkit.TagExtensionLast, "vendor range")
	expect(t, uint32(cosmian.BlockCipherModeGCMSIV) >= kmipkit.EnumerationExtensionFirst, "vendor value")
	value, ok := kmipkit.VendorValue("Cosmian KMS", kmipkit.TagBlockCipherMode, "GCMSIV")
	expect(t, ok && value == uint32(cosmian.BlockCipherModeGCMSIV), "vendor value by name")

	mask, ok := kmipkit.DescribeMask(kmipkit.TagCryptographicUsageMask,
		uint32(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
	expect(t, ok && mask == "Encrypt | Decrypt", "DescribeMask")
	expect(t, (kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt).String() == "Encrypt | Decrypt", "mask String")
	expect(t, kmipkit.CryptographicUsageMask(0).String() == "0", "empty mask")
	expect(t, (kmipkit.ObjectClassMaskUser|kmipkit.ObjectClassMaskSystem).String() == "User | System", "object class mask")
	expect(t, kmipkit.ProtectionStorageMask(0).String() == "0", "empty protection storage mask")
	expect(t, kmipkit.StorageStatusMask(0).String() == "0", "empty storage status mask")
	_, ok = kmipkit.DescribeMask(kmipkit.TagObjectType, 1)
	expect(t, !ok, "no mask")
}

func TestItems(t *testing.T) {
	parameters := kmipkit.Structure(kmipkit.TagCryptographicParameters,
		kmipkit.Enumeration(kmipkit.TagBlockCipherMode, kmipkit.BlockCipherModeGCM),
		kmipkit.Integer(kmipkit.TagTagLength, 16),
		kmipkit.Text(kmipkit.TagNameValue, "héllo"))

	before, err := kmipkit.UniqueIdentifierItem(kmipkit.TagUniqueIdentifier, "a-key", kmipkit.Version21)
	expect(t, err == nil && before.Type == kmipkit.ItemTypeTextString, "identifier in 2.1")
	since, err := kmipkit.UniqueIdentifierItem(kmipkit.TagUniqueIdentifier, "a-key", kmipkit.Version30)
	expect(t, err == nil && since.Type == kmipkit.ItemTypeIdentifier, "identifier in 3.0")
	_, err = kmipkit.UniqueIdentifierItem(kmipkit.TagUniqueIdentifier, "a-key", 7)
	expect(t, err != nil, "identifier in no version")

	mask := kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
		kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)
	bits, ok := mask.AsInteger()
	expect(t, ok && bits == 12 && mask.Type == kmipkit.ItemTypeInteger, "mask")

	mode, ok := parameters.Child(kmipkit.TagBlockCipherMode).AsEnumeration()
	expect(t, ok && kmipkit.BlockCipherMode(mode) == kmipkit.BlockCipherModeGCM, "child")
	_, ok = parameters.Items[0].AsInteger()
	expect(t, !ok, "not an integer")
	text, ok := parameters.Find(kmipkit.TagNameValue).AsText()
	expect(t, ok && text == "héllo", "find")

	for _, encoding := range []kmipkit.Encoding{kmipkit.EncodingTTLV, kmipkit.EncodingJSON, kmipkit.EncodingXML} {
		encoded, err := kmipkit.Encode(parameters, encoding)
		if err != nil {
			t.Fatalf("encode %v: %v", encoding, err)
		}
		decoded, err := kmipkit.Decode(encoding, encoded)
		if err != nil {
			t.Fatalf("decode %v: %v", encoding, err)
		}
		expect(t, len(decoded.Items) == 3, "decoded "+encoding.String())
		text, _ := decoded.Find(kmipkit.TagNameValue).AsText()
		expect(t, text == "héllo", "text decoded "+encoding.String())
	}
	expect(t, strings.Contains(parameters.String(), "GCM"), "describe")

	// Every type, there and back through the library.
	when := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	every := kmipkit.Structure(kmipkit.TagAttributes,
		kmipkit.Integer(kmipkit.TagCryptographicLength, -5),
		kmipkit.LongInteger(kmipkit.TagUsageLimitsTotal, 1<<40),
		kmipkit.BigInteger(kmipkit.TagModulus, []byte{0x01, 0x00, 0x01, 0x00, 0, 0, 0, 0}),
		kmipkit.Boolean(kmipkit.TagSensitive, true),
		kmipkit.Bytes(kmipkit.TagKeyMaterial, []byte{1, 2, 3}),
		kmipkit.DateTime(kmipkit.TagActivationDate, when),
		kmipkit.Interval(kmipkit.TagLeaseTime, 3600),
		kmipkit.DateTimeExtended(kmipkit.TagActivationDate, when.Add(time.Microsecond)),
		kmipkit.Identifier(kmipkit.TagUniqueIdentifier, "id"),
		kmipkit.Reference(kmipkit.TagUniqueIdentifier, "ref"),
		kmipkit.NameReference(kmipkit.TagUniqueIdentifier, "name"))
	encoded, err := kmipkit.Encode(every, kmipkit.EncodingTTLV)
	if err != nil {
		t.Fatalf("encode every type: %v", err)
	}
	back, err := kmipkit.Decode(kmipkit.EncodingTTLV, encoded)
	if err != nil {
		t.Fatalf("decode every type: %v", err)
	}
	if fmt.Sprint(back.Items) != fmt.Sprint(every.Items) {
		t.Errorf("every type: %v != %v", back.Items, every.Items)
	}
	for n := range every.Items {
		a, b := *every.Items[n], *back.Items[n]
		if a.Tag != b.Tag || a.Type != b.Type || a.Number != b.Number || a.Bool != b.Bool ||
			a.Text != b.Text || !bytes.Equal(a.Bytes, b.Bytes) {
			t.Errorf("item %d: %+v != %+v", n, a, b)
		}
	}
	got, _ := back.Items[5].AsDateTime()
	expect(t, got.Equal(when), "date time")

	// The names of a vendor in JSON and XML.
	theirs := kmipkit.Structure(cosmian.TagCertificateAttributes,
		kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey))
	names := &kmipkit.Naming{Vendors: []string{"cosmian"}, VendorNames: true, HexadecimalEnumerations: true}
	for _, encoding := range []kmipkit.Encoding{kmipkit.EncodingJSON, kmipkit.EncodingXML} {
		plain, err := kmipkit.Encode(theirs, encoding)
		expect(t, err == nil && !strings.Contains(string(plain), "CertificateAttributes") &&
			strings.Contains(string(plain), "SymmetricKey"), "plain "+encoding.String())
		named, err := kmipkit.EncodeNaming(theirs, encoding, names)
		expect(t, err == nil && strings.Contains(string(named), "CertificateAttributes") &&
			strings.Contains(string(named), "0x00000002"), "named "+encoding.String())
		back, err := kmipkit.DecodeNaming(encoding, named, names)
		expect(t, err == nil && back.Tag == cosmian.TagCertificateAttributes, "decoded named")
		_, err = kmipkit.Decode(encoding, named)
		expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "unknown vendor name")
	}
	_, err = kmipkit.EncodeNaming(theirs, kmipkit.EncodingJSON, &kmipkit.Naming{Vendors: []string{"no such product"}})
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "unknown product")

	// The text for a person names what is the vendor's only when told whose.
	expect(t, !strings.Contains(theirs.String(), "Certificate Attributes"), "described plainly")
	described, err := theirs.DescribeNaming(names)
	expect(t, err == nil && strings.HasPrefix(described, "Certificate Attributes\n"), "described by name: "+described)
	described, err = theirs.DescribeNaming(nil)
	expect(t, err == nil && described == theirs.String(), "described with no names")
	_, err = theirs.DescribeNaming(&kmipkit.Naming{Vendors: []string{"no such product"}})
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "described with an unknown product")

	// An item read within limits: its size in bytes, and how deep it nests.
	for _, encoding := range []kmipkit.Encoding{kmipkit.EncodingTTLV, kmipkit.EncodingJSON, kmipkit.EncodingXML} {
		whole, err := kmipkit.Encode(theirs, encoding)
		expect(t, err == nil, "encoded "+encoding.String())
		back, err := kmipkit.DecodeWith(encoding, whole, nil, len(whole), 2)
		expect(t, err == nil && back.Tag == theirs.Tag && len(back.Items) == 1, "within limits "+encoding.String())
		_, err = kmipkit.DecodeWith(encoding, whole, nil, 0, 0)
		expect(t, err == nil, "default limits "+encoding.String())
		_, err = kmipkit.DecodeWith(encoding, whole, nil, len(whole)-1, 0)
		expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "too large "+encoding.String())
		_, err = kmipkit.DecodeWith(encoding, whole, nil, 0, 1)
		expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "too deep "+encoding.String())
		_, err = kmipkit.DecodeWith(encoding, whole, nil, -1, 0)
		expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "negative "+encoding.String())
	}

	// As deep as what is read is made again for C; more is refused.
	deepest := kmipkit.Structure(kmipkit.TagAttributeValue)
	for range 127 {
		deepest = kmipkit.Structure(kmipkit.TagAttributeValue, deepest)
	}
	_, err = deepest.DescribeNaming(&kmipkit.Naming{})
	expect(t, err == nil, "128 levels are described")
	_, err = kmipkit.Structure(kmipkit.TagAttributeValue, deepest).DescribeNaming(&kmipkit.Naming{})
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "129 levels are refused")

	// Whether the options of a listener ask who connects for a certificate.
	expect(t, (&kmipkit.ListenerOptions{}).VerifiesClients(), "verifies by default")
	expect(t, !(&kmipkit.ListenerOptions{InsecureAcceptAnyone: true}).VerifiesClients(), "accepts anyone")

	// What is not KMIP is an error with a message, not a crash.
	_, err = kmipkit.Decode(kmipkit.EncodingTTLV, []byte{1, 2, 3})
	var failure *kmipkit.Error
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusInvalidArgument && failure.Message != "", "garbage")

	// An item the library cannot make is an error, not a crash.
	_, err = kmipkit.Encode(kmipkit.Structure(0x12), kmipkit.EncodingTTLV)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "not a tag")
	_, err = kmipkit.Encode(kmipkit.Structure(kmipkit.TagAttributes, nil), kmipkit.EncodingTTLV)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "nil child")
	// Nor is another number written in the place of one that does not fit.
	for _, item := range []kmipkit.Item{
		{Tag: kmipkit.TagCryptographicLength, Type: kmipkit.ItemTypeInteger, Number: 1<<32 + 256},
		{Tag: kmipkit.TagState, Type: kmipkit.ItemTypeEnumeration, Number: -1},
		{Tag: kmipkit.TagLeaseTime, Type: kmipkit.ItemTypeInterval, Number: 1 << 32},
	} {
		_, err = kmipkit.Encode(&item, kmipkit.EncodingTTLV)
		expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "a number that does not fit in "+item.Type.String())
	}
	for _, item := range []*kmipkit.Item{kmipkit.Integer(kmipkit.TagCryptographicLength, math.MinInt32),
		kmipkit.Enumeration(kmipkit.TagState, uint32(math.MaxUint32)), kmipkit.Interval(kmipkit.TagLeaseTime, math.MaxUint32)} {
		_, err = kmipkit.Encode(item, kmipkit.EncodingTTLV)
		expect(t, err == nil, fmt.Sprint(item.Type, " at its limit: ", err))
	}

	clone := parameters.Clone()
	clone.Items[0].Number = 1
	expect(t, parameters.Items[0].Number == int64(kmipkit.BlockCipherModeGCM), "clone is deep")
}

func TestAttributes(t *testing.T) {
	attributes := kmipkit.NewAttributes().
		AddName("a key", 0).
		AddBoolean(kmipkit.TagSensitive, true).
		AddDateTime(kmipkit.TagActivationDate, time.Unix(978307200, 0)).
		Add(kmipkit.Text(kmipkit.TagObjectGroup, "group"))
	expect(t, attributes.Len() == 4, "count")
	sensitive, ok := attributes.Get(kmipkit.TagSensitive).AsBoolean()
	expect(t, ok && sensitive, "get")
	expect(t, attributes.Get(kmipkit.TagState) == nil, "absent")
	expect(t, attributes.At(2).Tag == kmipkit.TagActivationDate, "at")
	name, ok := attributes.Name()
	expect(t, ok && name == "a key", "name")
}

// trace counts what the trace function is told.
type trace struct {
	mu                                    sync.Mutex
	requests, responses, failed           int
	asynchronous, vendorFields            int
	requestWithoutMessage, eventsWithText int
}

func (tr *trace) on(event kmipkit.Event) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if event.Text != "" {
		tr.eventsWithText++
	}
	switch event.Kind {
	case kmipkit.EventRequest:
		tr.requests++
		if !strings.Contains(event.Message, "RequestMessage") {
			tr.requestWithoutMessage++
		}
		if strings.Contains(event.Message, "AsynchronousIndicator") {
			tr.asynchronous++
		}
		if strings.Contains(event.Message, "0x540002: (hidden)") {
			tr.vendorFields++
		}
	case kmipkit.EventResponse:
		tr.responses++
	case kmipkit.EventFailed:
		tr.failed++
	}
}

func (tr *trace) marks() int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return tr.asynchronous + tr.vendorFields
}

// aesKey is the request of an AES key of 256 bits called name.
func aesKey(name string) *kmipkit.CreateRequest {
	return &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
				kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)).
			AddName(name, 0),
	}
}

func createKey(t *testing.T, client *kmipkit.Client, name string) string {
	t.Helper()
	created, err := client.Create(ctx, aesKey(name))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	expect(t, created.ObjectType == kmipkit.ObjectTypeSymmetricKey, "created a symmetric key")
	expect(t, created.UniqueIdentifier.Kind == kmipkit.IDText && created.UniqueIdentifier.Text != "", "identifier")
	expect(t, len(created.RawTTLV) > 8 || len(created.RawJSON) > 8, "the response as it arrived")
	// Only the encoding the response arrived in is there; the others are nil.
	expect(t, (created.RawTTLV == nil) != (created.RawJSON == nil) && created.RawXML == nil, "one encoding")
	return created.UniqueIdentifier.Text
}

func destroy(t *testing.T, client *kmipkit.Client, id string) {
	t.Helper()
	destroyed, err := client.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.TextID(id)})
	if err != nil {
		t.Fatalf("destroy: %v", err)
	}
	expect(t, destroyed.UniqueIdentifier.Text == id, "destroyed that one")
}

func TestKeyLifecycle(t *testing.T) {
	s := needServer(t)
	tr := &trace{}
	options := s.options()
	options.Trace = tr.on
	client := s.connect(t, options)
	expect(t, client.Version() == kmipkit.Version21, "version")

	id := createKey(t, client, "go-test-key")
	get := &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)}
	got, err := client.Get(ctx, get)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	expect(t, got.ObjectType == kmipkit.ObjectTypeSymmetricKey && got.UniqueIdentifier.Text == id, "got")
	expect(t, got.Object.Tag == kmipkit.TagSymmetricKey, "object")
	material, _ := got.Object.Find(kmipkit.TagKeyMaterial).AsBytes()
	expect(t, len(material) == 32, "key material")
	key, err := kmipkit.ObjectKeyBytes(got.Object, client.Version())
	expect(t, err == nil && bytes.Equal(key, material), "key bytes")
	expect(t, fmt.Sprintf("%v %x %s", key, key, key) == "<redacted> <redacted> <redacted>", "a secret does not print")
	got.Wipe()
	for _, b := range material {
		if b != 0 {
			t.Errorf("Wipe left the key material")
			break
		}
	}

	// A request the caller got wrong never leaves: nothing was sent.
	_, err = client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.ID{Kind: 77}})
	var failure *kmipkit.Error
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusInvalidArgument &&
		strings.HasPrefix(failure.Message, "KMIPKit: UniqueIdentifier: ") && failure.NothingWasSent, "wrong request: "+fmt.Sprint(err))

	// What the server refuses comes back with its reason.
	missing := &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("no-such-object")}
	_, err = client.Get(ctx, missing)
	expect(t, errors.Is(err, kmipkit.StatusServer), "refused")
	expect(t, errors.As(err, &failure) && failure.ResultStatus == kmipkit.ResultStatusOperationFailed &&
		(failure.ResultReason == kmipkit.ResultReasonItemNotFound || failure.ResultReason == kmipkit.ResultReasonObjectNotFound) &&
		!failure.NothingWasSent && !failure.ConnectionFailure, "the reason")

	// A request can be checked and read before it is sent.
	expect(t, client.ValidateRequest(get, nil) == nil, "validate")
	preview, err := client.PreviewRequest(get, nil)
	expect(t, err == nil && strings.Contains(preview, "Get") && strings.Contains(preview, id), "preview")
	byName := &kmipkit.GetRequest{UniqueIdentifier: kmipkit.NameID("a-name")}
	err = client.ValidateRequest(byName, nil)
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusInvalidRequest &&
		failure.NothingWasSent && failure.NotInVersion && failure.Hint != "", "not in 2.1")
	_, err = client.PreviewRequest(byName, nil)
	expect(t, errors.Is(err, kmipkit.StatusInvalidRequest), "no preview")

	// A request is sent with more than its fields.
	call := &kmipkit.CallOptions{
		Asynchronous: kmipkit.AsynchronousIndicatorProhibited,
		Extensions:   []*kmipkit.Item{kmipkit.Text(kmipkit.TagExtensionFirst+2, "a vendor's field")},
	}
	before := tr.marks()
	err = client.SendWith(ctx, get, &kmipkit.GetResponse{}, call)
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusServer &&
		strings.Contains(failure.ResultMessage, "0x540002") && !failure.NotInVersion, "vendor field")
	expect(t, tr.marks() == before+2, "traced with both")
	call.Extensions = nil
	response := &kmipkit.GetResponse{}
	expect(t, client.SendWith(ctx, get, response, call) == nil && response.ObjectType == kmipkit.ObjectTypeSymmetricKey, "asynchronous indicator")
	expect(t, tr.marks() == before+3, "traced with one")
	call.Asynchronous = 77
	err = client.SendWith(ctx, get, response, call)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "no such indicator")
	err = client.Send(ctx, get, &kmipkit.DestroyResponse{})
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "response of another operation")

	// An attribute of a later version is refused, unless it is raw.
	later := &kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().Add(kmipkit.Text(kmipkit.TagCertificateSubjectDN, "x"))}
	expect(t, errors.Is(client.ValidateRequest(later, nil), kmipkit.StatusInvalidRequest), "checked attribute")
	later.Attributes = kmipkit.NewAttributes().AddRaw(kmipkit.Text(kmipkit.TagCertificateSubjectDN, "x"))
	expect(t, client.ValidateRequest(later, nil) == nil, "raw attribute")

	// A value of a later version, unless the values are sent as given.
	newer := &kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmMLKEM768))}
	err = client.ValidateRequest(newer, &kmipkit.CallOptions{})
	expect(t, errors.As(err, &failure) && failure.NotInVersion, "value of 3.0")
	asGiven := &kmipkit.CallOptions{ValuesAsGiven: true}
	expect(t, client.ValidateRequest(newer, asGiven) == nil, "as given")
	inBatch := client.NewBatch()
	locate := &kmipkit.LocateRequest{Attributes: newer.Attributes}
	_, err = inBatch.Add(locate, &kmipkit.LocateResponse{})
	expect(t, errors.As(err, &failure) && failure.NotInVersion && inBatch.Len() == 0, "value of 3.0 in a batch")
	inBatch.ValuesAsGiven = true
	added(inBatch.Add(locate, &kmipkit.LocateResponse{}))
	_, err = client.SendBatch(ctx, inBatch)
	expect(t, err == nil, "a batch as given")
	asGiven.Asynchronous = kmipkit.AsynchronousIndicatorOptional
	preview, err = client.PreviewRequest(newer, asGiven)
	expect(t, err == nil && strings.Contains(preview, "AsynchronousIndicator"), "preview with indicator")

	// The payload of a response as it arrived.
	payload, err := client.SendRaw(ctx, get, nil)
	expect(t, err == nil && payload.Tag == kmipkit.TagResponsePayload, "raw payload")
	objectType, _ := payload.Child(kmipkit.TagObjectType).AsEnumeration()
	expect(t, kmipkit.ObjectType(objectType) == kmipkit.ObjectTypeSymmetricKey && payload.Child(kmipkit.TagSymmetricKey) != nil, "raw fields")
	_, err = client.SendRaw(ctx, missing, nil)
	expect(t, errors.Is(err, kmipkit.StatusServer), "raw refused")

	// Nothing is set apart from what a raw send gives: the attribute the
	// server of the test writes against KMIP (a Short Unique Identifier as a
	// Text String) is there, whether nobody, the call or the connection says
	// to keep such attributes apart.
	attributesOf := &kmipkit.GetAttributesRequest{UniqueIdentifier: kmipkit.TextID(id)}
	keep := &kmipkit.CallOptions{UnreadableAttributes: kmipkit.UnreadableAttributesKeep}
	for told, options := range []*kmipkit.CallOptions{nil, keep, nil} {
		if told == 2 {
			expect(t, client.SetSettings(kmipkit.Settings{UnreadableAttributes: kmipkit.UnreadableAttributesKeep}) == nil, "keep")
		}
		raw, err := client.SendRaw(ctx, attributesOf, options)
		shortID := raw.Child(kmipkit.TagAttributes).Child(kmipkit.TagShortUniqueIdentifier)
		expect(t, err == nil && shortID != nil && shortID.Type == kmipkit.ItemTypeTextString,
			fmt.Sprint("raw keeps every attribute, ", told, ": ", err))
	}
	// A typed answer does set it apart.
	read, err := client.GetAttributes(ctx, attributesOf)
	expect(t, err == nil && len(read.UnreadAttributes) == 1 &&
		read.UnreadAttributes[0].Tag == kmipkit.TagShortUniqueIdentifier, fmt.Sprint("typed sets it apart: ", err))
	expect(t, client.SetSettings(kmipkit.Settings{UnreadableAttributes: kmipkit.UnreadableAttributesFail}) == nil, "fail")

	// An operation the server does not have.
	_, err = client.Check(ctx, &kmipkit.CheckRequest{UniqueIdentifier: kmipkit.TextID(id)})
	expect(t, errors.As(err, &failure) && failure.ResultReason == kmipkit.ResultReasonOperationNotSupported && failure.Hint != "", "not supported")

	// A context that is done stops the call before it is sent.
	done, cancel := context.WithCancel(ctx)
	cancel()
	_, err = client.Get(done, get)
	expect(t, errors.Is(err, context.Canceled), "cancelled")

	destroy(t, client, id)
	tr.mu.Lock()
	expect(t, tr.requests >= 5 && tr.responses >= 5 && tr.failed >= 2 && tr.requestWithoutMessage == 0, "traced")
	tr.mu.Unlock()

	// A client that is closed says so.
	client.Close()
	_, err = client.Get(ctx, get)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "closed")
	expect(t, client.Close() == nil, "closed twice")
}

func TestKMIP30(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.Port = s.httpsPort
	options.HTTPS = true
	options.Encoding = kmipkit.EncodingJSON
	client := s.connect(t, options)
	expect(t, client.Version() == kmipkit.Version30, "3.0")
	id := createKey(t, client, "go-3-0-key")
	get := &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)}
	got, err := client.Get(ctx, get)
	expect(t, err == nil && got.UniqueIdentifier == kmipkit.TextID(id) && len(got.RawJSON) > 0, "get in 3.0")
	byName := &kmipkit.GetRequest{UniqueIdentifier: kmipkit.NameID("go-3-0-key")}
	expect(t, client.ValidateRequest(byName, nil) == nil, "by name in 3.0")
	preview, err := client.PreviewRequest(byName, nil)
	expect(t, err == nil && strings.Contains(preview, "go-3-0-key"), "preview by name")
	payload, err := client.SendRaw(ctx, get, nil)
	expect(t, err == nil && payload.Child(kmipkit.TagUniqueIdentifier).Type == kmipkit.ItemTypeIdentifier, "identifier of 3.0")
	destroy(t, client, id)
}

// added is the receipt of a request that a batch takes.
func added(receipt kmipkit.Receipt, err error) kmipkit.Receipt {
	if err != nil {
		panic(err)
	}
	return receipt
}

func TestBatch(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, s.options())
	id := createKey(t, client, "go-batch-key")

	batch := client.NewBatch()
	batch.ErrorContinuation = kmipkit.BatchErrorContinuationOptionContinue
	var got kmipkit.GetResponse
	var destroyed kmipkit.DestroyResponse
	first := added(batch.Add(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)}, &got))
	second := added(batch.Add(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("no-such-object")}, nil))
	third := added(batch.Add(&kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.TextID(id)}, &destroyed))
	expect(t, first != second && second != third && batch.Len() == 3, "receipts")

	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	expect(t, results.Len() == 3, "count")
	expect(t, results.Raw(kmipkit.EncodingTTLV) != nil && results.Raw(kmipkit.EncodingJSON) == nil, "raw")
	expect(t, results.Err(first) == nil && got.Object != nil, "first")
	expect(t, errors.Is(results.Err(second), kmipkit.StatusServer), "second")
	expect(t, results.Err(third) == nil && destroyed.UniqueIdentifier.Text == id, "third")
	expect(t, results.Err(7) != nil, "no such receipt")

	// A response of another operation is refused before anything is sent.
	_, err = client.NewBatch().Add(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)}, &kmipkit.DestroyResponse{})
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "wrong response")
	// An empty batch fails, and the trace says so.
	var events []string
	expect(t, client.SetTrace(func(event kmipkit.Event) { events = append(events, event.Text) }) == nil, "trace")
	_, err = client.SendBatch(ctx, client.NewBatch())
	expect(t, kindOf(err) == kmipkit.StatusInvalidRequest, "empty batch")
	expect(t, len(events) > 0, "the trace of an empty batch")
}

// The client offers the groups it is told, and says which one TLS agreed on.
func TestTLSDetails(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.Groups = "secp384r1"
	client := s.connect(t, options)
	details, ok := client.TLSDetails()
	expect(t, ok && details.Version == "TLSv1.3" && details.CipherSuite != "", "details")
	expect(t, details.Group == "secp384r1", "group")
	options.Groups = "NO-SUCH-GROUP"
	_, err := kmipkit.Connect(options)
	expect(t, errors.Is(err, kmipkit.StatusConfiguration), "a group OpenSSL does not have")
	client.Close()
	_, ok = client.TLSDetails()
	expect(t, !ok, "closed")
}

// The signatures a client accepts, and the lists of revoked certificates it
// looks in.
func TestSignatureAlgorithmsAndRevocation(t *testing.T) {
	s := needServer(t)
	options := s.options()
	// The key of the server is on P-256.
	options.SignatureAlgorithms = "ecdsa_secp256r1_sha256"
	options.CRLFile = s.file("ca.crl")
	s.connect(t, options).Close()
	refused := func(algorithms, list string, status kmipkit.Status, says string) {
		t.Helper()
		options.SignatureAlgorithms, options.CRLFile = algorithms, list
		_, err := kmipkit.Connect(options)
		expect(t, errors.Is(err, status) && strings.Contains(err.Error(), says), says)
	}
	refused("rsa_pss_rsae_sha256", "", kmipkit.StatusTLS, "handshake")
	refused("ed25519:NO-SUCH-NAME", "", kmipkit.StatusConfiguration, "NO-SUCH-NAME")
	refused("", s.file("revoked.crl"), kmipkit.StatusTLS, "certificate revoked")
	refused("", s.file("no-such.crl"), kmipkit.StatusConfiguration, "no-such.crl")
}

// The revocation lists in memory are as those of a file.
func TestCommonRevocationListsFromText(t *testing.T) {
	s := needServer(t)
	read := func(name string) []byte {
		list, err := os.ReadFile(s.file(name))
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	options := s.options()
	options.CRLPEM = read("ca.crl")
	s.connect(t, options).Close()
	options.CRLFile = s.file("ca.crl")
	s.connect(t, options).Close()
	options.CRLFile, options.CRLPEM = "", read("revoked.crl")
	_, err := kmipkit.Connect(options)
	expect(t, errors.Is(err, kmipkit.StatusTLS) && strings.Contains(err.Error(), "certificate revoked"), "revoked")
	options.CRLPEM, options.CRLFiles = nil, []string{s.file("ca.crl")}
	s.connect(t, options).Close()
	options.CRLFiles = []string{s.file("revoked.crl")}
	_, err = kmipkit.Connect(options)
	expect(t, errors.Is(err, kmipkit.StatusTLS) && strings.Contains(err.Error(), "certificate revoked"), "revoked, by file")
}

func TestCommonTlsSessionReused(t *testing.T) {
	s := needServer(t)
	number := func(line string) int {
		words := strings.Fields(s.ask(t, line))
		value, err := strconv.Atoi(words[len(words)-1])
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	port := number("resumes")
	resumed := func(options *kmipkit.Options, requests int) int {
		options.Port = uint16(port)
		client := s.connect(t, options)
		defer client.Close()
		for range requests {
			if _, err := client.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{}); err != nil {
				t.Fatal(err)
			}
		}
		return number(fmt.Sprintf("resumed %d", port))
	}
	options := s.options()
	options.Connection = kmipkit.ConnectionPerRequest
	reused := resumed(options, 3)
	expect(t, reused > 0, "no session was reused")
	options = s.options()
	options.Connection, options.DisableTLSSessionReuse = kmipkit.ConnectionPerRequest, true
	expect(t, resumed(options, 3) == reused, "a session was reused though told not to")
	options = s.options()
	options.CertificateFile, options.KeyFile = s.file("other.pem"), s.file("other.key")
	options.Version = kmipkit.Version21
	expect(t, resumed(options, 1) == reused, "a session of another client was reused")
}

func TestCommonServerNamedByItsCommonName(t *testing.T) {
	s := needServer(t)
	port, err := strconv.Atoi(strings.Fields(s.ask(t, "common-name"))[1])
	if err != nil {
		t.Fatal(err)
	}
	options := s.options()
	options.Host, options.Port, options.ServerName = "127.0.0.1", uint16(port), "kms.example.com"
	s.connect(t, options).Close()
	options.RequireSubjectAltName = true
	_, err = kmipkit.Connect(options)
	expect(t, errors.Is(err, kmipkit.StatusTLS) && strings.Contains(err.Error(), "Subject Alternative Name"),
		fmt.Sprint(err))
}

func TestCommonTlsCheckedWithoutConnecting(t *testing.T) {
	s := needServer(t)
	none, encrypted := s.file("no-such-file"), s.file("client-encrypted.key")
	for _, wrong := range []struct {
		setting string
		change  func(*kmipkit.Options)
	}{
		{"ca_file", func(o *kmipkit.Options) { o.CAFile = none }},
		{"certificate_file", func(o *kmipkit.Options) { o.CertificateFile = none }},
		{"key_file", func(o *kmipkit.Options) { o.KeyFile = s.file("server.key") }},
		{"key_passphrase", func(o *kmipkit.Options) { o.KeyFile = encrypted }},
		{"key_passphrase", func(o *kmipkit.Options) { o.KeyFile, o.KeyPassphrase = encrypted, kmipkit.SecretText("hunter2") }},
		{"cipher_list", func(o *kmipkit.Options) { o.CipherList = "NO-SUCH-CIPHER" }},
		{"groups", func(o *kmipkit.Options) { o.Groups = "NO-SUCH-GROUP" }},
		{"maximum_tls_version", func(o *kmipkit.Options) {
			o.MinimumTLSVersion, o.MaximumTLSVersion = kmipkit.TLS13, kmipkit.TLS12
		}},
		{"crl_file", func(o *kmipkit.Options) { o.CRLFile = none }},
		{"crl_pem", func(o *kmipkit.Options) { o.CRLPEM = []byte{} }},
	} {
		options := s.options()
		wrong.change(options)
		_, refused := kmipkit.Connect(options)
		// Connecting says the same.
		checked := options.CheckTLS()
		for _, err := range []error{checked, refused} {
			var found *kmipkit.Error
			if !errors.As(err, &found) || found.Kind != kmipkit.StatusConfiguration || found.Values == nil {
				t.Fatalf("%s: %v", wrong.setting, err)
			}
			expect(t, found.Values.Setting == wrong.setting, wrong.setting+", not "+found.Values.Setting)
			expect(t, !strings.Contains(err.Error(), "hunter2"), "a secret")
			expect(t, err.Error() == checked.Error(), "the same words")
		}
	}
	// It needs no server, and what only the server can say is not an error.
	good := &kmipkit.Options{
		CertificateFile: s.file("client.pem"),
		KeyFile:         encrypted,
		KeyPassphrase:   kmipkit.SecretText("kmipkit test passphrase"),
		CRLFile:         s.file("revoked.crl"),
	}
	expect(t, good.CheckTLS() == nil, "good settings")
}

// An ephemeral Decrypt keeps its output on the server for the Encrypt after
// it: the plaintext does not come back.
func TestBatchEphemeral(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, s.options())
	old, fresh := createKey(t, client, "go-ephemeral-old"), createKey(t, client, "go-ephemeral-new")
	for _, key := range []string{old, fresh} {
		_, err := client.Activate(ctx, kmipkit.NewActivateRequest(kmipkit.TextID(key)))
		expect(t, err == nil, "activate")
	}
	stored, err := client.Encrypt(ctx, kmipkit.NewEncryptRequest(kmipkit.TextID(old), []byte("secret")))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	batch := client.NewBatch()
	var decrypted kmipkit.DecryptResponse
	var encrypted kmipkit.EncryptResponse
	decrypt := added(batch.Add(kmipkit.NewDecryptRequest(kmipkit.TextID(old), stored.Data), &decrypted))
	encrypt := added(batch.Add(&kmipkit.EncryptRequest{
		UniqueIdentifier: kmipkit.TextID(fresh),
		Data:             kmipkit.DataOutputOf(kmipkit.DataDecrypt),
	}, &encrypted))
	expect(t, errors.Is(batch.Ephemeral(5), kmipkit.StatusInvalidArgument), "no such receipt")
	expect(t, batch.Ephemeral(decrypt) == nil, "ephemeral")
	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		t.Fatalf("batch: %v", err)
	}
	expect(t, results.Err(decrypt) == nil && decrypted.Data == nil, "the plaintext stayed")
	expect(t, results.Err(encrypt) == nil && len(encrypted.Data) == 6, "encrypted again")
	opened, err := client.Decrypt(ctx, kmipkit.NewDecryptRequest(kmipkit.TextID(fresh), encrypted.Data))
	expect(t, err == nil && string(opened.Data) == "secret", "the new key opens it")
	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}.Item()
	for _, key := range []string{old, fresh} {
		_, err := client.Retire(ctx, kmipkit.TextID(key), reason)
		expect(t, err == nil, "retire")
	}
}

func TestPool(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.PoolWait = 10 * time.Second
	pool, err := kmipkit.NewPool(options, 2)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()
	expect(t, pool.Size() == 2, "size")
	var group sync.WaitGroup
	for number := range 4 {
		group.Add(1)
		go func() {
			defer group.Done()
			for range 3 {
				client, err := pool.Acquire(ctx)
				if err != nil {
					t.Errorf("acquire: %v", err)
					return
				}
				id := createKey(t, client, fmt.Sprint("go-pool-key-", number))
				destroy(t, client, id)
				client.Close()
			}
		}()
	}
	group.Wait()
	expect(t, pool.Idle() >= 1 && pool.Idle() <= 2, "idle")

	// The methods of a pool lend a connection for the call.
	created, err := pool.Create(ctx, aesKey("go-pool-key"))
	expect(t, err == nil, "pool.Create")
	if err == nil {
		_, err = pool.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: created.UniqueIdentifier})
		expect(t, err == nil, "pool.Destroy")
	}

	one, err1 := pool.TryAcquire()
	two, err2 := pool.TryAcquire()
	three, err3 := pool.TryAcquire()
	expect(t, err1 == nil && err2 == nil && err3 == nil && one != nil && two != nil && three == nil, "try")
	one.Close()
	// Closing the pool closes the client that is lent.
	pool.Close()
	_, err = pool.Acquire(ctx)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "closed pool")
	two.Close()
}

func TestCommonPoolSendsByItself(t *testing.T) {
	s := needServer(t)
	open := func(options *kmipkit.Options) *kmipkit.Pool {
		pool, err := kmipkit.NewPool(options, 1)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pool.Close() })
		return pool
	}
	pool := open(s.options())
	var versions kmipkit.DiscoverVersionsResponse
	err := pool.Send(ctx, &kmipkit.DiscoverVersionsRequest{}, &versions)
	expect(t, err == nil && len(versions.ProtocolVersions) > 0, fmt.Sprint("answered: ", err))
	expect(t, pool.Idle() == 1 && pool.InUse() == 0, "the connection is back")

	pool = open(echoOptions(s, kmipkit.EncodingJSON))
	err = pool.SendWith(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("a-key")},
		&kmipkit.GetResponse{}, &kmipkit.CallOptions{ClientCorrelationValue: "by-the-pool"})
	expect(t, errors.Is(err, kmipkit.StatusServer) && strings.Contains(err.Error(), "by-the-pool"), fmt.Sprint(err))
	expect(t, pool.Idle() == 1 && pool.InUse() == 0, "the connection is back after an error")
}

func TestCommonPoolClosedAtOnce(t *testing.T) {
	s := needServer(t)
	for _, waits := range []bool{false, true} {
		asked, goesOn := make(chan struct{}, 1), make(chan struct{})
		options := s.options()
		options.RequestHook = func(*kmipkit.Item) kmipkit.Verdict {
			asked <- struct{}{}
			<-goesOn
			return kmipkit.Send()
		}
		pool := must(kmipkit.NewPool(options, 1))
		client := must(pool.Acquire(ctx))
		discover := func() error {
			_, err := client.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{})
			return err
		}
		answered := make(chan error, 1)
		go func() { answered <- discover() }()
		<-asked
		closed := make(chan error, 1)
		if waits {
			go func() { closed <- pool.Close() }()
			for !pool.Closed() {
				time.Sleep(time.Millisecond)
			}
		} else {
			pool.CloseNow()
		}
		expect(t, pool.Closed(), "it says so")
		_, err := pool.Acquire(ctx)
		expect(t, errors.Is(err, kmipkit.ErrClosed), fmt.Sprint(err))
		time.Sleep(200 * time.Millisecond)
		expect(t, len(answered) == 0 && len(closed) == 0, "the request is under way")
		close(goesOn)
		expect(t, <-answered == nil, "it is answered")
		if waits {
			expect(t, <-closed == nil, "it closed")
		}
		err = discover()
		expect(t, errors.Is(err, kmipkit.ErrClosed), fmt.Sprint(err))
		expect(t, pool.Close() == nil, "closing again")
	}
}

func TestAnAcquireThatWaitsWhileThePoolIsClosedFails(t *testing.T) {
	options := needServer(t).options()
	options.PoolWait = 10 * time.Second
	pool, err := kmipkit.NewPool(options, 1)
	if err != nil {
		t.Fatal(err)
	}
	held, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	failures := make(chan error)
	for range 3 {
		go func() {
			client, err := pool.Acquire(ctx)
			if client != nil {
				client.Close()
			}
			failures <- err
		}()
	}
	time.Sleep(100 * time.Millisecond)
	expect(t, !pool.Closed() && !held.Closed(), "open")
	pool.Close()
	expect(t, pool.Closed() && held.Closed(), "the pool is closed, and the client it lent too")
	expect(t, (&kmipkit.Client{}).Closed() && (&kmipkit.Pool{}).Closed(), "what was never open")
	for range 3 {
		err := <-failures
		expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "waiting when it closed")
	}
}

func TestAHandlerChangedWhileItServesGoesOnAsItWas(t *testing.T) {
	asked := 0
	handler := &kmipkit.Handler{}
	handler.OnQuery = func(*kmipkit.QueryRequest, kmipkit.Version, *kmipkit.QueryResponse) *kmipkit.Refusal {
		asked++
		return nil
	}
	handler.OnMessage = func(kmipkit.Version) { handler.OnQuery = nil }
	client, err := kmipkit.ClientOver(&loopBack{handler: handler}, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_, err = client.Query(ctx, &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}})
	expect(t, err == nil && asked == 1, "the functions it had")
}

func TestConnectionErrors(t *testing.T) {
	_, err := kmipkit.Connect(&kmipkit.Options{})
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "no host")
	_, err = kmipkit.Connect(nil)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "no options")

	s := needServer(t)
	untrusting := s.options()
	untrusting.CAFile = ""
	_, err = kmipkit.Connect(untrusting)
	var failure *kmipkit.Error
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusTLS && failure.NothingWasSent && failure.Hint != "", "untrusted")
	// It may be in any of several files.
	untrusting.CAFiles = []string{s.file("client.pem"), s.file("ca.pem")}
	trusting, err := kmipkit.Connect(untrusting)
	expect(t, err == nil && trusting.Close() == nil, fmt.Sprint("several files: ", err))

	closed := s.options()
	closed.Port = 1
	_, err = kmipkit.Connect(closed)
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusConnection && failure.ConnectionFailure, "closed port")
	expect(t, failure.NothingWasSent, "nothing was sent to a closed port")

	// A newest TLS older than the oldest: an error, before any exchange.
	backwards := s.options()
	backwards.MinimumTLSVersion = kmipkit.TLS13
	backwards.MaximumTLSVersion = kmipkit.TLS12
	_, err = kmipkit.Connect(backwards)
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusConfiguration &&
		strings.Contains(failure.Message, "maximum TLS version"), fmt.Sprint("TLS backwards: ", err))

	// An encrypted key needs its passphrase, and nothing asks for it.
	encrypted := s.options()
	encrypted.KeyFile = s.file("client-encrypted.key")
	_, err = kmipkit.Connect(encrypted)
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusConfiguration &&
		strings.Contains(failure.Hint, "Options.KeyPassphrase"), fmt.Sprint("no passphrase: ", err))
	encrypted.KeyPassphrase = "not it"
	_, err = kmipkit.Connect(encrypted)
	expect(t, errors.Is(err, kmipkit.StatusConfiguration), "wrong passphrase")
	encrypted.KeyPassphrase = kmipkit.SecretText(testKeyPassphrase)
	expect(t, !strings.Contains(fmt.Sprintf("%v %+v", encrypted, *encrypted), testKeyPassphrase), "printed passphrase")
	s.connect(t, encrypted).Close()

	// Every setting crosses: these are accepted by the library.
	full := s.options()
	full.Versions = []kmipkit.Version{kmipkit.Version21}
	full.Vendors = []kmipkit.Vendor{{Product: "Cosmian KMS", Versioned: true, Major: 5, Minor: 30}}
	full.Retry = &kmipkit.Retry{Attempts: 2, Delay: 10 * time.Millisecond, Also: []kmipkit.Operation{kmipkit.OperationCreate}}
	full.ConnectTimeout = 5 * time.Second
	full.MaxMessageSize = 1 << 20
	full.MaxDepth = 32
	full.Username, full.Password = "user", "password"
	full.UnreadableAttributes = kmipkit.UnreadableAttributesKeep
	full.ExtensionNames = kmipkit.ExtensionNamesByName
	full.EnumerationNames = kmipkit.EnumerationNamesByName
	full.Connection = kmipkit.ConnectionPerRequest
	full.MinimumTLSVersion = kmipkit.TLS12
	client := s.connect(t, full)
	expect(t, client.Version() == kmipkit.Version21, "every setting")
	expect(t, client.SetSettings(kmipkit.Settings{UnreadableAttributes: kmipkit.UnreadableAttributesFail}) == nil, "unreadable")
	expect(t, client.AddVendor(kmipkit.Vendor{Product: "Cosmian KMS"}) == nil, "vendor")
	tr := &trace{}
	expect(t, client.SetTrace(tr.on) == nil, "trace")
	credential := kmipkit.Structure(kmipkit.TagCredential,
		kmipkit.Enumeration(kmipkit.TagCredentialType, kmipkit.CredentialTypeUsernameAndPassword),
		kmipkit.Structure(kmipkit.TagCredentialValue,
			kmipkit.Text(kmipkit.TagUsername, "other"),
			kmipkit.Text(kmipkit.TagPassword, "secret")))
	expect(t, client.AddCredential(credential) == nil, "credential")
	id := createKey(t, client, "go-settings-key")
	destroy(t, client, id)
	tr.mu.Lock()
	expect(t, tr.requests == 2, "traced after SetTrace")
	tr.mu.Unlock()
	expect(t, client.SetTrace(nil) == nil, "no trace")
	removed, err := client.RemoveCredential(credential)
	expect(t, err == nil && removed, fmt.Sprint("credential removed: ", err))
	removed, err = client.RemoveCredential(credential)
	expect(t, err == nil && !removed, "no credential left")
}

// received is what the handler of the tests was told.
type received struct {
	mu                      sync.Mutex
	puts, notifies, queries int
	putID                   string
	putTag                  kmipkit.Tag
	putFunction             kmipkit.PutFunction
	notifyID                string
	notifyAttributes        int
	queryVersion            kmipkit.Version
	queryFunctions          int
	messages                int
	messageVersion          kmipkit.Version
}

func (r *received) handler() *kmipkit.Handler {
	return &kmipkit.Handler{
		OnPut: func(put *kmipkit.PutRequest) *kmipkit.Refusal {
			if put.UniqueIdentifier.Text == "refuse-me" {
				return &kmipkit.Refusal{Reason: kmipkit.ResultReasonPermissionDenied, Message: "not this one"}
			}
			r.mu.Lock()
			defer r.mu.Unlock()
			r.puts++
			r.putID = put.UniqueIdentifier.Text
			r.putTag = put.Object.Tag
			r.putFunction = put.PutFunction
			return nil
		},
		OnNotify: func(notify *kmipkit.NotifyRequest) *kmipkit.Refusal {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.notifies++
			r.notifyID = notify.UniqueIdentifier.Text
			r.notifyAttributes = notify.Attributes.Len()
			return nil
		},
		OnQuery: func(query *kmipkit.QueryRequest, version kmipkit.Version, response *kmipkit.QueryResponse) *kmipkit.Refusal {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.queries++
			r.queryVersion = version
			r.queryFunctions = len(query.QueryFunctions)
			vendor := "kmipkit_test.go"
			response.VendorIdentification = &vendor
			return nil
		},
		OnMessage: func(version kmipkit.Version) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.messages++
			r.messageVersion = version
		},
	}
}

func symmetricKey() *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagSymmetricKey,
		kmipkit.Structure(kmipkit.TagKeyBlock,
			kmipkit.Enumeration(kmipkit.TagKeyFormatType, kmipkit.KeyFormatTypeRaw),
			kmipkit.Structure(kmipkit.TagKeyValue,
				kmipkit.Bytes(kmipkit.TagKeyMaterial, []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})),
			kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES),
			kmipkit.Integer(kmipkit.TagCryptographicLength, 128)))
}

// sendAsServer does what the server of these tests does over a client:
// Put, Notify, Query.
func sendAsServer(t *testing.T, server *kmipkit.Client, r *received) {
	t.Helper()
	put := &kmipkit.PutRequest{UniqueIdentifier: kmipkit.TextID("pushed-key"), PutFunction: kmipkit.PutFunctionNew, Object: symmetricKey()}
	_, err := server.Put(ctx, put)
	expect(t, err == nil, fmt.Sprint("put: ", err))
	r.mu.Lock()
	expect(t, r.puts == 1 && r.putID == "pushed-key" && r.putTag == kmipkit.TagSymmetricKey && r.putFunction == kmipkit.PutFunctionNew, "put received")
	r.mu.Unlock()

	put.UniqueIdentifier = kmipkit.TextID("refuse-me")
	_, err = server.Put(ctx, put)
	var failure *kmipkit.Error
	expect(t, errors.As(err, &failure) && failure.ResultReason == kmipkit.ResultReasonPermissionDenied && failure.ResultMessage == "not this one", "refused put")

	_, err = server.Notify(ctx, &kmipkit.NotifyRequest{UniqueIdentifier: kmipkit.TextID("changed-key"),
		Attributes: kmipkit.NewAttributes().Add(kmipkit.Enumeration(kmipkit.TagState, kmipkit.StateActive))})
	expect(t, err == nil, fmt.Sprint("notify: ", err))
	answer, err := server.Query(ctx, &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryServerInformation}})
	expect(t, err == nil && answer.VendorIdentification != nil && *answer.VendorIdentification == "kmipkit_test.go", fmt.Sprint("query: ", err))
	r.mu.Lock()
	expect(t, r.notifies == 1 && r.notifyID == "changed-key" && r.notifyAttributes == 1, "notified")
	expect(t, r.queries == 1 && r.queryVersion == kmipkit.Version21 && r.queryFunctions == 1, "queried")
	expect(t, r.messages >= 4 && r.messageVersion == kmipkit.Version21, "told of each message")
	r.mu.Unlock()
}

// loopBack is a transport of the caller that hands every message to a
// handler, and counts how many times it is closed.
type loopBack struct {
	handler *kmipkit.Handler
	closed  int
}

func (l *loopBack) Exchange(request []byte) ([]byte, error) {
	reply, _, err := kmipkit.Respond(l.handler, request)
	return reply, err
}

func (l *loopBack) Close() error {
	l.closed++
	return nil
}

type slowTransport struct {
	loopBack
	delay     time.Duration
	exchanges int
	last      []byte
}

func (s *slowTransport) Exchange(request []byte) ([]byte, error) {
	s.exchanges++
	s.last = append([]byte(nil), request...)
	time.Sleep(s.delay)
	return s.loopBack.Exchange(request)
}

func TestTransportAndHandler(t *testing.T) {
	r := &received{}
	transport := &loopBack{handler: r.handler()}
	server, err := kmipkit.ClientOver(transport, kmipkit.Version21)
	if err != nil {
		t.Fatalf("client over: %v", err)
	}
	sendAsServer(t, server, r)
	// A transport of the program cannot limit the time of one exchange:
	// a call that asks for it fails before anything is sent.
	r.mu.Lock()
	before := r.messages
	r.mu.Unlock()
	err = server.SendWith(ctx, &kmipkit.QueryRequest{}, new(kmipkit.QueryResponse),
		&kmipkit.CallOptions{ExchangeTimeout: time.Second})
	expect(t, err != nil && strings.Contains(err.Error(), "cannot limit"), fmt.Sprint("exchange timeout: ", err))
	r.mu.Lock()
	expect(t, r.messages == before, "nothing sent")
	r.mu.Unlock()
	server.Close()
	expect(t, transport.closed == 1, "closed once")

	// A transport that fails says why; one that panics does not crash.
	failing, err := kmipkit.ClientOver(failingTransport{}, kmipkit.Version21)
	if err != nil {
		t.Fatalf("client over: %v", err)
	}
	_, err = failing.Query(ctx, &kmipkit.QueryRequest{})
	expect(t, err != nil && strings.Contains(err.Error(), "no wire"), fmt.Sprint("failing transport: ", err))
	failing.Close()
	panicking, err := kmipkit.ClientOver(panickingTransport{}, kmipkit.Version21)
	if err != nil {
		t.Fatalf("client over: %v", err)
	}
	_, err = panicking.Query(ctx, &kmipkit.QueryRequest{})
	expect(t, err != nil && strings.Contains(err.Error(), "panicked"), fmt.Sprint("panicking transport: ", err))
	panicking.Close()

	// A handler that panics refuses, it does not crash. The server is told
	// a fixed message, not the value of the panic, which is logged here.
	var logged []any
	var stack []byte
	defer kmipkit.SetHandlerPanicked(func(value any, at []byte) {
		logged = append(logged, value)
		stack = at
	})()
	broken := &kmipkit.Handler{OnPut: func(*kmipkit.PutRequest) *kmipkit.Refusal { panic("oops: /secret/path") }}
	server, err = kmipkit.ClientOver(&loopBack{handler: broken}, kmipkit.Version21)
	if err != nil {
		t.Fatalf("client over: %v", err)
	}
	_, err = server.Put(ctx, &kmipkit.PutRequest{UniqueIdentifier: kmipkit.TextID("x"), PutFunction: kmipkit.PutFunctionNew, Object: symmetricKey()})
	var failure *kmipkit.Error
	expect(t, errors.As(err, &failure) && failure.ResultReason == kmipkit.ResultReasonGeneralFailure &&
		failure.ResultMessage == "the client failed to handle the request", fmt.Sprint("panicking handler: ", err))
	expect(t, !strings.Contains(err.Error(), "secret"), "the value of the panic is not sent: "+err.Error())
	expect(t, len(logged) == 1 && logged[0] == "oops: /secret/path" && strings.Contains(string(stack), "TestTransportAndHandler"),
		fmt.Sprint("the panic is logged with its stack: ", logged))
	server.Close()
}

// failingOnce is a loopBack whose first exchange fails, and which counts
// its exchanges.
type failingOnce struct {
	loopBack
	exchanges int
}

func (f *failingOnce) Exchange(request []byte) ([]byte, error) {
	f.exchanges++
	if f.exchanges == 1 {
		return nil, errors.New("the wire broke")
	}
	return f.loopBack.Exchange(request)
}

// Once an exchange has failed, the transport is closed then, and every
// later call fails without reaching it.
func TestATransportThatFailedIsClosed(t *testing.T) {
	r := &received{}
	transport := &failingOnce{loopBack: loopBack{handler: r.handler()}}
	client, err := kmipkit.ClientOver(transport, kmipkit.Version21)
	if err != nil {
		t.Fatalf("client over: %v", err)
	}
	_, err = client.Query(ctx, &kmipkit.QueryRequest{})
	expect(t, err != nil && strings.Contains(err.Error(), "the wire broke"), fmt.Sprint("the first: ", err))
	expect(t, transport.closed == 1, "closed when the exchange failed")
	_, err = client.Query(ctx, &kmipkit.QueryRequest{})
	expect(t, errors.Is(err, kmipkit.StatusConnection), fmt.Sprint("the next: ", err))
	expect(t, transport.exchanges == 1, "the next reached the transport")
	client.Close()
	expect(t, transport.closed == 1, "closed twice")
}

type failingTransport struct{}

func (failingTransport) Exchange([]byte) ([]byte, error) { return nil, errors.New("no wire") }

type panickingTransport struct{}

func (panickingTransport) Exchange([]byte) ([]byte, error) { panic("no wire at all") }

// A server that connects and says nothing holds no other: the handshakes are
// apart.
func TestIncoming(t *testing.T) {
	s := needServer(t)
	listener, err := kmipkit.Listen(&kmipkit.ListenerOptions{
		Address:         "127.0.0.1:0",
		CertificateFile: s.file("server.pem"),
		KeyFile:         s.file("server.key"),
		CAFiles:         []string{s.file("ca.pem")},
		Timeout:         10 * time.Second,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	expect(t, listener.Address() == fmt.Sprintf("127.0.0.1:%d", listener.Port()), "address: "+listener.Address())
	silent, err := net.Dial("tcp", listener.Address())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer silent.Close()
	first, err := listener.Incoming()
	if err != nil {
		t.Fatalf("the first: %v", err)
	}
	expect(t, first.Peer() == silent.LocalAddr().String(), "peer: "+first.Peer())
	type connecting struct {
		server *kmipkit.Client
		err    error
	}
	connected := make(chan connecting, 1)
	go func() {
		options := s.options()
		options.Port = listener.Port()
		options.Version = kmipkit.Version21
		server, err := kmipkit.Connect(options)
		connected <- connecting{server, err}
	}()
	second, err := listener.Incoming()
	if err != nil {
		t.Fatalf("the second: %v", err)
	}
	expect(t, !second.Closed(), "before its handshake")
	connection, err := second.Handshake()
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	expect(t, second.Closed() && !first.Closed(), "after its handshake")
	defer connection.Close()
	expect(t, connection.Peer() == second.Peer(), "peer: "+connection.Peer())
	client := <-connected
	if client.err != nil {
		t.Fatalf("connect: %v", client.err)
	}
	defer client.server.Close()
	expect(t, first.Close() == nil && second.Close() == nil, "close")
	expect(t, first.Closed(), "closed")
	for _, used := range []*kmipkit.Incoming{first, second} {
		_, err = used.Handshake()
		expect(t, err != nil, "a handshake after closing")
	}
	listener.Close()
	_, err = listener.Incoming()
	expect(t, errors.Is(err, kmipkit.StatusListenerClosed) && listener.Address() != "", fmt.Sprint("closed: ", err))
}

func TestListener(t *testing.T) {
	s := needServer(t)
	listener, err := kmipkit.Listen(&kmipkit.ListenerOptions{
		Address:         "127.0.0.1:0",
		CertificateFile: s.file("server.pem"),
		KeyFile:         s.file("server.key"),
		CAFile:          s.file("ca.pem"),
		Timeout:         10 * time.Second,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	port := listener.Port()
	expect(t, port != 0, "port")
	r := &received{}
	type served struct {
		how         kmipkit.ServeEnd
		err         error
		peer        string
		certificate []byte
	}
	result := make(chan served, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			result <- served{err: err}
			return
		}
		defer connection.Close()
		peer, certificate := connection.Peer(), connection.PeerCertificate()
		how, err := connection.Serve(r.handler())
		result <- served{how, err, peer, certificate}
	}()
	options := s.options()
	options.Port = port
	options.Version = kmipkit.Version21
	server, err := kmipkit.Connect(options)
	if err != nil {
		t.Fatalf("connect to the listener: %v", err)
	}
	sendAsServer(t, server, r)
	server.Close()
	end := <-result
	expect(t, end.err == nil && end.how == kmipkit.ServeEndClosed, fmt.Sprint("served: ", end.err))
	expect(t, strings.HasPrefix(end.peer, "127.0.0.1:") && len(end.certificate) > 100, "peer")
}

// The passphrase of client-encrypted.key, which the test server writes.
const testKeyPassphrase = "kmipkit test passphrase"

// A listener's key can be encrypted, and Accept can give up after a time
// and be called again.
func TestListenerAcceptTimeout(t *testing.T) {
	s := needServer(t)
	options := &kmipkit.ListenerOptions{
		Address:         "127.0.0.1:0",
		CertificateFile: s.file("client.pem"),
		KeyFile:         s.file("client-encrypted.key"),
		CAFile:          s.file("ca.pem"),
	}
	_, err := kmipkit.Listen(options)
	var failure *kmipkit.Error
	expect(t, errors.As(err, &failure) && failure.Kind == kmipkit.StatusConfiguration &&
		strings.Contains(failure.Hint, "ListenerOptions.KeyPassphrase"), fmt.Sprint("no passphrase: ", err))
	options.KeyPassphrase = kmipkit.SecretText(testKeyPassphrase)
	options.AcceptTimeout = 50 * time.Millisecond
	listener, err := kmipkit.Listen(options)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	for range 2 {
		_, err = listener.Accept()
		expect(t, errors.Is(err, kmipkit.StatusTimeout) && errors.As(err, &failure) &&
			strings.Contains(failure.Hint, "accept again") &&
			strings.Contains(failure.Hint, "ListenerOptions.AcceptTimeout"), fmt.Sprint("accept timeout: ", err))
	}
}

func listening(s *testServer, acceptTimeout time.Duration) *kmipkit.ListenerOptions {
	return &kmipkit.ListenerOptions{
		Address:         "127.0.0.1:0",
		CertificateFile: s.file("server.pem"),
		KeyFile:         s.file("server.key"),
		CAFile:          s.file("ca.pem"),
		Timeout:         10 * time.Second,
		AcceptTimeout:   acceptTimeout,
	}
}

// The TLS a listener accepts: a client that offers an older version than
// its minimum, or shares no cipher suite with it, fails the handshake on
// both sides; one that offers enough connects. The certificates of the
// tests have elliptic curve keys.
func TestListenerMinimumTLSVersionAndCiphers(t *testing.T) {
	s := needServer(t)
	// One connection from a client to a listener: whether TLS agreed.
	handshake := func(listen func(*kmipkit.ListenerOptions), client func(*kmipkit.Options)) bool {
		t.Helper()
		options := listening(s, 0)
		listen(options)
		listener, err := kmipkit.Listen(options)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer listener.Close()
		accepted := make(chan error, 1)
		go func() {
			connection, err := listener.Accept()
			if err == nil {
				connection.Close()
			}
			accepted <- err
		}()
		// One version of KMIP: connecting is the TLS handshake and no more.
		connecting := s.options()
		connecting.Port = listener.Port()
		connecting.Version = kmipkit.Version21
		client(connecting)
		server, connectErr := kmipkit.Connect(connecting)
		// The client stays until the listener has accepted. In TLS 1.3 its
		// handshake ends first, and a listener whose peer hangs up before it
		// has written its session tickets says, on Windows, that the
		// handshake failed.
		acceptErr := <-accepted
		if connectErr == nil {
			server.Close()
		}
		expect(t, (connectErr == nil) == (acceptErr == nil), fmt.Sprint("the two sides: ", connectErr, "; ", acceptErr))
		if acceptErr != nil {
			expect(t, errors.Is(acceptErr, kmipkit.StatusTLS) && errors.Is(connectErr, kmipkit.StatusTLS),
				fmt.Sprint("not TLS failures: ", connectErr, "; ", acceptErr))
		}
		return acceptErr == nil
	}
	asItIs := func(*kmipkit.ListenerOptions) {}
	atMost12 := func(list string) func(*kmipkit.Options) {
		return func(o *kmipkit.Options) { o.MaximumTLSVersion, o.CipherList = kmipkit.TLS12, list }
	}
	only13 := func(suites string) func(*kmipkit.Options) {
		return func(o *kmipkit.Options) { o.MinimumTLSVersion, o.CipherSuites = kmipkit.TLS13, suites }
	}

	minimum13 := func(o *kmipkit.ListenerOptions) { o.MinimumTLSVersion = kmipkit.TLS13 }
	expect(t, handshake(asItIs, atMost12("")), "TLS 1.2 by default")
	expect(t, !handshake(minimum13, atMost12("")), "TLS 1.2 under a minimum of 1.3")
	expect(t, handshake(minimum13, only13("")), "TLS 1.3 under a minimum of 1.3")

	oneCipher := func(o *kmipkit.ListenerOptions) { o.CipherList = "ECDHE-ECDSA-AES256-GCM-SHA384" }
	expect(t, !handshake(oneCipher, atMost12("ECDHE-ECDSA-AES128-GCM-SHA256")), "no cipher in common")
	expect(t, handshake(oneCipher, atMost12("ECDHE-ECDSA-AES256-GCM-SHA384")), "the cipher of the list")

	oneSuite := func(o *kmipkit.ListenerOptions) { o.CipherSuites = "TLS_AES_256_GCM_SHA384" }
	expect(t, !handshake(oneSuite, only13("TLS_AES_128_GCM_SHA256")), "no suite in common")
	expect(t, handshake(oneSuite, only13("TLS_AES_256_GCM_SHA384")), "the suite of the list")

	// A list OpenSSL does not have is said when the listener is made.
	unknown := listening(s, 0)
	unknown.CipherList = "NO-SUCH-CIPHER"
	_, err := kmipkit.Listen(unknown)
	expect(t, errors.Is(err, kmipkit.StatusConfiguration), fmt.Sprint("an unknown cipher: ", err))
}

// Close interrupts an Accept that waits, quickly, with the default accept
// timeout (5 minutes) and with none; every Accept after it says the same.
func TestListenerCloseInterruptsAccept(t *testing.T) {
	s := needServer(t)
	for _, timeout := range []time.Duration{0, -1} {
		listener, err := kmipkit.Listen(listening(s, timeout))
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		type accepted struct {
			err      error
			returned time.Time
		}
		result := make(chan accepted, 1)
		go func() {
			connection, err := listener.Accept()
			if connection != nil {
				connection.Close()
			}
			result <- accepted{err, time.Now()}
		}()
		time.Sleep(100 * time.Millisecond)
		expect(t, !listener.Closed(), "not closed yet")
		closing := time.Now()
		expect(t, listener.Close() == nil, "close")
		var end accepted
		select {
		case end = <-result:
		case <-time.After(5 * time.Second):
			t.Fatalf("timeout %v: Close did not interrupt Accept", timeout)
		}
		var failure *kmipkit.Error
		expect(t, end.returned.Sub(closing) < time.Second, fmt.Sprint("interrupted at once: ", end.returned.Sub(closing)))
		expect(t, errors.Is(end.err, kmipkit.StatusListenerClosed) && errors.As(end.err, &failure) &&
			failure.NothingWasSent && strings.Contains(failure.Hint, "stop accepting") &&
			strings.Contains(failure.Hint, "Listener.Close"), fmt.Sprint("closed: ", end.err))
		_, err = listener.Accept()
		expect(t, errors.Is(err, kmipkit.StatusListenerClosed) && errors.As(err, &failure) &&
			strings.Contains(failure.Hint, "stop accepting"), fmt.Sprint("after close: ", err))
		expect(t, listener.Close() == nil, "close twice")
		expect(t, listener.Closed(), "closed")
	}
}

// tricklingRelay listens for one connection and relays it to port; after
// each byte the client sends it waits for pause, once that is not 0.
func tricklingRelay(t *testing.T, port uint16, pause *atomic.Int64) uint16 {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		client, err := listener.Accept()
		if err != nil {
			return
		}
		defer client.Close()
		server, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			return
		}
		defer server.Close()
		go func() {
			_, _ = io.Copy(client, server)
			client.Close()
		}()
		buffer := make([]byte, 4096)
		for {
			n, err := client.Read(buffer)
			if err != nil {
				return
			}
			for rest := buffer[:n]; len(rest) > 0; {
				length, wait := len(rest), time.Duration(pause.Load())
				if wait > 0 {
					length = 1
				}
				if _, err := server.Write(rest[:length]); err != nil {
					return
				}
				rest = rest[length:]
				time.Sleep(wait)
			}
		}
	}()
	return uint16(listener.Addr().(*net.TCPAddr).Port)
}

// connected is a connection to the listener, and the client that made it at
// port.
func connected(t *testing.T, s *testServer, listener *kmipkit.Listener, port uint16) (*kmipkit.Client, *kmipkit.Connection) {
	t.Helper()
	accepted := make(chan *kmipkit.Connection, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			t.Errorf("accept: %v", err)
		}
		accepted <- connection
	}()
	options := s.options()
	options.Port = port
	options.Version = kmipkit.Version21
	options.Retry = &kmipkit.Retry{}
	client, err := kmipkit.Connect(options)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	connection := <-accepted
	if connection == nil {
		t.FailNow()
	}
	t.Cleanup(func() { connection.Close(); client.Close() })
	return client, connection
}

// A client whose bytes trickle, each well within the timeout, is cut at the
// message timeout; one that is only slow is served.
func TestAMessageHasADeadlineHoweverItsBytesAreSpread(t *testing.T) {
	s := needServer(t)
	for _, honest := range []bool{false, true} {
		options := listening(s, 0)
		options.Timeout, options.MessageTimeout = time.Minute, time.Second
		wait := 100 * time.Millisecond
		if honest {
			options.MessageTimeout, wait = time.Minute, time.Millisecond
		}
		listener, err := kmipkit.Listen(options)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer listener.Close()
		var pause atomic.Int64
		client, connection := connected(t, s, listener, tricklingRelay(t, listener.Port(), &pause))
		pause.Store(int64(wait))
		var asked atomic.Int32
		type served struct {
			end  kmipkit.ServeEnd
			err  error
			took time.Duration
		}
		result := make(chan served, 1)
		go func() {
			started := time.Now()
			end, err := connection.Serve(&kmipkit.Handler{OnMessage: func(kmipkit.Version) { asked.Add(1) }})
			result <- served{end, err, time.Since(started)}
		}()
		_, err = client.Query(ctx, &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}})
		client.Close()
		end := <-result
		if honest {
			expect(t, err == nil && end.err == nil && end.end == kmipkit.ServeEndClosed && asked.Load() == 1,
				fmt.Sprint("slow but honest: ", err, "; ", end.err))
			continue
		}
		var failure *kmipkit.Error
		expect(t, errors.Is(err, kmipkit.StatusConnection), fmt.Sprint("the client: ", err))
		expect(t, errors.Is(end.err, kmipkit.StatusTimeout) && errors.As(end.err, &failure) &&
			strings.Contains(failure.Hint, "ListenerOptions.MessageTimeout"), fmt.Sprint("trickling: ", end.err))
		expect(t, end.took < 15*time.Second && asked.Load() == 0, fmt.Sprint("cut after ", end.took))
	}
}

// Close ends a Serve in another goroutine that has no limit of its own.
func TestClosingAConnectionEndsAServeThatWaits(t *testing.T) {
	s := needServer(t)
	options := listening(s, 0)
	options.Timeout, options.MessageTimeout = -1, -1
	listener, err := kmipkit.Listen(options)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	client, connection := connected(t, s, listener, listener.Port())
	served := make(chan error, 1)
	inside := make(chan string, 1)
	go func() {
		_, err := connection.Serve(&kmipkit.Handler{OnMessage: func(kmipkit.Version) {
			inside <- fmt.Sprintf("%s %x", connection.Peer(), connection.PeerCertificate())
		}})
		served <- err
	}()
	// Answered: it serves, and waits for the next one.
	if _, err := client.Query(ctx, &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}); err != nil {
		t.Fatalf("query: %v", err)
	}
	// Without waiting for what it is doing.
	expect(t, !connection.Closed(), "open while it serves")
	closed := make(chan error, 1)
	go func() { closed <- connection.Close() }()
	select {
	case err = <-served:
	case <-time.After(15 * time.Second):
		t.Fatal("Close did not end Serve")
	}
	var failure *kmipkit.Error
	expect(t, errors.Is(err, kmipkit.StatusConnection) && errors.As(err, &failure) &&
		strings.Contains(failure.Message, "closed by this program") && failure.ClosedHere &&
		strings.Contains(failure.Hint, "Connection.Close"), fmt.Sprint("closed: ", err))
	expect(t, <-closed == nil, "close")
	expect(t, connection.Close() == nil, "close twice")
	expect(t, connection.Closed(), "closed")
	peer := <-inside
	expect(t, strings.HasPrefix(peer, "127.0.0.1:") && len(peer) > 200, "the peer in the handler: "+peer)
	expect(t, peer == fmt.Sprintf("%s %x", connection.Peer(), connection.PeerCertificate()), "the peer once closed")
}

// The Client Correlation Value of a call, and of a batch, is in what is
// sent.
func TestTheClientCorrelationValueArrives(t *testing.T) {
	transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
	client, err := kmipkit.ClientOver(transport, kmipkit.Version21)
	if err != nil {
		t.Fatalf("client over: %v", err)
	}
	defer client.Close()
	query := &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}
	send := func(options *kmipkit.CallOptions) string {
		t.Helper()
		if err := client.SendWith(ctx, query, nil, options); err != nil {
			t.Fatal(err)
		}
		return string(transport.last)
	}
	expect(t, !strings.Contains(send(nil), "order-1234"), "none")
	expect(t, strings.Contains(send(&kmipkit.CallOptions{ClientCorrelationValue: "order-1234"}), "order-1234"), "of a call")
	batch := client.NewBatch()
	batch.ClientCorrelationValue = "order-5678"
	added(batch.Add(query, nil))
	if _, err := client.SendBatch(ctx, batch); err != nil {
		t.Fatal(err)
	}
	expect(t, strings.Contains(string(transport.last), "order-5678"), "of a batch")
}

// The fields of the header a program says, for a call and for a batch, are
// in what is sent.
func TestTheFieldsOfTheHeaderArrive(t *testing.T) {
	transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
	client, err := kmipkit.ClientOver(transport, kmipkit.Version21)
	if err != nil {
		t.Fatalf("client over: %v", err)
	}
	defer client.Close()
	header := func() *kmipkit.Item {
		t.Helper()
		message, err := kmipkit.Decode(kmipkit.EncodingTTLV, transport.last)
		if err != nil {
			t.Fatal(err)
		}
		return message.Child(kmipkit.TagRequestHeader)
	}
	query := &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}
	if err := client.Send(ctx, query, nil); err != nil {
		t.Fatal(err)
	}
	expect(t, header().Child(kmipkit.TagMaximumResponseSize) == nil && header().Child(kmipkit.TagTimeStamp) == nil, "none by itself")
	fields := &kmipkit.HeaderFields{
		MaximumResponseSize:    4096,
		AttestationCapable:     ptr(false),
		AttestationTypes:       []kmipkit.AttestationType{kmipkit.AttestationTypeTPMQuote},
		ServerCorrelationValue: "answer-1",
		TimeStamp:              kmipkit.TimeStampAt,
		TimeStampAt:            time.Unix(7, 0),
	}
	says := func(what string) {
		t.Helper()
		size, _ := header().Child(kmipkit.TagMaximumResponseSize).AsInteger()
		capable, said := header().Child(kmipkit.TagAttestationCapableIndicator).AsBoolean()
		attestation, _ := header().Child(kmipkit.TagAttestationType).AsEnumeration()
		value, _ := header().Child(kmipkit.TagServerCorrelationValue).AsText()
		at, _ := header().Child(kmipkit.TagTimeStamp).AsDateTime()
		expect(t, size == 4096 && said && !capable && value == "answer-1" && at.Unix() == 7 &&
			attestation == uint32(kmipkit.AttestationTypeTPMQuote), what)
	}
	if err := client.SendWith(ctx, query, nil, &kmipkit.CallOptions{HeaderFields: fields}); err != nil {
		t.Fatal(err)
	}
	says("of a call")
	expect(t, header().Child(kmipkit.TagBatchOrderOption) == nil, "no order by itself")
	anyOrder := func(client *kmipkit.Client) *kmipkit.Batch {
		batch := client.NewBatch()
		batch.HeaderFields, batch.AnyOrder = fields, true
		added(batch.Add(query, nil))
		return batch
	}
	batch := anyOrder(client)
	if _, err := client.SendBatch(ctx, batch); err != nil {
		t.Fatal(err)
	}
	says("of a batch")
	empty := &kmipkit.CallOptions{ClientCorrelationValue: kmipkit.EmptyText,
		HeaderFields: &kmipkit.HeaderFields{ServerCorrelationValue: kmipkit.EmptyText}}
	if err := client.SendWith(ctx, query, nil, empty); err != nil {
		t.Fatal(err)
	}
	for _, tag := range []kmipkit.Tag{kmipkit.TagClientCorrelationValue, kmipkit.TagServerCorrelationValue} {
		value, said := header().Child(tag).AsText()
		expect(t, said && value == "", "an empty text that is given")
	}
	if _, err := client.SendBatch(ctx, anyOrder(client)); err != nil {
		t.Fatal(err)
	}
	ordered, said := header().Child(kmipkit.TagBatchOrderOption).AsBoolean()
	expect(t, said && !ordered, "any order")

	// KMIP 3.0 has no Batch Order Option.
	newer, err := kmipkit.ClientOver(transport, kmipkit.Version30)
	if err != nil {
		t.Fatalf("client over: %v", err)
	}
	defer newer.Close()
	sent := transport.exchanges
	_, err = newer.SendBatch(ctx, anyOrder(newer))
	expect(t, kindOf(err) == kmipkit.StatusInvalidRequest && transport.exchanges == sent, "any order in 3.0")
	err = newer.SendWith(ctx, query, nil, &kmipkit.CallOptions{HeaderFields: &kmipkit.HeaderFields{MaximumResponseSize: -1}})
	expect(t, kindOf(err) == kmipkit.StatusInvalidRequest && transport.exchanges == sent, "a negative size")
}

// The fields of a vendor go in the request of a batch they were given to,
// and in no other; those of a response are read there too.
func TestTheFieldsOfAVendorGoInOneRequestOfABatch(t *testing.T) {
	const tag = kmipkit.Tag(0x54FFFF)
	field := func(value int32) *kmipkit.Item { return kmipkit.Integer(tag, value) }
	handler := &kmipkit.Handler{
		OnQuery: func(_ *kmipkit.QueryRequest, _ kmipkit.Version, response *kmipkit.QueryResponse) *kmipkit.Refusal {
			response.Extensions = []*kmipkit.Item{field(9)}
			return nil
		},
	}
	transport := &slowTransport{loopBack: loopBack{handler: handler}}
	client, err := kmipkit.ClientOver(transport, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	query := &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}
	batch := client.NewBatch()
	answer := &kmipkit.QueryResponse{}
	first := added(batch.Add(query, answer))
	second := added(batch.Add(query, nil))
	asked, err := batch.AddOperation(0x80000001, []*kmipkit.Item{kmipkit.Text(kmipkit.TagComment, "hello")})
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{
		batch.Extensions(second, []*kmipkit.Item{field(1), field(2)}),
		batch.Extensions(second, []*kmipkit.Item{field(3)}), // Added after those of before.
		batch.Extensions(asked, []*kmipkit.Item{field(4)}),
		batch.Ephemeral(asked),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	expect(t, kindOf(batch.Extensions(3, nil)) == kmipkit.StatusInvalidArgument, "a receipt of no request")
	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, results.Err(first) == nil && len(answer.Extensions) == 1 && answer.Extensions[0].Number == 9, "of the response")

	message, err := kmipkit.Decode(kmipkit.EncodingTTLV, transport.last)
	if err != nil {
		t.Fatal(err)
	}
	var sent [][]int64
	var last *kmipkit.Item
	for _, item := range message.Items {
		if item.Tag != kmipkit.TagBatchItem {
			continue
		}
		last = item
		values := []int64{}
		for _, each := range item.Child(kmipkit.TagRequestPayload).Items {
			if each.Tag == tag {
				values = append(values, each.Number)
			}
		}
		sent = append(sent, values)
	}
	expect(t, reflect.DeepEqual(sent, [][]int64{{}, {1, 2, 3}, {4}}), fmt.Sprint(sent))
	payload := last.Child(kmipkit.TagRequestPayload).Items
	expect(t, len(payload) == 2 && payload[1].Tag == tag, "after the fields of the operation")
	expect(t, last.Child(kmipkit.TagEphemeral) != nil, "an operation of a vendor can be ephemeral")

	expect(t, kindOf(client.NewBatch().Extensions(first, []*kmipkit.Item{nil})) == kmipkit.StatusInvalidArgument, "a nil field")
}

// An operation of a vendor, alone, in a batch and through a pool: the
// server of the tests answers the payload of one.
func TestAnOperationOfAVendor(t *testing.T) {
	const echo, unknown = kmipkit.Operation(0x80000001), kmipkit.Operation(0x80000002)
	s := needServer(t)
	client := s.connect(t, s.options())
	hello := []*kmipkit.Item{kmipkit.Text(kmipkit.TagComment, "hello")}
	reason := func(err error) kmipkit.ResultReason {
		var failure *kmipkit.Error
		errors.As(err, &failure)
		if failure == nil {
			return 0
		}
		return failure.ResultReason
	}
	says := func(answer *kmipkit.Item, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		said, _ := answer.Child(kmipkit.TagComment).AsText()
		expect(t, answer.Tag == kmipkit.TagResponsePayload && said == "hello", "the answer")
	}
	says(client.SendOperation(ctx, echo, hello, nil))
	_, err := client.SendOperation(ctx, 0x7FFFFFFF, nil, nil)
	expect(t, kindOf(err) == kmipkit.StatusInvalidRequest, "an operation of nobody")
	_, err = client.SendOperation(ctx, unknown, nil, nil)
	expect(t, reason(err) == kmipkit.ResultReasonOperationNotSupported, "an unknown one")
	small := &kmipkit.HeaderFields{MaximumResponseSize: 64}
	_, err = client.SendOperation(ctx, echo, hello, &kmipkit.CallOptions{HeaderFields: small})
	expect(t, reason(err) == kmipkit.ResultReasonResponseTooLarge, "too large")

	batch := client.NewBatch()
	batch.ErrorContinuation = kmipkit.BatchErrorContinuationOptionContinue
	first, err := batch.AddOperation(echo, hello)
	if err != nil {
		t.Fatal(err)
	}
	refused, _ := batch.AddOperation(unknown, nil)
	for _, wrong := range []kmipkit.Operation{0x7FFFFFFF, 0x90000000} {
		_, err := batch.AddOperation(wrong, nil)
		expect(t, kindOf(err) == kmipkit.StatusInvalidRequest && batch.Len() == 2, "of nobody")
	}
	found := &kmipkit.QueryResponse{}
	query := added(batch.Add(&kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}, found))
	expect(t, strings.Contains(batch.String(), "80000001"), batch.String())
	results, err := client.SendBatch(ctx, batch)
	if err != nil {
		t.Fatal(err)
	}
	says(results.Payload(first))
	_, err = results.Payload(query)
	expect(t, kindOf(err) == kmipkit.StatusInvalidArgument && len(found.Operations) > 0, fmt.Sprint("read: ", err))
	answered, _ := results.Payload(first)
	kept := append(answered.Items, &kmipkit.Item{Bytes: []byte("secret")})
	answered.Items = kept
	results.Wipe()
	expect(t, kept[0].Text == "" && bytes.Equal(kept[1].Bytes, make([]byte, 6)), "the payload is erased with the results")
	_, err = results.Payload(refused)
	expect(t, reason(err) == kmipkit.ResultReasonOperationNotSupported, "an unknown one of a batch")
	_, err = results.Payload(7)
	expect(t, kindOf(err) == kmipkit.StatusInvalidArgument, "a receipt of no request")

	// What the connection says, a call says over it.
	options := s.options()
	options.HeaderFields = small
	careful := s.connect(t, options)
	_, err = careful.SendOperation(ctx, echo, hello, nil)
	expect(t, reason(err) == kmipkit.ResultReasonResponseTooLarge, "too large for the connection")
	says(careful.SendOperation(ctx, echo, hello,
		&kmipkit.CallOptions{HeaderFields: &kmipkit.HeaderFields{MaximumResponseSize: 100_000}}))
}

// vendorEphemeral is a batch of one ephemeral operation of a vendor.
func vendorEphemeral(t *testing.T, batch *kmipkit.Batch) *kmipkit.Batch {
	t.Helper()
	asked, err := batch.AddOperation(0x80000001, nil)
	expect(t, err == nil && batch.Ephemeral(asked) == nil, "ephemeral")
	return batch
}

// expectEphemeral looks at what the batch item of a request says of its output.
func expectEphemeral(t *testing.T, version kmipkit.Version, request []byte) {
	t.Helper()
	message, err := kmipkit.Decode(kmipkit.EncodingTTLV, request)
	if err != nil {
		t.Fatal(err)
	}
	said := message.Child(kmipkit.TagBatchItem).Child(kmipkit.TagEphemeral)
	if said == nil {
		t.Fatalf("%v: no Ephemeral in\n%v", version, message)
	}
	if version == kmipkit.Version30 {
		value, ok := said.AsEnumeration()
		expect(t, ok && value == uint32(kmipkit.EphemeralData), "the enumeration of 3.0")
	} else {
		value, ok := said.AsBoolean()
		expect(t, ok && value, "the Boolean of 2.x")
	}
}

// The output of an operation of a vendor stays on the server too.
func TestAnEphemeralOperationOfAVendor(t *testing.T) {
	for _, version := range []kmipkit.Version{kmipkit.Version20, kmipkit.Version21, kmipkit.Version30} {
		transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
		client, err := kmipkit.ClientOver(transport, version)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		_, _ = client.SendBatch(ctx, vendorEphemeral(t, client.NewBatch()))
		expectEphemeral(t, version, transport.last)
	}
}

// A loop that serves goes on after accept timeouts and ends when the
// listener is closed.
func TestListenerServingLoop(t *testing.T) {
	s := needServer(t)
	listener, err := kmipkit.Listen(listening(s, 50*time.Millisecond))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	r := &received{}
	var timeouts, served atomic.Int32
	ended := make(chan error, 1)
	go func() {
		for {
			connection, err := listener.Accept()
			var failure *kmipkit.Error
			if errors.Is(err, kmipkit.StatusTimeout) && errors.As(err, &failure) &&
				strings.Contains(failure.Hint, "accept again") {
				timeouts.Add(1)
				continue
			}
			if err != nil {
				ended <- err
				return
			}
			if _, err := connection.Serve(r.handler()); err == nil {
				served.Add(1)
			}
			connection.Close()
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for timeouts.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	expect(t, timeouts.Load() >= 3, fmt.Sprint("timeouts: ", timeouts.Load()))
	options := s.options()
	options.Port = listener.Port()
	options.Version = kmipkit.Version21
	server, err := kmipkit.Connect(options)
	if err != nil {
		t.Fatalf("connect to the listener: %v", err)
	}
	sendAsServer(t, server, r)
	server.Close()
	before := timeouts.Load()
	for timeouts.Load() <= before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	expect(t, listener.Close() == nil, "close")
	select {
	case err := <-ended:
		expect(t, errors.Is(err, kmipkit.StatusListenerClosed), fmt.Sprint("the loop ended: ", err))
	case <-time.After(5 * time.Second):
		t.Fatal("the loop did not end")
	}
	expect(t, served.Load() == 1 && timeouts.Load() > before, "served once, between timeouts")
}

// Every operation has a response, and every request type crosses to C and
// is read by the library (a preview needs no server: a transport that is
// never used).
func TestEveryOperationCrosses(t *testing.T) {
	client, err := kmipkit.ClientOver(failingTransport{}, kmipkit.Version30)
	if err != nil {
		t.Fatalf("client over: %v", err)
	}
	defer client.Close()
	requests := []kmipkit.Request{
		&kmipkit.ActivateRequest{UniqueIdentifier: kmipkit.TextID("x")},
		&kmipkit.EncryptRequest{UniqueIdentifier: kmipkit.TextID("x"), Data: kmipkit.DataBytes([]byte("secret data")),
			CryptographicParameters: kmipkit.Structure(kmipkit.TagCryptographicParameters,
				kmipkit.Enumeration(kmipkit.TagBlockCipherMode, kmipkit.BlockCipherModeGCM)),
			InitIndicator: ptr(true), IVCounterNonce: []byte{1, 2, 3}},
		&kmipkit.LocateRequest{MaximumItems: ptr(int32(3)), Attributes: kmipkit.NewAttributes().AddName("n", 0)},
		&kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}},
		&kmipkit.DiscoverVersionsRequest{},
	}
	for _, request := range requests {
		preview, err := client.PreviewRequest(request, nil)
		expect(t, err == nil && strings.Contains(preview, "RequestMessage"), fmt.Sprintf("%T: %v", request, err))
		if strings.Contains(preview, "secret data") {
			t.Errorf("a preview shows the data: %s", preview)
		}
	}
	for operation := kmipkit.Operation(1); operation < 0x50; operation++ {
		if response := kmipkit.NewResponse(operation); response != nil && response.Op() != operation {
			t.Errorf("the response of %v is of %v", operation, response.Op())
		}
	}
}

// The safety net: a client that is not closed is freed by the collector.
func TestForgottenClientsAreFreed(t *testing.T) {
	for range 100 {
		_, err := kmipkit.ClientOver(&loopBack{handler: &kmipkit.Handler{}}, kmipkit.Version21)
		if err != nil {
			t.Fatal(err)
		}
	}
	runtime.GC()
	runtime.GC()
}

func ptr[T any](value T) *T { return &value }

func expect(t *testing.T, condition bool, what string) {
	t.Helper()
	if !condition {
		t.Errorf("failed: %s", what)
	}
}

func TestRetireRevokesOnlyAnActiveObjectThenDestroysIt(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, s.options())
	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}.Item()

	active, err := client.CreateAESKey(ctx, 128)
	expect(t, err == nil, fmt.Sprint("create: ", err))
	_, err = client.Activate(ctx, kmipkit.NewActivateRequest(active.UniqueIdentifier))
	expect(t, err == nil, fmt.Sprint("activate: ", err))
	retired, err := client.Retire(ctx, active.UniqueIdentifier, reason)
	expect(t, err == nil && retired.UniqueIdentifier == active.UniqueIdentifier, fmt.Sprint("retire an active key: ", err))

	// A state the program knows: Destroy only.
	revoked, err := client.CreateAESKey(ctx, 128)
	expect(t, err == nil, fmt.Sprint("create: ", err))
	_, err = client.Activate(ctx, kmipkit.NewActivateRequest(revoked.UniqueIdentifier))
	expect(t, err == nil, fmt.Sprint("activate: ", err))
	_, err = client.Revoke(ctx, kmipkit.NewRevokeRequest(revoked.UniqueIdentifier, reason))
	expect(t, err == nil, fmt.Sprint("revoke: ", err))
	_, err = client.Retire(ctx, revoked.UniqueIdentifier, reason, kmipkit.WithState(kmipkit.StateDeactivated))
	expect(t, err == nil, fmt.Sprint("retire a deactivated key: ", err))
	expect(t, s.stored() == 0, "everything destroyed")

	// The first request that fails is the error; a place in
	// a batch, or no reason, is refused before anything is sent.
	_, err = client.Retire(ctx, active.UniqueIdentifier, reason)
	expect(t, errors.Is(err, kmipkit.StatusServer), fmt.Sprint("retire again: ", err))
	_, err = client.Retire(ctx, kmipkit.PlaceholderID(0), reason)
	expect(t, errors.Is(err, kmipkit.StatusInvalidRequest), fmt.Sprint("a placeholder: ", err))
	_, err = client.Retire(ctx, active.UniqueIdentifier, nil)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("no reason: ", err))
}

func TestConnectingIsTriedAgainOnlyWhenTold(t *testing.T) {
	retries := 0
	nowhere := &kmipkit.Options{Host: "127.0.0.1", Port: 1, ConnectTimeout: 2 * time.Second,
		Trace: func(event kmipkit.Event) {
			if event.Kind == kmipkit.EventRetrying {
				retries++
			}
		}}
	_, err := kmipkit.Connect(nowhere)
	expect(t, err != nil && retries == 0, fmt.Sprint("one attempt by default: ", err, retries))
	nowhere.ConnectRetry = &kmipkit.Retry{Attempts: 2, Delay: time.Millisecond}
	_, err = kmipkit.Connect(nowhere)
	expect(t, err != nil && retries == 2, fmt.Sprint("two more attempts: ", err, retries))
}

func TestAnOptionalFieldHasAGetter(t *testing.T) {
	text := "cosmian"
	response := &kmipkit.QueryResponse{VendorIdentification: &text}
	expect(t, response.GetVendorIdentification() == "cosmian", "a field that is there")
	expect(t, (&kmipkit.QueryResponse{}).GetVendorIdentification() == "", "a field that is absent")
	var none *kmipkit.QueryResponse
	expect(t, none.GetVendorIdentification() == "", "a nil response")
}

// A credential of the options is in every connection of a pool, and nothing
// shows its secret.
func TestCredentialsOfTheOptions(t *testing.T) {
	device := kmipkit.Structure(kmipkit.TagCredential,
		kmipkit.Enumeration(kmipkit.TagCredentialType, kmipkit.CredentialTypeDevice),
		kmipkit.Structure(kmipkit.TagCredentialValue,
			kmipkit.Text(kmipkit.TagDeviceSerialNumber, "SN-0042"),
			kmipkit.Text(kmipkit.TagPassword, "hunter2")))
	options := needServer(t).options()
	options.Username = "someone"
	options.Credentials = []*kmipkit.Item{device}
	expect(t, !strings.Contains(fmt.Sprintf("%+v", options), "hunter2"), "the options print no password")
	pool, err := kmipkit.NewPool(options, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	for range 2 {
		client, err := pool.Acquire(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		preview, err := client.PreviewRequest(&kmipkit.DiscoverVersionsRequest{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		expect(t, strings.Contains(preview, "SN-0042") && strings.Contains(preview, "someone"), preview)
		expect(t, !strings.Contains(preview, "hunter2"), "a preview shows no password")
		if _, err := client.DiscoverVersions(context.Background(), &kmipkit.DiscoverVersionsRequest{}); err != nil {
			t.Error(err)
		}
	}
	options.Credentials = []*kmipkit.Item{kmipkit.Text(kmipkit.TagUsername, "not a credential")}
	_, err = kmipkit.Connect(options)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "not a credential")
}

func TestTheStateOfTheFIPSModule(t *testing.T) {
	state := kmipkit.FIPSState()
	if os.Getenv("KMIPKIT_FIPS_CHILD") != "" {
		fmt.Printf("child: %+v\n", state)
		return
	}
	expect(t, state.InUse == (state.FIPSByDefault && state.ProviderLoaded), "in use")
	expect(t, state.ProviderLoaded == (state.ProviderVersion != ""), "the version of the module")
	// The properties alone are not the module.
	configuration := filepath.Join(t.TempDir(), "openssl.cnf")
	text := "openssl_conf = init\n[init]\nalg_section = algorithms\n[algorithms]\ndefault_properties = fips=yes\n"
	if err := os.WriteFile(configuration, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	command.Env = append(os.Environ(), "KMIPKIT_FIPS_CHILD=1", "OPENSSL_CONF="+configuration)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	want := fmt.Sprintf("child: %+v", kmipkit.FIPSDetails{OpenSSLVersion: state.OpenSSLVersion, FIPSByDefault: true})
	expect(t, strings.Contains(string(output), want), string(output))
}
