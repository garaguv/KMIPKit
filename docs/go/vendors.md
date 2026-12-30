# Vendor extensions

Part of the [Go guide](../go.md). KMIP lets a vendor add tags and
enumeration values of its own. A program that uses only what KMIP defines
needs nothing of this page. [vendors.md](../vendors.md) has the rules, which
are the same in every language, and
[what is included](../vendors.md#what-is-included): today, the tables of one
product, Eviden KMS (formerly Cosmian KMS). This page is how Go spells it.

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

| In Go | What it is |
|---|---|
| `kmipkit.VendorTag(product, name)` | A vendor's tag, found by the name the product gives it, as a `kmipkit.Tag`. |
| `kmipkit.VendorValue(product, tag, name)` | A vendor's value of an enumeration, as a number. |
| `kmipkit.VendorProduct(name)`, `kmipkit.VendorProducts()` | The full name of a product from its first word; every product the library has tables for. |
| `kmipkit.VendorTags(product)`, `kmipkit.VendorValues(product)` | Everything the product adds, each a `kmipkit.VendorEntry` with its number (`Value`), its names (`Name` for people, `WireName` in JSON and XML), the type of a tag (`ItemType`) or the enumeration of a value (`Enumeration`, and the `Tags` that hold it), and the versions of the product that have it (`Since`, `Until`; `Introduced`, whether it appeared in the first or that is only the oldest one checked) (from 1.4.0 on). |
| `kmipkit.Vendor{Product: ..., Versioned: true, Major: 5, Minor: 30}` | "The server is this product", in any version or in that one. |
| `Options.Vendors`, `client.AddVendor(vendor)` | Tells a client. |
| `Attributes.Add(item)` | A vendor's attribute, sent among the others. |
| `kmipkit.WithAttributeReference(reference)`, `kmipkit.NewDeleteAttributeRequest(id, reference)` | A vendor's attribute asked for or deleted by its *Attribute Reference* ([below](#vendor-attributes-by-vendor-and-name)). |
| `cosmian.CertificateAttributes{...}.Item()` | Eviden KMS's *Certificate Attributes*, with every field: the subject and issuer its *Certify* reads, as the Rust API's `vendors::cosmian::CertificateAttributes` writes it. |
| `CallOptions.Extensions` | A vendor's fields of a request, sent after the request's own. |
| `Batch.Extensions(receipt, items)` | The same, for one request of a batch. |
| `response.Extensions` | The vendor's fields of a response, as items. |
| `kmipkit.Naming`, `EncodeNaming`, `DecodeNaming` | Reading and writing an item in JSON or XML with a vendor's names. |

Each product the library has tables for has a package of its own
(`github.com/garaguv/KMIPKit/bindings/go/cosmian`) with its name
(`cosmian.Product`) and a constant for each of its tags and values
(`cosmian.TagCertificateAttributes`,
`cosmian.CryptographicAlgorithmCovercrypt`...), generated from the
same tables the library uses; `VendorTag` and `VendorValue` find the same
numbers by name at run time, and return `false` for a name the product
does not have. A vendor's structure that is more
than a tag, and that a program needs to get right (every field, in the
vendor's order), has a type of its own: today, Eviden KMS's *Certificate
Attributes*.

## Sending

```go
func cosmianSubject(publicKey kmipkit.ID, commonName string) *kmipkit.CertifyRequest {
	// Cosmian KMS reads the subject of Certify from a structure of its own,
	// with all of its 24 fields, the empty ones too.
	subject := cosmian.CertificateAttributes{
		SubjectCN: commonName,
		SubjectO:  "Example",
		SubjectC:  "ES",
	}
	return &kmipkit.CertifyRequest{
		UniqueIdentifier: publicKey,
		Attributes:       kmipkit.NewAttributes().Add(subject.Item()),
	}
}

func vendorStructure(product, name string, fields ...*kmipkit.Item) (*kmipkit.Item, error) {
	// Any other structure of a vendor: an item with the vendor's tag.
	tag, ok := kmipkit.VendorTag(product, name)
	if !ok {
		return nil, fmt.Errorf("the library does not have %s's %s", product, name)
	}
	return kmipkit.Structure(tag, fields...), nil
}

func covercrypt() (*kmipkit.Attributes, error) {
	// A value the vendor adds to an enumeration of KMIP: AddEnumeration
	// takes the number.
	value, ok := kmipkit.VendorValue("Cosmian KMS", kmipkit.TagCryptographicAlgorithm, "CoverCrypt")
	if !ok {
		return nil, errors.New("the library does not have Cosmian's CoverCrypt")
	}
	return kmipkit.NewAttributes().AddEnumeration(kmipkit.TagCryptographicAlgorithm, value), nil
}
```

The names are the ones the product writes in JSON and XML
([`wire_name`](../../vendors/README.md#of-a-row) of its file).
[`examples/certificate`](../../bindings/go/examples/certificate/main.go) is
a whole program that sends a vendor's attribute (`KMIP_PROFILE="Cosmian KMS 5.30.0"`).
The standard way, one attribute per field
(`AddText(kmipkit.TagCertificateSubjectCN, ...)`), is what KMIP says;
Eviden KMS 5.30.0 refuses it
([discrepancy D13](../interop/cosmian-kms-5.31.0.md#the-differences)).

A vendor's field of a request (not an attribute) goes in
`CallOptions.Extensions`, and is sent after the request's own fields:
`client.SendWith(ctx, request, response, &kmipkit.CallOptions{Extensions:
[]*kmipkit.Item{field}})`.

## Vendor attributes by vendor and name

A *Vendor Attribute* has no tag of its own: it is named by its *Vendor
Identification* and its *Attribute Name*, both compared exactly
([vendors.md](../vendors.md#vendor-attributes-by-vendor-and-name)). Its name
is a `VendorAttributeName`:

```go
func tierByVendorAndName(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) error {
	tier := kmipkit.VendorAttributeName{VendorIdentification: "example", AttributeName: "tier"}
	gold, err := kmipkit.VendorAttributeItem(tier, "gold")
	if err != nil {
		return err
	}
	if _, err := client.AddAttribute(ctx, kmipkit.NewAddAttributeRequest(id, gold)); err != nil {
		return err
	}
	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(id, kmipkit.WithAttributeReference(tier)))
	if err != nil {
		return err
	}
	value, there := read.Attributes.VendorAttribute(tier).AsText()
	fmt.Println("tier:", value, there)
	_, err = client.DeleteAttribute(ctx, kmipkit.NewDeleteAttributeRequest(id, tier))
	return err
}
```

A request with a list of attributes takes one with the option
`WithVendorAttribute(name, value)`, and `Attributes` with
`AddVendorAttribute(name, value)`: what is wrong with the value is then the
error of the request. The names of Eviden KMS are constants, each with its vendor
([the list](../vendors.md#the-vendor-attributes-of-cosmian-kms)). A certificate that is valid for a year:

```go
func certifyForAYear(ctx context.Context, client *kmipkit.Client, publicKey kmipkit.ID) error {
	_, err := client.Certify(ctx, kmipkit.NewCertifyRequest(publicKey,
		kmipkit.WithVendorAttribute(cosmian.AttributeRequestedValidityDays, 365)))
	return err
}
```

The value is one of these; anything else is an error of kind
`StatusInvalidArgument`:

| Value | Type of KMIP |
|---|---|
| `string` | Text String |
| `int` of 32 bits, `int32` | Integer. An `Item` whose `Number` does not fit is refused when it is sent (from 1.6.0 on) |
| `int64` | Long Integer |
| `bool` | Boolean |
| `time.Time` | Date Time, to the second |
| `[]byte` | Byte String |
| `*Item` with the tag `TagAttributeValue` | that of the item |

For a server that was given another vendor, write the pair, with
`cosmian.AttributeTag.AttributeName` as its name.

## Declaring the server's product

A client that is told checks what the product's version has before
sending, and reads the product's names in JSON and XML (writing them is
[a setting of its own](#json-and-xml))
([the version of the product](../vendors.md#the-version-of-the-product)):

```go
func toCosmian(options kmipkit.Options) (*kmipkit.Client, error) {
	options.Vendors = append(options.Vendors,
		kmipkit.Vendor{Product: "Cosmian KMS", Versioned: true, Major: 5, Minor: 30, Patch: 0})
	return kmipkit.Connect(&options)
}
```

`Product: "cosmian"` works too: a product is found by its full name or by
its first word. A product the library has no tables for is an error of the
kind `StatusInvalidArgument` when the client is made.

`client.AddVendor(vendor)` tells a client that is already connected. From
then on it checks requests against that product's version, reads the
product's names in JSON and XML, and writes them with `ExtensionNamesByName`, as
with a vendor of `Options.Vendors` from the start.

## Receiving

Nothing is interpreted until the program asks. A vendor's attribute arrives
among the others, as the item it is; a vendor's field of a response is in
the response's `Extensions`:

```go
func vendorAttribute(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	read, err := client.GetAttributes(ctx, &kmipkit.GetAttributesRequest{UniqueIdentifier: key})
	if err != nil {
		return err
	}
	tag, _ := kmipkit.VendorTag("Cosmian KMS", "CertificateAttributes")
	if fromVendor := read.Attributes.Get(tag); fromVendor != nil {
		fmt.Println(fromVendor)
	}
	for _, field := range read.Extensions {
		fmt.Println(field)
	}
	return nil
}
```

Printed, a vendor's tag is its number in hexadecimal (`0x540001` for
Eviden KMS's *CertificateAttributes*): the description uses the names of the
specification only. `EncodeNaming` writes the vendor's names.

## JSON and XML

In JSON and XML a vendor's items are written in hexadecimal unless told
otherwise, since KMIP gives them no names
([JSON and XML](../vendors.md#json-and-xml)). For a connection that is
`Options.ExtensionNames: kmipkit.ExtensionNamesByName`; for an item encoded
by hand it is a `*kmipkit.Naming`:

```go
func vendorJSON(commonName string) (*kmipkit.Item, error) {
	tag, ok := kmipkit.VendorTag("Cosmian KMS", "CertificateAttributes")
	if !ok {
		return nil, errors.New("no such tag")
	}
	item := kmipkit.Structure(tag, kmipkit.Text(kmipkit.TagCertificateSubjectCN, commonName))
	cosmian := &kmipkit.Naming{Vendors: []string{"Cosmian KMS"}, VendorNames: true}
	json, err := kmipkit.EncodeNaming(item, kmipkit.EncodingJSON, cosmian)
	if err != nil {
		return nil, err
	}
	return kmipkit.DecodeNaming(kmipkit.EncodingJSON, json, cosmian)
}
```

## Defining your own vendor

A product the library does not have is described in a file, a `vendor.yaml` in
[the format of the library's own tables](../../vendors/README.md), which `LoadVendor`
reads for the rest of the program (`ParseVendor`, its text). From then on the
library takes the name of the product wherever it takes one:

```go
func toAcme(options kmipkit.Options) (*kmipkit.Client, error) {
	acme, err := kmipkit.LoadVendor("vendor.yaml") // "Acme KMS"
	if err != nil {
		return nil, err
	}
	rack, _ := kmipkit.VendorTag(acme, "RackPosition")
	tokenize, _ := kmipkit.VendorValue(acme, kmipkit.TagOperation, "Tokenize")
	fmt.Printf("%06X %08X\n", uint32(rack), tokenize)
	options.Vendors = append(options.Vendors,
		kmipkit.Vendor{Product: acme, Versioned: true, Major: 2, Minor: 1})
	return kmipkit.Connect(&options)
}
```

The names in JSON and XML, the text for a person and the check of the product's
version are then those of any other product. The same file loaded again changes
nothing. One that is not in the format is refused with all that is wrong, each thing with its line
and what it must be, in the text of one error (`kmipkit vendor check` says the same
[before a program does](../cli/vendor.md#kmipkit-vendor-check-file)); one that says something else than the tables the library
has of that product is refused too:
an error of the kind `StatusInvalidArgument`. The vendor attributes of the file are checked and not kept: they need
no table ([by vendor and name](#vendor-attributes-by-vendor-and-name)). From
1.5.0 on; a file of then, without `format`, is still loaded.

Each of the things that are wrong is a value too, with its line, its column, its key and what it is:
`Problems` of the error. And `ValidateVendor(text)` checks the text of a file without loading
it, as `kmipkit vendor check` does: there, a file without `format` is refused. Both from 1.6.0 on.

An enumeration of the product's own has the name of its tag, and its values are asked
for with that tag, as those of KMIP are with the tag of KMIP. From 1.6.0 on.

To have the constants of the product in the library, for everybody:
[adding a vendor](../vendors.md#adding-a-vendor).

## Operations of a vendor

An operation KMIP does not define, whose number is `0x80000000` to
`0x8FFFFFFF`, is asked for by its number and the fields of its *Request
Payload*, with `Client.SendOperation` (or `AsyncPool.SendOperation` and
`AsyncPool.GoOperation`). What comes back is the *Response Payload* as the
server sent it:

```go
// 0x80000001 stands for the number the vendor documents.
func greet(ctx context.Context, client *kmipkit.Client) error {
	answer, err := client.SendOperation(ctx, 0x80000001,
		[]*kmipkit.Item{kmipkit.Text(kmipkit.TagComment, "hello")}, nil)
	if err != nil {
		return err
	}
	comment, _ := answer.Child(kmipkit.TagComment).AsText()
	fmt.Println(comment)
	return nil
}
```

It is a call as any other: the version, the credentials and the header of the
connection, its errors and its trace. The library cannot know what the
operation does, so the request is sent again only if nothing of it had been
sent. In a batch it is `Batch.AddOperation`, whose answer `BatchResults.Payload`
gives. From 1.4.0 on. All of them take the number of an operation of KMIP too,
for a payload of the program's own
([requests](requests.md#a-payload-you-write-yourself)).

## Message Extensions

A *Message Extension* is what a vendor lets a client say of a request beside its
payload: its *Vendor Identification*, whether it is critical, and its fields. A
server that does not know a critical one refuses the whole message, and may go
on without one that is not critical.

```go
// 0x540001 stands for a tag the vendor documents.
func askWithATier(ctx context.Context, client *kmipkit.Client) ([]kmipkit.MessageExtension, error) {
	tier := kmipkit.MessageExtension{
		VendorIdentification: "example",
		VendorExtension:      []*kmipkit.Item{kmipkit.Text(0x540001, "gold")},
	}
	var got kmipkit.GetResponse
	err := client.SendWith(ctx, kmipkit.NewGetRequest(kmipkit.TextID("an-id")), &got,
		&kmipkit.CallOptions{MessageExtensions: []kmipkit.MessageExtension{tier}})
	return got.MessageExtensions, err
}
```

The extensions of the answer that are not critical come in `MessageExtensions`
of the response, for the program to look at. The library knows none, so an
answer with a critical one is an error, as KMIP says. In a batch,
`Batch.MessageExtensions` gives them to one request. `SendRaw` and
`SendOperation` send them and give only the payload of the answer. From 1.5.0
on.

## Limits

Those of [vendors.md](../vendors.md#limits). In Go, also: a vendor's tag is
a `kmipkit.Tag` and its values plain numbers, found at run time, so the
compiler does not stop a program from giving one vendor's value to a
server of another, as the Rust types do.
