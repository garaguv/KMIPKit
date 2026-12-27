package kmipkit_test

// The examples of the package's documentation (go doc, pkg.go.dev). Those
// with an Output comment need no server and run with the tests; the others
// are compiled only, since they need a KMIP server.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// Connect, create a key, and close. Every value left at zero in Options is
// the library's default. CreateAESKey is Rust's client.create_aes_key: the
// same request as the request form, Create with its fields
// (ExampleClient_Create).
func ExampleConnect() {
	client, err := kmipkit.Connect(&kmipkit.Options{
		Host:            "kms.example.com",
		CAFile:          "ca.pem",
		CertificateFile: "client.pem",
		KeyFile:         "client.key",
	})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	created, err := client.CreateAESKey(context.Background(), 256)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("created", created.UniqueIdentifier)
}

// The request form: every field of the request, for what no shortcut
// covers (here, ProtectionStorageMasks). Without that field, this request
// is the one CreateAESKey(ctx, 256, WithName("backups")) sends.
func ExampleClient_Create() {
	client, err := kmipkit.Connect(&kmipkit.Options{Host: "kms.example.com", CAFile: "ca.pem"})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	created, err := client.Create(context.Background(), &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			AddName("backups", kmipkit.NameTypeUninterpretedTextString),
		ProtectionStorageMasks: []kmipkit.ProtectionStorageMask{kmipkit.ProtectionStorageMaskSoftware},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("created", created.UniqueIdentifier)
}

// A key with a name and what it may be used for: Rust's
// client.create_aes_key(256).name("backups").usage(ENCRYPT | DECRYPT).
func ExampleClient_CreateAESKey() {
	client, err := kmipkit.Connect(&kmipkit.Options{Host: "kms.example.com", CAFile: "ca.pem"})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	created, err := client.CreateAESKey(context.Background(), 256,
		kmipkit.WithName("backups"),
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("created", created.UniqueIdentifier)
}

// The request a shortcut builds is a request as any other: its fields can
// be read and changed, and it is sent, batched, validated and previewed.
// The algorithm and the length come first, then the options in their
// order.
func ExampleNewAESKeyRequest() {
	request := kmipkit.NewAESKeyRequest(256,
		kmipkit.WithName("backups"),
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
	fmt.Println(request.ObjectType)
	fmt.Println(request.Attributes)
	// Output:
	// Symmetric Key
	// CryptographicAlgorithm: AES
	// CryptographicLength: 256
	// Name: backups
	// CryptographicUsageMask: Encrypt Decrypt
}

// A key pair whose private key signs and whose public key verifies; then a
// signature and its check.
func ExampleNewCreateKeyPairRequest() {
	client, err := kmipkit.Connect(&kmipkit.Options{Host: "kms.example.com", CAFile: "ca.pem"})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	ctx := context.Background()
	pair, err := client.CreateKeyPair(ctx, kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithmRSA, 2048,
		kmipkit.WithKeyPairName("signer", "signer-public"),
		kmipkit.WithKeyPairUsage(kmipkit.CryptographicUsageMaskSign, kmipkit.CryptographicUsageMaskVerify)))
	if err != nil {
		log.Fatal(err)
	}
	saltLength := int32(32) // that of the digest
	pss := kmipkit.WithParameters(kmipkit.CryptographicParameters{
		PaddingMethod:                 kmipkit.PaddingMethodPSS,
		HashingAlgorithm:              kmipkit.HashingAlgorithmSHA256,
		SaltLength:                    &saltLength,
		MaskGenerator:                 kmipkit.MaskGeneratorMGF1,
		MaskGeneratorHashingAlgorithm: kmipkit.HashingAlgorithmSHA256,
	}.Item())
	document := []byte("the contract")
	signed, err := client.Sign(ctx, kmipkit.NewSignRequest(pair.PrivateKeyUniqueIdentifier, document, pss))
	if err != nil {
		log.Fatal(err)
	}
	verified, err := client.SignatureVerify(ctx,
		kmipkit.NewSignatureVerifyRequest(pair.PublicKeyUniqueIdentifier, document, signed.SignatureData, pss))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(verified.ValidityIndicator)
}

// Find objects by name: Rust's client.locate().name("backups").
func ExampleNewLocateRequest() {
	client, err := kmipkit.Connect(&kmipkit.Options{Host: "kms.example.com", CAFile: "ca.pem"})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	found, err := client.Locate(context.Background(),
		kmipkit.NewLocateRequest(kmipkit.WithName("backups"), kmipkit.WithMaximumItems(10)))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(found.UniqueIdentifiers)
}

// Encrypt with a key that stays on the server. The response's Data is
// the ciphertext; with GCM, the IV and the tag come back too, and Decrypt
// takes them back.
func ExampleClient_Encrypt() {
	client, err := kmipkit.Connect(&kmipkit.Options{Host: "kms.example.com", CAFile: "ca.pem"})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	ctx := context.Background()
	key := kmipkit.TextID("a-key-id")
	tagLength, randomIV := int32(16), true // in bytes: GCM needs it; and the server makes the IV
	gcm := kmipkit.WithParameters(kmipkit.CryptographicParameters{
		BlockCipherMode:        kmipkit.BlockCipherModeGCM,
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		TagLength:              &tagLength,
		RandomIV:               &randomIV,
	}.Item())
	encrypted, err := client.Encrypt(ctx, kmipkit.NewEncryptRequest(key, []byte("the invoice of March"), gcm))
	if err != nil {
		log.Fatal(err)
	}
	decrypted, err := client.Decrypt(ctx, kmipkit.NewDecryptRequest(key, encrypted.Data, gcm,
		kmipkit.WithIV(encrypted.IVCounterNonce), kmipkit.WithTag(encrypted.AuthenticatedEncryptionTag)))
	if err != nil {
		log.Fatal(err)
	}
	defer decrypted.Wipe()
	fmt.Println(string(decrypted.Data))
}

// A pool lends connections to goroutines; its methods named after
// operations take one for the call. Acquire lends one for several calls,
// given back by Close.
func ExampleNewPool() {
	pool, err := kmipkit.NewPool(&kmipkit.Options{Host: "kms.example.com", CAFile: "ca.pem"}, 4)
	if err != nil {
		log.Fatal(err)
	}
	defer pool.Close()
	var wg sync.WaitGroup
	for _, id := range []string{"key-1", "key-2", "key-3"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := pool.Get(context.Background(), kmipkit.NewGetRequest(kmipkit.TextID(id)))
			if err != nil {
				log.Print(err)
				return
			}
			defer got.Wipe()
		}()
	}
	wg.Wait()
}

// The context of a call is looked at before the request is sent; a
// request being sent on a Client is bounded by Options.Timeout, not by the
// context.
func ExampleClient_Send() {
	client, err := kmipkit.Connect(&kmipkit.Options{Host: "kms.example.com", Timeout: 10 * time.Second})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var response kmipkit.GetResponse
	defer response.Wipe()
	err = client.Send(ctx, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("a-key-id")}, &response)
	if errors.Is(err, context.DeadlineExceeded) {
		log.Print("the minute was over before the request was sent")
	}
}

// Several requests in one message. The second acts on the object the first
// created: the ID Placeholder.
func ExampleBatch() {
	client, err := kmipkit.Connect(&kmipkit.Options{Host: "kms.example.com", CAFile: "ca.pem"})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	batch := client.NewBatch()
	var created kmipkit.CreateResponse
	create, err := batch.Add(kmipkit.NewAESKeyRequest(256), &created)
	if err != nil {
		log.Fatal(err)
	}
	activate, err := batch.Add(kmipkit.NewActivateRequest(kmipkit.PlaceholderID(kmipkit.UniqueIdentifierIDPlaceholder)), nil)
	if err != nil {
		log.Fatal(err)
	}
	results, err := client.SendBatch(context.Background(), batch)
	if err != nil {
		log.Fatal(err)
	}
	if err := errors.Join(results.Err(create), results.Err(activate)); err != nil {
		log.Fatal(err)
	}
	fmt.Println("created and activated", created.UniqueIdentifier)
}

// errors.Is asks for a kind of failure; errors.As gives the details.
func ExampleError() {
	var err error = &kmipkit.Error{
		Kind:         kmipkit.StatusServer,
		Message:      `KMIP server: Get refused (Item Not Found): "no object key-1"`,
		ResultReason: kmipkit.ResultReasonItemNotFound,
	}
	err = fmt.Errorf("reading the key: %w", err)

	var failure *kmipkit.Error
	if errors.Is(err, kmipkit.StatusServer) && errors.As(err, &failure) {
		fmt.Println(failure.Kind.String(), failure.ResultReason)
	}
	fmt.Println(err)
	// Output:
	// SERVER Item Not Found
	// reading the key: KMIP server: Get refused (Item Not Found): "no object key-1"
}

// A Secret prints as <redacted> with every verb, and encodes so in JSON.
func ExampleSecret() {
	key := kmipkit.Secret{0x2b, 0x7e, 0x15, 0x16}
	fmt.Printf("%v %x %q\n", key, key, key)
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false) // < and > as they are, not <
	_ = encoder.Encode(struct{ Key kmipkit.Secret }{key})
	fmt.Println(len(key), []byte(key)[0])
	key.Wipe()
	fmt.Println([]byte(key))
	// Output:
	// <redacted> <redacted> <redacted>
	// {"Key":"<redacted>"}
	// 4 43
	// [0 0 0 0]
}

// A password of Options is a SecretText: printing the options does not
// show it.
func ExampleSecretText() {
	options := kmipkit.Options{Host: "kms.example.com", Username: "backup", Password: "s3cret"}
	fmt.Printf("%v | %s\n", options.Password, string(options.Password))
	// Output:
	// <redacted> | s3cret
}

// Any structure of KMIP is an Item. It prints as the library describes it:
// names instead of numbers, and never the bytes of a key.
func ExampleStructure() {
	parameters := kmipkit.Structure(kmipkit.TagCryptographicParameters,
		kmipkit.Enumeration(kmipkit.TagBlockCipherMode, kmipkit.BlockCipherModeGCM),
		kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES),
		kmipkit.Integer(kmipkit.TagTagLength, 16))
	fmt.Println(parameters)

	key := kmipkit.Bytes(kmipkit.TagKeyMaterial, []byte{1, 2, 3, 4})
	fmt.Println(key)
	// Output:
	// CryptographicParameters
	//   BlockCipherMode: GCM
	//   CryptographicAlgorithm: AES
	//   TagLength: 16
	// KeyMaterial: (4 bytes, hidden)
}

// A structure of KMIP with named fields: what is set is written, in the
// order of the specification.
func ExampleCryptographicParameters() {
	tagLength := int32(16)
	parameters := kmipkit.CryptographicParameters{
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		BlockCipherMode:        kmipkit.BlockCipherModeGCM,
		TagLength:              &tagLength,
	}.Item()
	fmt.Println(parameters)
	// Output:
	// CryptographicParameters
	//   BlockCipherMode: GCM
	//   CryptographicAlgorithm: AES
	//   TagLength: 16
}

// The object Register takes for a key the program has.
func ExampleSymmetricKey() {
	bits := int32(256)
	key := kmipkit.SymmetricKey{KeyBlock: kmipkit.KeyBlock{
		KeyFormatType:          kmipkit.KeyFormatTypeRaw,
		KeyMaterial:            make(kmipkit.Secret, 32),
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		CryptographicLength:    &bits,
	}}.Item()
	fmt.Println(key)
	// Output:
	// SymmetricKey
	//   KeyBlock
	//     KeyFormatType: Raw
	//     KeyValue
	//       KeyMaterial: (32 bytes, hidden)
	//     CryptographicAlgorithm: AES
	//     CryptographicLength: 256
}

// Cosmian KMS reads the subject of Certify from a structure of its own,
// with every field.
func ExampleCosmianCertificateAttributes() {
	subject := kmipkit.CosmianCertificateAttributes{SubjectCN: "backup-signer", SubjectC: "ES"}.Item()
	fmt.Println(len(subject.Items), subject.Child(kmipkit.TagCertificateSubjectCN).Text)
	// Output:
	// 24 backup-signer
}

// A version prints as people write it.
func ExampleVersion_String() {
	fmt.Println(kmipkit.Version21, kmipkit.Version(0x0104))
	// Output:
	// 2.1 1.4
}

// An item in JSON, as the KMIP profiles write it.
func ExampleEncode() {
	item := kmipkit.Structure(kmipkit.TagCryptographicParameters,
		kmipkit.Enumeration(kmipkit.TagBlockCipherMode, kmipkit.BlockCipherModeGCM))
	text, err := kmipkit.Encode(item, kmipkit.EncodingJSON)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(text))
	back, err := kmipkit.Decode(kmipkit.EncodingJSON, text)
	if err != nil {
		log.Fatal(err)
	}
	mode, _ := back.Child(kmipkit.TagBlockCipherMode).AsEnumeration()
	fmt.Println(kmipkit.BlockCipherMode(mode))
	// Output:
	// {"tag":"CryptographicParameters","value":[{"tag":"BlockCipherMode","type":"Enumeration","value":"GCM"}]}
	// GCM
}

// Tags, enumeration values and masks print as the specification names
// them.
func ExampleTag() {
	fmt.Println(kmipkit.TagCryptographicLength)
	fmt.Println(kmipkit.ObjectTypeSymmetricKey)
	fmt.Println(kmipkit.CryptographicUsageMaskEncrypt | kmipkit.CryptographicUsageMaskDecrypt)
	fmt.Println(kmipkit.TagRotateName.InVersion(kmipkit.Version20), kmipkit.TagRotateName.InVersion(kmipkit.Version21))
	// Output:
	// Cryptographic Length
	// Symmetric Key
	// Encrypt | Decrypt
	// false true
}
