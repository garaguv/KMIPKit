// Find out why something does not work: see the messages, check a request
// before sending it, read where an error comes from and what it suggests,
// and turn the library's logs on.
//
//	go run ./examples/diagnostics
//	KMIPKIT_LOG=debug go run ./examples/diagnostics     # the logs, without changing it
//	KMIP_LOG_TO_SLOG=1 go run ./examples/diagnostics    # the logs, to log/slog
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

// trace is 1. A trace: every message, as it is exchanged. The text has no
// secrets in it (keys and data are shown as their size, a password as
// "(hidden)"), so it can go to a log. The function is called by the
// goroutine that uses the client.
func trace(event kmipkit.Event) {
	fmt.Fprintf(os.Stderr, "%s\n\n", event.Text)
}

func example(ctx context.Context, client *kmipkit.Client) error {
	// The request form: the request of an operation with every one of its
	// fields. This one is what kmipkit.NewAESKeyRequest(256, kmipkit.KeyPurposeEncrypt,
	// kmipkit.WithName(...), kmipkit.WithUsage(...)) builds, the shortcut
	// the other examples use; the request form is for the fields no
	// shortcut covers (ProtectionStorageMasks, a request of an operation
	// without a shortcut...).
	create := &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			AddName(common.UniqueName("diagnostics"), kmipkit.NameTypeUninterpretedTextString).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskEncrypt)),
	}

	// 2. A request can be seen and checked before it is sent. The preview
	//    is the message as it would travel; validating says whether it can
	//    be written in the KMIP version of the connection.
	preview, err := client.PreviewRequest(create, nil)
	if err != nil {
		return err
	}
	fmt.Printf("--- what would be sent ---\n%s\n", preview)
	if err := client.ValidateRequest(create, nil); err != nil {
		return err
	}
	created, err := client.Create(ctx, create)
	if err != nil {
		return err
	}
	key := created.UniqueIdentifier
	defer common.Retire(ctx, client, key)

	// Something this version of KMIP does not have is found without the
	// server: before KMIP 3.0 an object cannot be fetched by its name.
	byName := kmipkit.NewGetRequest(kmipkit.NameID("backups"))
	if err := client.ValidateRequest(byName, nil); err != nil {
		fmt.Printf("--- not valid in KMIP %s ---\n%v\n\n", client.Version(), err)
	}

	// 3. An error says where it comes from and what happened; its hint,
	//    when there is one, what to try; its detail, what is technical. The
	//    trace has printed the message and the hint already.
	_, err = client.Get(ctx, kmipkit.NewGetRequest(kmipkit.TextID("there is no such object")))
	// Errors are data, too: a program can tell them apart.
	var refusal *kmipkit.Error
	if errors.As(err, &refusal) {
		fmt.Printf("--- an error ---\n%s\n", refusal.Message)
		if refusal.Hint != "" {
			fmt.Printf("hint: %s\n", refusal.Hint)
		}
		if refusal.Detail() != "" {
			fmt.Printf("detail: %s\n", refusal.Detail())
		}
		// The first question: did the server answer, or was there nothing
		// to act on? errors.Is compares the kind too (kmipkit.StatusServer).
		switch {
		case errors.Is(err, kmipkit.ErrServer):
			fmt.Printf("the server refused; kind: %s, result reason: %s\n", refusal.Kind, refusal.ResultReason)
		case errors.Is(err, kmipkit.ErrLibrary):
			fmt.Printf("the library's error; kind: %s\n", refusal.Kind)
		}
	}

	// 4. A response keeps the message it was read from, exactly as it
	//    arrived, for when even the trace is not enough. It holds the key:
	//    erase it once it is not needed.
	got, err := client.Get(ctx, kmipkit.NewGetRequest(key))
	if err != nil {
		return err
	}
	defer got.Wipe()
	fmt.Printf("\n--- the raw response: %d bytes of TTLV ---\n", len(got.RawTTLV))
	return nil
}

func main() {
	// 5. The library's logs: off unless asked for. KMIPKIT_LOG turns them on
	//    without changing the program; here the program does, and gives them
	//    to log/slog. What a program sets wins over the environment.
	if os.Getenv("KMIP_LOG_TO_SLOG") != "" {
		kmipkit.EnableLogging(slog.LevelInfo, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	}
	options := common.Options()
	options.Trace = trace
	client, err := kmipkit.Connect(options)
	if err == nil {
		err = example(context.Background(), client)
		client.Close()
	}
	common.Exit(err)
}
