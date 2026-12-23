// Accept only policies signed by whoever administers them: a store given a
// public key refuses a version that is not signed with its private key, or
// that was changed after it was signed, or that is older than the one in
// force, and keeps the previous one. The policy is
// docs/agility/samples/payments.yaml, copied to a folder of the example's
// own.
//
// The two keys are PEM files, of any algorithm OpenSSL signs with:
//
//	openssl genpkey -algorithm ed25519 -out signing.pem
//	openssl pkey -in signing.pem -pubout -out trusted.pem
//	go run ./examples/policy_signed signing.pem trusted.pem
//
// A real program has only the public key; whoever signs the policies has
// the private one, and signs them elsewhere.
package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
	"github.com/garaguv/KMIPKit/bindings/go-agility/examples/internal/common"
)

// write puts a new version in the folder as a whole.
func write(folder, text string) error {
	return common.Write(folder, "payments.yaml", text)
}

// publish signs a version and puts it in the folder.
func publish(folder string, signing *agility.SigningKey, text string) (string, error) {
	signed, err := signing.Sign(text)
	if err != nil {
		return "", err
	}
	return signed, write(folder, signed)
}

func run(ctx context.Context, folder, first string, signing *agility.SigningKey, trusted *agility.TrustedKey) error {
	// [signed]
	// 1. The policy, signed: its last line is the signature.
	signed, err := publish(folder, signing, first)
	if err != nil {
		return err
	}

	// 2. A store that takes only what the trusted key signed.
	source, err := agility.SourceFolder(folder)
	if err != nil {
		return err
	}
	store, err := agility.NewStore(source, &agility.StoreOptions{SignedBy: []*agility.TrustedKey{trusted}})
	if err != nil {
		return err
	}
	defer store.Close()
	guard, err := store.Guard(agility.ModeEnforce)
	if err != nil {
		return err
	}
	defer guard.Close()
	client, err := kmipkit.Connect(common.Options(guard.Hook()))
	if err != nil {
		return err
	}
	defer client.Close()
	key, err := guard.CreateKey(ctx, client, "payments-dek", common.UniqueName("dek"))
	if err != nil {
		return err
	}
	fmt.Println("made", key.UniqueIdentifier, "as the signed recipe says")
	common.Retire(ctx, client, key.UniqueIdentifier)

	// 3. Someone changes the file without the private key, to let 128-bit
	//    AES keys in: refused, and the signed version stays.
	if err := write(folder, strings.Replace(signed, "at_least: 256", "at_least: 128", 1)); err != nil {
		return err
	}
	changes, err := store.Refresh()
	if err != nil {
		return err
	}
	if len(changes) != 1 || changes[0].Kind != agility.ChangeInvalid {
		return fmt.Errorf("an unsigned change was put in force")
	}
	fmt.Println("the store says:", changes[0].Message)
	var made kmipkit.CreateResponse
	err = client.Send(ctx, common.SymmetricKey(kmipkit.CryptographicAlgorithmAES, 128), &made)
	if err == nil {
		common.Retire(ctx, client, made.UniqueIdentifier.Text)
		return fmt.Errorf("an unsigned change was put in force")
	}
	if common.Refused(err) == "" {
		return err
	}
	fmt.Println("AES-128 is still refused")

	// 4. A new version, with a higher serial, signed with the private key:
	//    put in force. A signed version is replaced only by a later one.
	following := strings.Replace(first, "serial: 1", "serial: 2", 1)
	following = strings.Replace(following, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]", 1)
	if _, err := publish(folder, signing, following); err != nil {
		return err
	}
	if changes, err = store.Refresh(); err != nil {
		return err
	}
	for _, change := range changes {
		if change.Kind == agility.ChangeApplied {
			fmt.Println("the store put the new signed version in force")
		}
	}

	// 5. The first version again, as whoever took the folder over would
	//    put it back: its signature is good, its serial is not higher.
	//    Refused.
	if _, err := publish(folder, signing, first); err != nil {
		return err
	}
	if changes, err = store.Refresh(); err != nil {
		return err
	}
	for _, change := range changes {
		fmt.Println("the store says of the older signed version:", change.Message)
	}
	// [/signed]
	return nil
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: policy_signed <signing.pem> <trusted.pem>")
		os.Exit(2)
	}
	private, err := os.ReadFile(os.Args[1])
	common.Exit(err)
	public, err := os.ReadFile(os.Args[2])
	common.Exit(err)
	signing, err := agility.SigningKeyFromPEM(private)
	common.Exit(err)
	defer signing.Close()
	trusted, err := agility.TrustedKeyFromPEM(public)
	common.Exit(err)
	defer trusted.Close()
	first, err := os.ReadFile(common.Sample())
	common.Exit(err)
	// The folder the policies are kept in; a real program is given one.
	folder, err := os.MkdirTemp("", "kmipkit-example-signed")
	common.Exit(err)
	defer os.RemoveAll(folder)
	if err := run(context.Background(), folder, string(first), signing, trusted); err != nil {
		os.RemoveAll(folder)
		common.Exit(err)
	}
}
