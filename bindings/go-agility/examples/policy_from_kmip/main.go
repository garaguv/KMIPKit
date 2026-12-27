// Keep a policy on a KMIP server, as an Opaque Object found by its name, and
// replace it: the store reads it from there, and puts the new object in
// force at its next refresh. The program never reads the policy itself. The
// policy is docs/agility/samples/payments.yaml, with another name; the
// server keeps the keys too, and needs a client certificate (KMIP_CERT,
// KMIP_KEY).
//
//	go run ./examples/policy_from_kmip
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
	"github.com/garaguv/KMIPKit/bindings/go-agility/examples/internal/common"
)

// policyDataType is the Opaque Data Type the policies are kept with: the
// specification defines none, so one of the extension range.
const policyDataType uint32 = 0x80000001

// [publish]
// publish keeps the text on the server as an Opaque Object with that name.
func publish(ctx context.Context, admin *kmipkit.Client, name, text string) (kmipkit.ID, error) {
	policy := kmipkit.Structure(kmipkit.TagOpaqueObject,
		kmipkit.Enumeration(kmipkit.TagOpaqueDataType, policyDataType),
		kmipkit.Bytes(kmipkit.TagOpaqueDataValue, []byte(text)))
	kept, err := admin.Register(ctx, kmipkit.NewRegisterRequest(policy, kmipkit.WithName(name)))
	if err != nil {
		return kmipkit.ID{}, err
	}
	return kept.UniqueIdentifier, nil
}

// retirePolicy removes the object, once its Get Attributes says it has that
// name: never an object of someone else's.
func retirePolicy(ctx context.Context, admin *kmipkit.Client, id kmipkit.ID, name string) error {
	answer, err := admin.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(id,
		kmipkit.WithAttributeReference(kmipkit.TagName)))
	if err != nil {
		return err
	}
	if found, _ := answer.Attributes.Name(); found != name {
		return fmt.Errorf("%s is not named %q: left as it is", id, name)
	}
	common.Retire(ctx, admin, id)
	return nil
}

// [/publish]

// [store]
// open is a store that reads the policy from the server by its name, with a
// connection of its own. Without Every, the program says when to refresh.
func open(name string) (*agility.Store, error) {
	server := common.Options(nil)
	source, err := agility.SourceKMIP(agility.Connection{
		Host:            server.Host,
		Port:            server.Port,
		CAFile:          server.CAFile,
		CertificateFile: common.Required("KMIP_CERT"),
		KeyFile:         common.Required("KMIP_KEY"),
	}, []string{name})
	if err != nil {
		return nil, err
	}
	return agility.NewStore(source, nil)
}

// [/store]

func run(ctx context.Context) (err error) {
	// The policy's name is the object's: unique to this run here.
	name := common.UniqueName("policy")
	sample, err := os.ReadFile(common.Sample())
	if err != nil {
		return err
	}
	first := strings.Replace(string(sample), "name: payments", "name: "+name, 1)
	// The client that keeps the policies on the server: in a real
	// deployment, whoever administers them. An attribute it cannot read is
	// kept as it came, so that the Name of an object can be checked on any
	// server before it is removed.
	options := common.Options(nil)
	options.UnreadableAttributes = kmipkit.UnreadableAttributesKeep
	admin, err := kmipkit.Connect(options)
	if err != nil {
		return err
	}
	defer admin.Close()
	kept, err := publish(ctx, admin, name, first)
	if err != nil {
		return err
	}
	defer func() {
		if !kept.IsZero() {
			err = errors.Join(err, retirePolicy(ctx, admin, kept, name))
		}
	}()

	store, err := open(name)
	if err != nil {
		return err
	}
	defer store.Close()
	guard, err := store.Guard(agility.ModeEnforce)
	if err != nil {
		return err
	}
	defer guard.Close()
	fmt.Println("the store read the policy from the object", kept)
	client, err := kmipkit.Connect(common.Options(guard.Hook()))
	if err != nil {
		return err
	}
	defer client.Close()
	key, err := guard.CreateKey(ctx, client, "payments-dek", common.UniqueName("dek"))
	if err != nil {
		return err
	}
	fmt.Println("made", key.UniqueIdentifier, "as the recipe payments-dek says")
	common.Retire(ctx, client, key.UniqueIdentifier)

	// [replace]
	// The new version, which also refuses ChaCha20. Names are unique on a
	// server, so the old object is removed first, then the new one added. A
	// Refresh in between finds no policy, and keeps the version in force (or
	// refuses, with RefuseAll) until the next.
	second := strings.Replace(first, "[DES, 3DES, RC4]", "[DES, 3DES, RC4, ChaCha20]", 1)
	old := kept
	kept = kmipkit.ID{}
	if err := retirePolicy(ctx, admin, old, name); err != nil {
		return err
	}
	if kept, err = publish(ctx, admin, name, second); err != nil {
		return err
	}
	changes, err := store.Refresh()
	if err != nil {
		return err
	}
	for _, change := range changes {
		fmt.Println("the store says of the policy:", common.ChangeName(change.Kind))
	}
	var made kmipkit.CreateResponse
	err = client.Send(ctx, common.SymmetricKey(kmipkit.CryptographicAlgorithmChaCha20, 256), &made)
	if err == nil {
		common.Retire(ctx, client, made.UniqueIdentifier)
		return fmt.Errorf("the new version did not refuse ChaCha20")
	}
	refused := common.Refused(err)
	if refused == "" {
		return err
	}
	fmt.Println("refused, as the new version says:", refused)
	// [/replace]
	return nil
}

func main() {
	common.Exit(run(context.Background()))
}
