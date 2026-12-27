package main

// The package of crypto-agility, bindings/go-agility, against the server: the
// keys its recipes make, the requests its rules refuse, fill in or report,
// and what it does over time (rotation, migration, encrypting again, two
// signatures). checks_agility.go measures what the server does by itself;
// here the package does the work, and a check that does not pass says what a
// program with policies cannot do on this server.
//
// The central server is not here: it needs a certificate of a server, which
// a verification is not given (verifications/cosmian/agility-examples.sh
// runs it).
//
// The counterpart of verifications/rust/src/checks/policies.rs.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
)

const policyContact = "kmipkit-interop@example.com"

// policyText is the policy of the checks, with the length of its data keys.
// Its rules are of Create only, so that what a check cleans up is never
// refused.
func policyText(length int32) string {
	return fmt.Sprintf(`format: 1
name: interop
recipes:
  dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: %[1]d
      Cryptographic Usage Mask: [Encrypt, Decrypt]
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 2048}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
  signing-long:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: RSA, Cryptographic Length: 3072}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
rules:
  - rule: length
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Length
    allow: {at_least: %[1]d}
  - rule: contact
    operations: [Create]
    field: Contact Information
    fill: %[2]s
`, length, policyContact)
}

func checksPolicies(s *session) {
	policyRecipes(s)
	policyRules(s)
	policyMarks(s)
	policyNewVersions(s)
	policyRotation(s)
	policyMigration(s)
	policyEncryptingAgain(s)
	policySignatures(s)
	policyCertificates(s)
}

// ---- What the checks of this file share ------------------------------------

// guarded runs body with every request of the connection under guard. The
// connection is dropped afterwards, so that no other check has the guard.
func (s *session) guarded(guard *agility.Guard, body checkBody) bool {
	if s.connection() == nil {
		return false
	}
	defer s.reconnect()
	return s.settle("the request hook", s.client.SetRequestHook(guard.Hook())) && body(s)
}

// underPolicyIn is the same, under a guard of its own with the policy.
func underPolicyIn(mode agility.Mode, length int32, body func(*session, *agility.Guard) bool) checkBody {
	return func(s *session) bool {
		policy, err := agility.PolicyFromYAML(policyText(length))
		if !s.settlePolicy("the policy cannot be read", err) {
			return false
		}
		defer policy.Close()
		guard, err := agility.NewGuard(policy, mode)
		if !s.settlePolicy("the guard", err) {
			return false
		}
		defer guard.Close()
		return s.guarded(guard, func(s *session) bool { return body(s, guard) })
	}
}

// underPolicy is underPolicyIn with the policy enforced, and keys of 256 bits.
func underPolicy(body func(*session, *agility.Guard) bool) checkBody {
	return underPolicyIn(agility.ModeEnforce, 256, body)
}

// settlePolicy is what err means for the check, as settle. What the package
// says by itself, and is no failure of a request, is a wrong result.
func (s *session) settlePolicy(step string, err error) bool {
	var said *agility.Error
	if errors.As(err, &said) {
		return s.failWrong("%s: %s", step, said.Message)
	}
	return s.settle(step, err)
}

// makeByRecipe is a key made by a recipe.
func (s *session) makeByRecipe(guard *agility.Guard, recipe, name string) (agility.Created, bool) {
	if s.connection() == nil {
		return agility.Created{}, false
	}
	made, err := guard.CreateKey(ctx, s.client, recipe, name)
	s.track(made.UniqueIdentifier.Text)
	s.track(made.PublicKey.Text)
	return made, s.settlePolicy("Create by recipe", err)
}

// makeActive is the same, Active.
func (s *session) makeActive(guard *agility.Guard, recipe, name string) (agility.Created, bool) {
	made, ok := s.makeByRecipe(guard, recipe, name)
	return made, ok && s.activate(made.UniqueIdentifier.Text) &&
		(made.PublicKey.IsZero() || s.activate(made.PublicKey.Text))
}

func (s *session) expectName(guard *agility.Guard, name, key string) bool {
	if s.connection() == nil {
		return false
	}
	found, err := guard.Key(ctx, s.client, name)
	return s.settlePolicy("the key by its name", err) &&
		s.ensure(found == kmipkit.TextID(key), "%s leads to %s, not %s", name, found, key)
}

// trackRotated remembers the new key of a rotation or a migration.
func (s *session) trackRotated(done *agility.Rotated) {
	if done != nil {
		s.track(done.Created.UniqueIdentifier.Text)
		s.track(done.Created.PublicKey.Text)
	}
}

func (s *session) rotateByName(guard *agility.Guard, step, recipe, name string) (*agility.Rotated, bool) {
	if s.connection() == nil {
		return nil, false
	}
	done, err := guard.Rotate(ctx, s.client, recipe, name, nil)
	s.trackRotated(done)
	return done, s.settlePolicy(step, err)
}

// replaced is whether a rotation or a migration left nothing to look at.
func (s *session) replaced(guard *agility.Guard, name string, done *agility.Rotated) bool {
	var kinds []string
	for _, problem := range done.Problems {
		s.note("%s: %s", problem.Kind, problem.Message)
		kinds = append(kinds, string(problem.Kind))
	}
	return s.ensure(len(kinds) == 0, "the new key was made, with problems: %s", strings.Join(kinds, ", ")) &&
		s.expectName(guard, name, done.Created.UniqueIdentifier.Text)
}

func (s *session) expectLength(id string, length int32) bool {
	read, ok := s.attribute(id, kmipkit.TagCryptographicLength)
	return ok && s.ensure(itemEqual(read, kmipkit.Integer(kmipkit.TagCryptographicLength, length)),
		"the key has %s, not %d", itemLine(read), length)
}

func (s *session) encryptGCM(id string) (agility.Encrypted, bool) {
	request := kmipkit.NewEncryptRequest(kmipkit.TextID(id), agilityPlaintext)
	request.CryptographicParameters = gcmRandomIV()
	answer := &kmipkit.EncryptResponse{}
	if !s.send("Encrypt", request, answer) {
		return agility.Encrypted{}, false
	}
	encrypted, err := agility.EncryptedOf(answer)
	encrypted.CryptographicParameters = gcmRandomIV()
	return encrypted, s.settlePolicy("Encrypt", err)
}

func (s *session) expectDecrypts(encrypted agility.Encrypted) bool {
	answer := &kmipkit.DecryptResponse{}
	return s.send("Decrypt", &kmipkit.DecryptRequest{
		UniqueIdentifier:           kmipkit.TextID(encrypted.UniqueIdentifier),
		CryptographicParameters:    gcmRandomIV(),
		Data:                       kmipkit.DataBytes(encrypted.Data),
		IVCounterNonce:             encrypted.IVCounterNonce,
		AuthenticatedEncryptionTag: encrypted.AuthenticatedEncryptionTag,
	}, answer) &&
		s.ensure(bytes.Equal(answer.Data, agilityPlaintext), "Decrypt gave something else than what was encrypted")
}

// ---- Recipes ----------------------------------------------------------------

func policyKeyByRecipe(s *session, guard *agility.Guard) bool {
	name := s.newName()
	made, ok := s.makeByRecipe(guard, "dek", name)
	if !ok {
		return false
	}
	read, ok := s.attributes(made.UniqueIdentifier.Text, kmipkit.TagCryptographicAlgorithm, kmipkit.TagCryptographicLength)
	if !ok {
		return false
	}
	for _, expected := range []*kmipkit.Item{
		kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES),
		kmipkit.Integer(kmipkit.TagCryptographicLength, 256),
	} {
		if !s.ensure(itemsContain(read, expected), "the key does not have %s", itemLine(expected)) {
			return false
		}
	}
	found, ok := s.locate(named(name), nil, nil)
	return ok && s.ensure(onlyID(found.UniqueIdentifiers, made.UniqueIdentifier.Text),
		"Locate by its Name does not give the key alone")
}

func policyPairByRecipe(s *session, guard *agility.Guard) bool {
	name := s.newName()
	made, ok := s.makeActive(guard, "signing", name)
	return ok && s.ensure(!made.PublicKey.IsZero(), "no public key was given") &&
		s.expectName(guard, name, made.UniqueIdentifier.Text) &&
		s.expectName(guard, name+agility.PublicSuffix, made.PublicKey.Text)
}

func policyWhetherItCan(s *session, guard *agility.Guard) bool {
	if s.connection() == nil {
		return false
	}
	policy, err := agility.PolicyFromYAML(policyText(256))
	if !s.settlePolicy("the policy cannot be read", err) {
		return false
	}
	defer policy.Close()
	report, err := policy.Check(ctx, s.client)
	if !s.settlePolicy("Query", err) {
		return false
	}
	for _, recipe := range report.Recipes {
		s.note("%s: %s (%s)", recipe.Recipe, recipe.Can, recipe.Why)
		_, made := s.makeByRecipe(guard, recipe.Recipe, s.newName())
		if !made && !s.wasRefused() {
			return false
		}
		s.forgive()
		did := "did not make"
		if made {
			did = "made"
		}
		if !s.ensure(recipe.Can == agility.CapabilityUnknown || (recipe.Can == agility.CapabilityYes) == made,
			"the check says %s of %s, and the server %s it", recipe.Can, recipe.Recipe, did) {
			return false
		}
	}
	return true
}

func policyRecipes(s *session) {
	s.check(areaAgility, "Policy: a key by recipe", "AES-256, named by the program",
		"Create (as the recipe says); Get Attributes (Cryptographic Algorithm, Cryptographic Length); Locate (Name)",
		underPolicy(policyKeyByRecipe))
	s.check(areaAgility, "Policy: a key pair by recipe", "RSA-2048, each key with its Name",
		"Create Key Pair (as the recipe says); Activate both; the key by its name, of each",
		underPolicy(policyPairByRecipe))
	s.check(areaAgility, "Policy: whether the server can make its keys",
		"what the check says, and what the server does",
		"Query; Create and Create Key Pair (as each recipe says)",
		underPolicy(policyWhetherItCan))
}

// ---- Rules --------------------------------------------------------------------

func policyRefusedBeforeSent(s *session, _ *agility.Guard) bool {
	if s.connection() == nil {
		return false
	}
	name := s.newName()
	made, err := s.client.Create(ctx, &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: named(name).
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 128).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, cipherUsage)),
	})
	if err == nil {
		s.track(made.UniqueIdentifier.Text)
		return s.failWrong("the AES-128 key was made")
	}
	if !errors.Is(err, kmipkit.StatusRefused) {
		return s.settle("Create", err)
	}
	if !s.ensure(strings.Contains(err.Error(), "length"), "the refusal does not name the rule: %s", err) {
		return false
	}
	found, ok := s.locate(named(name), nil, nil)
	return ok && s.ensure(len(found.UniqueIdentifiers) == 0, "the server has the refused key")
}

// contactOfNew is the Contact Information of a new AES-256 key.
func (s *session) contactOfNew() (*kmipkit.Item, bool) {
	key, ok := s.createAES(256, cipherUsage)
	if !ok {
		return nil, false
	}
	return s.attribute(key, kmipkit.TagContactInformation)
}

func policyFilledIn(s *session, _ *agility.Guard) bool {
	read, ok := s.contactOfNew()
	return ok && s.ensure(itemEqual(read, kmipkit.Text(kmipkit.TagContactInformation, policyContact)),
		"the key has %s", itemLine(read))
}

func policyWarned(s *session, guard *agility.Guard) bool {
	var seen []agility.Finding
	err := guard.OnFinding(func(found agility.Finding) { seen = append(seen, found) })
	if !s.settlePolicy("the listener", err) {
		return false
	}
	read, ok := s.contactOfNew()
	return ok && s.ensure(read == nil, "the key has %s", itemLine(read)) &&
		s.ensure(slices.ContainsFunc(seen, func(found agility.Finding) bool {
			return found.Kind == agility.FindingFilled && !found.Enforced
		}), "the rule was not reported: %+v", seen)
}

func policyRules(s *session) {
	s.check(areaAgility, "Policy: what a rule refuses is not sent",
		"an AES-128 key, where the policy asks for 256 bits",
		"Create (AES-128, refused before it is sent); Locate (Name)",
		underPolicy(policyRefusedBeforeSent))
	s.check(areaAgility, "Policy: a field a rule fills in", "Contact Information",
		"Create (AES-256, the rule adds the attribute); Get Attributes (Contact Information)",
		underPolicy(policyFilledIn))
	s.check(areaAgility, "Policy: warn mode sends and reports", "a field it would fill in",
		"Create (AES-256, sent as it is); Get Attributes (Contact Information)",
		underPolicyIn(agility.ModeWarn, 256, policyWarned))
}

// ---- What the keys say --------------------------------------------------------

func policyMark(s *session, guard *agility.Guard) bool {
	made, ok := s.makeByRecipe(guard, "dek", s.newName())
	if !ok {
		return false
	}
	read, ok := s.attributes(made.UniqueIdentifier.Text, kmipkit.TagApplicationSpecificInformation)
	if !ok {
		return false
	}
	mark := ""
	for _, item := range read {
		if namespace, _ := childText(item, kmipkit.TagApplicationNamespace); namespace == agility.TagNamespace {
			mark, _ = childText(item, kmipkit.TagApplicationData)
			break
		}
	}
	if !s.ensure(mark != "", "the key has no mark") ||
		!s.ensure(strings.Contains(mark, `"recipe":"dek"`), "the mark does not name the recipe: %s", mark) {
		return false
	}
	found, ok := s.locate(kmipkit.NewAttributes().Add(kmipkit.Structure(kmipkit.TagApplicationSpecificInformation,
		kmipkit.Text(kmipkit.TagApplicationNamespace, agility.TagNamespace),
		kmipkit.Text(kmipkit.TagApplicationData, mark))), nil, nil)
	return ok && s.ensure(slices.ContainsFunc(found.UniqueIdentifiers, func(id kmipkit.ID) bool {
		return id == made.UniqueIdentifier
	}), "Locate by the mark does not find the key: %s", idsLine(found.UniqueIdentifiers))
}

func policyInventory(s *session) bool {
	old, ok := s.createAESNamed(128, "", nil)
	if !ok {
		return false
	}
	return underPolicy(func(s *session, guard *agility.Guard) bool {
		made, ok := s.makeByRecipe(guard, "dek", s.newName())
		if !ok || s.connection() == nil {
			return false
		}
		inventory, err := guard.Inventory(ctx, s.client, nil)
		if !s.settlePolicy("the inventory", err) ||
			!s.ensure(inventory.Complete, "the inventory is not complete") {
			return false
		}
		var keys [2]agility.InventoryKey
		for i, id := range []string{made.UniqueIdentifier.Text, old} {
			at := slices.IndexFunc(inventory.Keys, func(key agility.InventoryKey) bool {
				return key.UniqueIdentifier.Text == id
			})
			if !s.ensure(at >= 0, "%s is not in the inventory", id) {
				return false
			}
			keys[i] = inventory.Keys[at]
		}
		if !s.ensure(keys[0].MadeUnder == agility.MadeUnderInForce && keys[0].Today.Rules == agility.RulesAllowed,
			"the new key: %s, %+v", keys[0].MadeUnder, keys[0].Today) ||
			!s.ensure(keys[1].MadeUnder == agility.MadeUnderUnmarked && keys[1].Today.Rules == agility.RulesRefused &&
				keys[1].Today.Rule == "length", "the AES-128 key: %s, %+v", keys[1].MadeUnder, keys[1].Today) ||
			!s.ensure(keys[0].QuantumSafe != nil && *keys[0].QuantumSafe && keys[1].QuantumSafe != nil && *keys[1].QuantumSafe,
				"quantum safe: AES-256 %v, AES-128 %v", keys[0].QuantumSafe, keys[1].QuantumSafe) {
			return false
		}
		csv, err := inventory.CSV()
		if !s.settlePolicy("the CSV", err) {
			return false
		}
		cbom, err := inventory.CBOM()
		if !s.settlePolicy("the CBOM", err) {
			return false
		}
		return s.ensure(len(strings.Split(strings.TrimSuffix(csv, "\r\n"), "\r\n")) == len(inventory.Keys)+1 &&
			strings.Contains(csv, made.UniqueIdentifier.Text+",Symmetric Key,"), "the CSV has not a row for each key") &&
			s.ensure(strings.Contains(cbom, `"specVersion": "1.6"`) &&
				strings.Contains(cbom, `"bom-ref": "key:`+made.UniqueIdentifier.Text+`"`), "the CBOM has not the key")
	})(s)
}

func policyMarks(s *session) {
	s.check(areaAgility, "Policy: the mark of the policies in a key", "Application Specific Information",
		"Create (as the recipe says, marked); Get Attributes (Application Specific Information); Locate (by it)",
		underPolicy(policyMark))
	s.check(areaAgility, "Policy: the inventory",
		"a key made under the policy, and one the policy would refuse today; whether each resists a quantum "+
			"computer; the inventory as CSV and as a CBOM",
		"Create (as the recipe says); Create (AES-128, without the policy); Locate and Get Attributes of every key",
		policyInventory)
}

// ---- A new version ------------------------------------------------------------

func policyFromFolder(s *session) bool {
	folder, err := os.MkdirTemp("", "kmipkit-interop-")
	if err != nil {
		return s.failWrong("the folder of policies: %v", err)
	}
	defer os.RemoveAll(folder)
	write := func(length int32) bool {
		err := os.WriteFile(filepath.Join(folder, "interop.yaml"), []byte(policyText(length)), 0o600)
		return s.ensure(err == nil, "the folder of policies: %v", err)
	}
	if !write(128) {
		return false
	}
	source, err := agility.SourceFolder(folder)
	if !s.settlePolicy("the store", err) {
		return false
	}
	// Without options it is read again when the check says.
	store, err := agility.NewStore(source, nil)
	if !s.settlePolicy("the store", err) {
		return false
	}
	defer store.Close()
	guard, err := store.Guard(agility.ModeEnforce)
	if !s.settlePolicy("the store", err) {
		return false
	}
	defer guard.Close()
	makes := func(length int32) bool {
		made, ok := s.makeByRecipe(guard, "dek", s.newName())
		return ok && s.expectLength(made.UniqueIdentifier.Text, length)
	}
	return s.guarded(guard, func(s *session) bool {
		if !makes(128) || !write(256) {
			return false
		}
		changes, err := store.Refresh()
		return s.settlePolicy("the store", err) &&
			s.ensure(slices.ContainsFunc(changes, func(change agility.Change) bool {
				return change.Kind == agility.ChangeApplied
			}), "the new version was not applied: %+v", changes) && makes(256)
	})
}

func policyNewVersions(s *session) {
	s.check(areaAgility, "Policy: a new version while the program runs", "from a folder",
		"Create (as the recipe says: AES-128); the policy changes; Create (as the recipe says: AES-256); "+
			"Get Attributes (Cryptographic Length)",
		policyFromFolder)
}

// ---- Rotation and migration -----------------------------------------------------

func policyRotated(s *session, guard *agility.Guard) bool {
	name := s.newName()
	old, ok := s.makeActive(guard, "dek", name)
	if !ok {
		return false
	}
	before, ok := s.encryptGCM(old.UniqueIdentifier.Text)
	if !ok {
		return false
	}
	done, ok := s.rotateByName(guard, "Re-key by policy", "dek", name)
	if !ok || !s.replaced(guard, name, done) || !s.expectDecrypts(before) {
		return false
	}
	after, ok := s.encryptGCM(done.Created.UniqueIdentifier.Text)
	return ok && s.expectDecrypts(after)
}

func policyPairRotated(s *session, guard *agility.Guard) bool {
	name := s.newName()
	if _, ok := s.makeActive(guard, "signing", name); !ok {
		return false
	}
	done, ok := s.rotateByName(guard, "Re-key Key Pair by policy", "signing", name)
	return ok && s.replaced(guard, name, done)
}

func policyNotDue(s *session, guard *agility.Guard) bool {
	name := s.newName()
	if _, ok := s.makeActive(guard, "dek", name); !ok || s.connection() == nil {
		return false
	}
	due, err := guard.RotateIfDue(ctx, s.client, "dek", name, nil)
	s.trackRotated(due)
	return s.settlePolicy("Re-key if due", err) && s.ensure(due == nil, "a key just made was rotated")
}

func policyRotation(s *session) {
	s.check(areaAgility, "Policy: a key rotated by its name", "AES-256, with what the old key encrypted",
		"Create (as the recipe says); Activate; Encrypt; Re-key; the key by its name; Decrypt with the old key; "+
			"Encrypt and Decrypt with the new one",
		underPolicy(policyRotated))
	s.check(areaAgility, "Policy: a key pair rotated by its name", "RSA-2048",
		"Create Key Pair (as the recipe says); Activate both; Re-key Key Pair; the key by its name",
		underPolicy(policyPairRotated))
	s.check(areaAgility, "Policy: a key that is not due is not rotated", "just made, with rotate_every 90 days",
		"Create (as the recipe says); Activate; Get Attributes (its dates)",
		underPolicy(policyNotDue))
}

func (s *session) migrateByName(guard *agility.Guard, step, name string) (*agility.Rotated, bool) {
	if s.connection() == nil {
		return nil, false
	}
	done, err := guard.Migrate(ctx, s.client, "dek", name)
	s.trackRotated(done)
	return done, s.settlePolicy(step, err)
}

func policyMigrated(s *session, guard *agility.Guard) bool {
	name := s.newName()
	old, ok := s.makeActive(guard, "dek", name)
	if !ok {
		return false
	}
	before, ok := s.encryptGCM(old.UniqueIdentifier.Text)
	if !ok {
		return false
	}
	policy, err := agility.PolicyFromYAML(policyText(256))
	if !s.settlePolicy("the policy cannot be read", err) {
		return false
	}
	defer policy.Close()
	if !s.settlePolicy("the policy", guard.SetPolicy(policy)) {
		return false
	}
	done, ok := s.migrateByName(guard, "the migration", name)
	if !ok || !s.ensure(done != nil, "the AES-128 key was not migrated") ||
		!s.replaced(guard, name, done) || !s.expectLength(done.Created.UniqueIdentifier.Text, 256) ||
		!s.expectDecrypts(before) {
		return false
	}
	again, ok := s.migrateByName(guard, "the migration, again", name)
	return ok && s.ensure(again == nil, "it was migrated twice")
}

func policyMigration(s *session) {
	s.check(areaAgility, "Policy: a key migrated to what the recipe says now",
		"AES-128 to AES-256, with what the old key encrypted",
		"Create (as the recipe says: AES-128); Activate; Encrypt; the policy changes; Create (AES-256); "+
			"the links, the Name and Activate; the key by its name; Decrypt with the old key",
		underPolicyIn(agility.ModeEnforce, 128, policyMigrated))
}

// ---- Encrypting again -------------------------------------------------------------

func policyEncryptedAgain(throughTheClient bool) checkBody {
	return underPolicy(func(s *session, guard *agility.Guard) bool {
		name := s.newName()
		old, ok := s.makeActive(guard, "dek", name)
		if !ok {
			return false
		}
		before, ok := s.encryptGCM(old.UniqueIdentifier.Text)
		if !ok {
			return false
		}
		done, ok := s.rotateByName(guard, "Re-key by policy", "dek", name)
		if !ok || s.connection() == nil {
			return false
		}
		moved, err := guard.Reencrypt(ctx, s.client, "dek", name, before,
			&agility.ReencryptOptions{ThroughTheClient: throughTheClient, CryptographicParameters: gcmRandomIV()})
		return s.settlePolicy("encrypting again", err) &&
			s.ensure(moved != nil, "the data was taken for encrypted already") &&
			s.ensure(moved.UniqueIdentifier == done.Created.UniqueIdentifier.Text, "it is under %s, not %s",
				moved.UniqueIdentifier, done.Created.UniqueIdentifier) &&
			s.expectDecrypts(*moved)
	})
}

func policyEncryptingAgain(s *session) {
	const sent = "Create (as the recipe says); Activate; Encrypt; Re-key; Decrypt with the old key and Encrypt " +
		"with the new one; Decrypt"
	s.check(areaAgility, "Policy: data encrypted again inside the server",
		"in one batch, without giving the plaintext", sent, policyEncryptedAgain(false))
	s.check(areaAgility, "Policy: data encrypted again through the program",
		"the plaintext comes and goes back", sent, policyEncryptedAgain(true))
}

// ---- Two signatures ---------------------------------------------------------------

func policyTwoSignatures(s *session, guard *agility.Guard) bool {
	parameters := kitPadded(kmipkit.CryptographicAlgorithmRSA, kmipkit.PaddingMethodPSS, kmipkit.HashingAlgorithmSHA256)
	keys := [2]agility.SignWith{
		{Recipe: "signing", Name: s.newName(), CryptographicParameters: parameters},
		{Recipe: "signing-long", Name: s.newName(), CryptographicParameters: parameters},
	}
	for _, key := range keys {
		if _, ok := s.makeActive(guard, key.Recipe, key.Name); !ok {
			return false
		}
	}
	if s.connection() == nil {
		return false
	}
	client := s.client
	signed, err := guard.SignDual(ctx, client, keys, agilityPlaintext)
	if !s.settlePolicy("two signatures", err) {
		return false
	}
	_, err = guard.VerifyDual(ctx, client, agilityPlaintext, signed, nil)
	if !s.settlePolicy("verifying the two", err) {
		return false
	}

	signed[0].Signature = bytes.Clone(signed[0].Signature)
	signed[0].Signature[0] ^= 1
	_, err = guard.VerifyDual(ctx, client, agilityPlaintext, signed, nil)
	if err == nil {
		return s.failWrong("an altered signature was taken for valid")
	}
	if said := (*agility.Error)(nil); !errors.As(err, &said) || said.Kind != agility.StatusNotVerified {
		return s.settlePolicy("verifying one altered", err)
	}
	checks, err := guard.VerifyDual(ctx, client, agilityPlaintext, signed, &agility.VerifyOptions{OneIsEnough: true})
	return s.settlePolicy("verifying one altered, if one is enough", err) &&
		s.ensure(checks[0].State != agility.SignatureValid && checks[1].State == agility.SignatureValid,
			"the checks are %v", checks)
}

func policySignatures(s *session) {
	s.check(areaAgility, "Policy: two signatures of a document", "RSA-2048 and RSA-3072, PSS with SHA-256",
		"Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of both; the same with "+
			"one altered",
		underPolicy(policyTwoSignatures))
}

// ---- Certificates (docs/certificates.md): they need no policy ------------------------

func certificateEndsSoon(s *session) bool {
	der, ok := localCertificate(localRSA(), s.newName())
	if !s.localOK(ok) {
		return false
	}
	id, ok := s.register(objCertificateObject(der), nil)
	if !ok || s.connection() == nil {
		return false
	}
	list, err := agility.Certificates(ctx, s.client, 60*24*time.Hour, nil)
	if !s.settlePolicy("the certificates", err) || !s.ensure(list.Complete, "the list is not complete") {
		return false
	}
	at := slices.IndexFunc(list.Certificates, func(one agility.InventoryCertificate) bool {
		return one.UniqueIdentifier.Text == id
	})
	if !s.ensure(at >= 0, "%s is not in the list", id) {
		return false
	}
	one := list.Certificates[at]
	return s.ensure(one.Expiring != nil && *one.Expiring && one.NotAfter != nil,
		"whether it ends soon: %v, its date: %v, %s", one.Expiring, one.NotAfter, one.Failure)
}

// renew renews a certificate, and if the server refuses it, again with a
// PKCS#10 request made here.
func (s *session) renew(old, commonName string) (*agility.Renewed, bool) {
	if s.connection() == nil {
		return nil, false
	}
	renewed, err := agility.RenewCertificate(ctx, s.client, kmipkit.TextID(old), nil)
	if s.settlePolicy("the renewal", err) {
		return renewed, true
	}
	if !s.wasRefused() {
		return nil, false
	}
	refusal := s.failure
	s.forgive()
	request, ok := localCertificateRequest(localRSA(), commonName)
	if !s.localOK(ok) || s.connection() == nil {
		return nil, false
	}
	renewed, err = agility.RenewCertificate(ctx, s.client, kmipkit.TextID(old), &agility.RenewOptions{CertificateRequest: request})
	if !s.settlePolicy("the renewal with a certificate request", err) {
		s.failed, s.failure = true, refusal
		return nil, false
	}
	s.note("the server renews the certificate with its request sent again")
	return renewed, true
}

func certificateIssuedAgain(s *session) bool {
	commonName := s.newName()
	old, ok := s.issued(commonName)
	if !ok {
		return false
	}
	// Whether the server activates certificates or not does not matter.
	if !s.activate(old) {
		s.forgive()
	}
	renewed, ok := s.renew(old, commonName)
	if !ok {
		return false
	}
	made, by := renewed.Created.UniqueIdentifier.Text, renewed.Replaced.ReplacedBy.Text
	s.track(made)
	var kinds []string
	for _, problem := range renewed.Problems {
		s.note("%s: %s", problem.Kind, problem.Message)
		// Issued one after the other, the two can end at the same time.
		if problem.Kind != agility.ProblemDates {
			kinds = append(kinds, string(problem.Kind))
		}
	}
	return s.ensure(len(kinds) == 0, "the new certificate was made, with problems: %s", strings.Join(kinds, ", ")) &&
		s.ensure(made != old && by == made, "%s is replaced by %s, and the new one is %s", old, by, made)
}

func policyCertificates(s *session) {
	s.check(areaAgility, "Certificates: the one that ends soon", "of 30 days, asked for those that end within 60",
		"Register (a self-signed certificate made here); Locate, and Get Attributes and Get of every certificate",
		certificateEndsSoon)
	s.check(areaAgility, "Certificates: one issued again", "a certificate the server issued",
		"Certify; Activate; Get and Get Attributes; Re-certify, with a PKCS#10 request if the server refuses "+
			"without one; Get and Get Attributes of both; their links",
		certificateIssuedAgain)
}
