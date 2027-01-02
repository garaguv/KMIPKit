package main

// The package of crypto-agility, bindings/go-agility, against the server: the
// keys its recipes make, the requests its rules refuse, fill in or report,
// and what it does over time (rotation, migration, encrypting again, two
// signatures). checks_agility.go measures what the server does by itself;
// here the package does the work, and a check that does not pass says what a
// program with policies cannot do on this server.
//
// Where policies are kept, and the central server, are in
// checks_policy_places.go.
//
// The counterpart of verifications/runners/rust/src/checks/policies.rs.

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
	if path := option("policy"); path != "" {
		policiesOfTheUser(s, path)
	}
	policyRecipes(s)
	policyRules(s)
	policyMarks(s)
	policyNewVersions(s)
	policyRotation(s)
	policyMigration(s)
	policyEncryptingAgain(s)
	policySignatures(s)
	policyCertificates(s)
	policyPlaces(s)
}

// ---- The policies of --policy -----------------------------------------------

const (
	policyOneKey      = "Policy: a key by recipe"
	policyOnePair     = "Policy: a key pair by recipe"
	policyCan         = "Policy: whether the server can make its keys"
	policyKeyRotated  = "Policy: a key rotated by its name"
	policyPairRotates = "Policy: a key pair rotated by its name"
)

// ours is a check that needs the rules of this program: with policies of the
// user it is not run, since theirs may say anything else. The rows that
// --policy runs with its own recipes are of policiesOfTheUser.
func (s *session) ours(a area, row, variant, sent string, body checkBody) {
	if option("policy") == "" {
		s.check(a, row, variant, sent, body)
		return
	}
	switch row {
	case policyOneKey, policyOnePair, policyCan, policyKeyRotated, policyPairRotates:
	default:
		s.notRun(a, row, variant, sent, "needs the policy of this program, and --policy gives another")
	}
}

// guardOf is a guard with the policies of a file or of a folder, and what
// closes it.
func guardOf(path string) (*agility.Guard, func(), error) {
	if folder, err := os.Stat(path); err != nil || !folder.IsDir() {
		policy, err := agility.PolicyFromFile(path)
		if err != nil {
			return nil, nil, err
		}
		defer policy.Close()
		guard, err := agility.NewGuard(policy, agility.ModeEnforce)
		return guard, func() { guard.Close() }, err
	}
	source, err := agility.SourceFolder(path)
	if err != nil {
		return nil, nil, err
	}
	// Without options it is read again when the check says, not by itself.
	store, err := agility.NewStore(source, nil)
	if err != nil {
		return nil, nil, err
	}
	guard, err := store.Guard(agility.ModeEnforce)
	if err != nil {
		store.Close()
		return nil, nil, err
	}
	return guard, func() { guard.Close(); store.Close() }, nil
}

// recipeOf is a recipe of --policy, and the attributes it says.
type recipeOf struct {
	name string
	says *kmipkit.Attributes
}

// policiesOfTheUser are the rows that say something with any policy.
func policiesOfTheUser(s *session, path string) {
	guard, done, err := guardOf(path)
	var policies []*agility.Policy
	if err == nil {
		defer done()
		policies, err = guard.Policies()
	}
	var keys, pairs []recipeOf
	for _, policy := range policies {
		defer policy.Close()
		for _, name := range policy.Recipes() {
			var recipe *agility.Recipe
			if recipe, err = policy.Recipe(name); err != nil {
				break
			}
			if pair := recipe.Makes.CreateKeyPair; pair != nil {
				pairs = append(pairs, recipeOf{name, pair.CommonAttributes})
			} else {
				keys = append(keys, recipeOf{name, recipe.Makes.Create.Attributes})
			}
		}
	}
	if err != nil {
		s.check(areaPolicies, policyCan, "of --policy", "nothing",
			func(s *session) bool { return s.failWrong("the policies of --policy: %v", err) })
		for _, row := range []string{policyOneKey, policyOnePair} {
			s.notRun(areaPolicies, row, "of --policy", "nothing", "the policies of --policy cannot be read")
		}
		for _, row := range []string{policyKeyRotated, policyPairRotates} {
			s.notRun(areaRotate, row, "of --policy", "nothing", "the policies of --policy cannot be read")
		}
		return
	}
	// [agility-policies/of-the-option/can-make]
	// With the policies of --policy, what the library says that the server can make is what the
	// server does.
	// No message here: it is what those policies say.
	s.check(areaPolicies, policyCan, "of --policy: what the check says, and what the server does",
		"Query; Create and Create Key Pair (as each recipe says)", func(s *session) bool {
			return s.guarded(guard, func(s *session) bool {
				return !slices.ContainsFunc(policies, func(policy *agility.Policy) bool {
					return !s.foreseen(guard, policy)
				})
			})
		})
	for _, one := range []struct {
		recipes             []recipeOf
		made, rotated, what string
	}{
		{keys, policyOneKey, policyKeyRotated, "a key"},
		{pairs, policyOnePair, policyPairRotates, "a key pair"},
	} {
		if len(one.recipes) == 0 {
			why := "no recipe of --policy makes " + one.what
			s.notRun(areaPolicies, one.made, "of --policy", "nothing", why)
			s.notRun(areaRotate, one.rotated, "of --policy", "nothing", why)
		}
		for _, recipe := range one.recipes {
			variant := fmt.Sprintf("the recipe %s of --policy", recipe.name)
			// [agility-policies/of-the-option/recipe]
			// Each recipe of --policy makes its key, as it says.
			// No message here: it is what those policies say.
			s.check(areaPolicies, one.made, variant, "Create or Create Key Pair (as the recipe says); Get Attributes",
				func(s *session) bool {
					return s.guarded(guard, func(s *session) bool {
						made, ok := s.makeByRecipe(guard, recipe.name, s.newName())
						return ok && s.asTheRecipeSays(recipe, made.UniqueIdentifier.Text)
					})
				})
			// [agility-rotate/of-the-option]
			// A key of each recipe of --policy is rotated, and its name is that of the new one.
			// No message here: it is what those policies say.
			s.check(areaRotate, one.rotated, variant,
				"Create or Create Key Pair (as the recipe says); Activate; Re-key or Re-key Key Pair; "+
					"the key by its name",
				func(s *session) bool {
					return s.guarded(guard, func(s *session) bool { return s.recipeRotated(guard, recipe.name) })
				})
		}
	}
}

func (s *session) asTheRecipeSays(recipe recipeOf, id string) bool {
	for _, tag := range []kmipkit.Tag{kmipkit.TagCryptographicAlgorithm, kmipkit.TagCryptographicLength} {
		says := recipe.says.Get(tag)
		if says == nil {
			continue
		}
		has, ok := s.attribute(id, tag)
		if !ok || !s.ensure(itemEqual(has, says), "the key has %s, and the recipe says %s",
			maybeLine(has), itemLine(says)) {
			return false
		}
	}
	return true
}

func (s *session) recipeRotated(guard *agility.Guard, recipe string) bool {
	name := s.newName()
	made, ok := s.makeByRecipe(guard, recipe, name)
	if !ok {
		return false
	}
	// The recipe may activate it.
	for _, id := range []string{made.UniqueIdentifier.Text, made.PublicKey.Text} {
		if id != "" && !s.activate(id) {
			s.forgive()
		}
	}
	done, ok := s.rotateByName(guard, "Re-key by policy", recipe, name)
	return ok && s.replaced(guard, name, done)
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
		if said.Kind == agility.StatusInvalidRequest { // A request that cannot be made in this version.
			s.setFailure(outcome{kind: outcomeNotInVersion, text: "not in this version: " + said.Message})
			return false
		}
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
	policy, err := agility.PolicyFromYAML(policyText(256))
	if !s.settlePolicy("the policy cannot be read", err) {
		return false
	}
	defer policy.Close()
	return s.foreseen(guard, policy)
}

// foreseen is whether the server makes the keys of policy that its check says.
func (s *session) foreseen(guard *agility.Guard, policy *agility.Policy) bool {
	if s.connection() == nil {
		return false
	}
	report, err := policy.Check(ctx, s.client)
	if !s.settlePolicy("Query", err) {
		return false
	}
	for _, recipe := range report.Recipes {
		s.note("%s: %s (%s)", recipe.Recipe, recipe.Can, recipe.Why)
		_, made := s.makeByRecipe(guard, recipe.Recipe, s.newName())
		if !made && !s.wasRefused() && s.failure.kind != outcomeNotInVersion {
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
	// [agility-policies/a-key-by-recipe]
	// The program asks for the recipe and says no algorithm: the server has a key of the algorithm
	// and the length that the policy says, with the name of the program.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <ApplicationSpecificInformation>
	//         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
	//         <ApplicationData type="TextString"
	//             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
	//       </ApplicationSpecificInformation>
	//       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
	//     </Attributes>
	//   </RequestPayload>
	s.ours(areaPolicies, policyOneKey, "AES-256, named by the program",
		"Create (as the recipe says); Get Attributes (Cryptographic Algorithm, Cryptographic Length); Locate (Name)",
		underPolicy(policyKeyByRecipe))
	// [agility-policies/a-key-pair-by-recipe]
	// Both keys of the pair are as the recipe says, and each is found by its name.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="CreateKeyPair"/>
	//   <RequestPayload>
	//     <CommonAttributes>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <CryptographicLength type="Integer" value="2048"/>
	//       <ApplicationSpecificInformation>
	//         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
	//         <ApplicationData type="TextString"
	//             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (172 characters)"/>
	//       </ApplicationSpecificInformation>
	//     </CommonAttributes>
	//     <PrivateKeyAttributes>
	//       <CryptographicUsageMask type="Integer" value="Sign"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </PrivateKeyAttributes>
	//     <PublicKeyAttributes>
	//       <CryptographicUsageMask type="Integer" value="Verify"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0-public"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </PublicKeyAttributes>
	//   </RequestPayload>
	s.ours(areaPolicies, policyOnePair, "RSA-2048, each key with its Name",
		"Create Key Pair (as the recipe says); Activate both; the key by its name, of each",
		underPolicy(policyPairByRecipe))
	// [agility-policies/whether-the-server-can-make-its-keys]
	// What the library says that the server can make, before anything is made, is what the server
	// does.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Query"/>
	//   <RequestPayload>
	//     <QueryFunction type="Enumeration" value="QueryOperations"/>
	//     <QueryFunction type="Enumeration" value="QueryObjects"/>
	//     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
	//   </RequestPayload>
	s.ours(areaPolicies, policyCan,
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
	// [agility-policies/what-a-rule-refuses-is-not-sent]
	// The library refuses a key shorter than the policy says, with the reason, and the server never
	// has it.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Locate"/>
	//   <RequestPayload>
	//     <Attributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//   </RequestPayload>
	s.ours(areaPolicies, "Policy: what a rule refuses is not sent",
		"an AES-128 key, where the policy asks for 256 bits",
		"Create (AES-128, refused before it is sent); Locate (Name)",
		underPolicy(policyRefusedBeforeSent))
	// [agility-policies/a-field-a-rule-fills]
	// The rule adds an attribute that the program did not write, and the key has it.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
	//       <ApplicationSpecificInformation>
	//         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
	//         <ApplicationData type="TextString"
	//             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (133 characters)"/>
	//       </ApplicationSpecificInformation>
	//     </Attributes>
	//   </RequestPayload>
	s.ours(areaPolicies, "Policy: a field a rule fills in", "Contact Information",
		"Create (AES-256, the rule adds the attribute); Get Attributes (Contact Information)",
		underPolicy(policyFilledIn))
	// [agility-policies/warn-mode-sends-and-reports]
	// In warn mode the request goes as the program wrote it, and the program is told what the rule
	// would have added.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//   </RequestPayload>
	s.ours(areaPolicies, "Policy: warn mode sends and reports", "a field it would fill in",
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
	// [agility-policies/the-mark-of-the-policies-in-a-key]
	// A key made by a recipe says which one, and is found by it.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <ApplicationSpecificInformation>
	//         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
	//         <ApplicationData type="TextString"
	//             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
	//       </ApplicationSpecificInformation>
	//       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
	//     </Attributes>
	//   </RequestPayload>
	s.ours(areaPolicies, "Policy: the mark of the policies in a key", "Application Specific Information",
		"Create (as the recipe says, marked); Get Attributes (Application Specific Information); Locate (by it)",
		underPolicy(policyMark))
	// [agility-inventory/the-inventory]
	// The inventory has every key, and says which was made under the policy in force, which the
	// policy would refuse today and which resist a quantum computer. Both forms, CSV and CBOM, have
	// them.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Locate"/>
	//   <RequestPayload>
	//     <MaximumItems type="Integer" value="500"/>
	//     <Attributes>
	//       <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     </Attributes>
	//   </RequestPayload>
	s.ours(areaInventory, "Policy: the inventory",
		"a key made under the policy, and one the policy would refuse today; whether each resists a quantum "+
			"computer; the inventory as CSV and as a CBOM",
		"Create (as the recipe says); Create (AES-128, without the policy); Locate and Get Attributes of every key",
		policyInventory)
}

// ---- A new version ------------------------------------------------------------

func policyFromFolder(s *session) bool {
	folder, ok := s.folder()
	if !ok {
		return false
	}
	file := filepath.Join(folder, "interop.yaml")
	if !s.write(file, policyText(128)) {
		return false
	}
	source, err := agility.SourceFolder(folder)
	if !s.settlePolicy("the store", err) {
		return false
	}
	store, guard, ok := s.storeOf(source, nil)
	return ok && s.guarded(guard, func(s *session) bool {
		return s.keyOf(guard, 128) && s.write(file, policyText(256)) &&
			s.refreshed(store, agility.ChangeApplied) && s.keyOf(guard, 256)
	})
}

func policyNewVersions(s *session) {
	// [agility-store/a-new-version-while-the-program-runs]
	// When the file of the policy changes, the next key is made as the new version says, without
	// starting the program again.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <ApplicationSpecificInformation>
	//         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
	//         <ApplicationData type="TextString"
	//             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
	//       </ApplicationSpecificInformation>
	//       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
	//     </Attributes>
	//   </RequestPayload>
	s.ours(areaStore, "Policy: a new version while the program runs", "from a folder",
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

func policyRotatedOverThePool(s *session, guard *agility.Guard) bool {
	name := s.newName()
	if _, ok := s.makeActive(guard, "dek", name); !ok {
		return false
	}
	options := s.options()
	options.RequestHook = guard.Hook()
	pool, err := kmipkit.NewAsyncPool(options, 2)
	if !s.settle("connect", err) {
		return false
	}
	defer pool.Close()
	done, err := guard.RotateAsync(ctx, pool, "dek", name, nil)
	s.trackRotated(done)
	return s.settlePolicy("Re-key by policy", err) && s.replaced(guard, name, done)
}

func policyRotation(s *session) {
	// [agility-rotate/a-key-rotated-by-its-name]
	// The program goes on with the same name: it is now that of the new key. What the old one
	// encrypted can still be decrypted.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="ReKey"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.ours(areaRotate, policyKeyRotated, "AES-256, with what the old key encrypted",
		"Create (as the recipe says); Activate; Encrypt; Re-key; the key by its name; Decrypt with the old key; "+
			"Encrypt and Decrypt with the new one",
		underPolicy(policyRotated))
	// [agility-rotate/a-key-pair-rotated-by-its-name]
	// The name is now that of the new pair.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="ReKeyKeyPair"/>
	//   <RequestPayload>
	//     <PrivateKeyUniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.ours(areaRotate, policyPairRotates, "RSA-2048",
		"Create Key Pair (as the recipe says); Activate both; Re-key Key Pair; the key by its name",
		underPolicy(policyPairRotated))
	// [agility-rotate/a-key-that-is-not-due-is-not-rotated]
	// A key that was just made is not rotated when the policy says every 90 days.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="Name"/>
	//     <AttributeReference type="Enumeration" value="State"/>
	//     <AttributeReference type="Enumeration" value="ObjectType"/>
	//     <AttributeReference type="Enumeration" value="CryptographicAlgorithm"/>
	//     <AttributeReference type="Enumeration" value="CryptographicLength"/>
	//     <AttributeReference type="Enumeration" value="CryptographicUsageMask"/>
	//     <AttributeReference type="Enumeration" value="Sensitive"/>
	//     <AttributeReference type="Enumeration" value="Extractable"/>
	//     <AttributeReference type="Enumeration" value="InitialDate"/>
	//     <AttributeReference type="Enumeration" value="ActivationDate"/>
	//     <AttributeReference type="Enumeration" value="ProtectStopDate"/>
	//     <AttributeReference type="Enumeration" value="DeactivationDate"/>
	//     <AttributeReference type="Enumeration" value="Link"/>
	//     <AttributeReference type="Enumeration" value="ApplicationSpecificInformation"/>
	//     <AttributeReference>
	//       <VendorIdentification type="TextString" value="kmipkit"/>
	//       <AttributeName type="TextString" value="agility-policy"/>
	//     </AttributeReference>
	//     <AttributeReference type="Enumeration" value="Description"/>
	//   </RequestPayload>
	s.ours(areaRotate, "Policy: a key that is not due is not rotated", "just made, with rotate_every 90 days",
		"Create (as the recipe says); Activate; Get Attributes (its dates)",
		underPolicy(policyNotDue))
	// [agility-rotate/a-key-rotated-over-the-asynchronous-pool]
	// The same rotation, with a client of the asynchronous pool: the name is now that of the new
	// key.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="ReKey"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.ours(areaRotate, "Policy: a key rotated over the asynchronous pool", "AES-256",
		"Create (as the recipe says); Activate; Re-key, by a client of the asynchronous pool; the key by its name",
		underPolicy(policyRotatedOverThePool))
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
	// [agility-migrate/a-key-migrated-to-what-the-recipe-says]
	// When the recipe asks for another length, a new key takes the name and the links, the old one
	// still decrypts, and doing it again does nothing.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0-migrating"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <ApplicationSpecificInformation>
	//         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
	//         <ApplicationData type="TextString"
	//             value="{&quot;policies&quot;:[{&quot;name&quot;:&quot;int... (168 characters)"/>
	//       </ApplicationSpecificInformation>
	//       <ContactInformation type="TextString" value="kmipkit-interop@example.com"/>
	//     </Attributes>
	//   </RequestPayload>
	s.ours(areaMigrate, "Policy: a key migrated to what the recipe says now",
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
	// [agility-migrate/data-encrypted-again]
	// What the old key encrypted is encrypted with the new one, in one message that does not give
	// the plaintext or through the program, and is decrypted with it.
	// It makes 2 checks: Policy: data encrypted again inside the server: in one batch, without
	// giving the plaintext | Policy: data encrypted again through the program: the plaintext comes
	// and goes back.
	// It sends, in KMIP 2.1, for Policy: data encrypted again inside the server: in one batch,
	// without giving the plaintext (in the others change Data, Ephemeral):
	//   <Operation type="Enumeration" value="Decrypt"/>
	//   <Ephemeral type="Boolean" value="true"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <BlockCipherMode type="Enumeration" value="GCM"/>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <RandomIV type="Boolean" value="true"/>
	//       <TagLength type="Integer" value="16"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(32 bytes)"/>
	//     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
	//     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
	//   </RequestPayload>
	s.ours(areaMigrate, "Policy: data encrypted again inside the server",
		"in one batch, without giving the plaintext", sent, policyEncryptedAgain(false))
	// [agility-migrate/data-encrypted-again]
	// What the old key encrypted is encrypted with the new one, in one message that does not give
	// the plaintext or through the program, and is decrypted with it.
	// It makes 2 checks: Policy: data encrypted again inside the server: in one batch, without
	// giving the plaintext | Policy: data encrypted again through the program: the plaintext comes
	// and goes back.
	// It sends, in KMIP 2.1, for Policy: data encrypted again inside the server: in one batch,
	// without giving the plaintext (in the others change Data, Ephemeral):
	//   <Operation type="Enumeration" value="Decrypt"/>
	//   <Ephemeral type="Boolean" value="true"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <BlockCipherMode type="Enumeration" value="GCM"/>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <RandomIV type="Boolean" value="true"/>
	//       <TagLength type="Integer" value="16"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(32 bytes)"/>
	//     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
	//     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
	//   </RequestPayload>
	s.ours(areaMigrate, "Policy: data encrypted again through the program",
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

// policyPostQuantum is a recipe more for the policy of the checks.
const policyPostQuantum = `  signing-pq:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ML-DSA-65}
    private_key_attributes: {Cryptographic Usage Mask: [Sign]}
    public_key_attributes: {Cryptographic Usage Mask: [Verify]}
`

func policyHybridSignatures(s *session, guard *agility.Guard) bool {
	policy, err := agility.PolicyFromYAML(strings.Replace(policyText(256), "rules:", policyPostQuantum+"rules:", 1))
	if !s.settlePolicy("the policy cannot be read", err) {
		return false
	}
	defer policy.Close()
	if !s.settlePolicy("the policy", guard.SetPolicy(policy)) {
		return false
	}
	keys := [2]agility.SignWith{
		{Recipe: "signing", Name: s.newName(), CryptographicParameters: kitPadded(
			kmipkit.CryptographicAlgorithmRSA, kmipkit.PaddingMethodPSS, kmipkit.HashingAlgorithmSHA256)},
		{Recipe: "signing-pq", Name: s.newName(), CryptographicParameters: makeParameters(
			&cryptoParameters{CryptographicAlgorithm: kmipkit.CryptographicAlgorithmMLDSA65})},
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
	return s.settlePolicy("verifying the two", err)
}

func policySignatures(s *session) {
	// [agility-migrate/two-signatures-of-a-document]
	// The document has two signatures, of two keys. If one is altered, the two are not taken for
	// valid, and one is enough only if the policy says so.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Sign"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <PaddingMethod type="Enumeration" value="PSS"/>
	//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <SaltLength type="Integer" value="32"/>
	//       <MaskGenerator type="Enumeration" value="MGF1"/>
	//       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(22 bytes)"/>
	//   </RequestPayload>
	s.ours(areaMigrate, "Policy: two signatures of a document", "RSA-2048 and RSA-3072, PSS with SHA-256",
		"Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of both; the same with "+
			"one altered",
		underPolicy(policyTwoSignatures))
	// [agility-migrate/two-signatures-one-of-them-post-quantum]
	// The document has a signature of today and a post-quantum one, and the server verifies both.
	// It sends, in KMIP 3.0:
	//   <Operation type="Enumeration" value="Sign"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(22 bytes)"/>
	//   </RequestPayload>
	s.ours(areaMigrate, "Policy: two signatures, one of them post-quantum",
		"RSA-2048 (PSS with SHA-256) and ML-DSA-65",
		"Create Key Pair (as two recipes say); Activate; Sign with both; Signature Verify of both",
		func(s *session) bool {
			return s.since(kmipkit.Version30, "ML-DSA-65") && underPolicy(policyHybridSignatures)(s)
		})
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
		"whether it ends soon: %s, its date: %s, %s", orNone(one.Expiring), orNone(one.NotAfter), one.Failure)
}

func orNone[T any](value *T) string {
	if value == nil {
		return "None"
	}
	return fmt.Sprint(*value)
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

func inventoryWithoutPolicies(s *session) bool {
	key, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	der, ok := localCertificate(localRSA(), s.newName())
	if !s.localOK(ok) {
		return false
	}
	certificate, ok := s.register(objCertificateObject(der), nil)
	if !ok || s.connection() == nil {
		return false
	}
	client := s.client
	keys, err := agility.ReadInventory(ctx, client, nil)
	if !s.settlePolicy("the inventory", err) {
		return false
	}
	certificates, err := agility.Certificates(ctx, client, 60*24*time.Hour, nil)
	if !s.settlePolicy("the certificates", err) ||
		!s.ensure(keys.Complete && certificates.Complete, "the inventory is not complete") {
		return false
	}
	at := slices.IndexFunc(keys.Keys, func(one agility.InventoryKey) bool { return one.UniqueIdentifier.Text == key })
	if !s.ensure(at >= 0, "%s is not in the inventory", key) {
		return false
	}
	one := keys.Keys[at]
	if !s.ensure(one.QuantumSafe != nil && *one.QuantumSafe && one.Length != nil && *one.Length == 256,
		"the key is %+v", one) {
		return false
	}
	cbom, err := keys.CBOMWith(certificates)
	return s.settlePolicy("the CBOM", err) &&
		s.ensure(strings.Contains(cbom, `"bom-ref": "key:`+key+`"`) &&
			strings.Contains(cbom, `"bom-ref": "certificate:`+certificate+`"`),
			"the CBOM has not the key and the certificate")
}

func certificateOfTheIssuer(s *session) bool {
	request, ok := localCertificateRequest(localRSA(), s.newName())
	if !s.localOK(ok) {
		return false
	}
	issuer := option("issuer")
	made, ok := s.certify("Certify", "", kmipkit.CertificateRequestTypePKCS10, request,
		kmipkit.NewAttributes().Add(s.makeLinkAttribute(kmipkit.LinkTypeCertificateLink, issuer)))
	if !ok {
		return false
	}
	// Read, and nothing else: it is the user's.
	authority, ok := s.certificateOf(issuer)
	if !ok {
		return false
	}
	certificate, ok := s.certificateOf(made)
	return ok && s.ensure(localX509Verify(certificate, s.localX509PublicKey(authority)),
		"the certificate is not signed by the authority of --issuer")
}

func (s *session) certificateOf(id string) (x509, bool) {
	object, ok := s.get(id)
	if !ok || !s.ensure(object.Tag == kmipkit.TagCertificate, "%s is not a certificate", id) {
		return nil, false
	}
	certificate := s.localX509FromDER(childBytes(object, kmipkit.TagCertificateValue))
	return certificate, s.localOK(certificate != nil)
}

func policyCertificates(s *session) {
	// [agility-certificates/the-one-that-ends-soon]
	// Of the certificates of the server, the list says that the one of 30 days ends within 60, and
	// when.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Locate"/>
	//   <RequestPayload>
	//     <MaximumItems type="Integer" value="500"/>
	//     <Attributes>
	//       <ObjectType type="Enumeration" value="Certificate"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaCertificates, "Certificates: the one that ends soon", "of 30 days, asked for those that end within 60",
		"Register (a self-signed certificate made here); Locate, and Get Attributes and Get of every certificate",
		certificateEndsSoon)
	// [agility-certificates/one-issued-again]
	// The library asks for the certificate again: there is another one, and the two are linked.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="ReCertify"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaCertificates, "Certificates: one issued again", "a certificate the server issued",
		"Certify; Activate; Get and Get Attributes; Re-certify, with a PKCS#10 request if the server refuses "+
			"without one; Get and Get Attributes of both; their links",
		certificateIssuedAgain)
	// [agility-inventory/without-policies-with-the-certificates]
	// Without any policy, the inventory has a key and a certificate, and both are in one CBOM.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Locate"/>
	//   <RequestPayload>
	//     <MaximumItems type="Integer" value="500"/>
	//     <Attributes>
	//       <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     </Attributes>
	//   </RequestPayload>
	s.checkIf(areaInventory, "Inventory: without policies, with the certificates",
		"a key and a certificate, in one CBOM",
		"Create (AES-256); Register (a self-signed certificate made here); Locate, Get Attributes and Get of "+
			"every key and certificate",
		[]string{"Create", "Register", "Locate", "Get Attributes", "Get"}, inventoryWithoutPolicies)
	// [agility-certificates/one-of-the-authority-of-issuer]
	// The authority of the server that --issuer names signs a certificate request made here.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Certify"/>
	//   <RequestPayload>
	//     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
	//     <CertificateRequestValue type="ByteString" value="(bytes)"/>
	//     <Attributes>
	//       <Link>
	//         <LinkType type="Enumeration" value="CertificateLink"/>
	//         <LinkedObjectIdentifier type="TextString" value="authority"/>
	//       </Link>
	//     </Attributes>
	//   </RequestPayload>
	s.checkIf(areaCertificates, "Certificates: one of the authority of --issuer", "of a PKCS#10 request made here",
		"Get (the certificate of --issuer); Certify, with a Certificate Link to it; Get (the new certificate)",
		[]string{"--issuer", "Certify", "Get"}, certificateOfTheIssuer)
}
